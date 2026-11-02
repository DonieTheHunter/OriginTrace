"""Archive-extraction provenance: recognise an extractor process and verify the ZIP member.

Links an extracted file to the archive it came from, keyed on the extractor's command line
(Expand-Archive -Path/-DestinationPath) and confirmed by hashing the decompressed member
against the extracted file. A missing archive is reported, never matched by filename alone.
"""
from __future__ import annotations

import hashlib
import ntpath
import re
import tempfile
import zipfile
from pathlib import Path
from core.extract import copy_out, read_named_stream
from core.mft import find_records
from core.utils import normalize_path, warn, progress


def _quoted(flag, command_line):
    # Pull a flag's value from a command line, honouring single/double quotes.
    # Returns None when the flag is absent so the caller can try other forms.
    match = re.search(flag + r'\s+(?:"([^"]+)"|\'([^\']+)\'|(\S+))', command_line, re.IGNORECASE)
    if not match:
        return None
    return next(g for g in match.groups() if g is not None).strip('"\'')



def extractor_info(image, command_line):
    # Decide whether a process is an archive extractor and, if so, its source and destination.
    # Conservative: PowerShell must actually invoke Expand-Archive, not merely mention a zip.
    img = (image or '').replace('/', '\\').rsplit('\\', 1)[-1].casefold()
    cl = command_line or ''
    if img not in ('powershell.exe', 'pwsh.exe') or 'expand-archive' not in cl.casefold():
        return None
    archive = _quoted(r'-LiteralPath', cl) or _quoted(r'-Path', cl)
    destination = _quoted(r'-DestinationPath', cl)
    if archive is None:
        # Positional form: Expand-Archive <archive> [<destination>].
        match = re.search(r'Expand-Archive\s+(?:"([^"]+)"|\'([^\']+)\'|(\S+))'
                          r'(?:\s+(?:"([^"]+)"|\'([^\']+)\'|(\S+)))?', cl, re.IGNORECASE)
        if match:
            groups = [g.strip('"\'') if g else g for g in match.groups()]
            archive = next((g for g in groups[0:3] if g), None)
            destination = destination or next((g for g in groups[3:6] if g), None)
    if not archive:
        return None
    return {'archive': archive, 'destination': destination}



def member_candidates(extracted_paths, destination):
    # Work out which ZIP member name should correspond to the extracted file.
    # The relative path under DestinationPath is best; basename is the fallback.
    names = set()
    dest = normalize_path(destination).casefold() if destination else None
    for path in extracted_paths:
        norm = normalize_path(path)
        names.add(norm.rsplit('/', 1)[-1])
        if dest and norm.casefold().startswith(dest + '/'):
            names.add(norm[len(dest) + 1:])
    return {n.replace('\\', '/').lstrip('/') for n in names if n}



def match_member_in_zip(zip_path, candidates, extracted_sha256):
    # Hash each plausible member and compare to the extracted file's SHA-256.
    # The hash is the proof of the link; a name match without it is only 'member_found'.
    wanted = {c.casefold() for c in candidates}
    basenames = {c.rsplit('/', 1)[-1].casefold() for c in candidates}
    found = None
    with zipfile.ZipFile(zip_path) as archive:
        for info in archive.infolist():
            if info.is_dir():
                continue
            name = info.filename.replace('\\', '/')
            if name.casefold() not in wanted and name.rsplit('/', 1)[-1].casefold() not in basenames:
                continue
            found = name
            digest = hashlib.sha256()
            with archive.open(info) as member:
                for block in iter(lambda: member.read(1024 * 1024), b''):
                    digest.update(block)
            if extracted_sha256 and digest.hexdigest() == extracted_sha256:
                return {'status': 'member_hash_match', 'member': name, 'member_sha256': digest.hexdigest()}
    if found is not None:
        return {'status': 'member_found', 'member': found}
    return {'status': 'member_absent'}



def verify_member(volume, archive_path, extracted_paths, extracted_sha256, destination=None):
    # Find the archive in the image, then hash-match the member against the extracted file.
    # A deleted or unreadable archive is 'archive_unavailable' - never matched by name alone.
    recs, _ = find_records(volume, archive_path)
    recs = [r for r in recs if r.get('allocated', True)]
    if not recs:
        return {'status': 'archive_unavailable', 'archive': archive_path}
    rec = recs[0]
    candidates = member_candidates(extracted_paths, destination)
    with tempfile.TemporaryDirectory(prefix='origintrace_zip_') as workdir:
        out = Path(workdir) / 'archive.zip'
        try:
            copy_out(volume, rec['inode'], out)
            if not zipfile.is_zipfile(out):
                return {'status': 'archive_unavailable', 'archive': archive_path, 'reason': 'not a readable zip'}
            result = match_member_in_zip(out, candidates, extracted_sha256)
        except Exception as exc:
            warn(volume, f'Archive member check failed for {archive_path}: {exc}')
            return {'status': 'archive_unavailable', 'archive': archive_path, 'error': str(exc)}
    result.update({'archive': archive_path, 'archive_mft_reference': rec['reference'],
                   'archive_paths': volume['paths'].get(rec['inode'], []), 'archive_inode': rec['inode']})
    return result


def archive_has_motw(volume, inode):
    # A downloaded archive carries a Zone.Identifier; used only to prefer such archives.
    # A read failure is treated as unknown (False), never as proof the archive was local.
    try:
        return read_named_stream(volume, inode, 'Zone.Identifier') is not None
    except Exception:
        return False



def iter_archive_records(volume, max_zip_bytes, max_count):
    # Yield allocated records whose name ends in .zip, bounded so a big disk stays tractable.
    # Extension-based: a renamed archive is a known limitation, not a silent miss.
    seen = 0
    for inode, rec in volume['records'].items():
        if not rec.get('allocated'):
            continue
        if not any((n.get('name') or '').lower().endswith('.zip') for n in rec.get('names', [])):
            continue
        if rec.get('size') and rec['size'] > max_zip_bytes:
            continue
        yield inode, rec
        seen += 1
        if seen >= max_count:
            break



def build_zip_index(volume, max_zip_bytes=256 * 1024 * 1024, max_total_bytes=1024 * 1024 * 1024, max_count=500):
    # Hash every member of each candidate archive once and cache the result on the volume.
    # The index maps member SHA-256 -> archives, so an extraction is matched by content alone.
    cached = volume.get('_zip_member_index')
    if cached is not None:
        return cached
    index, total = {}, 0
    records = list(iter_archive_records(volume, max_zip_bytes, max_count))
    if records:
        progress(f'Indexing {len(records)} archive(s) by member hash ...')
    for inode, rec in records:
        total += rec.get('size') or 0
        if total > max_total_bytes:
            warn(volume, 'Archive member scan hit the total-size cap; some archives were not indexed.')
            break
        with tempfile.TemporaryDirectory(prefix='origintrace_zidx_') as workdir:
            out = Path(workdir) / 'a.zip'
            try:
                copy_out(volume, inode, out)
                if not zipfile.is_zipfile(out):
                    continue
                downloaded = archive_has_motw(volume, inode)
                with zipfile.ZipFile(out) as archive:
                    for info in archive.infolist():
                        if info.is_dir():
                            continue
                        digest = hashlib.sha256()
                        with archive.open(info) as member:
                            for block in iter(lambda: member.read(1024 * 1024), b''):
                                digest.update(block)
                        index.setdefault(digest.hexdigest(), []).append({
                            'archive_inode': inode, 'archive_reference': rec['reference'],
                            'archive_paths': volume['paths'].get(inode, []),
                            'member': info.filename, 'archive_downloaded': downloaded})
            except Exception as exc:
                warn(volume, f'Could not index archive inode {inode}: {exc}')
    volume['_zip_member_index'] = index
    return index



def find_source_archive(volume, extracted_sha256):
    # Return the archive whose member content equals the extracted file, downloaded ones first.
    # Byte-identical content (SHA-256) is the proof; the extractor tool is irrelevant.
    if not extracted_sha256:
        return None
    hits = build_zip_index(volume).get(extracted_sha256)
    if not hits:
        return None
    return sorted(hits, key=lambda h: not h['archive_downloaded'])[0]
