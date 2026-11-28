"""Evidence image access: raw/dd images and Expert Witness Format (E01) sets, always read-only."""
from __future__ import annotations

import hashlib
import json
import os
import re
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from pathlib import Path
from core.constants import CHUNK
from core.utils import progress, rate_text, ticker
try:
    import pytsk3
except ImportError:
    pytsk3 = None
try:
    import pyewf
except ImportError:
    pyewf = None

EWF_SIGNATURES = (b'EVF\x09\x0d\x0a\xff\x00', b'EVF2\r\n\x81\x00')
LOGICAL_EWF_SIGNATURES = (b'LVF\x09\x0d\x0a\xff\x00', b'LEF2\r\n\x81\x00')
OTHER_CONTAINERS = {b'KDMV': 'VMDK', b'conectix': 'VHD', b'vhdxfile': 'VHDX', b'QFI\xfb': 'QCOW2'}
CONTAINER_SUFFIXES = {'.vmdk': 'VMDK', '.vhd': 'VHD', '.vhdx': 'VHDX', '.qcow2': 'QCOW2'}
PROBE_POINTS = 256


def detect_image_format(image_path):
    # Identify the image format from its first bytes, falling back to the extension for formats
    # whose signature is not at the start. Returns 'raw', 'ewf', or an 'unsupported:<name>' marker.
    try:
        with open(image_path, 'rb') as handle:
            head = handle.read(8)
    except OSError:
        head = b''
    if head in EWF_SIGNATURES:
        return 'ewf'
    if head in LOGICAL_EWF_SIGNATURES:
        return 'unsupported:logical evidence file (L01/Lx01)'
    for signature, name in OTHER_CONTAINERS.items():
        if head.startswith(signature):
            return f'unsupported:{name}'
    suffix = Path(str(image_path)).suffix.lower()
    if suffix in CONTAINER_SUFFIXES:
        return f'unsupported:{CONTAINER_SUFFIXES[suffix]}'
    return 'raw'



def ewf_init(self, handle):
    # Constructor of the pytsk3 image object for an E01 set: keep the libewf handle and tell
    # The Sleuth Kit that sector data comes from the read() method below, not from a file.
    self._handle = handle
    pytsk3.Img_Info.__init__(self, url='', type=pytsk3.TSK_IMG_TYPE_EXTERNAL)



def ewf_read(self, offset, size):
    # Called by The Sleuth Kit for every sector range it needs; libewf returns the stored data.
    # Nothing is ever written back: the handle was opened for reading only.
    return self._handle.read_buffer_at_offset(size, offset)



def ewf_size(self):
    # Size of the acquired media (the logical disk), not of the E01 files that hold it.
    # The Sleuth Kit uses it to bound partition and filesystem reads.
    return self._handle.get_media_size()



def ewf_close(self):
    # Release the segment files when the analysis is finished.
    # Closing twice is harmless, so errors from an already closed handle are not raised further.
    try:
        self._handle.close()
    except OSError:
        pass



def ewf_image_type():
    # pytsk3 reads a non-raw image only through an Img_Info subclass that supplies read/get_size.
    # The project style avoids class statements, so that one required subclass is assembled here
    # with type() from the four small functions above.
    return type('EwfImage', (pytsk3.Img_Info,), {'__init__': ewf_init, 'read': ewf_read,
                                                 'get_size': ewf_size, 'close': ewf_close})



def probe_ewf(handle, size):
    # Read one sector at evenly spaced points (and the last sector) to find missing segment files
    # early. libewf opens an incomplete set without complaint and only fails when a missing part
    # is actually read, which would otherwise surface as a confusing error deep in the analysis.
    step = max(512, size // PROBE_POINTS // 512 * 512)
    points = list(range(0, max(size - 512, 1), step)) + [max(size - 512, 0)]
    for offset in points:
        try:
            handle.read_buffer_at_offset(min(512, size - offset), offset)
        except OSError as exc:
            reason = str(exc).split('. ')[-1][:200] if 'missing segment' in str(exc) else str(exc)[:200]
            raise RuntimeError(f'E01 image set is incomplete or corrupt: media offset {offset} cannot be read '
                               f'({reason}). Check that every segment file (.E01, .E02, ...) is present.') from exc



def open_image(image_path):
    # Open the evidence read-only and describe it: (pytsk3 image object, information dictionary).
    # E01 sets are opened through libewf (all segments), raw images directly. Other containers are
    # refused with advice, because renaming a container does not make it a raw image.
    if pytsk3 is None:
        raise RuntimeError(
            'pytsk3 is not installed (it provides the NTFS/MFT reader). Install it with '
            '"python -m pip install pytsk3". On Windows a plain install often fails to compile; '
            'use a prebuilt wheel (e.g. from the pytsk3 GitHub releases) or run the tool under WSL/Linux.')
    kind = detect_image_format(image_path)
    if kind.startswith('unsupported:'):
        raise RuntimeError(f'{kind.split(":", 1)[1]} images are not supported. Convert the image to raw/dd or E01 first; '
                           'changing its extension is not conversion.')
    if kind == 'raw':
        try:
            size = os.path.getsize(image_path)
        except OSError:
            size = None
        info = {'format': 'raw', 'format_detail': 'raw (dd) image', 'segments': [Path(str(image_path)).name],
                'media_size': size, 'acquisition': None, 'stored_hashes': {}}
        return pytsk3.Img_Info(str(image_path)), info
    if pyewf is None:
        raise RuntimeError('This is an E01 (Expert Witness Format) image, which needs the libewf Python bindings. '
                           'Install them with "python -m pip install libewf-python".')
    try:
        names = pyewf.glob(str(image_path))
        handle = pyewf.handle()
        handle.open(names)
    except Exception as exc:
        raise RuntimeError(f'E01 image could not be opened: {exc}') from exc
    size = handle.get_media_size()
    probe_ewf(handle, size)
    try:
        acquisition = {k: v for k, v in (handle.get_header_values() or {}).items() if v not in (None, '')}
    except Exception as exc:
        acquisition = {'error': f'acquisition metadata unreadable: {exc}'}
    stored_error = None
    try:
        stored = {k.upper(): v.lower() for k, v in (handle.get_hash_values() or {}).items() if v}
    except Exception as exc:
        # "No stored hash" and "stored hash unreadable" are different findings: keep the reason.
        stored, stored_error = {}, str(exc)
    info = {'format': 'ewf', 'format_detail': 'Expert Witness Format (E01) read through libewf',
            'segments': [Path(n).name for n in names], '_segment_paths': [str(n) for n in names], 'segment_count': len(names), 'media_size': size,
            'bytes_per_sector': handle.get_bytes_per_sector(), 'acquisition': acquisition, 'stored_hashes': stored,
            'stored_hash_error': stored_error, '_handle': handle}
    return ewf_image_type()(handle), info



# The format of the file in which --image-hash-record keeps the hashes of an image for later runs.
HASH_RECORD_FORMAT = 'OriginTrace image hash record, version 1'



def hash_blocks(read_block, digests, total=None):
    # Feed every block of the image to every digest. Each digest runs in a thread of its own (hashlib lets other
    # threads run while it works) and the next block is read while the last one is hashed: MD5, SHA-1 and SHA-256
    # together then take about as long as the slowest of them. Until 3.4.1 they ran one after the other, after the
    # read, and a 68 GB image said nothing while it was hashed; now progress is reported every ten seconds.
    # read_block() returns the next block, b'' at the end. Returns the number of bytes hashed.
    done, due, began, pending = 0, ticker(), time.monotonic(), []
    with ThreadPoolExecutor(max_workers=len(digests)) as pool:
        while True:
            block = read_block()
            for future in pending:
                future.result()
            if not block:
                return done
            pending = [pool.submit(digest.update, block) for digest in digests.values()]
            done += len(block)
            if due():
                progress('  ' + rate_text(done, time.monotonic() - began, total, 'bytes') + ' hashed', step=False)



def ewf_blocks(handle, size):
    # The media data of an E01 in blocks, in order: the function returned gives the next block, b'' after the
    # last one. A read that comes back empty before the end is an error: part of the image could not be read.
    position = [0]

    def read_block():
        # The next block of the media data.
        # libewf decompresses it; the hashing threads work on the block before it meanwhile.
        if position[0] >= size:
            return b''
        block = handle.read_buffer_at_offset(min(16 * CHUNK, size - position[0]), position[0])
        if not block:
            raise OSError(f'E01 media read returned no data at offset {position[0]}')
        position[0] += len(block)
        return block
    return read_block



def image_files(image_path, info):
    # The files that hold the image - the raw file, or every segment of an E01 - each with its resolved path, its
    # size and its modification time in nanoseconds. A hash record keeps them, so that a later run can tell
    # whether the files are still as they were when they were hashed.
    files = []
    for name in info.get('_segment_paths') or [str(image_path)]:
        state = os.stat(name)
        files.append({'name': Path(name).name, 'path': str(Path(name).resolve()), 'size': state.st_size, 'modified_ns': state.st_mtime_ns})
    return files



def read_hash_record(record_path, image_path, info):
    # The hash record at record_path, when it describes this image as its files are now: (record, None).
    # Otherwise (None, the reason in words): there is no record yet, it cannot be read, it is of another image, or
    # the image's files have another size or modification time than when they were hashed.
    try:
        with open(record_path, encoding='utf-8') as handle:
            record = json.load(handle)
    except FileNotFoundError:
        return None, 'there is no hash record yet'
    except (OSError, ValueError) as exc:
        return None, f'the hash record could not be read ({type(exc).__name__})'
    if not isinstance(record, dict) or record.get('format') != HASH_RECORD_FORMAT:
        return None, 'the file is not a hash record of this tool'
    try:
        files = image_files(image_path, info)
    except OSError as exc:
        return None, f'the image files could not be examined ({exc.strerror or exc})'
    kept = record.get('files') or []
    if record.get('image_format') != info.get('format') or record.get('media_size') != info.get('media_size') or \
            [(f['path'], f['size']) for f in files] != [(f.get('path'), f.get('size')) for f in kept]:
        return None, 'the hash record describes another image (or the image was moved or changed size since)'
    if [f['modified_ns'] for f in files] != [f.get('modified_ns') for f in kept]:
        return None, "the image's files were modified after the hash record was written"
    computed = record.get('computed_hashes') or {}
    lengths = {'MD5': 32, 'SHA1': 40, 'SHA256': 64}
    if set(computed) != set(lengths) or any(not re.fullmatch(f'[0-9a-f]{{{lengths[name]}}}', str(value)) for name, value in computed.items()):
        return None, 'the hash record is incomplete'
    return record, None



def write_hash_record(record_path, image_path, info, computed, method, seconds):
    # Keep the hashes of the image, and the state of its files, for later runs (--image-hash-record). Written under
    # a temporary name and then renamed, so that an interrupted run never leaves half a record behind.
    record = {'format': HASH_RECORD_FORMAT, 'image_format': info.get('format'), 'media_size': info.get('media_size'),
              'files': image_files(image_path, info), 'computed_hashes': computed, 'hash_method': method,
              'hashed_utc': datetime.now(timezone.utc).replace(microsecond=0).isoformat(), 'seconds': round(seconds, 1)}
    partial = f'{record_path}.{os.getpid()}.partial'
    with open(partial, 'w', encoding='utf-8') as out:
        json.dump(record, out, indent=2)
    os.replace(partial, record_path)
    return record



def hash_evidence(image_path, info, skip=False, expected=None, record_path=None):
    # Hash the evidence and compare with the acquisition hashes: those stored inside the image (E01) and
    # those the analyst gives from the acquisition record ('expected': {'SHA256': hex, ...}).
    # Raw image: SHA-256 of the file, plus MD5/SHA-1 when one of them was given. E01: MD5, SHA-1 and
    # SHA-256 of the media data in one pass. 'stored', 'expected' and 'computed' values are always
    # reported separately so none is mistaken for another. A mismatch gives the status 'FAILED'.
    # With 'record_path' (--image-hash-record) the hashes are taken from that record when it describes the image's
    # files as they are now; otherwise all three are computed and the record is written for the next run.
    stored = dict(info.get('stored_hashes') or {})
    expected = {name.upper(): value.lower() for name, value in (expected or {}).items() if value}
    result = {'format': info.get('format'), 'format_detail': info.get('format_detail'),
              'image_name': Path(str(image_path)).name, 'media_size': info.get('media_size'),
              'segments': info.get('segments'), 'acquisition': info.get('acquisition'),
              'stored_hashes': stored or None, 'expected_hashes': expected or None, 'computed_hashes': None,
              'sha256': None, 'hash_method': None, 'verification': None}
    if info.get('format') == 'ewf' and info.get('stored_hash_error'):
        result['verification'] = {'status': 'not possible',
                                  'detail': f"the stored acquisition hash could not be read: {info['stored_hash_error']}"}
    elif info.get('format') == 'ewf' and not stored:
        result['verification'] = {'status': 'not possible', 'detail': 'the image holds no stored acquisition hash'}
    result['partitions_not_readable'] = info.get('partitions_not_readable') or None
    # How the partition table was read: the sector size of an MBR disk is not written in the table and is
    # found from the partitions (or assumed), and what was not followed is said.
    result['partition_table'] = info.get('partition_table')
    result['sector_size'] = info.get('sector_size')
    result['partition_table_note'] = info.get('partition_table_note')
    if skip:
        result['hash_method'] = 'skipped at the analyst\'s request (--skip-image-hash)'
        if stored or expected:
            result['verification'] = {'status': 'not verified', 'detail': 'an acquisition hash is available but the image was not '
                                      'hashed (--skip-image-hash), so it was not compared'}
        return result
    earlier, why = read_hash_record(record_path, image_path, info) if record_path else (None, None)
    if record_path:
        progress(f"  hashes taken from the hash record {Path(record_path).name} (computed {earlier.get('hashed_utc')}): the image is not "
                 'read in full again' if earlier is not None else f'  the hash record {Path(record_path).name} is not used ({why}): '
                 'the whole image is read and hashed, and the record is written for the next run', step=False)
    if earlier is not None:
        computed = dict(earlier['computed_hashes'])
        result['hash_method'] = (f"{earlier.get('hash_method')}, computed on {earlier.get('hashed_utc')} and kept in the hash record "
                                 f"{Path(record_path).name}; not computed again in this run: the image's file(s) have the size and "
                                 f"modification time they had then")
        result['hash_record'] = {'file': Path(record_path).name, 'used': True, 'hashed_utc': earlier.get('hashed_utc')}
    else:
        computed, method, began = hash_image(image_path, info, expected, every=bool(record_path))
        result['hash_method'] = method
        if record_path:
            written = None
            try:
                write_hash_record(record_path, image_path, info, computed, method, time.monotonic() - began)
            except OSError as exc:
                written = f'the hash record could not be written ({exc.strerror or exc})'
            result['hash_record'] = {'file': Path(record_path).name, 'used': False, 'hashed_utc': None,
                                     'reason_not_used': why, 'written': written is None, 'write_error': written}
    result.update(computed_hashes=computed, sha256=computed['SHA256'])
    if stored or expected:
        checks = {name: ('match' if computed.get(name) == value else 'MISMATCH')
                  for name, value in sorted(stored.items()) if name in computed}
        given = {name: ('match' if computed.get(name) == value else 'MISMATCH')
                 for name, value in sorted(expected.items()) if name in computed}
        unknown = sorted((set(stored) | set(expected)) - set(computed))
        every = list(checks.values()) + list(given.values())
        status = 'verified' if every and all(v == 'match' for v in every) else ('FAILED' if every else 'not possible')
        result['verification'] = {'status': status, 'per_algorithm': checks,
                                  'detail': ('acquisition hash algorithm(s) not recomputed: ' + ', '.join(unknown)) if unknown else None}
        if expected:
            result['verification']['expected_per_algorithm'] = given
    return result



def hash_image(image_path, info, expected, every=False):
    # Read the whole image once and hash it: (computed {'MD5': ..}, the method in words, when hashing began).
    # E01: MD5, SHA-1 and SHA-256 of the media data. Raw: SHA-256 of the file, plus MD5 and SHA-1 when one of them was
    # given as an acquisition hash - or always, with 'every' (a hash record keeps all three for later comparisons).
    began, digests = time.monotonic(), {'md5': hashlib.md5(), 'sha1': hashlib.sha1(), 'sha256': hashlib.sha256()}
    if info.get('format') == 'ewf':
        hash_blocks(ewf_blocks(info['_handle'], info['media_size']), digests, info['media_size'])
        method = 'MD5, SHA-1 and SHA-256 of the media data (all sectors) read through libewf'
    else:
        # The whole file is read once; MD5 and SHA-1 are computed in that pass only when a reference was given.
        wanted = {'md5', 'sha1', 'sha256'} if every else {'sha256'} | {name.lower() for name in expected}
        digests = {name: digest for name, digest in digests.items() if name in wanted}
        with open(image_path, 'rb') as image:
            hash_blocks(lambda: image.read(16 * CHUNK), digests, info.get('media_size'))
        method = ' and '.join(sorted(name.upper().replace('SHA', 'SHA-') for name in digests)) + ' of the raw image file'
    return {name.upper(): digest.hexdigest() for name, digest in digests.items()}, method, began



def describe_unreadable(img, start, label, exc):
    # Say why a partition could not be opened as a filesystem. A BitLocker volume is recognised by its
    # '-FVE-FS-' signature, so "encrypted" is reported instead of a bare "no filesystem found".
    try:
        boot = img.read(start, 512)
    except Exception:
        boot = b''
    if boot[3:11] == b'-FVE-FS-':
        reason = 'BitLocker-encrypted volume: it must be decrypted (or imaged unlocked) before it can be analysed'
    elif not boot.strip(b'\0'):
        reason = 'the partition starts with empty sectors (unformatted or wiped)'
    else:
        reason = f'no supported filesystem was recognised ({str(exc).strip()[:120]})'
    return {'offset': start, 'label': label, 'reason': reason}



def mbr_offsets(img, offsets, info):
    # An MBR partition table counts in sectors and does not say how long a sector is. The Sleuth Kit
    # reads it with 512-byte sectors; on a disk with longer sectors it then looks for the partitions in
    # the wrong places and finds no file system (review of 3.2.0). Where the partitions' own boot sectors
    # show another size (core.case.mbr_sector_size), the starts of the primary partitions are worked out
    # here with that size and replace the ones The Sleuth Kit gave. Logical drives inside an extended
    # partition are not followed on such a disk, and the report says so. The size and how it is known go
    # into the image description either way.
    from core.case import EXTENDED_TYPES, mbr_entries, mbr_sector_size
    size, confirmed = mbr_sector_size(img)
    info['sector_size'] = {'bytes': size, 'basis': (f'{confirmed} partition boot sector(s) state this size' if confirmed else
                                                    'assumed: no partition of the MBR has a boot sector that states a size')}
    if size == 512:
        return offsets
    try:
        entries = mbr_entries(img.read(0, 512))
    except Exception:
        return offsets
    own = {0: offsets.get(0, 'Whole image')}
    for number, kind, start in entries:
        if not kind:
            continue                # an unused entry that still names a sector
        if kind in EXTENDED_TYPES:
            info['partition_table_note'] = (f'MBR partition {number} is an extended partition; the logical drives inside it are '
                                            f'not followed on a disk with {size}-byte sectors')
            continue
        own[start * size] = f'MBR partition {number} (type 0x{kind:02x})'
    info['partition_table'] = (f'read (MBR on a disk with {size}-byte sectors, found from the boot sectors of its partitions; '
                               f'{len(own) - 1} primary partition(s))')
    return own



def discover_volumes(image_path, offset=None):
    # Open the image read-only and list every readable filesystem (from the partition table,
    # or the explicit --offset). The image description is attached to each volume as 'image_info';
    # partitions that could not be opened are listed in it with the reason, never skipped silently.
    img, info = open_image(image_path)
    offsets = {int(offset): 'Explicit byte offset'} if offset is not None else {0: 'Whole image'}
    info['partition_table'] = 'not consulted (--offset given)' if offset is not None else 'none found'
    if offset is None:
        try:
            table = pytsk3.Volume_Info(img)
            for part in table:
                if not part.flags & pytsk3.TSK_VS_PART_FLAG_ALLOC:
                    continue
                label = part.desc.decode('utf-8', 'replace') if isinstance(part.desc, bytes) else str(part.desc)
                offsets[int(part.start) * int(table.info.block_size)] = label
            info['partition_table'] = f'read ({len(offsets) - 1} allocated partition(s))'
            if int(getattr(table.info, 'vstype', 0)) == int(pytsk3.TSK_VS_TYPE_DOS):
                offsets = mbr_offsets(img, offsets, info)
        except Exception as exc:
            # A single-volume raw image has no partition table; the reason is kept for the report.
            info['partition_table'] = f'none found ({str(exc).strip()[:120]})'
    volumes, unreadable = [], []
    for start, label in sorted(offsets.items()):
        try:
            fs = pytsk3.FS_Info(img, offset=start)
        except Exception as exc:
            if not (start == 0 and len(offsets) > 1):
                unreadable.append(describe_unreadable(img, start, label, exc))
            continue
        ntfs = bool(int(fs.info.ftype) & int(pytsk3.TSK_FS_TYPE_NTFS))
        volumes.append({'img': img, 'fs': fs, 'offset': start, 'label': label,
                        'ntfs': ntfs, 'warnings': [], 'records': {}, 'paths': {},
                        'path_index': {}, 'mft_stats': {}, 'image_info': info, 'artifact_status': []})
    info['partitions_not_readable'] = unreadable
    if not volumes:
        why = '; '.join(f"offset {u['offset']} ({u['label']}): {u['reason']}" for u in unreadable[:4])
        raise RuntimeError('No readable filesystem found. Check the image format, conversion, encryption, or --offset (bytes).'
                           + (f' Details: {why}' if why else ''))
    return volumes



def read_artifact(volume, inode, max_size=16 * CHUNK):
    # Read a small artifact from the image, never from your live Windows folders.
    # A size limit keeps a corrupt shortcut from making us allocate gigabytes.
    f = volume['fs'].open_meta(inode=inode)
    size = int(f.info.meta.size)
    if size < 0 or size > max_size:
        raise ValueError(f'Artifact size {size} exceeds limit {max_size}')
    data = f.read_random(0, size)
    if len(data) != size:
        raise OSError('Incomplete artifact read')
    return data
