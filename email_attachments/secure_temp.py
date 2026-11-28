"""Mail-client attachment caches (Outlook SecureTemp / Content.Outlook and similar).

When a user double-clicks an attachment, classic Outlook first writes a copy to
...\\INetCache\\Content.Outlook\\<8 random characters>\\ and opens that copy.
Outlook 2016+ usually deletes it when the message closes, so the surviving MFT
record, the USN journal and Sysmon delete events are often the only traces.
"""
from __future__ import annotations

from core.effects import kept_value
from core.extract import sha256_inode
from core.status import record_status
from core.usn import collect_folder_events
from core.utils import warn
from email_attachments.clients import classify_cache_path, same_attachment_name

MIN_UNNAMED_MATCH_SIZE = 64


def find_cache_folders(volume, extra_folders=()):
    # List every directory record that is a mail attachment cache or one of its subfolders.
    # Deleted folder records are kept too: their references still identify USN parent folders.
    folders = []
    for inode, paths in volume['paths'].items():
        rec = volume['records'].get(inode, {})
        if not rec.get('directory'):
            continue
        for path in paths:
            info = classify_cache_path(path, extra_folders)
            if info:
                folders.append(dict(info, path=path, inode=inode, reference=rec['reference'],
                                    allocated=rec.get('allocated', True)))
                break
    return folders



def cache_files(volume, folders):
    # List file records (current or deleted) whose MFT parent is one of the cache folders.
    # Parent references include sequence numbers, so a recycled folder slot is not confused.
    by_ref = {f['reference']: f for f in folders}
    files = []
    for inode, rec in volume['records'].items():
        if rec.get('directory'):
            continue
        for name in rec.get('names', []):
            folder = by_ref.get(name.get('parent_reference'))
            if folder is None:
                continue
            files.append({'inode': inode, 'reference': rec['reference'], 'name': name['name'],
                          'path': folder['path'] + '/' + name['name'], 'size': rec.get('size'),
                          'allocated': rec.get('allocated', True), 'client': folder['client'],
                          'si_times': rec.get('si_times', {}), 'folder_reference': folder['reference']})
            break
    return files



def collect_secure_temp(volume, extra_folders=(), usn_max_bytes=0):
    # Gather cache folders, their files and every surviving USN record inside them, once per volume.
    # The USN pass is what still shows an attachment Outlook created and then deleted.
    folders = find_cache_folders(volume, extra_folders)
    files = cache_files(volume, folders)
    usn = collect_folder_events(volume, [f['reference'] for f in folders], usn_max_bytes) if folders else {
        'status': 'no cache folders', 'events': [], 'stats': {}}
    by_ref = {f['reference']: f for f in folders}
    for event in usn['events']:
        folder = by_ref.get(event['parent_reference'], {})
        event['folder_path'] = folder.get('path')
        event['client'] = folder.get('client')
        event['path'] = (folder.get('path') or '?') + '/' + event['filename']
    if folders:
        record_status(volume, 'Mail attachment cache folders', 'analysed',
                      f"{len(folders)} cache folder(s), {len(files)} file record(s), {len(usn['events'])} journal record(s) "
                      f"inside them (journal {usn['status']})")
    else:
        record_status(volume, 'Mail attachment cache folders', 'absent',
                      'no Outlook/Windows Mail attachment cache folder exists on this volume')
    return {'folders': folders, 'files': files, 'usn': usn, '_hashes': {}}



def cached_hash(volume, ctx, item):
    # Hash a cache file only when needed and remember the result for later lineage hops.
    # Deleted records are hashed from whatever clusters remain; a mismatch then proves nothing. The notes of a failure
    # are left again by every later trace of a batch that needs the file (core.effects, 3.7).
    def make():
        # The hash, or None with the reason recorded.
        # Called once per run for each cache file.
        try:
            return sha256_inode(volume, item['inode']).get('sha256')
        except Exception as exc:
            warn(volume, f"Could not hash cache file {item['path']}: {exc}")
            record_status(volume, 'Mail attachment cache file', 'access_failed',
                          f'content could not be read for comparison: {exc}', source=item['path'])
            return None
    return kept_value(ctx['_hashes'], ctx.setdefault('_hash_notes', {}), item['inode'], make)



def secure_temp_evidence(volume, ctx, paths, reference, sha256, size, extra_folders=(), foreign=()):
    # Decide how the selected file relates to the attachment caches.
    # Exact: it is/was in a cache (same MFT reference) or a byte-identical copy is there; name-only otherwise.
    # 'foreign' lists the caches of the other volumes of the case as (volume, its cache context): a copy
    # there is compared by content and name only - a file reference means nothing on another volume.
    exact, candidates = [], []
    basenames = {p.rsplit('/', 1)[-1] for p in paths}
    for path in paths:
        info = classify_cache_path(path, extra_folders)
        if info and info['inside']:
            exact.append({'kind': 'target_in_cache', 'client': info['client'], 'path': path,
                          'detail': f"File is stored in the {info['kind']}"})
    historical = []
    for event in ctx.get('usn', {}).get('events', []):
        if reference and event['reference'] == str(reference):
            historical.append(event)
        elif any(same_attachment_name(event['filename'], b) for b in basenames):
            candidates.append({'kind': 'cache_usn_same_name', 'path': event['path'], 'client': event['client'],
                               'timestamp_utc': event['timestamp_utc'], 'reasons': event['reasons'],
                               'reference': event['reference'],
                               'detail': 'A file with this name was recorded in a mail attachment cache (different MFT reference)'})
    if historical:
        moved_out = not any(classify_cache_path(p, extra_folders) for p in paths)
        exact.append({'kind': 'moved_out_of_cache' if moved_out else 'cache_history', 'client': historical[0]['client'],
                      'paths': sorted({e['path'] for e in historical}),
                      'first_utc': historical[0]['timestamp_utc'],
                      'events': [{'usn': e['usn'], 'timestamp_utc': e['timestamp_utc'], 'reasons': e['reasons'],
                                  'path': e['path']} for e in historical[:50]],
                      'detail': ('USN shows this same MFT reference inside a mail attachment cache; it was later moved out'
                                 if moved_out else 'USN shows this MFT reference being written inside the cache')})
    for item in ctx.get('files', []):
        if reference and item['reference'] == str(reference):
            continue
        same_name = any(same_attachment_name(item['name'], b) for b in basenames)
        # Empty content is identical everywhere and proves nothing; tiny content (a blank line, a stub)
        # is common, so under 64 bytes a byte match must also agree on the name.
        if sha256 and size and item.get('size') == size and (size >= MIN_UNNAMED_MATCH_SIZE or same_name):
            digest = cached_hash(volume, ctx, item)
            if digest == sha256:
                exact.append({'kind': 'identical_copy_in_cache', 'client': item['client'], 'path': item['path'],
                              'mft_reference': item['reference'], 'allocated': item['allocated'],
                              'detail': 'A byte-identical copy (SHA-256 match) exists in a mail attachment cache'
                                        + ('' if item['allocated'] else ' (deleted record, content recovered)')})
                continue
        if same_name:
            candidates.append({'kind': 'cache_file_same_name', 'client': item['client'], 'path': item['path'],
                               'mft_reference': item['reference'], 'allocated': item['allocated'],
                               'detail': 'Same-name file in a mail attachment cache; content not confirmed identical'})
    for other, other_ctx in foreign:
        for item in other_ctx.get('files', []):
            same_name = any(same_attachment_name(item['name'], b) for b in basenames)
            if sha256 and size and item.get('size') == size and (size >= MIN_UNNAMED_MATCH_SIZE or same_name):
                if cached_hash(other, other_ctx, item) == sha256:
                    exact.append({'kind': 'identical_copy_in_cache', 'client': item['client'], 'path': item['path'],
                                  'mft_reference': item['reference'], 'allocated': item['allocated'], 'volume_offset': other.get('offset'),
                                  'detail': 'A byte-identical copy (SHA-256 match) exists in a mail attachment cache on the volume at '
                                            f"byte offset {other.get('offset')}" + ('' if item['allocated'] else ' (deleted record, content recovered)')})
                    continue
            if same_name:
                candidates.append({'kind': 'cache_file_same_name', 'client': item['client'], 'path': item['path'],
                                   'mft_reference': item['reference'], 'allocated': item['allocated'], 'volume_offset': other.get('offset'),
                                   'detail': 'Same-name file in a mail attachment cache on another volume; content not confirmed identical'})
    # Every other item lies in a cache on this volume (or is this volume's journal record): its references say so.
    for item in exact + candidates:
        item.setdefault('volume_offset', volume.get('offset'))
    return {'exact': exact, 'candidates': candidates,
            'historical_cache_paths': sorted({e['path'] for e in historical})}
