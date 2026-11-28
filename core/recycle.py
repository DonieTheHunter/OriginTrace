"""Recycle Bin index records ($I files).

When a file or folder is sent to the Recycle Bin, Windows renames it to '$R<id>' and writes a
small '$I<id>' file next to it holding the original full path, the size and the deletion time.
That is a second, journal-independent record of where a recycled item used to be.
"""
from __future__ import annotations

import re
import struct
from core.image_reader import read_artifact
from core.status import record_status
from core.utils import filetime, normalize_path

INDEX_NAME = re.compile(r'^/\$recycle\.bin/([^/]+)/\$i([^/]+)$')


def parse_index_record(data):
    # Decode one $I file. Version 1 (Vista-8.1) has a fixed 520-byte path field; version 2
    # (Windows 10/11) stores the path length first. Anything else is reported as not understood.
    if len(data) < 28:
        return None
    version, size, deleted = struct.unpack_from('<QQQ', data, 0)
    if version == 1:
        raw = data[24:24 + 520]
    elif version == 2:
        count = struct.unpack_from('<I', data, 24)[0]
        if count > 32768 or 28 + count * 2 > len(data):
            return None
        raw = data[28:28 + count * 2]
    else:
        return None
    path = raw.decode('utf-16-le', 'replace').split('\0', 1)[0]
    if not path:
        return None
    return {'version': version, 'original_path': path, 'size': size, 'deleted_utc': filetime(deleted)}



def recycle_index(volume):
    # Read every $I file once and map each recycled item ($R record) to its original path.
    # The result is cached on the volume; unreadable index files are counted, not ignored.
    cached = volume.get('_recycle_index')
    if cached is not None:
        return cached
    index, read, failed = {}, 0, 0
    for path, inodes in volume.get('path_index', {}).items():
        match = INDEX_NAME.match(path)
        if not match:
            continue
        for inode in inodes:
            rec = volume['records'][inode]
            if rec.get('directory'):
                continue
            try:
                parsed = parse_index_record(read_artifact(volume, inode, max_size=1024 * 1024))
            except Exception:
                parsed = None
            if parsed is None:
                failed += 1
                continue
            read += 1
            item_path = f'/$recycle.bin/{match.group(1)}/$r{match.group(2)}'
            entry = dict(parsed, index_path=volume['paths'][inode][0], index_reference=rec['reference'],
                         index_allocated=bool(rec.get('allocated')))
            for item in volume.get('path_index', {}).get(item_path, []):
                index[item] = entry
            index.setdefault(('path', item_path), entry)
    if read or failed:
        record_status(volume, 'Recycle Bin index ($I)', 'analysed' if not failed else 'incomplete',
                      f'{read} index record(s) read' + (f', {failed} unreadable' if failed else ''))
    else:
        record_status(volume, 'Recycle Bin index ($I)', 'analysed_no_results', 'no $I records on this volume')
    volume['_recycle_index'] = index
    return index



def recycled_origin(volume, inode):
    # Original location of a recycled item, by the MFT record number of its '$R' entry.
    # Returns None for anything that is not a top-level Recycle Bin item with a readable $I file.
    entry = recycle_index(volume).get(inode)
    if entry is None:
        return None
    return dict(entry, original_image_path=normalize_path(entry['original_path']))
