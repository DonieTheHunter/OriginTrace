"""Shared NTFS file metadata and path reconstruction."""
from __future__ import annotations

from collections import Counter
import struct
import time
from core.constants import CHUNK, FRN_MASK
from core.utils import filetime, normalize_path, warn, progress


def apply_fixups(raw, sector_size):
    # NTFS stores small check markers at sector ends to detect damaged records.
    # Check those markers before restoring the original bytes and trusting the record.
    if raw[:4] != b'FILE' or len(raw) < 48:
        return None
    usa_offset, usa_count = struct.unpack_from('<HH', raw, 4)
    if sector_size < 512 or len(raw) % sector_size or usa_count != len(raw) // sector_size + 1:
        return None
    if usa_offset < 8 or usa_offset + usa_count * 2 > len(raw):
        return None
    fixed = bytearray(raw)
    marker = raw[usa_offset:usa_offset + 2]
    for i in range(1, usa_count):
        tail = i * sector_size - 2
        if raw[tail:tail + 2] != marker:
            return None
        fixed[tail:tail + 2] = raw[usa_offset + i * 2:usa_offset + i * 2 + 2]
    return fixed



def ntfs_times(data, offset=0):
    # These four timestamps come in a fixed order inside NTFS records.
    # Give each one a name so the rest of the code is easier to read.
    return dict(zip(('created', 'modified', 'mft_changed', 'accessed'),
                    (filetime(v) for v in struct.unpack_from('<QQQQ', data, offset))))



def parse_mft_record(raw, inode, sector_size=512):
    """Read base-record resident SI/FN and unnamed DATA size; validate USA first."""
    # Think of one MFT record as a file information card.
    # Read its names and metadata carefully; an old-looking name is not automatically rename history.
    data = apply_fixups(raw, sector_size)
    if data is None:
        return None
    sequence, links, attr_offset, flags = struct.unpack_from('<HHHH', data, 16)
    used = struct.unpack_from('<I', data, 24)[0]
    base_ref = struct.unpack_from('<Q', data, 32)[0]
    if used > len(data) or used < 48 or attr_offset < 48 or attr_offset >= used:
        return None
    result = {'inode': inode, 'sequence': sequence, 'reference': str((sequence << 48) | inode),
              'allocated': bool(flags & 1), 'directory': bool(flags & 2),
              'hard_link_count': links, 'base_reference': str(base_ref),
              'size': None, 'si_times': {}, 'names': [], 'attribute_list': False}
    pos = attr_offset
    while pos + 4 <= used:
        kind = struct.unpack_from('<I', data, pos)[0]
        if kind == 0xffffffff:
            return result
        if pos + 16 > used:
            return None
        length = struct.unpack_from('<I', data, pos + 4)[0]
        nonresident, name_length = data[pos + 8:pos + 10]
        minimum = 64 if nonresident else 24
        if length < minimum or length % 8 or pos + length > used:
            return None
        result['attribute_list'] |= kind == 0x20
        if not nonresident:
            value_length, value_offset = struct.unpack_from('<IH', data, pos + 16)
            if value_offset < 24 or value_offset + value_length > length:
                return None
            value = data[pos + value_offset:pos + value_offset + value_length]
            if kind == 0x10 and len(value) >= 32:
                result['si_times'] = ntfs_times(value)
            elif kind == 0x30 and len(value) >= 66:
                parent = struct.unpack_from('<Q', value)[0]
                count, namespace = value[64:66]
                if 66 + count * 2 > len(value):
                    return None
                name = value[66:66 + count * 2].decode('utf-16-le', 'replace')
                result['names'].append({'name': name, 'namespace': namespace,
                    'parent_reference': str(parent), 'times': ntfs_times(value, 8),
                    'filename_size': struct.unpack_from('<Q', value, 48)[0]})
            elif kind == 0x80 and name_length == 0:
                result['size'] = value_length
        elif kind == 0x80 and name_length == 0:
            result['size'] = struct.unpack_from('<Q', data, pos + 48)[0]
        pos += length
    return None



def index_mft(volume):
    # Scan the MFT once and build a lookup table for later steps.
    # Read in chunks so the raw MFT does not have to be loaded all at once.
    boot = volume['img'].read(volume['offset'], 512)
    sector_size = struct.unpack_from('<H', boot, 11)[0]
    cluster_size = sector_size * boot[13]
    exponent = struct.unpack_from('<b', boot, 64)[0]
    record_size = (1 << -exponent) if exponent < 0 else exponent * cluster_size
    if (boot[3:11] != b'NTFS    ' or sector_size not in (512, 1024, 2048, 4096)
            or not 512 <= record_size <= 65536 or CHUNK % record_size):
        raise RuntimeError('Unsupported or corrupt NTFS record/sector size.')
    mft = volume['fs'].open_meta(inode=0)
    total = int(mft.info.meta.size)
    stats = Counter()
    last_update = time.monotonic()
    for start in range(0, total, CHUNK):
        try:
            block = mft.read_random(start, min(CHUNK, total - start))
        except Exception as exc:
            warn(volume, f'$MFT read stopped at byte {start}: {exc}')
            break
        expected = min(CHUNK, total - start)
        if len(block) != expected:
            warn(volume, f'$MFT short read at byte {start}; index incomplete.')
        for pos in range(0, len(block) - record_size + 1, record_size):
            raw = block[pos:pos + record_size]
            stats['slots_examined'] += 1
            rec = parse_mft_record(raw, (start + pos) // record_size, sector_size)
            if rec is None:
                stats['invalid_or_unused_slots'] += 1
                continue
            if int(rec['base_reference']):
                stats['extension_records_skipped'] += 1
                continue
            stats['base_records'] += 1
            stats['records_with_attribute_lists'] += bool(rec['attribute_list'])
            volume['records'][rec['inode']] = rec
        if time.monotonic() - last_update > 5:
            progress(f"  MFT: {start + len(block):,}/{total:,} bytes; {stats['base_records']:,} records")
            last_update = time.monotonic()
        if len(block) != expected:
            break
    if stats['extension_records_skipped'] or stats['records_with_attribute_lists']:
        warn(volume, 'Attribute-list extension records are not merged; some hard-link names/attributes may be absent.')
    volume['mft_stats'] = dict(stats)
    for inode, record in volume['records'].items():
        paths = []
        for name in record['names']:
            # DOS aliases are alternate current names, not rename history.
            if name['namespace'] == 2 and any(n['namespace'] != 2 for n in record['names']):
                continue
            path = mft_path(volume['records'], record, name)
            if path not in paths:
                paths.append(path)
                volume['path_index'].setdefault(path.casefold(), []).append(inode)
        volume['paths'][inode] = paths



def mft_path(records, record, name):
    # Walk from a file through its parent folders to rebuild the path.
    # Check sequence numbers so a recycled folder record does not send us down the wrong path.
    parts = [name['name']]
    seen = {record['inode']}
    parent_ref = int(name['parent_reference'])
    for _ in range(256):
        parent_id, sequence = parent_ref & FRN_MASK, parent_ref >> 48
        parent = records.get(parent_id)
        if parent is None or parent['sequence'] != sequence or parent_id in seen:
            return f'/[unresolved-parent-{parent_id}:{sequence}]/' + '/'.join(reversed(parts))
        if parent_id == 5:
            return '/' + '/'.join(reversed(parts))
        seen.add(parent_id)
        names = sorted(parent['names'], key=lambda n: n['namespace'] == 2)
        if not names:
            break
        parts.append(names[0]['name'])
        parent_ref = int(names[0]['parent_reference'])
    return '/[unresolved-parent]/' + '/'.join(reversed(parts))



def find_records(volume, query):
    # Try the exact path first, then offer same-name files if needed.
    # Same-name files are candidates, not automatically the file the user meant.
    path = normalize_path(query).casefold()
    exact_ids = volume['path_index'].get(path, [])
    if exact_ids:
        return [volume['records'][i] for i in exact_ids], 'exact path'
    basename = path.rsplit('/', 1)[-1]
    found = [rec for rec in volume['records'].values()
             if any(n['name'].casefold() == basename for n in rec['names'])]
    return found, 'basename candidates (path not verified)'



def record_summary(volume, rec):
    # Bundle this file information with its reconstructed paths.
    # Return a new dictionary so preparing the report does not alter the index.
    return dict(rec, paths=volume['paths'].get(rec['inode'], []))
