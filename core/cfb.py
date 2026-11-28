"""Minimal read-only reader for OLE Compound File Binary (CFB) containers.

Outlook .msg files are CFB containers (so are legacy .doc/.xls). Only reading is
supported. Every sector reference is range-checked and chains are loop-guarded,
so a damaged file raises ValueError instead of yielding invented content.
"""
from __future__ import annotations

import struct

SIGNATURE = bytes.fromhex('d0cf11e0a1b11ae1')
FREESECT, ENDOFCHAIN = 0xFFFFFFFF, 0xFFFFFFFE
NOSTREAM = 0xFFFFFFFF
MAX_STREAM = 256 * 1024 * 1024


def parse_cfb(data):
    # Read the header, FAT, mini FAT and directory into plain dicts and lists.
    # Version 3 (512-byte sectors) and version 4 (4096-byte sectors) are both accepted.
    if len(data) < 512 or data[:8] != SIGNATURE:
        raise ValueError('Not an OLE compound file')
    major, byte_order, sector_shift, mini_shift = struct.unpack_from('<HHHH', data, 0x1A)
    if byte_order != 0xFFFE or (major, sector_shift) not in ((3, 9), (4, 12)) or mini_shift != 6:
        raise ValueError('Unsupported CFB header')
    (_n_dir, n_fat, first_dir, _tx, cutoff, first_minifat, _n_minifat,
     first_difat, n_difat) = struct.unpack_from('<IIIIIIIII', data, 0x28)
    sector_size = 1 << sector_shift
    n_sectors = max(0, (len(data) - sector_size + sector_size - 1) // sector_size)
    cfb = {'data': data, 'sector_size': sector_size, 'n_sectors': n_sectors,
           'cutoff': cutoff, 'major': major}
    # The FAT sector list starts in the header (109 slots) and continues in DIFAT sectors.
    fat_sectors = [s for s in struct.unpack_from('<109I', data, 0x4C) if s < 0xFFFFFFFA]
    difat, seen = first_difat, set()
    per = sector_size // 4 - 1
    while difat < 0xFFFFFFFA and len(seen) <= n_difat:
        if difat in seen:
            raise ValueError('DIFAT loop')
        seen.add(difat)
        values = struct.unpack_from(f'<{per + 1}I', cfb_sector(cfb, difat))
        fat_sectors += [s for s in values[:per] if s < 0xFFFFFFFA]
        difat = values[per]
    fat_sectors = fat_sectors[:n_fat]
    fat = []
    for s in fat_sectors:
        fat.extend(struct.unpack_from(f'<{sector_size // 4}I', cfb_sector(cfb, s)))
    cfb['fat'] = fat
    directory = b''.join(cfb_sector(cfb, s) for s in cfb_chain(cfb, first_dir))
    entries = []
    for pos in range(0, len(directory) - 127, 128):
        raw = directory[pos:pos + 128]
        name_len = min(struct.unpack_from('<H', raw, 0x40)[0], 64)
        name = raw[:max(0, name_len - 2)].decode('utf-16-le', 'replace')
        left, right, child = struct.unpack_from('<III', raw, 0x44)
        start = struct.unpack_from('<I', raw, 0x74)[0]
        size = struct.unpack_from('<Q', raw, 0x78)[0]
        if major == 3:
            size &= 0xFFFFFFFF
        entries.append({'index': len(entries), 'name': name, 'type': raw[0x42],
                        'left': left, 'right': right, 'child': child, 'start': start, 'size': size})
    if not entries or entries[0]['type'] != 5:
        raise ValueError('CFB root entry missing')
    cfb['entries'] = entries
    minifat = []
    for s in cfb_chain(cfb, first_minifat):
        minifat.extend(struct.unpack_from(f'<{sector_size // 4}I', cfb_sector(cfb, s)))
    cfb['minifat'] = minifat
    root = entries[0]
    ministream = b''.join(cfb_sector(cfb, s) for s in cfb_chain(cfb, root['start']))
    cfb['ministream'] = ministream[:root['size']]
    return cfb



def cfb_sector(cfb, number):
    # Sector N starts one header-sized block into the file; refuse numbers past the end.
    # A short final sector is padded with zeros, because some writers truncate it.
    if number >= cfb['n_sectors']:
        raise ValueError(f'CFB sector {number} is outside the file')
    size = cfb['sector_size']
    start = (number + 1) * size
    block = cfb['data'][start:start + size]
    return block + bytes(size - len(block))



def cfb_chain(cfb, start, table=None):
    # Follow a FAT (or mini FAT) chain until ENDOFCHAIN, refusing loops and bad links.
    # An empty chain (start = ENDOFCHAIN or FREESECT) is legal and returns no sectors.
    table = cfb['fat'] if table is None else table
    chain, seen, current = [], set(), start
    while current not in (ENDOFCHAIN, FREESECT):
        if current in seen or current >= len(table):
            raise ValueError(f'Broken CFB chain at {current}')
        seen.add(current)
        chain.append(current)
        current = table[current]
    return chain



def cfb_read(cfb, entry):
    # Return the bytes of one stream entry, from the mini stream when it is small.
    # The declared size is capped so a corrupt length cannot exhaust memory.
    size = entry['size']
    if entry['type'] != 2 or size == 0:
        return b''
    if size > MAX_STREAM:
        raise ValueError(f"CFB stream {entry['name']!r} too large ({size} bytes)")
    if size < cfb['cutoff']:
        mini = cfb['ministream']
        parts = [mini[s * 64:(s + 1) * 64] for s in cfb_chain(cfb, entry['start'], cfb['minifat'])]
    else:
        parts = [cfb_sector(cfb, s) for s in cfb_chain(cfb, entry['start'])]
    data = b''.join(parts)[:size]
    if len(data) != size:
        raise ValueError(f"Short CFB stream {entry['name']!r}")
    return data



def cfb_children(cfb, index):
    # List the direct children of a storage by walking its red-black sibling tree.
    # Tree order is irrelevant here; a visited set guards against cyclic sibling links.
    entries = cfb['entries']
    start = entries[index]['child']
    result, stack, seen = {}, [start], set()
    while stack:
        current = stack.pop()
        if current == NOSTREAM or current in seen or current >= len(entries):
            continue
        seen.add(current)
        entry = entries[current]
        result[entry['name']] = entry
        stack.extend((entry['left'], entry['right']))
    return result
