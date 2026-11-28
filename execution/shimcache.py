"""Application Compatibility Cache ("Shimcache"), SYSTEM hive:
ControlSet00N\\Control\\Session Manager\\AppCompatCache, value AppCompatCache.

Windows keeps a list of executables it has looked at for compatibility purposes: the path and the
file's last-modified time, most recent first. On Windows 10 and 11 an entry shows that the file WAS
PRESENT; it does not show that it ran, and the list reaches the registry only at shutdown or restart
(see core.capability, 'shimcache').

Layouts read: Windows 10/11 ('10ts' entries after a 0x30 or 0x34-byte header), Windows 8.1 ('10ts'
after a 0x80-byte header), Windows 8.0 ('00ts'), Windows 7 / Server 2008 R2 (0xBADC0FEE, 32- and
64-bit). Other layouts are reported as unsupported, not guessed.
"""
from __future__ import annotations

import struct
from core.registry import KEY_MISSING, SYSTEM_PATHS, as_bytes, find_hive, hive_outcome, load_hive
from core.sources import registry_source
from core.status import record_status
from core.utils import filetime, normalize_path

ARTIFACT = 'Application Compatibility Cache (Shimcache)'
WIN7_MAGIC, MAX_ENTRIES = 0xBADC0FEE, 4096


def clean_path(path):
    # Normalise the path forms the cache uses ('\\??\\C:\\x', 'SYSVOL\\Windows\\x') to an image path.
    # Entries that are not file paths (packaged-app identifiers) are returned as None.
    text = (path or '').strip('\0')
    if text.startswith('\\??\\'):
        text = text[4:]
    if text.upper().startswith('SYSVOL\\'):
        text = 'C:' + text[6:]
    if len(text) > 2 and text[1] == ':' and text[2] in '\\/':
        return normalize_path(text)
    return None



def parse_tagged(data, start, tag):
    # Windows 8 and later: a run of entries, each '<tag>' + 4 bytes + entry size + path length +
    # UTF-16 path + (Windows 8.0: flags) + last-modified time + data size + data.
    entries, pos = [], start
    while pos + 12 <= len(data) and len(entries) < MAX_ENTRIES:
        if data[pos:pos + 4] != tag:
            break
        entry_size = struct.unpack_from('<I', data, pos + 8)[0]
        end = pos + 12 + entry_size
        path_length = struct.unpack_from('<H', data, pos + 12)[0]
        path_end = pos + 14 + path_length
        if end > len(data) or path_end > end:
            raise ValueError(f'entry {len(entries)} runs past the end of the cache')
        path = data[pos + 14:path_end].decode('utf-16-le', 'replace')
        cursor = path_end
        executed = None
        if tag == b'00ts':
            # Windows 8.0 stores insertion and shim flags before the time; bit 1 of the first marks execution.
            flags = struct.unpack_from('<I', data, cursor + 2)[0] if cursor + 6 <= end else 0
            executed = bool(flags & 2)
            cursor += 10
        modified = struct.unpack_from('<Q', data, cursor)[0] if cursor + 8 <= end else 0
        entries.append({'path': path, 'modified': modified, 'executed_flag': executed})
        pos = end
    return entries



def parse_windows7(data):
    # Windows 7 / Server 2008 R2: 0xBADC0FEE, entry count, then fixed-size entries from offset 128
    # (32 bytes on 32-bit systems, 48 on 64-bit) pointing at the path. Bit 1 of the insertion flags
    # was set when the program was executed - an indication on that Windows version only.
    count = struct.unpack_from('<I', data, 4)[0]
    if count > MAX_ENTRIES:
        raise ValueError(f'implausible entry count {count}')
    entries = []
    # In the 64-bit layout the four bytes after the two lengths are padding (zero); in the 32-bit layout
    # they are the path offset, which is never zero.
    wide = count > 0 and struct.unpack_from('<I', data, 128 + 4)[0] == 0
    size = 48 if wide else 32
    for index in range(count):
        base = 128 + index * size
        if base + size > len(data):
            raise ValueError(f'entry {index} runs past the end of the cache')
        length = struct.unpack_from('<H', data, base)[0]
        if wide:
            offset, modified, flags = struct.unpack_from('<QQI', data, base + 8)
        else:
            offset, modified, flags = struct.unpack_from('<IQI', data, base + 4)
        if offset + length > len(data):
            raise ValueError(f'path of entry {index} lies outside the cache')
        entries.append({'path': data[offset:offset + length].decode('utf-16-le', 'replace'), 'modified': modified,
                        'executed_flag': bool(flags & 2)})
    return entries



def parse_shimcache(data):
    # Decode an AppCompatCache value: (layout name, entries in stored order - most recent first).
    # Raises ValueError for a layout this build does not read.
    if len(data) < 16:
        raise ValueError('AppCompatCache value is too short')
    first = struct.unpack_from('<I', data, 0)[0]
    if first == WIN7_MAGIC:
        return 'Windows 7 / Server 2008 R2', parse_windows7(data)
    if first in (0x30, 0x34) and data[first:first + 4] == b'10ts':
        return 'Windows 10 / 11', parse_tagged(data, first, b'10ts')
    if first == 0x80 and data[0x80:0x84] in (b'10ts', b'00ts'):
        tag = data[0x80:0x84]
        return ('Windows 8.1' if tag == b'10ts' else 'Windows 8.0'), parse_tagged(data, 0x80, tag)
    raise ValueError(f'unrecognised AppCompatCache layout (first value 0x{first:08x})')



def control_sets(hive):
    # Names of the control sets in a SYSTEM hive, with the one Windows was using first.
    # 'Select\\Current' names the active set; without it the sets are taken in numeric order.
    names = sorted(k.name for k in hive.root.iter_subkeys() if k.name.casefold().startswith('controlset'))
    try:
        current = hive.get_key(r'\Select').get_value('Current')
    except Exception:
        current = None
    active = f'ControlSet{current:03d}' if isinstance(current, int) else None
    return ([active] if active in names else []) + [n for n in names if n != active], active



def collect_shimcache(volume):
    # Read the cache from the active control set of the SYSTEM hive, once per volume, and record the
    # outcome as an artifact state. Returns {'status', 'layout', 'entries', 'by_path'}.
    cached = volume.get('_shimcache')
    if cached is not None:
        return cached
    result = {'status': 'unavailable', 'layout': None, 'entries': [], 'by_path': {}}
    source = 'image:/Windows/System32/config/SYSTEM'
    inode = find_hive(volume, SYSTEM_PATHS)
    if inode is None:
        record_status(volume, ARTIFACT, 'absent', 'no allocated SYSTEM hive on this volume', source=source)
    else:
        hive, header = load_hive(volume, inode, ARTIFACT, source)
        if hive is not None:
            read_shimcache(volume, hive, header, volume['paths'][inode][0], source, result)
    volume['_shimcache'] = result
    return result



def read_shimcache(volume, hive, header, hive_path, source, result):
    # Find the AppCompatCache value in the active control set, decode it and fill 'result'.
    # Kept apart from collect_shimcache so each failure maps to exactly one artifact state.
    sets, active = control_sets(hive)
    for name in sets:
        key_path = f'\\{name}\\Control\\Session Manager\\AppCompatCache'
        try:
            raw = as_bytes(hive.get_key(key_path).get_value('AppCompatCache'))
        except KEY_MISSING:
            continue
        except Exception as exc:
            record_status(volume, ARTIFACT, 'parse_failed', f'{key_path}: {exc}', source=source)
            return
        if not raw:
            continue
        try:
            layout, entries = parse_shimcache(raw)
        except ValueError as exc:
            record_status(volume, ARTIFACT, 'unsupported', str(exc), source=source)
            return
        for position, entry in enumerate(entries):
            item = {'position': position, 'path': entry['path'], 'image_path': clean_path(entry['path']),
                    'file_modified_utc': filetime(entry['modified']), 'executed_flag': entry['executed_flag'],
                    'control_set': name, 'ref': registry_source(hive_path, key_path, 'AppCompatCache')}
            item['ref']['entry_position'] = position
            item['ref']['id'] += f'#{position}'
            item['ref']['native_id'] += f'#{position}'
            result['entries'].append(item)
            if item['image_path']:
                result['by_path'].setdefault(item['image_path'].casefold(), []).append(item)
        result.update(status='parsed', layout=layout, control_set=name, active_control_set=active)
        hive_outcome(volume, ARTIFACT, source, header, bool(entries), f'{len(entries)} entr(ies), layout {layout}, {name}')
        return
    # Through hive_outcome like every other result of this hive: a dirty, truncated or damaged SYSTEM hive without the value
    # is read only in part, not read in full (verification of the review of 3.5.0: this line bypassed it).
    hive_outcome(volume, ARTIFACT, source, header, False, 'the SYSTEM hive holds no AppCompatCache value')
