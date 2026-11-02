"""Shared NTFS change history; useful for every origin detector."""
from __future__ import annotations

from collections import Counter
from datetime import datetime
import re
import struct
from core.constants import CHUNK, FRN_MASK
from core.utils import filetime, normalize_path, warn
from core.mft import record_summary
try:
    import pytsk3
except ImportError:
    pytsk3 = None

REASONS = {
    0x1: 'DATA_OVERWRITE', 0x2: 'DATA_EXTEND', 0x4: 'DATA_TRUNCATION',
    0x10: 'NAMED_DATA_OVERWRITE', 0x20: 'NAMED_DATA_EXTEND',
    0x40: 'NAMED_DATA_TRUNCATION', 0x100: 'FILE_CREATE',
    0x200: 'FILE_DELETE', 0x400: 'EA_CHANGE', 0x800: 'SECURITY_CHANGE',
    0x1000: 'RENAME_OLD_NAME', 0x2000: 'RENAME_NEW_NAME',
    0x4000: 'INDEXABLE_CHANGE', 0x8000: 'BASIC_INFO_CHANGE',
    0x10000: 'HARD_LINK_CHANGE', 0x20000: 'COMPRESSION_CHANGE',
    0x40000: 'ENCRYPTION_CHANGE', 0x80000: 'OBJECT_ID_CHANGE',
    0x100000: 'REPARSE_POINT_CHANGE', 0x200000: 'STREAM_CHANGE',
    0x400000: 'TRANSACTED_CHANGE', 0x800000: 'INTEGRITY_CHANGE',
    0x80000000: 'CLOSE',
}



def parse_usn_record(data, offset=0):
    """Parse documented V2/V3 layouts; keep full references, including sequence."""
    # A USN record is a small note about a filesystem change.
    # Keep the whole file reference so reused MFT numbers are not mistaken for the same file.
    if len(data) < 8:
        return None
    length, major, minor = struct.unpack_from('<IHH', data)
    minimum = {2: 60, 3: 76}.get(major)
    if minimum is None or length < minimum or length > len(data) or length % 8 or minor != 0:
        return None
    if major == 2:
        reference, parent = struct.unpack_from('<QQ', data, 8)
        base = 24
    else:
        reference = int.from_bytes(data[8:24], 'little')
        parent = int.from_bytes(data[24:40], 'little')
        base = 40
    usn, timestamp, reason, source, security, attributes, name_len, name_off = struct.unpack_from('<qQIIIIHH', data, base)
    if usn < 0 or name_len == 0 or name_len % 2 or name_off < minimum or name_off + name_len > length:
        return None
    try:
        name = data[name_off:name_off + name_len].decode('utf-16-le')
    except UnicodeDecodeError:
        return None
    if '\0' in name or '/' in name or '\\' in name:
        return None
    return {'version': major, 'reference': str(reference), 'parent_reference': str(parent),
            'usn': usn, 'timestamp_utc': filetime(timestamp), 'reason': reason,
            'reasons': [label for flag, label in REASONS.items() if reason & flag],
            'filename': name, 'stream_offset': offset, 'record_length': length}



def iter_usn_records(read_at, size, stats, ranges=None):
    """Stream records, preserving chunk-boundary records and sparse-run offsets."""
    # Read the journal a piece at a time, including records split across pieces.
    # Padding is normal; broken or unsupported records are counted instead of silently trusted.
    for begin, end in ranges if ranges is not None else [(0, size)]:
        pos, buffer, buffer_offset = begin, b'', begin
        while pos < end:
            wanted = min(CHUNK, end - pos)
            chunk = read_at(pos, wanted)
            if len(chunk) != wanted:
                raise OSError(f'Short USN read at {pos}: {len(chunk)}/{wanted}')
            stats['bytes_read'] += len(chunk)
            buffer += chunk
            pos += len(chunk)
            cursor = 0
            while cursor + 8 <= len(buffer):
                length, version, minor = struct.unpack_from('<IHH', buffer, cursor)
                if length == 0:
                    # Fast skip of padding/sparse zero pages; align to 8-byte slots.
                    match = re.search(b'[^\x00]', buffer[cursor:])
                    cursor = len(buffer) // 8 * 8 if match is None else cursor + max(8, match.start() // 8 * 8)
                    continue
                if length < 8 or length > 65536 or length % 8:
                    stats['invalid_slots'] += 1
                    cursor += 8
                    continue
                if cursor + length > len(buffer):
                    break
                raw = buffer[cursor:cursor + length]
                record = parse_usn_record(raw, buffer_offset + cursor)
                if record is not None:
                    stats['records_parsed'] += 1
                    yield record
                    cursor += length
                elif version not in (2, 3) and minor == 0:
                    stats['unsupported_version_records'] += 1
                    cursor += length
                else:
                    stats['invalid_slots'] += 1
                    cursor += 8
            buffer = buffer[cursor:]
            buffer_offset += cursor
        if buffer.strip(b'\0'):
            stats['trailing_bytes'] += len(buffer)



def usn_stream(volume):
    # The useful journal data lives in the named $J stream, not the default file stream.
    # Skip sparse runs when possible; those are empty logical space, not useful events.
    ids = volume['path_index'].get('/$extend/$usnjrnl', [])
    ids = [i for i in ids if volume['records'][i]['allocated']]
    if not ids:
        raise RuntimeError('$UsnJrnl not present in the MFT index.')
    f = volume['fs'].open_meta(inode=ids[0])
    for attr in f:
        info = attr.info
        name = info.name.decode('utf-8', 'replace') if isinstance(info.name, bytes) else info.name
        if int(info.type) == 0x80 and name == '$J':
            size = int(info.size)
            ranges = []
            saw_run = False
            try:
                block_size = int(volume['fs'].info.block_size)
                for run in attr:
                    saw_run = True
                    if int(run.flags) & int(pytsk3.TSK_FS_ATTR_RUN_FLAG_SPARSE):
                        continue
                    begin, end = int(run.offset) * block_size, (int(run.offset) + int(run.len)) * block_size
                    if begin < size:
                        ranges.append((begin, min(end, size)))
            except Exception:
                ranges = [(0, size)]
            ranges.sort()
            merged = []
            for begin, end in ranges:
                if merged and begin <= merged[-1][1]:
                    merged[-1] = (merged[-1][0], max(end, merged[-1][1]))
                else:
                    merged.append((begin, end))
            # Resident or API without exposed runs: use normal logical reads.
            if not ranges and size and not saw_run:
                merged = [(0, size)]
            def read_at(offset, count):
                # Read the exact named attribute chosen above.
                # The attribute ID matters because a file can have more than one data stream.
                return f.read_random(offset, count, type=int(info.type), id=int(info.id))
            return read_at, size, merged
    raise RuntimeError('$UsnJrnl exists but its $J data stream is unavailable.')



def collect_history(volume, query, matches, max_bytes=0):
    # Search both current file identities and the filename supplied by the user.
    # A second pass can find earlier names belonging to an identity discovered on the first pass.
    result = {'status': 'unavailable', 'events': [], 'renames': [], 'stats': {},
              'journal_linked_mft_records': []}
    try:
        read_at, size, ranges = usn_stream(volume)
        total = sum(end - begin for begin, end in ranges)
        if max_bytes and total > max_bytes:
            # Keep the newest logical tail, clearly labelling an incomplete search.
            budget, kept = max_bytes, []
            for begin, end in reversed(ranges):
                start = max(begin, end - budget)
                start = (start + 7) // 8 * 8
                if start < end:
                    kept.append((start, end))
                    budget -= end - start
                if budget <= 0:
                    break
            ranges = list(reversed(kept))
            warn(volume, 'USN scan limited by --usn-max-mb: older events may be excluded.')
        initial_refs = {r['reference'] for r in matches}
        refs = set(initial_refs)
        basename = normalize_path(query).rsplit('/', 1)[-1].casefold()
        events = {}
        for pass_number in (1, 2):
            stats = Counter()
            for event in iter_usn_records(read_at, size, stats, ranges):
                by_name = event['filename'].casefold() == basename
                if event['reference'] in refs or (pass_number == 1 and by_name):
                    refs.add(event['reference'])
                    events[(event['stream_offset'], event['usn'])] = event
                if len(events) > 100000:
                    raise RuntimeError('More than 100,000 matching events; narrow the target or --usn-max-mb.')
            result['stats'][f'pass_{pass_number}'] = dict(stats)
            if stats['invalid_slots'] or stats['trailing_bytes'] or stats['unsupported_version_records']:
                warn(volume, 'USN stream includes corrupt/truncated or unsupported records; history may be incomplete.')
            if pass_number == 1 and refs == initial_refs:
                break
        result['events'] = sorted(events.values(), key=lambda e: (e['usn'], e['stream_offset']))
        for event in result['events']:
            event['association'] = ('selected MFT reference' if event['reference'] in initial_refs
                                    else 'historical basename candidate; path not verified')
        for ref in refs - initial_refs:
            number = int(ref)
            rec = volume.get('records', {}).get(number & FRN_MASK)
            if rec and rec['reference'] == ref:
                result['journal_linked_mft_records'].append(record_summary(volume, rec))
        result['renames'] = pair_renames(result['events'])
        result['status'] = 'parsed'
    except Exception as exc:
        warn(volume, f'USN history unavailable/incomplete: {exc}')
    return result



def pair_renames(events):
    """Conservative pairing: same full ID/version, increasing USN, <=10 seconds.

    A second old-name or combined old/new record invalidates the pending pair.
    Unpaired events remain in the raw history. Pairing is explicitly a heuristic.
    """
    # Renames usually leave an old-name note and a new-name note.
    # Pair cautiously and leave ambiguous records alone; guessing would make bad evidence.
    pending, result = {}, []
    for event in sorted(events, key=lambda e: (e['usn'], e['stream_offset'])):
        key = (event['version'], event['reference'])
        old, new = bool(event['reason'] & 0x1000), bool(event['reason'] & 0x2000)
        if old and new:
            pending.pop(key, None)
        elif old:
            pending[key] = None if key in pending else event
        elif new:
            previous = pending.pop(key, None)
            if previous is None or previous['usn'] >= event['usn']:
                continue
            if previous['timestamp_utc'] is None or event['timestamp_utc'] is None:
                continue
            delta = (datetime.fromisoformat(event['timestamp_utc']) - datetime.fromisoformat(previous['timestamp_utc'])).total_seconds()
            if not 0 <= delta <= 10:
                continue
            result.append({'reference': event['reference'], 'version': event['version'],
                'old_name': previous['filename'], 'new_name': event['filename'],
                'old_parent_reference': previous['parent_reference'],
                'new_parent_reference': event['parent_reference'],
                'timestamp_utc': event['timestamp_utc'], 'old_usn': previous['usn'],
                'new_usn': event['usn'], 'old_stream_offset': previous['stream_offset'],
                'new_stream_offset': event['stream_offset'],
                'assessment': 'Candidate rename/move pair: same full reference and nearby ordered records'})
        elif event['reason'] & (0x100 | 0x200):
            pending.pop(key, None)
    return result
