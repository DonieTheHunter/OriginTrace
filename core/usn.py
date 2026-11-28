"""Shared NTFS change history; useful for every origin detector."""
from __future__ import annotations

from collections import Counter
from datetime import datetime
import re
import struct
from core.constants import CHUNK, FRN_MASK
from core.utils import filetime, normalize_path, warn
from core.mft import record_summary
from core.status import record_status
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



def limit_ranges(volume, ranges, max_bytes):
    # Keep only the newest logical tail of the journal when the analyst set a size limit.
    # The report is told, because older events may then be missing.
    total = sum(end - begin for begin, end in ranges)
    if not max_bytes or total <= max_bytes:
        return ranges
    budget, kept = max_bytes, []
    for begin, end in reversed(ranges):
        start = max(begin, end - budget)
        start = (start + 7) // 8 * 8
        if start < end:
            kept.append((start, end))
            budget -= end - start
        if budget <= 0:
            break
    warn(volume, 'USN scan limited by --usn-max-mb: older events may be excluded.')
    return list(reversed(kept))



MAX_HISTORY_EVENTS = 100000


def event_from_row(reference, row):
    # Expand one compact index row back into the event dictionary used throughout the tool.
    # The row keeps only what cannot be derived; reason names are rebuilt from the flag bits.
    usn, stamp, reason, parent, name, offset, version, length = row
    return {'version': version, 'reference': str(int(reference)), 'parent_reference': str(parent), 'usn': usn,
            'timestamp_utc': stamp, 'reason': reason, 'reasons': [label for flag, label in REASONS.items() if reason & flag],
            'filename': name, 'stream_offset': offset, 'record_length': length}



def collect_history(volume, query, matches, max_bytes=0):
    # Journal records of the selected file: by its full reference, and by the file name the analyst
    # gave (a record that once had that name is a candidate even if it is called something else now).
    # Everything a name match finds is then collected by reference, so earlier names of that record
    # come along. The journal itself is read once per volume (see read_usn_index).
    result = {'status': 'unavailable', 'events': [], 'renames': [], 'stats': {},
              'journal_linked_mft_records': []}
    index = volume.get('_usn_index') or read_usn_index(volume, max_bytes)
    if index['status'] != 'parsed':
        return result
    initial_refs = {str(r['reference']) for r in matches}
    basename = normalize_path(query).rsplit('/', 1)[-1]
    refs = {int(r) for r in initial_refs} | set(references_by_name(volume, basename))
    events = [event_from_row(ref, row) for ref in refs for row in index['by_ref'].get(ref, [])]
    result['stats'] = {'pass_1': dict(index.get('stats', {}))}
    if len(events) > MAX_HISTORY_EVENTS:
        warn(volume, f'USN history unavailable/incomplete: more than {MAX_HISTORY_EVENTS:,} matching events; '
                     'narrow the target or use --usn-max-mb.')
        record_status(volume, '$UsnJrnl:$J history of the selected file', 'incomplete',
                      f'{len(events)} matching records exceed the limit of {MAX_HISTORY_EVENTS}; none are listed')
        return result
    result['events'] = sorted(events, key=lambda e: (e['usn'], e['stream_offset']))
    for event in result['events']:
        event['association'] = ('selected MFT reference' if event['reference'] in initial_refs
                                else 'historical basename candidate; path not verified')
    for ref in sorted(refs - {int(r) for r in initial_refs}):
        rec = volume.get('records', {}).get(ref & FRN_MASK)
        if rec and rec['reference'] == str(ref):
            result['journal_linked_mft_records'].append(record_summary(volume, rec))
    result['renames'] = pair_renames(result['events'])
    result['status'] = 'parsed'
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



def build_usn_index(volume, max_bytes=0):
    """The journal of a volume, parsed once and grouped by full file reference."""
    # Later lineage hops (an archive, a deleted download, a creator program) need their own
    # history, so records are kept as compact tuples instead of re-reading the journal per hop.
    cached = volume.get('_usn_index')
    if cached is not None:
        return cached
    if volume.get('fs') is None:
        # No filesystem handle (a hand-built volume in a unit test): there is no journal to read.
        return {'status': 'unavailable', 'by_ref': {}, 'stats': {}}
    return read_usn_index(volume, max_bytes)



def note_absent_journal(volume):
    # At case open: a volume without a change journal gets the state 'absent' now, for every trace of the case (3.7, audit
    # of the team's 3.6.1 reports, AU10: it was noted only by a trace that read that volume's journal, so the reports of one
    # image listed different sources). A journal that is there is read when a trace needs it, as before.
    if volume.get('fs') is None or volume.get('_usn_index') is not None:
        return
    if not [i for i in volume['path_index'].get('/$extend/$usnjrnl', []) if volume['records'][i]['allocated']]:
        build_usn_index(volume)



def read_usn_index(volume, max_bytes=0):
    # Read $UsnJrnl:$J once and index every record by full file reference:
    # by_ref[reference] = [(usn, timestamp, reason, parent, name, stream offset, version, length)].
    # The outcome (read, absent, damaged, limited) is recorded as the artifact's state, so a journal
    # that could not be read is never mistaken for a file without history.
    index = {'status': 'unavailable', 'by_ref': {}, 'stats': {}}
    max_bytes = max_bytes or volume.get('usn_max_bytes', 0)
    try:
        read_at, size, ranges = usn_stream(volume)
        total = sum(end - begin for begin, end in ranges)
        ranges = limit_ranges(volume, ranges, max_bytes)
        index['limited'] = bool(max_bytes and total > max_bytes)
        stats, names = Counter(), {}
        for event in iter_usn_records(read_at, size, stats, ranges):
            name = names.setdefault(event['filename'], event['filename'])
            index['by_ref'].setdefault(int(event['reference']), []).append(
                (event['usn'], event['timestamp_utc'], event['reason'], int(event['parent_reference']),
                 name, event['stream_offset'], event['version'], event['record_length']))
        index['stats'] = dict(stats)
        index['status'] = 'parsed'
        damaged = stats['invalid_slots'] or stats['trailing_bytes'] or stats['unsupported_version_records']
        detail = f"{stats['records_parsed']} records read"
        if damaged:
            warn(volume, 'USN stream includes corrupt/truncated or unsupported records; history may be incomplete.')
            detail += (f"; {stats['invalid_slots']} invalid slot(s), {stats['unsupported_version_records']} record(s) of an "
                       f"unsupported version, {stats['trailing_bytes']} trailing byte(s) - history may be incomplete")
        if max_bytes and index.get('limited'):
            detail += '; limited by --usn-max-mb, older records were not read'
        state = 'incomplete' if damaged or index.get('limited') else ('analysed' if stats['records_parsed'] else 'analysed_no_results')
        record_status(volume, '$UsnJrnl:$J', state, detail)
    except Exception as exc:
        index = {'status': 'unavailable', 'by_ref': {}, 'stats': {}, 'error': str(exc)}
        warn(volume, f'USN history unavailable/incomplete: {exc}')
        missing = 'not present' in str(exc) or 'unavailable' in str(exc)
        record_status(volume, '$UsnJrnl:$J', 'absent' if missing else 'parse_failed', str(exc))
    volume['_usn_index'] = index
    return index



def record_sequence(rec):
    # Sequence number of an MFT record; taken from the full reference when the field is absent.
    # The reference is (sequence << 48) | inode, so both forms always agree.
    if rec.get('sequence') is not None:
        return int(rec['sequence'])
    return int(rec['reference']) >> 48 if rec.get('reference') else 0



def record_references(rec):
    # Full references under which a record's journal entries may have been written.
    # Freeing an MFT record increments its sequence number, so a deleted record's own
    # history carries the previous sequence; both forms are returned for unallocated records.
    inode, sequence = int(rec['inode']), record_sequence(rec)
    refs = [(sequence << 48) | inode]
    if not rec.get('allocated', True):
        previous = sequence - 1 if sequence > 1 else 0xFFFF
        refs.append((previous << 48) | inode)
    return refs



def usn_events_for(volume, refs):
    # Return journal events (same dict shape as collect_history) for the given references.
    # Events are ordered by USN, which is the order the filesystem wrote them.
    index = build_usn_index(volume)
    events = [event_from_row(ref, row) for ref in refs for row in index['by_ref'].get(int(ref), [])]
    events.sort(key=lambda e: (e['usn'], e['stream_offset']))
    return events



def references_by_name(volume, name):
    # Every full file reference that has a journal record under this file name (case-insensitive).
    # The name map is built once per volume on first use; it finds files by a name they no longer have.
    index = build_usn_index(volume)
    by_name = index.get('by_name')
    if by_name is None:
        by_name = {}
        for ref, rows in index['by_ref'].items():
            for row in rows:
                by_name.setdefault(row[4].casefold(), set()).add(ref)
        index['by_name'] = by_name
    return by_name.get((name or '').casefold(), set())



def usn_events_by_name(volume, name, parent_inode=None):
    # Find journal events by filename when no MFT record survives (a fully overwritten archive).
    # A parent folder number narrows the search; a name match alone is only a candidate.
    index = build_usn_index(volume)
    wanted = (name or '').casefold()
    refs = set()
    for ref in references_by_name(volume, name):
        for row in index['by_ref'].get(ref, []):
            if row[4].casefold() == wanted and (parent_inode is None or row[3] & FRN_MASK == parent_inode):
                refs.add(ref)
                break
    return usn_events_for(volume, sorted(refs))



def collect_folder_events(volume, folder_refs, max_bytes=0, limit=200000):
    # Return every surviving USN record whose parent directory is one of folder_refs.
    # This finds files that once lived in a folder (e.g. an attachment cache) even after deletion.
    # The records come from the shared journal index, so the journal is not read again.
    result = {'status': 'unavailable', 'events': [], 'stats': {}}
    wanted = {int(r) for r in folder_refs}
    if not wanted:
        result['status'] = 'no folders'
        return result
    index = volume.get('_usn_index') or read_usn_index(volume, max_bytes)
    if index['status'] != 'parsed':
        return result
    events = [event_from_row(ref, row) for ref, rows in index['by_ref'].items() for row in rows if row[3] in wanted]
    events.sort(key=lambda e: (e['usn'], e['stream_offset']))
    if len(events) > limit:
        warn(volume, f'USN folder scan stopped at {limit} events; later events not collected.')
        record_status(volume, '$UsnJrnl:$J records inside mail attachment caches', 'incomplete',
                      f'{len(events)} records found; only the first {limit} are used')
        events = events[:limit]
    result.update(status='parsed', events=events, stats=dict(index.get('stats', {})))
    return result
