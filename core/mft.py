"""Shared NTFS file metadata and path reconstruction."""
from __future__ import annotations

from collections import Counter
import re
import struct
import time
from core.constants import CHUNK, FRN_MASK
from core.utils import filetime, normalize_path, warn, progress
from core.status import record_status, status_of


FIXUP_STRIDE = 512


def apply_fixups(raw, sector_size):
    # NTFS stores small check markers at the end of every 512 bytes of a record to detect damaged
    # records. Check those markers before restoring the original bytes and trusting the record.
    # The stride is 512 bytes whatever the sector size of the volume: a 4096-byte record on a volume with
    # 4096-byte sectors carries eight markers, not one. (Found while checking the review of 3.2.0: the
    # sector size was used as the stride, so no record of such a volume passed and no file on it was
    # found.) A record whose marker count fits the sector size instead is accepted as well.
    if raw[:4] != b'FILE' or len(raw) < 48:
        return None
    usa_offset, usa_count = struct.unpack_from('<HH', raw, 4)
    stride = next((size for size in (FIXUP_STRIDE, sector_size)
                   if size >= 512 and len(raw) % size == 0 and usa_count == len(raw) // size + 1), None)
    if stride is None:
        return None
    if usa_offset < 8 or usa_offset + usa_count * 2 > len(raw):
        return None
    fixed = bytearray(raw)
    marker = raw[usa_offset:usa_offset + 2]
    for i in range(1, usa_count):
        tail = i * stride - 2
        if raw[tail:tail + 2] != marker:
            return None
        fixed[tail:tail + 2] = raw[usa_offset + i * 2:usa_offset + i * 2 + 2]
    return fixed



def ntfs_times(data, offset=0):
    # These four timestamps come in a fixed order inside NTFS records.
    # Give each one a name so the rest of the code is easier to read.
    return dict(zip(('created', 'modified', 'mft_changed', 'accessed'),
                    (filetime(v) for v in struct.unpack_from('<QQQQ', data, offset))))



def parse_attribute_list(value):
    # Decode a resident $ATTRIBUTE_LIST: one entry per attribute, naming the MFT record that holds it.
    # The list is how NTFS says "the rest of this file's attributes live in these other records".
    entries, pos = [], 0
    while pos + 26 <= len(value):
        kind, length, name_length, name_offset = struct.unpack_from('<IHBB', value, pos)
        if length < 26 or pos + length > len(value):
            break
        start_vcn, holder = struct.unpack_from('<QQ', value, pos + 8)
        name = value[pos + name_offset:pos + name_offset + name_length * 2].decode('utf-16-le', 'replace') if name_length else ''
        entries.append({'type': kind, 'name': name, 'start_vcn': start_vcn, 'holder_reference': str(holder),
                        'attribute_id': struct.unpack_from('<H', value, pos + 24)[0]})
        pos += length
    return entries



def decode_runs(data):
    # Decode an NTFS mapping-pairs array (the "data runs" of a non-resident attribute) into
    # [(first_cluster or None for a sparse run, cluster_count)]. Each run starts with a byte whose low
    # half gives the size of the length field and whose high half gives the size of the (signed,
    # relative) cluster-offset field. A zero byte ends the list; a malformed list raises ValueError.
    runs, pos, cluster = [], 0, 0
    while pos < len(data) and data[pos]:
        length_size, offset_size = data[pos] & 0x0F, data[pos] >> 4
        pos += 1
        if length_size == 0 or length_size > 8 or offset_size > 8 or pos + length_size + offset_size > len(data):
            raise ValueError('malformed data run')
        count = int.from_bytes(data[pos:pos + length_size], 'little')
        pos += length_size
        if offset_size:
            cluster += int.from_bytes(data[pos:pos + offset_size], 'little', signed=True)
            pos += offset_size
            if cluster < 0:
                raise ValueError('data run points before the start of the volume')
            runs.append((cluster, count))
        else:
            runs.append((None, count))
    return runs



def parse_mft_record(raw, inode, sector_size=512):
    """Read resident SI/FN, $DATA sizes and stream names, and any attribute list; validate USA first."""
    # Think of one MFT record as a file information card.
    # Read its names and metadata carefully; an old-looking name is not automatically rename history.
    # Extension records (cards that continue another file's card) are parsed the same way; the
    # caller joins them to their base record after checking that they belong to the same file.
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
              'size': None, 'si_times': {}, 'names': [], 'attribute_list': False, 'streams': [],
              'attribute_list_entries': None, 'attribute_list_location': None}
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
        name_offset = struct.unpack_from('<H', data, pos + 10)[0]
        attr_name = ''
        if name_length and name_offset + name_length * 2 <= length:
            attr_name = data[pos + name_offset:pos + name_offset + name_length * 2].decode('utf-16-le', 'replace')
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
            elif kind == 0x80:
                result['streams'].append({'name': attr_name, 'size': value_length, 'resident': True})
            elif kind == 0x20:
                result['attribute_list_entries'] = parse_attribute_list(bytes(value))
            elif kind == 0xC0:
                # A reparse point (3.6): a cloud placeholder or a WOF-compressed program keeps its content elsewhere, so
                # the first bytes of its main stream say nothing about the file.
                result['reparse_point'] = True
                if len(value) >= 4:
                    result['reparse_tag'] = struct.unpack_from('<I', value)[0]
            elif kind == 0x100 and attr_name == '$EFS':
                result['encrypted'] = True              # EFS: the main stream holds ciphertext
        elif kind == 0xC0:
            result['reparse_point'] = True
        elif kind == 0x100 and attr_name == '$EFS':
            result['encrypted'] = True
        elif kind == 0x20:
            # A non-resident attribute list: remember where its bytes are (data runs and real size);
            # index_mft reads them from the volume once the record scan is done.
            runs_offset = struct.unpack_from('<H', data, pos + 32)[0]
            real_size = struct.unpack_from('<Q', data, pos + 48)[0]
            if 64 <= runs_offset < length:
                try:
                    result['attribute_list_location'] = {'runs': decode_runs(bytes(data[pos + runs_offset:pos + length])),
                                                         'size': real_size}
                except ValueError as exc:
                    result['attribute_list_location'] = {'error': str(exc)}
        elif kind == 0x80:
            # A non-resident attribute can be split over several records; only the piece that starts
            # at cluster 0 carries the real size, the continuation pieces carry zeros.
            start_vcn = struct.unpack_from('<Q', data, pos + 16)[0]
            if start_vcn == 0:
                real_size = struct.unpack_from('<Q', data, pos + 48)[0]
                if name_length == 0:
                    result['size'] = real_size
                else:
                    result['streams'].append({'name': attr_name, 'size': real_size, 'resident': False})
        pos += length
    return None



def same_file(base, part):
    # True when an extension record belongs to this incarnation of the base record.
    # The extension stores the base's full reference (record number AND sequence number). A live file
    # must match exactly. When a file is deleted NTFS raises the base record's sequence number by one
    # but leaves the reference inside the freed extension unchanged, so a deleted pair matches on
    # 'sequence - 1'. Anything else is a leftover from an earlier file that used the same record.
    stored = int(part['base_reference']) >> 48
    if base['allocated']:
        return part['allocated'] and stored == base['sequence']
    previous = base['sequence'] - 1 if base['sequence'] > 1 else 0xFFFF
    return not part['allocated'] and stored in (previous, base['sequence'])



MAX_ATTRIBUTE_LIST = 1024 * 1024


def read_runs(read_at, runs, size, cluster_size):
    # Read the content of a non-resident attribute from its data runs: 'read_at(byte_offset, count)'
    # reads from the start of the volume. Sparse runs read as zeros. Raises on a short read, so a
    # truncated image is reported instead of yielding a shortened list.
    parts, remaining = [], size
    for cluster, count in runs:
        if remaining <= 0:
            break
        wanted = min(count * cluster_size, remaining)
        if cluster is None:
            parts.append(bytes(wanted))
        else:
            block = read_at(cluster * cluster_size, wanted)
            if len(block) != wanted:
                raise OSError(f'short read of {wanted} bytes at cluster {cluster}')
            parts.append(block)
        remaining -= wanted
    if remaining > 0:
        raise ValueError('data runs are shorter than the attribute size')
    return b''.join(parts)



def load_attribute_lists(volume, records, cluster_size, stats):
    # Read every non-resident $ATTRIBUTE_LIST from the volume so that the extension records each file
    # should have are known. A list that cannot be read is counted and left as 'unverified'.
    for rec in records.values():
        location = rec.get('attribute_list_location')
        if not rec.get('attribute_list') or rec.get('attribute_list_entries') is not None:
            continue
        try:
            if not location:
                # A non-resident list whose header holds no run list where one must be (review of 3.5: the file was
                # 'unverified' without the list being counted as one that could not be read).
                raise ValueError('attribute list header damaged (no run list)')
            if 'error' in location:
                raise ValueError(location['error'])
            if not 0 < location['size'] <= MAX_ATTRIBUTE_LIST:
                raise ValueError(f"implausible attribute list size {location['size']}")
            data = read_runs(lambda offset, count: volume['img'].read(volume['offset'] + offset, count),
                             location['runs'], location['size'], cluster_size)
            rec['attribute_list_entries'] = parse_attribute_list(data)
            stats['attribute_lists_read_nonresident'] += 1
        except Exception as exc:
            rec['attribute_list_error'] = str(exc)
            # A deleted file's list may lie in clusters that now belong to another file. Failing to read
            # it is noted on that file, but it is not a part of the MFT that was left unread.
            stats['attribute_lists_unreadable' if rec['allocated'] else 'deleted_attribute_lists_unreadable'] += 1



def merge_extension_records(records, extensions, stats):
    # Join each extension record's names, streams and size onto its base record.
    # Records whose sequence number does not fit are counted and left out, never merged by number alone.
    # Only files in use are held to their attribute list. When a file is deleted NTFS frees its extension
    # records with it and gives them to later files, so missing pieces of a deleted file are the normal
    # state of deleted data, not a part of the MFT that could not be read; they are counted apart.
    # (Found on a real Windows 11 image in 3.5: every run there was reported with reduced evidence coverage
    # because deleted files whose extension records had been reused were counted as unread MFT.)
    for base_inode in sorted(extensions):
        base = records.get(base_inode)
        parts = sorted(extensions[base_inode], key=lambda r: r['inode'])
        if base is None:
            # The base record now holds something else. A freed extension record is then a leftover of a
            # deleted file; only one still marked in use points to a missing file.
            for part in parts:
                stats['extension_records_without_base' if part['allocated'] else 'freed_extension_records_without_base'] += 1
            continue
        merged, in_use = [], []
        for part in parts:
            if not same_file(base, part):
                if part['allocated'] and not base['allocated']:
                    # Still in use while its base record is free: a deletion that was not completed (the power went)
                    # or a damaged record. What it holds belongs to no file in use and is no leftover of deleted data
                    # either: a gap, named in the status (review of 3.5: it was said to be "freed with" the file).
                    stats['extension_records_in_use_of_deleted_file'] += 1
                    in_use.append(part['inode'])
                else:
                    stats['extension_records_from_other_file'] += 1
                continue
            known = {(n['name'], n['parent_reference'], n['namespace']) for n in base['names']}
            base['names'] += [n for n in part['names'] if (n['name'], n['parent_reference'], n['namespace']) not in known]
            seen = {s['name'].casefold() for s in base['streams']}
            base['streams'] += [s for s in part['streams'] if s['name'].casefold() not in seen]
            if base['size'] is None and part['size'] is not None:
                base['size'] = part['size']
            # A $REPARSE_POINT or $EFS kept in an extension record marks the file as well (review of the 3.6 fixes: such a
            # cloud placeholder or encrypted file was read as holding its own bytes).
            for flag in ('reparse_point', 'encrypted'):
                if part.get(flag):
                    base[flag] = True
            merged.append(part['inode'])
            stats['extension_records_merged'] += 1
        base['extension_records'] = merged
        if in_use:
            base['extension_records_in_use'] = in_use
    for base in records.values():
        if not base.get('attribute_list'):
            continue
        prefix = '' if base['allocated'] else 'deleted_'
        entries = base.get('attribute_list_entries')
        if entries is None:
            # The list itself could not be read; the back-references above still found the pieces,
            # but whether all of them were found cannot be confirmed.
            reason = base.get('attribute_list_error') or 'attribute list is non-resident and was not read'
            base['extension_status'] = f'unverified ({reason})'
            stats[prefix + 'attribute_lists_unverified'] += 1
            continue
        expected = {int(e['holder_reference']) & FRN_MASK for e in entries} - {base['inode']}
        missing = sorted(expected - set(base.get('extension_records', [])))
        base['extension_records_missing'] = missing
        if not base['allocated']:
            still = [number for number in missing if number in (base.get('extension_records_in_use') or [])]
            freed = [number for number in missing if number not in still]
            said = ([f'records {freed} were freed with it and no longer hold its attributes'] if freed else []) + \
                   ([f'records {still} are still in use and hold its attributes (a deletion that was not completed, or '
                     'damaged records)'] if still else [])
            base['extension_status'] = 'complete' if not missing else 'deleted file: ' + '; '.join(said)
            if not missing or freed:
                stats['deleted_attribute_lists_complete' if not missing else 'deleted_attribute_lists_partly_reused'] += 1
            continue
        base['extension_status'] = 'complete' if not missing else f'incomplete (records {missing} not usable)'
        stats['attribute_lists_complete' if not missing else 'attribute_lists_incomplete'] += 1



def mft_examples(volume, extensions, damaged_slots, limit=5):
    # Name example records for the report, so that an examiner can look at them with another tool.
    # Returns (problems, leftovers). Problems make the $MFT 'incomplete': files in use whose extension
    # records could not all be joined, extension records in use whose base record is gone, and damaged
    # records. Leftovers do not: deleted files whose extension records were reused, and freed extension
    # records of deleted files; three of them are named so that the claim can be checked.
    # For every missing record the text says what its MFT slot holds now.
    records, paths = volume['records'], volume['paths']
    parts = {part['inode']: part for group in extensions.values() for part in group}

    def holds(number):
        # What MFT slot 'number' holds now, in words: a damaged record, an extension record (with the
        # file it belongs to), a base record (with its path), or nothing that could be read.
        if number in damaged_slots:
            return 'a record that failed integrity checks'
        if number in parts:
            owner = int(parts[number]['base_reference'])
            return (f"an extension record ({'in use' if parts[number]['allocated'] else 'free'}) of record "
                    f'{owner & FRN_MASK} sequence {owner >> 48}')
        if number in records:
            other = records[number]
            where = (paths.get(number) or [n['name'] for n in other['names']] or ['no name'])[0]
            return f"the {'file in use' if other['allocated'] else 'deleted file'} {where} (sequence {other['sequence']})"
        return 'no readable FILE record'

    def file_example(number, rec):
        # One file whose attribute list names records that are not its extension records (or whose
        # list could not be read): record number, sequence, state, path, and what the slots hold now.
        missing = rec.get('extension_records_missing') or []
        where = (paths.get(number) or [n['name'] for n in rec['names']] or ['(no name)'])[0]
        problem = ('; '.join(f'record {n} holds {holds(n)}' for n in missing[:3])
                   + (f' (and {len(missing) - 3} more)' if len(missing) > 3 else '')
                   if missing else f"attribute list not read: {rec.get('attribute_list_error')}")
        state = 'in use' if rec['allocated'] else 'deleted'
        return {'record': number, 'sequence': rec['sequence'], 'in_use': rec['allocated'], 'path': where,
                'missing_records': missing, 'text': f"record {number} sequence {rec['sequence']} ({state}) {where}: {problem}"}

    def orphan_example(part):
        # One extension record whose base record is not there: the names it carries and what the base
        # record's slot holds now.
        owner = int(part['base_reference'])
        names = ', '.join(n['name'] for n in part['names'][:2]) or 'no name in this record'
        state = 'in use' if part['allocated'] else 'free'
        return {'record': part['inode'], 'sequence': part['sequence'], 'in_use': part['allocated'], 'path': None,
                'missing_records': [owner & FRN_MASK],
                'text': f"extension record {part['inode']} ({state}; {names}) belongs to record {owner & FRN_MASK} "
                        f'sequence {owner >> 48}, which holds {holds(owner & FRN_MASK)}'}

    problems, leftovers = [], []
    for number in sorted(records):
        rec = records[number]
        if not rec.get('attribute_list') or not (rec.get('extension_records_missing') or rec.get('attribute_list_error')):
            continue
        if rec['allocated'] and len(problems) < limit:
            problems.append(file_example(number, rec))
        elif not rec['allocated'] and len(leftovers) < 3 and not rec.get('extension_records_in_use'):
            leftovers.append(file_example(number, rec))
    orphans = [part for base, group in sorted(extensions.items()) if base not in records for part in group]
    problems += [orphan_example(part) for part in orphans if part['allocated']][:limit]
    # Extension records in use whose base record is free (merge_extension_records): named with the file they claim.
    unfinished = [part for base, group in sorted(extensions.items()) if base in records for part in group
                  if part['inode'] in (records[base].get('extension_records_in_use') or [])]
    problems += [orphan_example(part) for part in unfinished][:limit]
    leftovers += [orphan_example(part) for part in orphans if not part['allocated']][:max(0, 3 - len(leftovers))]
    for number in sorted(damaged_slots)[:limit]:
        problems.append({'record': number, 'sequence': None, 'in_use': None, 'path': None, 'missing_records': [],
                         'text': f'record {number} has a FILE signature but failed integrity checks and was not indexed'})
    return problems, leftovers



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
    extensions = {}
    damaged_slots = set()
    complete = True
    last_update = time.monotonic()
    for start in range(0, total, CHUNK):
        try:
            block = mft.read_random(start, min(CHUNK, total - start))
        except Exception as exc:
            warn(volume, f'$MFT read stopped at byte {start}: {exc}')
            record_status(volume, '$MFT', 'access_failed', f'read stopped at byte {start} of {total}: {exc}')
            complete = False
            break
        expected = min(CHUNK, total - start)
        if len(block) != expected:
            warn(volume, f'$MFT short read at byte {start}; index incomplete.')
            complete = False
        for pos in range(0, len(block) - record_size + 1, record_size):
            raw = block[pos:pos + record_size]
            stats['slots_examined'] += 1
            rec = parse_mft_record(raw, (start + pos) // record_size, sector_size)
            if rec is None:
                stats['invalid_or_unused_slots'] += 1
                if raw[:4] == b'FILE':
                    stats['damaged_file_records'] += 1
                    damaged_slots.add((start + pos) // record_size)
                continue
            if int(rec['base_reference']):
                stats['extension_records'] += 1
                extensions.setdefault(int(rec['base_reference']) & FRN_MASK, []).append(rec)
                continue
            stats['base_records'] += 1
            stats['records_with_attribute_lists'] += bool(rec['attribute_list'])
            volume['records'][rec['inode']] = rec
        if time.monotonic() - last_update > 5:
            progress(f"  MFT: {start + len(block):,}/{total:,} bytes; {stats['base_records']:,} records", step=False)
            last_update = time.monotonic()
        if len(block) != expected:
            break
    load_attribute_lists(volume, volume['records'], cluster_size, stats)
    merge_extension_records(volume['records'], extensions, stats)
    index_paths(volume)
    if stats['attribute_lists_unreadable']:
        warn(volume, f"{stats['attribute_lists_unreadable']} attribute list(s) of files in use could not be read; whether "
                     'every extension record of those files was joined is unverified.')
    if stats['attribute_lists_incomplete']:
        warn(volume, f"{stats['attribute_lists_incomplete']} file(s) in use have an attribute list whose extension records "
                     'could not all be joined; some of their names or streams may be absent.')
    if stats['extension_records_without_base']:
        warn(volume, f"{stats['extension_records_without_base']} extension record(s) in use belong to a base record that "
                     'is not there; the names or streams they hold are not attached to any file.')
    if stats['extension_records_in_use_of_deleted_file']:
        warn(volume, f"{stats['extension_records_in_use_of_deleted_file']} extension record(s) in use belong to a file whose "
                     'base record is free (a deletion that was not completed, or damaged records); the names or streams they '
                     'hold are not attached to any file.')
    volume['mft_stats'] = dict(stats)
    if complete:
        damaged = stats['damaged_file_records']
        loose = (stats['attribute_lists_incomplete'] + stats['attribute_lists_unreadable'] + stats['extension_records_without_base']
                 + stats['extension_records_in_use_of_deleted_file'])
        leftover = stats['deleted_attribute_lists_partly_reused'] + stats['freed_extension_records_without_base']
        problems, leftovers = mft_examples(volume, extensions, damaged_slots) if (damaged or loose or leftover) else ([], [])
        record_status(volume, '$MFT', 'analysed' if not (damaged or loose) else 'incomplete',
                      f"{stats['base_records']} base records, {stats['extension_records_merged']} extension records joined"
                      + (f'; {damaged} record(s) with a FILE signature failed integrity checks and were not indexed'
                         if damaged else '')
                      + (f"; {stats['attribute_lists_incomplete']} file(s) in use with missing extension records, "
                         f"{stats['attribute_lists_unreadable']} unreadable attribute list(s) of files in use, "
                         f"{stats['extension_records_without_base']} extension record(s) in use without a base record"
                         + (f", {stats['extension_records_in_use_of_deleted_file']} extension record(s) in use whose base "
                            'record is free' if stats['extension_records_in_use_of_deleted_file'] else '')
                         if loose else '')
                      + (f"; not a reading gap: {stats['deleted_attribute_lists_partly_reused']} deleted file(s) whose "
                         f"extension records were reused after deletion, {stats['freed_extension_records_without_base']} "
                         'freed extension record(s) of deleted files' if leftover else ''),
                      examples=problems or None, leftover_examples=leftovers or None)
    elif status_of(volume, '$MFT') is None:
        record_status(volume, '$MFT', 'incomplete', f'short read; {stats["base_records"]} base records indexed')



def index_paths(volume):
    # Rebuild every record's current path(s) from its $FILE_NAME entries and index them by path.
    # A record with several hard links has several paths; DOS 8.3 aliases are left out because they
    # are alternate spellings of a current name, not rename history. Every name (aliases included) is
    # also indexed by itself, so a search by file name is a lookup and not a pass over the whole MFT.
    names = volume.setdefault('name_index', {})
    for inode, record in volume['records'].items():
        paths = []
        for name in record['names']:
            listed = names.setdefault(name['name'].casefold(), [])
            if inode not in listed:
                listed.append(inode)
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
    # Same-name files are candidates, not automatically the file the user meant. A bare file name
    # (no folder) is always a search by name: it must not be read as "the file of that name in the
    # root folder", which would hide every other file of that name on the volume.
    path = normalize_path(query).casefold()
    bare = '/' not in re.sub(r'^[A-Za-z]:', '', query.strip().replace('\\', '/'))
    exact_ids = [] if bare else volume['path_index'].get(path, [])
    if exact_ids:
        return [volume['records'][i] for i in exact_ids], 'exact path'
    basename = path.rsplit('/', 1)[-1]
    if volume.get('name_index') is not None:
        found = [volume['records'][i] for i in volume['name_index'].get(basename, [])]
    else:
        found = [rec for rec in volume['records'].values()
                 if any(n['name'].casefold() == basename for n in rec['names'])]
    return found, 'basename candidates (path not verified)'



def record_summary(volume, rec):
    # Bundle this file information with its reconstructed paths.
    # Return a new dictionary so preparing the report does not alter the index.
    return dict(rec, paths=volume['paths'].get(rec['inode'], []))
