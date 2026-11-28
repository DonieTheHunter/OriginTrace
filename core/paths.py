"""Historical path reconstruction.

A file's full path can change without the file itself being touched: a parent folder is renamed,
moved, or sent to the Recycle Bin. Event logs record the path as it was at the time of the event,
so matching them against the folder's *current* name breaks the link.

This module rebuilds, for any moment, the path a record had at that moment. It uses only what the
filesystem recorded:
  * $UsnJrnl records of the file and of every ancestor folder (name + parent reference at that time);
  * the MFT for folders that have no journal records (unchanged while the journal was running);
  * Recycle Bin $I records (original path and deletion time of a recycled item).
Where those records do not reach back far enough the result is marked incomplete; a missing
folder name is never invented.
"""
from __future__ import annotations

from datetime import timedelta
from core.constants import FRN_MASK
from core.recycle import recycled_origin
from core.usn import REASONS, build_usn_index, record_sequence, references_by_name
from core.utils import normalize_path, parse_time

RENAME_OLD, RENAME_NEW, CREATE, DELETE, HARD_LINK, CLOSE = 0x1000, 0x2000, 0x100, 0x200, 0x10000, 0x80000000
MAX_DEPTH = 128
# Clocks of different recorders (journal, MFT, event log) describe one operation a few milliseconds
# apart; interval edges are compared with this allowance.
EDGE_TOLERANCE = timedelta(seconds=2)


def later(a, b):
    # The later of two interval starts; None means "unknown, possibly long before".
    # Used to intersect a file's lifetime with a folder's name interval.
    if a is None:
        return b
    if b is None:
        return a
    return max(a, b)



def earlier(a, b):
    # The earlier of two interval ends; None means "still valid".
    # Used to intersect a file's lifetime with a folder's name interval.
    if a is None:
        return b
    if b is None:
        return a
    return min(a, b)



def journal_window(volume):
    # First and last timestamps present in the surviving journal (None, None without a journal).
    # Nothing about renames or moves can be known for times before the first timestamp.
    index = build_usn_index(volume)
    if 'window' not in index:
        stamps = [row[1] for rows in index.get('by_ref', {}).values() for row in rows if row[1]]
        index['window'] = (parse_time(min(stamps)), parse_time(max(stamps))) if stamps else (None, None)
    return index['window']



def last_end(intervals):
    # The latest known end among the intervals closed so far (None when nothing has ended yet).
    # A name that appears without a record of how it began cannot have begun before this moment.
    return max((i['end'] for i in intervals if i['end'] is not None), default=None)



def new_interval(name, parent, start, known, when, created=False, after_gap=False):
    # One name interval of a record: the time during which it had this name in this parent folder.
    # 'start_known'/'end_known' say whether the journal recorded the moment itself or it is a bound.
    return {'name': name, 'parent': parent, 'start': start, 'start_known': known, 'end': None, 'end_known': False,
            'last_seen': when, 'created': created, 'deleted': False, 'after_gap': after_gap}



def intervals_from_events(events, current=None, aliases=None):
    # Turn one record's journal events (in USN order) into name intervals:
    # [{'name', 'parent', 'start', 'start_known', 'end', 'end_known', 'last_seen', 'created', 'deleted'}].
    # Every journal record carries the name and parent the file had at that moment. A RENAME_OLD_NAME
    # record carries the name being left; FILE_DELETE ends all names; HARD_LINK_CHANGE adds or removes
    # one name of a file that has several. A name first seen on an ordinary record has an unknown start
    # (it may have been in use long before the journal begins).
    # 'current' is the set of (name, parent) the record has in the MFT today, when that is known: it
    # tells a second hard link apart from a rename whose journal records are missing, and closes names
    # the record no longer has. 'aliases' maps a DOS 8.3 name to the long name it stands for.
    out, open_items, link_added, link_removed = [], {}, set(), set()
    for event in events:
        when = parse_time(event['timestamp_utc'])
        reason = int(event['reason'])
        name, parent = event['filename'], int(event['parent_reference'])
        key = (name.casefold(), parent)
        if aliases and key in aliases:
            name = aliases[key]
            key = (name.casefold(), parent)
        if reason & DELETE:
            if key not in open_items:
                item = new_interval(name, parent, last_end(out), False, when)
                out.append(item)
                open_items[key] = item
            for item in open_items.values():
                item.update(end=when, end_known=True, last_seen=when, deleted=True)
            open_items, link_added, link_removed = {}, set(), set()
            continue
        if reason & RENAME_OLD and not reason & RENAME_NEW:
            item = open_items.pop(key, None)
            if item is None:
                # The journal lost the record that introduced this name. If exactly one other name is
                # open and the record no longer has it, that name ended where it was last seen.
                close_stale_name(open_items, current, reason)
                item = new_interval(name, parent, last_end(out), False, when)
                out.append(item)
            item.update(end=when, end_known=True, last_seen=when)
            continue
        if reason & HARD_LINK and not reason & (RENAME_NEW | CREATE):
            if key in open_items and key in link_added:
                open_items[key]['last_seen'] = when
            elif key in open_items:
                open_items.pop(key).update(end=when, end_known=True, last_seen=when)
                link_removed.add(key)
            elif key not in link_removed:
                item = new_interval(name, parent, when, True, when)
                open_items[key] = item
                out.append(item)
                link_added.add(key)
            if reason & CLOSE:
                link_added.discard(key)
                link_removed.discard(key)
            continue
        if key in open_items:
            open_items[key]['last_seen'] = when
            continue
        known = bool(reason & (RENAME_NEW | CREATE))
        # A further name of a file whose other names are all still in the MFT is another hard link,
        # not evidence of a missed rename: it may be as old as the file itself.
        several_links = bool(not known and open_items and current is not None and key in current
                             and all(k in current for k in open_items))
        if open_items and not known and not several_links:
            close_stale_name(open_items, current, reason)
        previous = None if several_links else last_end(out)
        item = new_interval(name, parent, when if known else previous, known, when,
                            created=bool(reason & CREATE and not reason & RENAME_NEW),
                            after_gap=bool(not known and previous is not None))
        open_items[key] = item
        out.append(item)
    if current is not None:
        for key, item in open_items.items():
            if key not in current:
                # The record no longer has this name and the journal does not show when it lost it.
                item.update(end=item['last_seen'], end_known=False)
    return out



def close_stale_name(open_items, current, reason):
    # Called when a name turns up that the journal never introduced. With exactly one other name open,
    # and that name not (known to be) one the record still has, a rename between the two was not
    # recorded: the earlier name is closed at the last moment it was seen, marked as a bound.
    if len(open_items) != 1 or reason & HARD_LINK:
        return
    stale_key = next(iter(open_items))
    if current is None or stale_key not in current:
        stale = open_items.pop(stale_key)
        stale.update(end=stale['last_seen'], end_known=False)



def record_name_keys(rec):
    # The (name, parent) pairs a record has in the MFT, and the map from each DOS 8.3 name to the long
    # name in the same folder. Returns (None, {}) when the record's name list may be incomplete
    # (an attribute list whose extension records could not all be joined).
    status = rec.get('extension_status')
    if status is not None and not str(status).startswith('complete'):
        return None, {}
    names = [n for n in rec.get('names', []) if n.get('parent_reference') is not None]
    keys = {(n['name'].casefold(), int(n['parent_reference'])) for n in names if n.get('namespace') != 2}
    aliases = {}
    for short in [n for n in names if n.get('namespace') == 2]:
        long_names = [n for n in names if n.get('namespace') != 2 and n['parent_reference'] == short['parent_reference']]
        if len(long_names) == 1:
            aliases[(short['name'].casefold(), int(short['parent_reference']))] = long_names[0]['name']
        else:
            keys.add((short['name'].casefold(), int(short['parent_reference'])))
    return keys, aliases



def current_names(volume, reference):
    # What the MFT says today about the file a journal reference points to: its present names, an
    # empty set when that incarnation of the record no longer exists (deleted, or the record reused
    # by another file), or None when the MFT cannot answer.
    number, sequence = int(reference) & FRN_MASK, int(reference) >> 48
    rec = volume.get('records', {}).get(number)
    if rec is None:
        return None, {}
    own = record_sequence(rec)
    if rec.get('allocated', True):
        if own == sequence:
            return record_name_keys(rec)
        return set(), {}
    if sequence == own:
        return None, {}
    return set(), {}



def mft_intervals(volume, reference):
    # Name(s) of a record taken from the MFT, for a reference that has no journal records.
    # The sequence number must fit: an allocated record must match exactly, a deleted record keeps
    # the names of the file it last held (its sequence number was raised by one when it was freed).
    number, sequence = reference & FRN_MASK, reference >> 48
    rec = volume['records'].get(number)
    if rec is None:
        return []
    own = record_sequence(rec)
    if rec.get('allocated', True):
        if own != sequence:
            return []
        basis = 'mft'
    else:
        if sequence not in (own, own - 1 if own > 1 else 0xFFFF):
            return []
        basis = 'mft (deleted record)'
    names = [n for n in rec.get('names', []) if n.get('namespace') != 2] or rec.get('names', [])
    if not names:
        # A record indexed without name attributes: use its already reconstructed current path as a whole.
        return [{'name': path.rsplit('/', 1)[-1], 'parent': 5, 'full_path': path, 'start': None, 'start_known': False,
                 'end': None, 'last_seen': None, 'created': False, 'deleted': False, 'basis': basis}
                for path in volume.get('paths', {}).get(number, [])]
    return [{'name': n['name'], 'parent': int(n['parent_reference']), 'start': None, 'start_known': False,
             'end': None, 'last_seen': None, 'created': False, 'deleted': not rec.get('allocated', True),
             'basis': basis} for n in names]



def name_intervals(volume, reference):
    # Name intervals of one record (normally a folder), from the journal when it has records for
    # this exact reference, otherwise from the MFT. Cached per volume because many files share
    # the same ancestors.
    cache = volume.setdefault('_name_intervals', {})
    reference = int(reference)
    if reference in cache:
        return cache[reference]
    rows = sorted(build_usn_index(volume).get('by_ref', {}).get(reference, []))
    events = [{'timestamp_utc': r[1], 'reason': r[2], 'parent_reference': r[3], 'filename': r[4]} for r in rows]
    current, aliases = current_names(volume, reference)
    intervals = intervals_from_events(events, current, aliases)
    for item in intervals:
        item['basis'] = 'journal'
    if not intervals:
        intervals = mft_intervals(volume, reference)
    cache[reference] = intervals
    return intervals



def piece_is_complete(volume, item, start):
    # Is the name known for the whole piece, or only assumed for its earliest part?
    # Known: the journal recorded the moment the name began (a create or a rename), or the piece lies
    # inside the journal's coverage with no records lost (a rename in that window would have left a
    # record). Otherwise the name is an assumption for the part before the journal begins.
    if item.get('start_known'):
        return True
    if item.get('after_gap'):
        return False
    first, _ = journal_window(volume)
    return first is not None and start is not None and start >= first



def recycle_pieces(volume, reference, item, start, end):
    # For a recycled item whose journal history does not reach back before the deletion, use its
    # $I record: until the recorded deletion time its full path was the recorded original path.
    # Returns (pieces before the deletion, start for the remaining normal walk).
    if not item['name'].casefold().startswith('$r') or item.get('start_known'):
        return [], start
    origin = recycled_origin(volume, reference & FRN_MASK)
    deleted = parse_time(origin['deleted_utc']) if origin else None
    if deleted is None or (start is not None and start >= deleted):
        return [], start
    # The $I record gives the path at the moment of deletion; earlier renames are not recorded in it,
    # so the piece is marked as not fully supported even though it is the best surviving evidence.
    piece = {'start': start, 'end': earlier(end, deleted), 'path': origin['original_image_path'], 'complete': False,
             'basis': ['recycle bin $I (path at deletion time)'], 'recycle_index': origin}
    return [piece], deleted



def folder_pieces(volume, reference, start, end, depth=0):
    # Path(s) of a folder over the time range [start, end], as a list of pieces
    # {'start', 'end', 'path', 'complete', 'basis'}: one piece per stretch of time in which the folder
    # and all its ancestors kept the same names. 'path' is None where a name could not be recovered.
    reference = int(reference)
    if reference & FRN_MASK == 5:
        return [{'start': start, 'end': end, 'path': '', 'complete': True, 'basis': []}]
    if depth > MAX_DEPTH:
        return [{'start': start, 'end': end, 'path': None, 'complete': False, 'basis': ['depth limit']}]
    intervals = name_intervals(volume, reference)
    if not intervals:
        return [{'start': start, 'end': end, 'path': None, 'complete': False,
                 'basis': [f'no surviving name for folder record {reference & FRN_MASK}:{reference >> 48}']}]
    pieces = []
    for item in intervals:
        s, e = later(start, item['start']), earlier(end, item['end'])
        if s is not None and e is not None and s > e:
            continue
        extra, s2 = recycle_pieces(volume, reference, item, s, e)
        pieces += extra
        if extra and e is not None and s2 is not None and s2 > e:
            continue
        complete = piece_is_complete(volume, item, s2)
        if item.get('full_path') is not None:
            pieces.append({'start': s2, 'end': e, 'path': item['full_path'], 'complete': complete, 'basis': [item['basis']]})
            continue
        for parent in folder_pieces(volume, item['parent'], s2, e, depth + 1):
            path = None if parent['path'] is None else parent['path'] + '/' + item['name']
            pieces.append({'start': parent['start'], 'end': parent['end'], 'path': path,
                           'complete': bool(parent['complete'] and complete and path is not None),
                           'basis': sorted(set(parent['basis']) | {item.get('basis', 'journal')})})
    return pieces



def folder_paths_at(volume, reference, when):
    # Folder path(s) at one moment (when=None means "now"). Unrecoverable paths are left out.
    # Used where a single event has to be placed in the folder it was written to.
    if when is None:
        pieces = [p for p in folder_pieces(volume, reference, None, None) if p['end'] is None]
    else:
        pieces = folder_pieces(volume, reference, when, when)
    paths = []
    for piece in pieces:
        if piece['path'] is not None and piece['path'] not in paths:
            paths.append(piece['path'])
    return paths



def path_history(volume, record, current_paths, events):
    # Every full path a file record had, with the time range each was valid for:
    # [{'path', 'start', 'end', 'complete', 'basis', 'name_start_known', 'end_known'}].
    # The file's own name intervals come from its journal events; each is then split wherever one of
    # its ancestor folders was renamed or moved. Files with no journal events use their MFT names.
    history = []
    current, aliases = (None, {})
    if record is not None:
        current, aliases = record_name_keys(record) if record.get('allocated', True) else (set(), {})
    intervals = intervals_from_events(events, current, aliases)
    for item in intervals:
        item['basis'] = 'journal'
    created = parse_time(((record or {}).get('si_times') or {}).get('created'))
    if not intervals and record is not None:
        usable = [n for n in record.get('names', []) if n.get('parent_reference') is not None]
        for name in [n for n in usable if n.get('namespace') != 2] or usable:
            intervals.append({'name': name['name'], 'parent': int(name['parent_reference']), 'start': created,
                              'start_known': False, 'end': None, 'created': False, 'deleted': False, 'basis': 'mft'})
    for item in intervals:
        extra, start = [], item['start']
        if record is not None and record.get('reference') is not None:
            extra, start = recycle_pieces(volume, int(record['reference']), item, item['start'], item['end'])
        for piece in extra:
            history.append({'path': piece['path'], 'start': piece['start'], 'end': piece['end'], 'complete': False,
                            'basis': piece['basis'], 'name_start_known': False, 'end_known': True})
        if extra and item['end'] is not None and start is not None and start > item['end']:
            continue
        for piece in folder_pieces(volume, item['parent'], start, item['end']):
            if piece['path'] is None:
                continue
            last = item['end'] is not None and piece['end'] == item['end']
            history.append({'path': piece['path'] + '/' + item['name'], 'start': piece['start'], 'end': piece['end'],
                            'complete': bool(piece['complete'] and piece_is_complete(volume, item, piece['start'])),
                            'basis': sorted(set(piece['basis']) | {item['basis']}),
                            'name_start_known': bool(item.get('start_known') and piece['start'] == item['start']),
                            'created': bool(item.get('created') and piece['start'] == item['start']),
                            'end_known': bool(not last or item.get('end_known', True))})
    known = {h['path'].casefold() for h in history}
    fallback_start = created if not history else None
    for path in current_paths or []:
        if path.casefold() not in known:
            # The MFT's current path is always kept so a gap in the journal can only add uncertainty,
            # never remove the path the record has now. With no other history it starts at the
            # record's creation time; otherwise its start is unknown.
            history.append({'path': path, 'start': fallback_start, 'end': None, 'complete': False,
                            'basis': ['mft (current path)'], 'name_start_known': False, 'end_known': True})
    return history



def history_gaps(volume, history, created):
    # Explain, in words, where a path history is not fully supported by surviving records.
    # Returned sentences go into the finding's limitations; an empty list means fully supported.
    first, _ = journal_window(volume)
    notes = []
    if first is None:
        notes.append('Historical path reconstruction incomplete - no $UsnJrnl records survive on this volume; '
                     'only the current path is known.')
    elif created is not None and created < first:
        notes.append(f'Historical path reconstruction incomplete - insufficient surviving filesystem records: the journal '
                     f'begins at {first.isoformat()}, after this file was created ({created.isoformat()}). Renames or '
                     'moves of the file or its folders before that time cannot be reconstructed.')
    elif any(not h['complete'] for h in history):
        notes.append('Historical path reconstruction incomplete - insufficient surviving filesystem records for at '
                     'least one ancestor folder; the affected path is an assumption for part of the file\'s lifetime.')
    if any(not h.get('end_known', True) for h in history):
        notes.append('Historical path reconstruction incomplete - the journal does not record when one of this file\'s '
                     'earlier names stopped being used; that name is only relied on up to the last record that shows it.')
    return notes



def records_by_name(volume, name):
    # MFT record numbers that have this file name today (case-insensitive), from an index built once.
    # Used to find a file by name when its folder, not the file itself, was renamed or moved.
    index = volume.get('_name_index')
    if index is None:
        index = {}
        for inode, rec in volume.get('records', {}).items():
            for entry in rec.get('names', []):
                index.setdefault(entry['name'].casefold(), set()).add(inode)
        volume['_name_index'] = index
    return index.get((name or '').casefold(), set())



def records_at_path(volume, path, when, node_history):
    # MFT records that held 'path' at time 'when', found through the journal as well as the MFT,
    # so a file that has since been renamed, moved or recycled - or whose folder has - is still found
    # under its old path. 'node_history(record)' supplies each candidate's journal events.
    # Returns [{'record', 'at_time', 'bounded'}] with the records whose path interval covers 'when'
    # first; 'bounded' means the journal, not an assumption, places the record there at that time.
    wanted = normalize_path(path).casefold()
    name = wanted.rsplit('/', 1)[-1]
    candidates = {inode: volume['records'][inode] for inode in volume['path_index'].get(wanted, [])}
    for inode in sorted(records_by_name(volume, name)):
        candidates.setdefault(inode, volume['records'][inode])
    for reference in sorted(references_by_name(volume, name)):
        rec = volume['records'].get(reference & FRN_MASK)
        if rec is None:
            continue
        own = record_sequence(rec)
        fits = own == reference >> 48 or (not rec.get('allocated', True) and own - 1 == reference >> 48)
        if fits:
            candidates.setdefault(rec['inode'], rec)
    ranked = []
    for inode in sorted(candidates):
        rec = candidates[inode]
        history = path_history(volume, rec, volume['paths'].get(inode, []), node_history(rec))
        covering = [h for h in history if h['path'].casefold() == wanted
                    and (when is None or ((h['start'] is None or h['start'] - EDGE_TOLERANCE <= when)
                                          and (h['end'] is None or when <= h['end'] + EDGE_TOLERANCE)))]
        ever = any(h['path'].casefold() == wanted for h in history)
        if covering or ever:
            ranked.append({'record': rec, 'at_time': bool(covering),
                           'bounded': any(h['start'] is not None and h.get('complete') for h in covering),
                           'intervals': [(h['start'], h['end']) for h in history if h['path'].casefold() == wanted]})
    ranked.sort(key=lambda r: (not r['at_time'], not r['bounded'], not r['record'].get('allocated', True), r['record']['inode']))
    return ranked



def reason_names(reason):
    # Journal reason flags as names, for references and messages.
    # Kept here so callers that only have the integer do not need the USN module.
    return [label for flag, label in REASONS.items() if reason & flag]
