"""Reverse lineage: walk from the selected file back to how it arrived, one hop at a time.

Each hop asks one question about one file (a "node"):
  1. Was this file itself written by a browser download?   -> acquisition hop (stop)
  2. Was it extracted from an archive?                     -> archive hop, continue with the archive
  3. Was it written by some other program (a dropper)?     -> creator hop, continue with that program
  4. Did a program start just before it appeared?          -> association hop: an association in time,
                                                              never a creator; continue with that program
                                                              as a lead when exactly one stands out
  5. None of the above                                     -> indeterminate (stop), with the gaps named
Every hop carries its own label and the artifacts it rests on (locators). The chain is only as
strong as its weakest decisive hop. A node can be an allocated MFT record, a deleted record
whose content still survives, or (when no record survives) a path named by other evidence.
"""
from __future__ import annotations

import fnmatch
import hashlib
import itertools
import math
import re
from datetime import datetime, timedelta, timezone
from core.clock import crossing, crossing_note
from core.extract import iter_default_stream, read_named_stream, sha256_inode
from core.paths import folder_paths_at, history_gaps, path_history
from core.usn import pair_renames, record_references, usn_events_for, usn_events_by_name, REASONS
from core.status import record_status
from core.utils import normalize_path, parse_time, warn
from network_downloads.browser_history import download_rows, match_rows, rows_for_url
from network_downloads.correlation import (MARK_REWRITTEN, assess_download_origin, content_changed_after, image_name, is_browser_image,
                                           split_rows_by_time, split_stream, sysmon_evidence, sysmon_field, sysmon_hash,
                                           CREATE_TOLERANCE,
                                           BROWSER_DISPLAY)
from network_downloads.zone_identifier import read_zone, location_name, classify_motw
from email_attachments.clients import client_for_image
from email_attachments.correlation import assess_email_origin as assess_email_link, reconcile_acquisition
from archive_extractions.archive import (EXTRACTORS, MIN_UNNAMED_MATCH_SIZE, build_archive_catalogue, extractor_info,
                                         find_source_archives, kept_catalogue, verify_member_record, is_archive_name)
from core.constants import ARCHIVE_EXTENSIONS, CHUNK
from core.paths import records_at_path
from core.capability import (ACQUISITION, ARTIFACTS, ASSOCIATION_WORDING, COINCIDENCE_WORDING, NOT_COVERED, TIE, TIME_ONLY, artifacts_for_family,
                             other_programs, capabilities_of, claim_support, lead_intro,
                             limits_for)
from core.case import drive_letter, volume_of
from core.sources import event_origin
from core.status import applicable_status, evidence_gaps, gap_sentence, letter_gap
from execution.evidence import association_candidates, execution_gaps, presence_records, program_identity, start_log_covers
from execution.shell_items import items_for

LABEL_ORDER = ('corroborated', 'directly recorded', 'inferred', 'indeterminate')


def strip_stream(path):
    # Normalise a path for comparison, dropping any ':stream' suffix (e.g. ':Zone.Identifier').
    # The drive-letter colon is kept apart so 'C:' is not read as a stream separator.
    path = (path or '').replace('/', '\\')
    if len(path) > 2 and ':' in path[2:]:
        path = path[:2] + path[2:].rsplit(':', 1)[0]
    return normalize_path(path).casefold()



def weakest(labels):
    # A chain of evidence is only as strong as its weakest link.
    # Unknown labels count as indeterminate so they can never strengthen a conclusion.
    ranks = [LABEL_ORDER.index(l) if l in LABEL_ORDER else len(LABEL_ORDER) - 1 for l in labels]
    return LABEL_ORDER[max(ranks)] if ranks else 'indeterminate'



def node_from_record(volume, rec):
    # Wrap one MFT record (allocated or deleted) as a lineage node.
    # Deleted records stay usable: their names, history and often their content survive.
    # The node keeps its volume: a chain can pass from a file on one volume to its source on another.
    return {'paths': volume['paths'].get(rec['inode'], []), 'reference': rec['reference'], 'inode': rec['inode'],
            'record': rec, 'allocated': bool(rec.get('allocated', True)), 'virtual': False, 'volume': volume}



def virtual_node(path):
    # A file known only by a path recorded in other evidence (browser DB, MOTW, command line).
    # Used when no MFT record survives; conclusions about it can rest only on that evidence.
    return {'paths': [normalize_path(path)], 'reference': None, 'inode': None, 'record': None,
            'allocated': None, 'virtual': True, 'recorded_path': path, 'volume': None}



def parent_paths(volume, parent_reference):
    # Folder path(s) for a journal record's parent reference as the folder is named NOW.
    # Kept for callers that want the current location; historical questions use core.paths instead.
    return folder_paths_at(volume, int(parent_reference), None)



def node_history(volume, node):
    # Journal history for the node: by full reference for records, by name for virtual nodes.
    # A virtual node's name match is narrowed to its folder; it remains a candidate association.
    if node['record'] is not None:
        events = usn_events_for(volume, record_references(node['record']))
    else:
        folder, _, name = node['paths'][0].rpartition('/')
        parents = volume['path_index'].get(folder.casefold(), []) if folder else [5]
        events = usn_events_by_name(volume, name, parents[0] if parents else None)
    return {'events': events, 'renames': pair_renames(events)}



def node_path_history(volume, node, events):
    # Every full path this record had and when, rebuilt from its own journal events and from the
    # rename/move history of each ancestor folder (see core.paths). A folder renamed or sent to the
    # Recycle Bin after an event no longer hides the path the event was recorded under.
    return path_history(volume, node['record'], node['paths'], events)



def historical_paths(volume, node, events, history=None):
    # Every full path this record is known to have had: current MFT names first, then earlier ones.
    # Browsers create 'name.crdownload' then rename it, so the temporary path matters for Sysmon.
    paths = list(node['paths'])
    for item in history if history is not None else node_path_history(volume, node, events):
        if item['path'] not in paths:
            paths.append(item['path'])
    return paths



def name_spans(volume, node, events, history=None):
    # Intervals during which each full path belonged to this record: (path, start, end), where a
    # start of None means "unknown, possibly earlier" and an end of None means "still valid".
    # An event recorded under a path only belongs to this record if it falls inside that interval.
    history = history if history is not None else node_path_history(volume, node, events)
    return [(item['path'].casefold(), item['start'], item['end']) for item in history]



def creation_and_deletion(volume, node, events):
    # Name and time at creation (first FILE_CREATE record) and the deletion time, if any.
    # The creation path uses the folder names of that moment, not today's.
    # Without journal history, the $STANDARD_INFORMATION creation time is the fallback start.
    create = next((e for e in events if e['reason'] & 0x100), None)
    delete = next((e for e in reversed(events) if e['reason'] & 0x200), None)
    create_paths = None
    if create:
        when = parse_time(create['timestamp_utc'])
        create_paths = [f"{folder}/{create['filename']}"
                        for folder in folder_paths_at(volume, int(create['parent_reference']), when)]
    start = parse_time(create['timestamp_utc']) if create else None
    if start is None and node['record'] is not None:
        start = parse_time(node['record'].get('si_times', {}).get('created'))
    end = parse_time(delete['timestamp_utc']) if delete else None
    return {'create_event': create, 'delete_event': delete, 'create_paths': create_paths or None,
            'lifetime': (start, end) if (start or end) else None}



def ctx_for(ctx, volume):
    # The context of another volume of the same case: its own records and journal, and the view of the
    # case's evidence that concerns files on it. Outside a case (one volume) the context is its own.
    if volume is None or volume is ctx['volume'] or not ctx.get('case'):
        return ctx
    return ctx['case']['context'](volume)



def case_volumes(ctx):
    # Every volume of the case, the context's own volume first; just that volume outside a case.
    # Used where a source may lie on any volume (an archive, a program file).
    others = [v for v in (ctx.get('case') or {}).get('volumes', []) if v is not ctx['volume']]
    return [ctx['volume']] + others



def recorded_volume(ctx, path, serial=None):
    # The volume a recorded Windows path means, as (volume or None, reason when None). 'serial' is the
    # volume serial a Prefetch file stores for the path, which identifies the volume without a letter.
    # Outside a case, and for a path that names no resolvable drive, the context's own volume is taken.
    model = (ctx.get('case') or {}).get('model')
    if model is None:
        return ctx['volume'], None
    if serial:
        # A serial number names a volume only if no other volume of the image has the same one (a cloned
        # volume keeps the serial of its source).
        same = [v for v in model['volumes'] if (v.get('identity') or {}).get('serial_short') == serial]
        if len(same) == 1:
            return same[0], None
    volume, how = volume_of(model, path, ctx['volume'])
    if volume is None and how == 'ambiguous':
        return None, (f'the path {path} names drive {drive_letter(path)}:, which two Windows installations of this image give '
                      'to different volumes; which one is meant is not known')
    if volume is None:
        return None, (f'the path {path} names drive {drive_letter(path)}:, which is not a volume of this image '
                      '(a removable or network drive, or a partition that was not acquired)')
    return volume, None



def volume_tag(volume):
    # How a volume is named in a report step: its byte offset in the image and, when established, its
    # drive letter. None for a file that is known only by a recorded path.
    if volume is None:
        return None
    identity = volume.get('identity') or {}
    return {'offset': volume.get('offset'), 'drive_letter': identity.get('drive_letter')}



def node_hash(ctx, node):
    # SHA-256 and size of a node's content, cached by MFT reference.
    # Virtual nodes have no content; deleted records are hashed but flagged by the caller.
    if node['record'] is None:
        return None, None
    cached = ctx['hashes'].get(node['reference'])
    if cached is None:
        try:
            cached = sha256_inode(ctx['volume'], node['inode'])
        except Exception as exc:
            cached = {'sha256': None, 'size': None, 'error': str(exc)}
            where = (node['paths'] or ['?'])[0]
            warn(ctx['volume'], f"Could not hash {where} (MFT {node['reference']}): {exc}; content-based checks were skipped for it.")
            record_status(ctx['volume'], 'File content', 'access_failed', str(exc), source=f"MFT {node['reference']} ({where})")
        ctx['hashes'][node['reference']] = cached
    return cached.get('sha256'), cached.get('size')



def stream_digests(volume, record):
    # A function giving the SHA-256 of one named stream of a record as it is now ('Zone.Identifier', 'SmartScreen'), or None
    # when the record has no such stream or it cannot be read. Each stream is read once. Used to tell what a Sysmon event 15
    # on a named stream recorded: that stream's own content, not the file's (3.6.1).
    known = {}

    def digest(name):
        # The SHA-256 of the stream 'name' now, read once and kept.
        # A record that cannot be read (no file system handle, a damaged record) gives None, never an error.
        key = (name or '').casefold()
        if key not in known:
            try:
                data = read_named_stream(volume, record['inode'], name) if record is not None and 'fs' in volume else None
            except Exception:
                data = None
            known[key] = hashlib.sha256(data).hexdigest() if data is not None else None
        return known[key]
    return digest



def process_index(events):
    # Map ProcessGuid -> Sysmon EID 1 (process start) for command lines and parents.
    # Built once per run because every creator lookup needs it.
    index = {}
    for event in events:
        if int(sysmon_field(event, 'EventID') or 0) == 1 and sysmon_field(event, 'ProcessGuid'):
            index.setdefault(sysmon_field(event, 'ProcessGuid'), event)
    return index



def creator_of(ctx, sysmon_items, lifetime):
    # The process that created this record: the earliest Sysmon EID 11 at its creation.
    # EID 11 carries the Image itself, so a missing EID 1 only loses the command line.
    # An event 11 on a named stream (a mark, SmartScreen's data) records a write to that stream, not the creation of the file
    # (final check of the 3.6 fixes).
    creates = [e for e in sysmon_items if e['event_id'] == 11 and not e.get('stream')]
    if not creates:
        return None
    start = lifetime[0] if lifetime else None
    creates.sort(key=lambda e: (abs((parse_time(e['utc_time']) - start).total_seconds())
                                if start and parse_time(e['utc_time']) else 0, e['utc_time'] or ''))
    return writer_from_event(ctx, creates[0])



def mark_writer_of(ctx, items):
    # The process Sysmon records writing a file's Mark-of-the-Web - an event 11 on its Zone.Identifier stream, or an event 15
    # of it - for the rules about a mark when none is recorded writing the file's content (review of the 3.6 round: Explorer's
    # write of a copied mark, recorded alone, made the copy a 'directly recorded' download). The latest such write, or None.
    marks = [e for e in items if e['event_id'] in (11, 15) and (e.get('stream') or '').casefold() == 'zone.identifier']
    return writer_from_event(ctx, max(marks, key=lambda e: e['utc_time'] or '')) if marks else None



def writer_from_event(ctx, ev11):
    # The process behind one Sysmon event 11, completed from its event 1 (command line, parent, start) when there is one.
    # EID 11 carries the Image itself, so a missing EID 1 only loses the command line.
    ev1 = ctx['processes'].get(ev11['process_guid'])
    image = ev11['image'] or (sysmon_field(ev1, 'Image') if ev1 else None)
    command_line = sysmon_field(ev1, 'CommandLine') if ev1 else None
    creator = {'image': image, 'process_guid': ev11['process_guid'], 'command_line': command_line,
               'process_start_utc': sysmon_field(ev1, 'UtcTime') if ev1 else None,
               'parent_image': sysmon_field(ev1, 'ParentImage') if ev1 else None,
               # The name in the program's version resource, which a rename does not change (review of the 3.6.1 change).
               'original_file_name': sysmon_field(ev1, 'OriginalFileName') if ev1 else None,
               'eid11': ev11, 'eid1_locator': (dict({'artifact': 'Sysmon', 'EventID': 1,
                                                     'EventRecordID': sysmon_field(ev1, 'EventRecordID'),
                                                     'UtcTime': sysmon_field(ev1, 'UtcTime'),
                                                     'ProcessGuid': sysmon_field(ev1, 'ProcessGuid'),
                                                     'ProcessId': sysmon_field(ev1, 'ProcessId'),
                                                     'Image': sysmon_field(ev1, 'Image')}, **event_origin(ev1)) if ev1 else None),
               'is_browser': is_browser_image(image)}
    creator['extractor'] = extractor_info(image, command_line)
    return creator



def gather(ctx, node):
    # Collect every artifact about one node: names, journal, MOTW, browser rows, Sysmon, hash.
    # The same evidence feeds the download test, the archive test and the timeline.
    volume = ctx['volume']
    injected = ctx.get('injected') or {}
    history = node_history(volume, node)
    supplied = injected.get('usn', {}).get(node['reference'] or '', [])
    if supplied:
        known = {(e['reference'], e['usn']) for e in history['events']}
        extra = [injected_usn_event(e, node, i) for i, e in enumerate(supplied)]
        events = history['events'] + [e for e in extra if (e['reference'], e['usn']) not in known]
        history = {'events': sorted(events, key=lambda e: (e['usn'], e['stream_offset'])), 'renames': pair_renames(events)}
    path_log = node_path_history(volume, node, history['events'])
    paths = historical_paths(volume, node, history['events'], path_log)
    life = creation_and_deletion(volume, node, history['events'])
    sha, size = node_hash(ctx, node)
    zone = read_zone(volume, node['record']) if node['record'] is not None else {'status': 'unavailable', 'motw': {'kind': 'none'}}
    if node['reference'] and zone.get('status') != 'present' and node['reference'] in injected.get('zone', {}):
        zone = injected['zone'][node['reference']]
    size_for_db = size if node['record'] is not None else None
    hits = match_rows(download_rows(volume), paths, size_for_db)
    hits += [h for h in injected.get('browser', {}).get(node['reference'] or '', []) if h not in hits]
    spans = name_spans(volume, node, history['events'], path_log)
    # What of the records at a deleted record's paths is its own (deleted_record_spans; review of the 3.6 round).
    sysmon_events, foreign = ctx['events'], []
    if node['record'] is not None and not node['record'].get('allocated', True):
        spans, foreign = deleted_record_spans(ctx, node, history['events'], path_log)
        left_out = {id(e) for e in foreign}
        sysmon_events = [e for e in ctx['events'] if id(e) not in left_out]
    # Events at a path the file took by a rename into place, from just before the rename, are the replaced file's (AU13).
    replaced = replaced_name_events(ctx, node, path_log) if node['record'] is not None else []
    if replaced:
        gone = {id(e) for e, _ in replaced}
        sysmon_events = [e for e in sysmon_events if id(e) not in gone]
    left_out_ids = {id(e) for e in foreign} | {id(e) for e, _ in replaced}
    # The same path can be downloaded to more than once; keep only the rows whose time fits this record.
    hits, other_rows = split_rows_by_time(hits, spans if node['record'] is not None else None,
                                          life['lifetime'][0] if life['lifetime'] else None)
    # The SHA-256 of the record's named streams as they are now, to tell what an event 15 on one of them recorded (3.6.1).
    digest = stream_digests(volume, node['record'])
    download = assess_download_origin(paths, sha, [zone] if node['record'] is not None else [], {'hits': hits},
                                      sysmon_events, history, spans, volume_offset=volume.get('offset'), stream_digest=digest)
    for hit in other_rows:
        download['notes'].append(
            f"{hit['locator'].get('browser')} history row {hit['locator'].get('row_id')} records another download to "
            f"{hit['row'].get('target_path')} (started {hit['row'].get('start_time_utc')}); it is not counted for this "
            f"file: {hit['not_this_record']}.")
    email = None
    if ctx.get('email_ctx') is not None and node['record'] is not None:
        # Current paths decide cache placement; earlier journal names widen process/registry matching.
        # The name intervals, and the records of a deleted record's paths that are another file's, apply here as on the
        # download side (review of the 3.6.1 change: the e-mail side took another file's records at a reused path).
        email = assess_email_link(volume, ctx['email_ctx'], node['paths'], node['reference'], sha, size,
                                  [zone], {'hits': hits}, sysmon_events, historical_paths=paths, history=history,
                                  stream_digest=digest, spans=spans, left_out=left_out_ids)
    creator = creator_of(ctx, download['sysmon'], life['lifetime'])
    si = (node['record'] or {}).get('si_times', {})
    modified, created = parse_time(si.get('modified')), parse_time(si.get('created'))
    born = life['lifetime'][0] if life['lifetime'] else None
    execution = ctx.get('execution')
    other_files = []
    shown = (items_for(execution['shell'], paths, node['reference'], spans=spans, left_out=other_files)
             if execution and node['record'] is not None else [])
    birth = record_birth(node['record'], ev_create(life)) if node['record'] is not None else None
    shown = [dict(item, near_creation=near_creation(item, birth)) for item in shown]
    return {'node': node, 'history': history, 'paths': paths, 'life': life, 'spans': spans, 'sha256': sha, 'size': size,
            'interaction': shown, 'interaction_other_file': other_files,
            'path_history': path_log, 'path_gaps': history_gaps(volume, path_log, born),
            'replaced_name_writes': [{'image': sysmon_field(e, 'Image'), 'utc_time': sysmon_field(e, 'UtcTime'),
                                      'record': sysmon_field(e, 'EventRecordID'), 'path': sysmon_field(e, 'TargetFilename'),
                                      'renamed_utc': renamed} for e, renamed in replaced],
            'foreign_writes': [{'image': sysmon_field(e, 'Image'), 'utc_time': sysmon_field(e, 'UtcTime'),
                                'stream': split_stream(sysmon_field(e, 'TargetFilename') or '')[1]} for e in foreign],
            'zone': zone, 'browser_hits': hits, 'browser_rows_other_time': other_rows,
            'download': download, 'email': email, 'creator': creator,
            # The content time is earlier than the file's own creation time ($STANDARD_INFORMATION): what a copy or an
            # extraction leaves - and what the verdict and the timeline say.
            'content_predates_creation': bool(modified and created and modified < created - CREATE_TOLERANCE),
            # 3.6: the same against the journal's record of the creation when it survives (verification of the review of
            # 3.5.0): a copier that keeps the creation time too (robocopy, by default) leaves the two $STANDARD_INFORMATION
            # times equal. Used only to look for the file it was copied from - a file whose times were both set back (Y3)
            # looks the same, and no copy of it is found, so nothing is said about its content from this alone.
            'content_predates_record': bool(modified and record_birth(node['record'] or {}, ev_create(life))
                                            and modified < record_birth(node['record'] or {}, ev_create(life)) - CREATE_TOLERANCE)}



def near_creation(item, birth):
    # Whether a shell record was first made within 2 s after the file came into being (3.7, audit of the team's 3.6.1
    # reports: the Save dialog's own Recent entries, 30-64 ms after a save, were shown as opens). Such a record may be the
    # dialog adding the file it saved to Recent Items, not a later open.
    first = parse_time(item.get('shortcut_created_utc')) or parse_time(item.get('last_access_utc'))
    return bool(birth and first and timedelta(0) <= first - birth <= timedelta(seconds=2))



def replaced_name_events(ctx, node, path_log):
    # The Sysmon events 11 and 15 at a path this file took by a rename into place, from the 2 s before that rename (the
    # tolerance a creation is given) while another record held the path: that record's, not this file's (3.7, audit of the
    # team's 3.6.1 reports, AU13: two events on the challenge.7z that new Outlook's save replaced, 16 and 273 ms before the
    # save's own file was created, were cited as records of the save). Returns [(event, time of the rename)]; the events are
    # the case's own and are not changed (a batch traces many files with them).
    volume, rec, found, seen = ctx['volume'], node['record'], [], set()
    for item in path_log or []:
        start = item.get('start')
        if start is None or item.get('created') or not item.get('name_start_known') or not item.get('path'):
            continue
        held = [other for other in records_at_path(volume, item['path'], start - timedelta(milliseconds=1),
                                                    lambda other: journal_events(volume, other))
                if other['record']['inode'] != rec['inode'] and other['at_time'] and other['bounded']]
        if not held:
            continue
        keys = {((event.get('locator') or {}).get('EventRecordID'), event['utc_time'])
                for event in sysmon_evidence(ctx['events'], [item['path']], None)
                if parse_time(event['utc_time']) is not None and start - CREATE_TOLERANCE <= parse_time(event['utc_time']) < start}
        for raw in ctx['events'] if keys else []:
            key = (sysmon_field(raw, 'EventRecordID'), sysmon_field(raw, 'UtcTime'))
            if key in keys and id(raw) not in seen:
                seen.add(id(raw))
                found.append((raw, start.isoformat()))
    return found



def replaced_name_notes(ev):
    # The notes of a step for the events of a file that a rename into place replaced (replaced_name_events), left out of this
    # file's evidence and named (3.7, audit of the team's 3.6.1 reports, AU13). [] when there are none.
    return [f"Sysmon records {write['image'] or 'a process'} writing {write['path']} at {write['utc_time']} (record {write['record']}), "
            f"before this file took that name by a rename at {write['renamed_utc']}: another file held the name then, so the event "
            "is that file's and is not counted as a record of this one." for write in ev.get('replaced_name_writes') or []]



def deleted_record_spans(ctx, node, events, path_log):
    # What of the records at a deleted record's paths is evidence about it: its time at a path ends where another record is
    # known to have taken it (held_spans), and a Sysmon event 11 at the path it last had, after its last-write time, when
    # nothing dates its leaving that path, may be another file's (content_dating) and is left out (review of the 3.6 round:
    # the step of a deleted source named the program of a later file at its path as its writer). (spans, events left out)
    # A write to a stream there - a mark, SmartScreen's data - long after its last write is no more its own: a download writes
    # its mark as it completes (review of the 3.6 round: a later download's mark at such a path was taken for this file's).
    rec, volume = node['record'], ctx['volume']
    held, open_ended, _ = held_spans(volume, rec, path_log)
    modified = parse_time((rec.get('si_times') or {}).get('modified'))
    born = record_birth(rec, next((e for e in events if e['reason'] & 0x100), None))
    doubtful = set(content_dating(ctx, volume, rec, node, events, modified, path_log)[1])
    found = sysmon_evidence(ctx['events'], [path for path, _, _ in open_ended], None, open_ended) if open_ended and modified else []
    # A stream write goes with a content write left out at or before it - the later file's - whatever the gap; without one
    # it is the file's own when the run that wrote its own content wrote it (a download kept later), and another file's once
    # MARK_WINDOW has passed (review of the 3.6 round: a later download's mark 30 s on, and a download kept 300 s on).
    content = [item for item in found if item['event_id'] == 11 and not item.get('stream')]
    left = [parse_time(item['utc_time']) for item in content if parse_time(item['utc_time']) in doubtful]
    runs = {item.get('process_guid') for item in content if parse_time(item['utc_time']) not in doubtful} - {None}
    late = lambda item, t: bool(t and t > modified + CREATE_TOLERANCE and not (born and abs(t - born) <= CREATE_TOLERANCE) and (
        any(w <= t + CREATE_TOLERANCE for w in left) or (item.get('process_guid') not in runs and t > modified + MARK_WINDOW)))
    keys = {(item['locator'].get('EventRecordID'), item['utc_time']) for item in found
            if (parse_time(item['utc_time']) in doubtful if item['event_id'] == 11 and not item.get('stream')
                else late(item, parse_time(item['utc_time'])))}
    foreign = [e for e in ctx['events'] if (sysmon_field(e, 'EventRecordID'), sysmon_field(e, 'UtcTime')) in keys] if keys else []
    return held + open_ended, foreign



def ev_create(life):
    # The journal's record of a file's creation, from its creation_and_deletion() result (None when it is gone).
    # A small accessor so that record_birth can be given the same record wherever a file's birth is needed.
    return life.get('create_event')



def extraction_time(ev):
    # The moment the file appeared on disk: the creating Sysmon event when there is one,
    # otherwise the journal's FILE_CREATE, otherwise the $STANDARD_INFORMATION creation time.
    creator = ev['creator']
    when = parse_time(creator['eid11']['utc_time']) if creator else None
    if when is None and ev['life']['lifetime']:
        when = ev['life']['lifetime'][0]
    return when



def covers(item, when):
    # True when a path-history entry was valid at 'when' (with the usual tolerance at its start).
    # An unknown start or an open end does not exclude the moment.
    return ((item['start'] is None or item['start'] - CREATE_TOLERANCE <= when)
            and (item['end'] is None or when <= item['end']))



def extraction_proximity(archive_paths, output_paths):
    # How the output location relates to the archive's location at the time, as a small score:
    # 3 = inside a folder named after the archive next to it (Explorer "Extract All"),
    # 2 = same folder ("Extract here"), 1 = somewhere below the archive's folder, 0 = unrelated.
    best = 0
    for archive_path in archive_paths:
        folder, _, name = archive_path.casefold().rpartition('/')
        stem = name
        for suffix in sorted(ARCHIVE_EXTENSIONS, key=len, reverse=True):
            if stem.endswith(suffix):
                stem = stem[:-len(suffix)]
                break
        for output in output_paths:
            output = output.casefold()
            if output.startswith(f'{folder}/{stem}/'):
                best = max(best, 3)
            elif output.rpartition('/')[0] == folder:
                best = max(best, 2)
            elif output.startswith(folder + '/'):
                best = max(best, 1)
    return best



RANKING = (
    ('pointer_match', 'it was at the path named by the evidence at the time of extraction',
     'at the time of extraction it was not at the path the evidence names'),
    ('mark_match', 'its own Mark-of-the-Web is the one copied onto the extracted file',
     'its own Mark-of-the-Web is not the one copied onto the extracted file'),
    ('live_at_extraction', 'it was not in the Recycle Bin at the time of extraction',
     'it was in the Recycle Bin at the time of extraction'),
    ('created_before_extraction', 'its creation time is not later than the extraction',
     'its $STANDARD_INFORMATION creation time is later than the extraction'),
    ('proximity', 'the output folder is more closely related to its folder',
     'its folder is less closely related to the output folder'),
)


def journal_events(volume, rec):
    # Journal events of one MFT record, in the shape core.paths expects for its callbacks.
    # Kept as a named function because several lookups by historical path need the same thing.
    return node_history(volume, node_from_record(volume, rec))['events']



def pointer_candidate(volume, rec, found_by):
    # Describe an archive record that was located through a pointer (a path or URL named by other
    # evidence) rather than through its content, in the same shape as a member-hash candidate.
    motw = read_zone(volume, rec).get('motw', {}).get('kind') if volume.get('fs') is not None else None
    return {'archive_inode': rec['inode'], 'archive_reference': rec['reference'], 'archive_volume': volume,
            'archive_paths': volume['paths'].get(rec['inode'], []), 'archive_allocated': bool(rec.get('allocated', True)),
            'member': None, 'member_index': None, 'member_size': None, 'member_modified': None, 'member_crc32': None,
            'archive_motw': motw,
            'archive_downloaded': motw == 'web_download', 'name_match': False, 'found_by': found_by}



def pointer_candidates(ctx, ev, pointer):
    # Archive records named by the evidence itself, used when no archive was found through its content
    # (the member search was switched off, or the content no longer matches): the record(s) that held
    # the path named by the Mark-of-the-Web or the extractor's command line at the time of extraction,
    # or the archive(s) a browser saved from the URL copied into the extracted file's mark.
    own, when = ctx['volume'], extraction_time(ev)
    found, seen, other_times = [], set(), []
    paths = [(pointer['path'], 'path named by evidence')] if pointer.get('path') else []
    if pointer.get('url') and not paths:
        for row in rows_for_url(own, pointer['url']):
            where = f"URL named by the Mark-of-the-Web ({row['locator']['browser']} history row {row['locator']['row_id']})"
            paths.append((row['target_path'], where))
    for path, found_by in paths:
        # The named path is looked up on the volume its drive letter means, which need not be this one.
        volume, _ = recorded_volume(ctx, path)
        if volume is None:
            continue
        for hit in records_at_path(volume, path, when, lambda rec, volume=volume: journal_events(volume, rec)):
            same_file = volume is own and hit['record']['reference'] == ev['node']['reference']
            if (volume['offset'], hit['record']['inode']) in seen or same_file:
                continue
            if not hit['at_time']:
                other_times.append((volume['paths'].get(hit['record']['inode']) or [path])[0])
                continue
            seen.add((volume['offset'], hit['record']['inode']))
            found.append(pointer_candidate(volume, hit['record'], found_by))
    if pointer.get('url') and not found:
        for volume in case_volumes(ctx):
            for inode in sorted(volume['records']) if volume.get('fs') is not None else []:
                rec = volume['records'][inode]
                if (volume['offset'], inode) not in seen and any(is_archive_name(n['name']) for n in rec['names']) and \
                        read_zone(volume, rec).get('host_url') == pointer['url']:
                    seen.add((volume['offset'], inode))
                    found.append(pointer_candidate(volume, rec, 'archive with the same HostUrl'))
    if ev['sha256']:
        for cand in found:
            # Reading one named archive is not the volume-wide member search, so it is done even when
            # that search is switched off: the hash decides whether the pointer is confirmed.
            volume = cand['archive_volume']
            rec = volume['records'][cand['archive_inode']]
            verify = verify_member_record(volume, rec, (cand['archive_paths'] or ['archive.zip'])[0], ev['paths'], ev['sha256'])
            cand['verify'] = verify.get('status')
            if verify.get('status') == 'member_hash_match':
                cand.update(member=verify.get('member'), member_index=verify.get('member_index'),
                            member_size=verify.get('member_size'), member_modified=verify.get('member_modified'))
    return found, other_times



def rank_archive_candidates(ctx, ev, candidates, pointer_path, motw=None):
    # Decide which of several archives holding identical content can have been the source.
    # A matching hash alone never selects an archive. Each candidate is checked against the moment
    # of extraction: it is excluded only when the journal shows it was created later or deleted
    # earlier; otherwise it is ranked by (1) being at the path named by the Mark-of-the-Web or the
    # extractor's command line at that moment, (2) carrying the very Mark-of-the-Web that was copied
    # onto the extracted file, (3) not lying in the Recycle Bin then, (4) its $STANDARD_INFORMATION
    # creation time not being later, (5) how the output folder relates to it.
    own, when = ctx['volume'], extraction_time(ev)
    wanted = normalize_path(pointer_path).casefold() if pointer_path else None
    named_volume = recorded_volume(ctx, pointer_path)[0] if pointer_path else None
    outputs = ev['life']['create_paths'] or ev['node']['paths']
    # The mark the extracting program copied, on the file now or as Sysmon recorded it being written ('motw'; review of the
    # 3.6.1 change: a mark known only from Sysmon was counted but did not choose between identical archives).
    motw = motw if motw is not None else (ev['zone'].get('motw') or {})
    copied_url = (motw.get('archive_url') or ev['zone'].get('host_url') if motw.get('kind') == 'propagated_from_archive_url' else None)
    ranked = []
    for cand in candidates:
        # Each candidate is judged with the records and the journal of its own volume.
        volume = cand.get('archive_volume') or own
        rec = volume['records'][cand['archive_inode']]
        node = node_from_record(volume, rec)
        events = node_history(volume, node)['events']
        history = node_path_history(volume, node, events)
        life = creation_and_deletion(volume, node, events)
        born = parse_time(life['create_event']['timestamp_utc']) if life['create_event'] else None
        gone = parse_time(life['delete_event']['timestamp_utc']) if life['delete_event'] else None
        si_created = parse_time((rec.get('si_times') or {}).get('created'))
        excluded = None
        if when is not None and born is not None and born > when + CREATE_TOLERANCE:
            excluded = f'created at {born.isoformat()} (journal), after the extraction at {when.isoformat()}'
        elif when is not None and gone is not None and gone < when - CREATE_TOLERANCE:
            excluded = f'deleted at {gone.isoformat()} (journal), before the extraction at {when.isoformat()}'
        at_time = []
        for item in history:
            if (when is None or covers(item, when)) and item['path'] not in at_time:
                at_time.append(item['path'])
        recycled = bool(at_time) and all(p.casefold().startswith('/$recycle.bin/') for p in at_time)
        later_si = bool(when is not None and born is None and si_created is not None
                        and si_created > when + CREATE_TOLERANCE)
        pointer_match = bool(wanted and wanted in {p.casefold() for p in at_time} and named_volume in (None, volume))
        mark_match = bool(copied_url and volume.get('fs') is not None and read_zone(volume, rec).get('host_url') == copied_url)
        # Folders are only near each other on the same volume: the same path on another volume is another place.
        nearness = extraction_proximity(at_time or cand['archive_paths'], outputs) if volume is own else 0
        ranked.append(dict(cand, paths_at_extraction=at_time, excluded=excluded, pointer_match=pointer_match,
                           archive_volume=volume, archive_volume_offset=volume.get('offset'),
                           mark_match=mark_match, in_recycle_bin_at_extraction=recycled,
                           created_after_extraction_per_si=later_si, proximity=nearness,
                           live_at_extraction=not recycled, created_before_extraction=not later_si,
                           signature=[pointer_match, mark_match, not recycled, not later_si, nearness]))
    ranked.sort(key=lambda c: (c['excluded'] is not None, not c['pointer_match'], not c['mark_match'],
                               c['in_recycle_bin_at_extraction'], c['created_after_extraction_per_si'], -c['proximity'],
                               not c.get('name_match'), not c['archive_downloaded'], not c['archive_allocated'],
                               c['archive_volume'] is not own, c.get('archive_volume_offset') or 0, c['archive_inode']))
    return ranked



def explain_ranking(ranked):
    # Say, for the selected archive and for every other copy, which recorded fact decided between
    # them. The first ranking criterion on which two candidates differ is the deciding one.
    plausible = [c for c in ranked if not c['excluded']]
    if not plausible:
        return
    best = plausible[0]
    best['decided_by'] = None
    for cand in ranked:
        if cand is best:
            continue
        if cand['excluded']:
            cand['why_not'] = cand['excluded']
            continue
        cand['why_not'] = 'indistinguishable from the selected archive on the recorded evidence'
        for field, positive, negative in RANKING:
            if best[field] != cand[field]:
                cand['why_not'] = negative
                best['decided_by'] = best['decided_by'] or positive
                break



def archive_evidence(ctx, ev):
    # Decide whether the node was extracted from an archive, and which archive.
    # Independent families: member content hash, a Mark-of-the-Web copied from an archive,
    # and an extractor process (Explorer only counts when another family agrees).
    volume, node = ctx['volume'], ev['node']
    families, notes, pointer = set(), [], {}
    names = {location_name(p) for p in ev['paths']}
    candidates = []
    if ctx['scan_archives'] and node['record'] is not None:
        # An archive on any volume of the case can be the source (extracted from C: to D:, or the reverse).
        for holder in case_volumes(ctx):
            # 3.7 (check of batch mode, DB8): the case-wide search is made - or entered - before this step reads an archive the
            # evidence names, also for an empty file, which no member can match: what a step reads itself then comes after
            # the search's use of the volume's decompression budget, and the budget bounds the two together (an empty file
            # could use it twice). Every trace of one image so lists the same case-wide sources, an empty file's too, and
            # one of a file whose content could not be read (check of the wording, F1: that trace made no search, and its
            # report listed none while it said every such trace makes one). (A member index supplied by the caller, the
            # earlier interface of find_source_archives, is used instead of a search.)
            if holder.get('_archive_member_index') is None:
                build_archive_catalogue(holder)
            if ev['sha256']:
                candidates += [dict(c, found_by='member hash', archive_volume=holder)
                               for c in find_source_archives(holder, ev['sha256'], ev['size'], names)
                               if not (holder is volume and c['archive_reference'] == node['reference'])]
    motw = ev['zone'].get('motw') or {}
    recorded_mark = None
    if ev['zone'].get('status') != 'present':
        # 3.6.1 (the team's notworm.exe): the mark Sysmon recorded being written onto the file when it was written - an event 15
        # on its Zone.Identifier stream - names the archive as well, when the file no longer carries it (unblocked since).
        recorded_mark = recorded_archive_mark(ev)
        if recorded_mark:
            motw = recorded_mark['motw']
    if motw.get('kind') == 'propagated_from_local_archive':
        families.add('zone_identifier')
        pointer['path'] = motw['archive_path']
    elif motw.get('kind') == 'propagated_from_archive_url':
        families.add('zone_identifier')
        pointer['url'] = motw['archive_url']
    creator = ev['creator']
    extractor = creator.get('extractor') if creator else None
    content_writer = None
    if creator:
        # The program that wrote the content the file holds now, over a file another program created (a copy or an extraction
        # that replaced it): when it extracts archives, its write is the record of the extraction (review of the 3.6.1 change:
        # 7-Zip replacing a file setup.exe had created was set aside for setup.exe's record) - over a file any other program
        # created, an extractor too, when the later writer is no file manager itself: the content the file holds now is what
        # it wrote (final check of the 3.6.1 changes: 7zG.exe's write over a file Explorer, or an extractor started on another
        # archive, had created was set aside).
        arrived = content_arrival(ctx, ev)[2]
        found = arrived.get('extractor') if arrived and arrived.get('process_guid') != creator.get('process_guid') else None
        if found and (not extractor or not found['ambiguous']):
            content_writer, extractor = arrived, found
    if extractor and extractor.get('archive'):
        pointer.setdefault('path', extractor['archive'])
    ranked = rank_archive_candidates(ctx, ev, candidates, pointer.get('path'), motw) if candidates else []
    plausible = [c for c in ranked if not c['excluded']]
    if plausible:
        families.add('member_hash')
    elif ranked:
        notes.append('Identical content exists inside ' + '; '.join(f"{(c['archive_paths'] or ['?'])[0]} ({c['excluded']})"
                                                                    for c in ranked[:3])
                     + ' - ruled out as the source by its timing, so it is not counted as extraction evidence.')
    uncounted = set()
    if extractor and (not extractor['ambiguous'] or families):
        families.add('sysmon_extractor')
        if extractor['ambiguous']:
            # 3.6 (verification of the review of 3.5.0): Explorer copies and moves files as well as extracting them, so its
            # Sysmon event 11 cannot show an extraction. It is cited with the step, but not counted towards the label.
            uncounted.add('sysmon_extractor')
            notes.append(f"{extractor.get('image') or 'Explorer'} wrote the file (Sysmon event 11); it copies and moves files as well "
                         'as extracting them, so that record is cited but not counted as evidence of the extraction.')
    if ev['content_predates_creation'] and families:
        notes.append('$STANDARD_INFORMATION modified time predates its creation time: content timestamp '
                     'was carried over (typical of extraction or copy).')
    if recorded_mark and 'zone_identifier' in families:
        notes.append(f"The file carries no Mark-of-the-Web now; Sysmon recorded {base_name(recorded_mark['image']) or 'a process'} "
                     f"writing one onto it at {recorded_mark['utc_time']} (event 15, record {recorded_mark['locator'].get('EventRecordID')})"
                     f" that names {motw.get('archive_path') or motw.get('archive_url')} - the mark an extracting program writes.")
    if content_writer and 'sysmon_extractor' in families:
        notes.append(f"{content_writer['image']}, which extracts archives, wrote the content the file holds now (Sysmon event 11 at "
                     f"{content_writer['eid11']['utc_time']}) over the file {creator.get('image')} had created.")
    arch = {'families': families, 'candidates': plausible, 'ranked': ranked, 'unresolved': [], 'uncounted': uncounted,
            'pointer': pointer, 'notes': notes, 'extractor': extractor, 'by_pointer': False, 'recorded_mark': recorded_mark,
            'content_writer': content_writer}
    settle_candidates(arch)
    return arch



def recorded_archive_mark(ev):
    # The Mark-of-the-Web an extracting program wrote onto this file, as Sysmon recorded it: the first event 15 (tied to this
    # record by its path at that moment) whose contents are a mark naming an archive - only an event on the Zone.Identifier
    # stream shows those contents - by the program recorded writing the file when one is. None without one (3.6.1).
    creator = ev.get('creator') or {}
    for item in sorted(ev['download']['sysmon'], key=lambda i: parse_time(i.get('utc_time')) or datetime.max.replace(tzinfo=timezone.utc)):
        motw = item.get('motw') or {}
        if (item['event_id'] == 15 and motw.get('kind', '').startswith('propagated_')
                and (not creator.get('process_guid') or item.get('process_guid') == creator['process_guid'])
                and extracts_archives({'image': item.get('image')})):
            # Written by a program that extracts archives: a copier (robocopy) writes the mark it copies too, which records a
            # copy, not an extraction (review of the 3.6.1 change).
            return {'motw': motw, 'image': item.get('image'), 'utc_time': item.get('utc_time'), 'locator': item['locator'],
                    'zone': item.get('zone')}
    return None



def extracts_archives(writer):
    # Whether a recorded process is a program that extracts archives - by the name of its program file, or by the name Sysmon's
    # event 1 gives it from the program's version resource (OriginalFileName), which a rename does not change - whatever its
    # command line says (review of the 3.6.1 change: PowerShell typed at a prompt, 7-Zip's 7zr.exe and a renamed 7z.exe were
    # taken for programs that do not extract archives). dllhost.exe runs Explorer's file operations that need elevation (an
    # elevated "Extract All"), and counts as Explorer does.
    names = {image_name(writer.get('image') or ''), (writer.get('original_file_name') or '').casefold()} - {''}
    return bool(names & (set(EXTRACTORS) | {'dllhost.exe'}))



def settle_candidates(arch):
    # Apply the ranking to the plausible candidates: explain the choice, and when the best candidates
    # are equal on every recorded criterion, list them as unresolved instead of choosing one.
    plausible = [c for c in arch['ranked'] if not c['excluded']]
    arch['candidates'] = plausible
    arch['unresolved'] = []
    if len(plausible) >= 2 and plausible[0]['signature'] == plausible[1]['signature']:
        arch['unresolved'] = [c for c in plausible if c['signature'] == plausible[0]['signature']]
    explain_ranking(arch['ranked'])



def resolve_archive(ctx, ev, arch):
    # Turn archive evidence into the next node: the best-supported hash-matched record, or - when no
    # archive was found through its content - the record that held the path named by MOTW/command line
    # at extraction time (even if it has since been renamed, moved or recycled) or that a browser
    # saved from the URL in the copied mark, or a virtual node when nothing survives.
    # Returns (node, how, details). Several equally supported records leave arch['unresolved'] set.
    own = ctx['volume']
    if arch['candidates']:
        chosen = arch['candidates'][0]
        volume = chosen.get('archive_volume') or own
        if arch['pointer'].get('path') and not chosen['pointer_match']:
            arch['notes'].append(f"Evidence names {arch['pointer']['path']}, but the matching content was found in "
                                 f"{(chosen['archive_paths'] or ['?'])[0]}.")
        how = 'member hash'
        if chosen['pointer_match']:
            how = 'member hash, at the path named by the evidence at extraction time'
        elif len(arch['ranked']) > 1:
            how = 'member hash (other identical copies ruled out or ranked lower - see candidates)'
        rec = volume['records'][chosen['archive_inode']]
        return node_from_record(volume, rec), how, chosen
    if not arch['pointer']:
        return None, None, None
    located, other_times = pointer_candidates(ctx, ev, arch['pointer'])
    if located:
        arch['by_pointer'] = True
        arch['ranked'] = rank_archive_candidates(ctx, ev, located, arch['pointer'].get('path'))
        settle_candidates(arch)
    if arch['candidates']:
        chosen = arch['candidates'][0]
        volume = chosen.get('archive_volume') or own
        rec = volume['records'][chosen['archive_inode']]
        if chosen.get('verify') == 'member_hash_match':
            arch['families'].add('member_hash')
        how = chosen['found_by']
        if how == 'path named by evidence':
            still_there = normalize_path(arch['pointer']['path']).casefold() in [p.casefold() for p in chosen['archive_paths']]
            how += '' if still_there else ' (the archive has since been renamed, moved or deleted)'
        elif arch['pointer'].get('url'):
            arch['notes'].append(f"Archive URL {arch['pointer']['url']} resolved to {(chosen['archive_paths'] or ['?'])[0]} "
                                 f"({chosen['found_by']}).")
        return node_from_record(volume, rec), how, chosen
    path = arch['pointer'].get('path')
    if not path and arch['pointer'].get('url'):
        rows = rows_for_url(own, arch['pointer']['url'])
        path = rows[0]['target_path'] if rows else None
    if not path:
        return None, None, None
    if other_times or arch['ranked']:
        named = other_times + [(c['archive_paths'] or ['?'])[0] + f" ({c['excluded']})" for c in arch['ranked']]
        arch['notes'].append('A file record is known at the named path, but not at the time of extraction: '
                             + '; '.join(named[:3]) + '.')
    return virtual_node(path), 'path named by evidence (no MFT record survives for that time)', None



def label_for(families, conflicts=()):
    # Apply the project's labelling rule to a set of independent evidence families.
    # Two or more agree -> corroborated; one -> directly recorded; none -> indeterminate.
    if conflicts:
        return 'indeterminate'
    if len(families) >= 2:
        return 'corroborated'
    return 'directly recorded' if families else 'indeterminate'



def acquisition_hop(ev):
    # Build the hop for "this file was written by a browser download".
    # The download assessment already applied the family/conflict rule.
    d = ev['download']
    browser = sorted({h['locator'].get('browser') for h in d['browser_rows'] if h['locator'].get('browser')} |
                     {BROWSER_DISPLAY.get(image_name(e['image'])) for e in d['sysmon'] if e['browser_process']})
    zone = ev.get('zone') or {}
    return {'kind': 'acquisition', 'relationship': d['relationship'], 'label': d['label'], 'families': d['families'],
            'uncounted': list(d.get('uncounted') or []),
            # A mark of the Internet zone that names no source - what a private window leaves on a download - is a mark all
            # the same (review of the 3.6 round: the label reason said no mark recorded a download beside one).
            'mark_without_url': zone.get('status') == 'present' and (zone.get('motw') or {}).get('kind') == 'internet_zone_without_url',
            # Whether the browser's events include one on the file's content, or only on another stream (review of the 3.6
            # round: the label reason spoke of an event 11 beside an event 15 on SmartScreen's stream alone).
            'browser_wrote_content': any(e['browser_process'] and e['event_id'] == 11 and not e.get('stream') for e in d['sysmon']),
            'source_urls': d['source_urls'], 'browsers': browser, 'support': d['support'], 'conflicts': d['conflicts'],
            'notes': d['notes'],
            'contradictions_found': [found_anomaly(text) for text in d.get('anomalies') or []]}



def found_anomaly(text):
    # An anomaly a download or e-mail test found, with what it bears on (3.7): a Mark-of-the-Web rewritten after the
    # download concerns the mark now; every other (a later write of the content) concerns the content now.
    # 3.7 (check of the review, C4): a rewritten mark is not counted, so it decides how the step is labelled.
    subject = 'the mark now' if text.startswith(MARK_REWRITTEN) else 'the content now'
    return {'kind': 'anomaly', 'bears_on': subject, 'text': text, 'decides_label': subject == 'the mark now'}



def candidate_summary(cand):
    # The facts about one candidate archive that explain why it was chosen, ranked lower or excluded.
    # Shown in the report so the choice between identical copies can be re-checked.
    return {'archive_paths': cand['archive_paths'], 'archive_reference': cand['archive_reference'],
            'archive_volume': volume_tag(cand.get('archive_volume')),
            'archive_allocated': cand['archive_allocated'], 'member': cand['member'], 'member_index': cand.get('member_index'),
            'found_by': cand.get('found_by'),
            'paths_at_extraction': cand.get('paths_at_extraction'), 'excluded': cand.get('excluded'),
            'at_path_named_by_evidence': cand.get('pointer_match'),
            'carries_the_copied_mark': cand.get('mark_match'),
            'in_recycle_bin_at_extraction': cand.get('in_recycle_bin_at_extraction'),
            'created_after_extraction_per_si': cand.get('created_after_extraction_per_si'),
            'proximity': cand.get('proximity'), 'archive_downloaded': cand.get('archive_downloaded'),
            'selected': 'decided_by' in cand, 'decided_by': cand.get('decided_by'), 'not_selected_because': cand.get('why_not')}



def member_locator(ev, cand):
    # Pointer to the archive member whose SHA-256 equals the file, for one candidate archive.
    # The same shape is used for the selected archive and for the other copies listed beside it.
    return {'artifact': 'ZIP member hash', 'archive_reference': cand.get('archive_reference'), 'member': cand.get('member'),
            'member_index': cand.get('member_index'),
            'archive_volume_offset': (cand.get('archive_volume') or {}).get('offset'),
            'sha256': ev['sha256'], 'archive_allocated': cand.get('archive_allocated'),
            'archive_paths': cand.get('archive_paths'), 'member_size': cand.get('member_size'),
            'member_modified': cand.get('member_modified')}



def archive_hop(ev, arch, next_node, how, details):
    # Build the hop for "this file was extracted from archive X".
    # The member name and hash status are shown so the analyst can re-check the archive. Only the
    # selected archive is listed as support; other archives holding the same content are listed
    # separately with the recorded fact that ranked them lower or excluded them.
    families = set(arch['families'])
    counted = families - set(arch.get('uncounted') or ())
    # 3.6.1 (review of the team's 3.6.0 reports): a member hash shows that the file's content is that of a member of the
    # archive - not that this file was extracted from it (a copy of an extracted file has the same content; 3.6 already labels
    # a copy step inferred for that reason). It counts beside a record of the extraction - a mark naming the archive, which the
    # extracting program writes, or a program that only extracts recorded writing the file - and alone leaves it inferred.
    records = counted - {'member_hash'}
    named = None
    started_on = None
    if 'sysmon_extractor' in records and not names_selected_archive((arch['extractor'] or {}).get('archive'), details):
        # The extracting program was started on another archive than the one the content selected: its write records an
        # extraction, not from this archive, as a mark naming another archive does (final check of the 3.6.1 changes: 7-Zip's
        # file manager started on other.zip counted for bundle.zip).
        records.discard('sysmon_extractor')
        started_on = arch['extractor']['archive']
    if 'zone_identifier' in records and details and not (details.get('pointer_match') or details.get('mark_match')):
        # The mark names another archive than the one selected: it records an extraction, not from this archive (review of
        # the 3.6.1 change: it was counted for the selected archive, and the step corroborated).
        records.discard('zone_identifier')
        motw = (arch.get('recorded_mark') or {}).get('motw') or ev['zone'].get('motw') or {}
        named = motw.get('archive_path') or motw.get('archive_url')
    if next_node is None:
        label = 'inferred' if families else 'indeterminate'
    elif counted and not records:
        label = 'inferred'
    else:
        # 3.7 (audit of the team's 3.6.1 reports, AU4): only records of the extraction count toward the label - one is
        # 'directly recorded', two independent ones 'corroborated'. The member hash records the other part of the statement
        # (the content is that of the member); it cannot show the extraction, so it is no second kind that agrees.
        label = label_for(records)
    extractor = arch['extractor'] or {}
    member = (details or {}).get('member')
    locators, others = [], []
    hashed = bool(details) and 'member_hash' in families and (details.get('found_by') == 'member hash'
                                                              or details.get('verify') == 'member_hash_match'
                                                              or details.get('status') == 'member_hash_match')
    if hashed:
        locators.append(member_locator(ev, details))
    for cand in arch.get('ranked', []):
        if cand is not details and cand.get('found_by') == 'member hash':
            others.append(dict(member_locator(ev, cand), not_selected_because=cand.get('why_not')))
    if ev['zone'].get('status') == 'present':
        locators.append(ev['zone']['locator'])
    if arch.get('recorded_mark') and 'zone_identifier' in families:
        locators.append(arch['recorded_mark']['locator'])
    if arch.get('content_writer') and 'sysmon_extractor' in families:
        # The extracting program's own write of the content (the step's record of the extraction).
        writer = arch['content_writer']
        locators.append(dict({'artifact': 'Sysmon', 'EventID': 11, 'EventRecordID': writer['eid11']['locator']['EventRecordID'],
                              'Image': writer['image'], 'UtcTime': writer['eid11']['utc_time'], 'ProcessGuid': writer['process_guid']},
                             **{key: writer['eid11']['locator'][key] for key in ('volume_offset', 'evidence_item')
                                if writer['eid11']['locator'].get(key) is not None}))
    if ev['creator']:
        recorded = ev['creator']['eid11']['locator']
        locators.append(dict({'artifact': 'Sysmon', 'EventID': 11, 'EventRecordID': recorded['EventRecordID'],
                              'Image': ev['creator']['image'], 'UtcTime': ev['creator']['eid11']['utc_time'],
                              'ProcessGuid': ev['creator']['process_guid']},
                             **{key: recorded[key] for key in ('volume_offset', 'evidence_item') if recorded.get(key) is not None}))
        if ev['creator']['eid1_locator']:
            locators.append(ev['creator']['eid1_locator'])
    archive_path = next_node['paths'][0] if next_node else None
    when = extraction_time(ev)
    hop = {'kind': 'archive', 'relationship': 'extracted from archive', 'label': label, 'families': sorted(families),
           'extracted_from': archive_path, 'archive_reference': next_node['reference'] if next_node else None,
           'archive_volume': volume_tag(next_node.get('volume')) if next_node else None,
           'archive_found_by': how, 'member': member, 'member_index': (details or {}).get('member_index'),
           'member_hash': 'match' if 'member_hash' in families else None,
           'archive_downloaded': bool(details and details.get('archive_downloaded')),
           'archive_record_deleted': bool(next_node and next_node['record'] is not None and not next_node['allocated']),
           'extractor': extractor.get('tool'), 'extractor_image': extractor.get('image') or (ev['creator'] or {}).get('image'),
           'command_line': (ev['creator'] or {}).get('command_line'), 'notes': arch['notes'], 'locators': locators,
           'other_copies': others, 'selected_because': (details or {}).get('decided_by'), 'uncounted': sorted(families - counted),
           'extraction_time_utc': when.isoformat() if when else None,
           'archive_path_at_extraction': ((details or {}).get('paths_at_extraction') or [None])[0],
           'candidates': [candidate_summary(c) for c in arch.get('ranked', [])],
           'extraction_recorded_by': sorted(records), 'mark_names_other': named, 'extractor_names_other': started_on}
    hop['claims'] = archive_claims(hop, arch, ev)
    hop['notes'] = list(hop['notes'] or []) + read_for_step_note(details)
    return hop



def read_for_step_note(details):
    # A note for an archive the evidence names that the case-wide search left unexamined and this step read (3.7, coverage
    # check of the team's 3.6.1 reports, CV7: it was counted among the archives not examined, beside a step that verified its
    # member). [] for any other archive.
    if not details or details.get('verify') != 'member_hash_match':
        return []
    volume = details.get('archive_volume') or {}
    catalogue = kept_catalogue(volume)
    paths = {p.casefold() for p in details.get('archive_paths') or []}
    skipped = [u for u in (catalogue or {}).get('unexamined') or [] if u['path'].casefold() in paths]
    if not skipped:
        return []
    return [f"The case-wide archive search did not examine {skipped[0]['path']} ({skipped[0]['reason']}); this step read it, "
            f"because the evidence names it, and its member '{details.get('member')}' holds the same content (identical SHA-256). "
            'The count of archives not examined, in the evidence coverage, still includes it.']



def names_selected_archive(named, details):
    # Whether the archive an extracting program's command line names may be the one selected: the same path at the extraction
    # (or now), or its end - a command line may name the archive relative to the folder the program ran in - or a pattern
    # its name fits. A name whose folder cannot be resolved here ('..', a short 8.3 name, which needs the folder the program
    # ran in or the volume's short names) is not called another archive unless its file name differs; without a name or a
    # selected archive there is nothing to tell apart (final check of the 3.6.1 changes). Drive letters are not compared.
    if not named or not details:
        return True
    text = named.strip().strip('"')
    if text.startswith('\\\\?\\'):
        text = text[4:]
    parts = [part for part in normalize_path(text).casefold().split('/') if part not in ('', '.')]
    paths = [p.casefold() for p in (details.get('paths_at_extraction') or []) + (details.get('archive_paths') or [])]
    if not parts or not paths:
        return True
    names = {p.rsplit('/', 1)[-1] for p in paths}
    if any(mark in parts[-1] for mark in '*?'):
        return any(fnmatch.fnmatchcase(name, parts[-1]) for name in names)
    if '~' not in parts[-1] and parts[-1] not in names:
        return False
    if '..' in parts or any('~' in part for part in parts):
        return True
    wanted = '/' + '/'.join(parts)
    return any(p == wanted or p.endswith(wanted) for p in paths)



def archive_claims(hop, arch, ev):
    # What an extraction step states, part by part (3.6.1, as 3.6 does for creator and copy steps): that the content is that
    # of a member - which the member hash records - and that this file was extracted from the archive, which only a mark the
    # extracting program wrote, or a program that only extracts, records; without either it is inferred.
    unresolved = [(a.get('archive_paths') or ['?'])[0] for a in hop.get('unresolved_alternatives') or []]
    archive = (hop.get('extracted_from') or ('one of the identical archives ' + ', '.join(unresolved) if unresolved else 'the archive'))
    claims = []
    if hop.get('member_hash') == 'match' and hop.get('member'):
        claims.append({'claim': f"its content is that of member '{hop['member']}' of {archive}", 'label': 'directly recorded',
                       'basis': 'identical SHA-256 of the file and of the member'})
    records = set(hop['extraction_recorded_by'])
    basis = []
    if 'zone_identifier' in records:
        basis.append(f"Sysmon recorded the extracting program writing a Mark-of-the-Web onto it that names the archive "
                     f"({arch['recorded_mark']['utc_time']})" if arch.get('recorded_mark')
                     else 'its Mark-of-the-Web names the archive - the mark an extracting program writes')
    if 'sysmon_extractor' in records:
        basis.append(f"Sysmon event 11 records {base_name(hop.get('extractor_image') or '') or 'an extracting program'} writing it")
    other = f"; its Mark-of-the-Web names {hop['mark_names_other']}, not this archive" if hop.get('mark_names_other') else ''
    if hop.get('extractor_names_other'):
        other += (f"; {base_name(hop.get('extractor_image') or '') or 'the extracting program'}, recorded writing it, was started on "
                  f"{hop['extractor_names_other']}, not this archive")
    if basis and hop.get('copy_possible'):
        # An earlier file holds the same content and time: a copy of it leaves the same records (review of the 3.6.1 change:
        # the claim stayed 'directly recorded' beside an inferred step).
        claims.append({'claim': f'it was extracted from {archive}', 'label': 'inferred',
                       'basis': '; '.join(basis) + f" - but {hop['copy_possible']} holds the same content and last-write time, and a "
                                                   'copy of it leaves the same records'})
    elif basis:
        label = 'corroborated' if len(basis) >= 2 else 'directly recorded'
        claims.append({'claim': f'it was extracted from {archive}', 'label': label, 'basis': '; '.join(basis)})
    else:
        named = base_name(hop.get('extractor_image') or '') or 'Explorer'
        # With a mark or a program naming another archive, an extraction is recorded - from that one (final check of the
        # 3.6.1 changes: "no record states an extraction" beside the program recorded extracting it).
        claims.append({'claim': f'it was extracted from {archive}', 'label': 'inferred',
                       'basis': 'no record states an extraction' + (' from this archive' if other else '')
                                + ': identical content shows where the content is found, and a copy of an '
                                'extracted file has the same content' + other
                                + (f'; {named}, recorded writing it, copies and moves files as well as extracting them'
                                   if 'sysmon_extractor' in (hop.get('uncounted') or []) else '')})
    return claims



def unresolved_archive_hop(ctx, ev, arch, hop, seen):
    # Several archives hold identical content and nothing recorded tells them apart. The hop then
    # names all of them, traces each one's own origin separately, and does not pick one.
    alternatives = []
    from timeline import origin_verdict
    for cand in arch['unresolved']:
        holder = cand.get('archive_volume') or ctx['volume']
        rec = holder['records'][cand['archive_inode']]
        chain, evidence = walk(ctx_for(ctx, holder), node_from_record(holder, rec), max_depth=8, seen=set(seen))
        verdict = origin_verdict(chain, evidence)
        acquisition = next((h for h in chain if h.get('kind') in ('acquisition', 'email')), {})
        alternatives.append({'archive_paths': cand['archive_paths'], 'archive_reference': cand['archive_reference'],
                             'archive_volume': volume_tag(holder), 'member': cand.get('member'),
                             'member_index': cand.get('member_index'),
                             'paths_at_extraction': cand.get('paths_at_extraction'), 'verdict': verdict['verdict'],
                             'label': verdict['label'], 'narrative': verdict['narrative'],
                             'source_urls': acquisition.get('source_urls') or acquisition.get('webmail_urls') or [],
                             'chain': chain})
    found_by = 'member hash' if not arch.get('by_pointer') else 'the evidence names more than one archive'
    members = [member_locator(ev, c) for c in arch['unresolved'] if c.get('member')]
    hop.update(extracted_from=None, archive_reference=None, archive_identity='unresolved',
               unresolved_alternatives=alternatives, archive_path_at_extraction=None, selected_because=None, mark_names_other=None,
               extractor_names_other=None,
               relationship=f'extracted from an archive (source unresolved between {len(alternatives)} identical copies)',
               archive_found_by=f'{found_by}; the candidates are indistinguishable on the recorded evidence',
               locators=members + [l for l in hop['locators'] if l.get('artifact') != 'ZIP member hash'],
               other_copies=[o for o in hop.get('other_copies', [])
                             if o.get('archive_reference') not in {c['archive_reference'] for c in arch['unresolved']}])
    hop['notes'] = hop['notes'] + [
        'The file equals a member of each listed archive. Each was present and equally placed at the time of '
        'extraction, so the evidence does not establish which copy was extracted.']
    # The claims name every archive, not the first (review of the 3.6.1 change).
    hop['claims'] = archive_claims(hop, arch, ev)
    return hop



def email_summary(link):
    # Compact view of an email assessment for a hop (same fields as the email module's own summary).
    # Messages (sender/subject/time) are what an investigator quotes, so they are kept whole.
    if not link:
        return None
    return {'label': link['label'], 'families': link['families'], 'methods': link['methods'],
            'clients': link['clients'], 'messages': link['messages'], 'webmail_urls': link['source_urls'],
            'conflicts': link['conflicts'], 'candidate_count': len(link['candidates'])}



def injected_evidence(zone_hits, browser, history):
    # Index evidence a caller already collected by MFT reference, so build_lineage honours it.
    # main.py collects every hop's evidence itself; this keeps the earlier API (and its tests) meaningful.
    zone, rows, usn = {}, {}, {}
    for hit in zone_hits or []:
        ref = (hit.get('locator') or {}).get('mft_reference')
        if ref and hit.get('status') == 'present':
            zone[str(ref)] = hit if hit.get('motw') else dict(hit, motw=classify_motw(hit))
    for hit in (browser or {}).get('hits', []):
        ref = (hit.get('locator') or {}).get('target_mft_reference')
        if ref:
            rows.setdefault(str(ref), []).append(hit)
    for event in (history or {}).get('events', []):
        if event.get('reference'):
            usn.setdefault(str(event['reference']), []).append(event)
    return {'zone': zone, 'browser': rows, 'usn': usn}



def injected_usn_event(event, node, position):
    # Shape a caller-supplied history event like a parsed journal record; missing fields stay neutral.
    # Reason names are turned back into the flag bits the walk tests (FILE_CREATE, DATA_OVERWRITE, ...).
    names = set(event.get('reasons') or [])
    reason = event['reason'] if isinstance(event.get('reason'), int) else sum(f for f, label in REASONS.items() if label in names)
    name = event.get('filename') or (node['paths'][0].rsplit('/', 1)[-1] if node['paths'] else '')
    return {'version': event.get('version', 2), 'reference': str(event['reference']),
            'parent_reference': str(event.get('parent_reference', 0)), 'usn': event.get('usn', position - 10 ** 9),
            'timestamp_utc': event.get('timestamp_utc'), 'reason': reason,
            'reasons': sorted(names) or [label for f, label in REASONS.items() if reason & f],
            'filename': name, 'stream_offset': event.get('stream_offset', 0)}



def email_how(kinds, webmail=False, page=False):
    # One short verb phrase for how the attachment reached the disk, from the evidence kinds.
    # Opened (cache copy) and saved (Save As) are the common cases; the most specific wins. A file saved from the web page of
    # a message was not downloaded (review of the 3.6.1 change: the step said "downloaded from webmail").
    if page:
        return 'saved from a webmail page'
    if webmail:
        return 'downloaded from webmail'
    if kinds & {'target_in_cache', 'cache_write_by_client', 'cache_history'}:
        return 'opened'
    if 'moved_out_of_cache' in kinds:
        return 'opened, then moved out of the attachment cache'
    if 'saved_by_client' in kinds:
        return 'saved'
    if 'executed_from_client' in kinds:
        return 'run'
    if 'mailbox_match' in kinds:
        return 'found in a stored email'
    return 'received'



def email_hop(ev, reconciled=None):
    # Build the terminal hop for "this file arrived as an email attachment" (desktop client or webmail).
    # The mail client is named; its own executable is not traced further (email is the origin).
    link = ev['email']
    head = reconciled if reconciled is not None else link
    webmail = bool(reconciled is not None and reconciled.get('chosen') == 'webmail')
    kinds = {s.get('kind') for s in link['support']}
    caches = sorted({(s.get('locator') or {}).get('path') or '' for s in link['support']
                     if s.get('family') == 'secure_temp'} - {''})
    hop = {'kind': 'email', 'relationship': head['relationship'], 'label': head['label'],
           'families': sorted(head['families']), 'clients': link['clients'], 'methods': link['methods'],
           'how': email_how(kinds, webmail, bool(link.get('saved_from_pages'))), 'messages': link['messages'],
           'webmail_urls': link['source_urls'],
           'cache_paths': caches, 'support': head['support'], 'conflicts': head.get('conflicts', []),
           'name_only_candidates': len(link['candidates']), 'context': link['context'], 'notes': [],
           # The web pages of messages the file was saved from (new Outlook): the page, not the address the bytes came from.
           'saved_from_pages': [{key: page.get(key) for key in ('url', 'service', 'client', 'item_id', 'id_kind', 'referrer_url',
                                                               'writer_records')}
                                for page in link.get('saved_from_pages') or []]}
    creator = (ev or {}).get('creator') or {}
    if (hop['saved_from_pages'] and not hop['saved_from_pages'][0].get('client') and not webmail and creator.get('image')
            and not creator.get('is_browser') and not client_for_image(creator['image'])):
        # A program Sysmon records writing the file that is neither the page's mail client nor a browser - msedgewebview2.exe
        # whose start event, naming its host program, is not in the log, or another program: it is named, not called "not
        # recorded" (final check of the 3.6.1 changes). It is not said to have saved the file from the page: a copy keeps the
        # page's mark.
        page = hop['saved_from_pages'][0]
        page['recorded_writer'] = creator['image']
        page['writer_locator'] = (creator.get('eid11') or {}).get('locator')
        # The program hosting a web engine, when its start event names one (last check of the 3.6.1 changes: a WebView2
        # process hosted by another program, its start in the log, was said to have no start event).
        page['writer_started'] = bool(creator.get('eid1_locator'))
        page['writer_host'] = webview_host(creator)
        hop['relationship'] = (f"saved from a page of {page['service']} (the program that saved it is not identified; Sysmon records "
                               f"{base_name(creator['image']) or creator['image']} writing the file)")
    if hop['saved_from_pages']:
        hop['claims'] = page_save_claims(hop, link, reconciled if webmail else None, ev)
        hop['open_questions'] = attachment_question(hop)
        hop['locators'] = page_save_locators(link, ev)
        # What the program that saved it is recorded writing: the file, or only its mark (the label's reason says it).
        hop['saver_wrote'] = next((claim['claim'].split(' wrote ', 1)[1] for claim in hop['claims']
                                   if ' wrote ' in claim['claim'] and not claim['claim'].startswith('it ')), None)
    if head.get('note'):
        hop['notes'].append(head['note'])
    # What the e-mail module noted of the client's event 15 records (3.6.1: hashes of an earlier state, or of a stream) - and,
    # for a browser's download or save chosen as an e-mail step, what the download module noted of the browser's (review of
    # the 3.6.1 change: a browser's save from a webmail page dropped them).
    hop['notes'] += [note for note in list(link.get('notes') or []) + (list(head.get('notes') or []) if webmail else [])
                     if note not in hop['notes']]
    # A change of the content after it was written, recorded by the journal, is an anomaly of the step, as for a download.
    hop['contradictions_found'] = [found_anomaly(text)
                                   for text in (head.get('anomalies') if 'anomalies' in head else link.get('anomalies')) or []]
    hop['chosen'] = 'webmail' if webmail else 'email'
    hop['email'] = email_summary(link)
    if webmail:
        hop['browsers'] = acquisition_hop(ev)['browsers']
        hop['source_urls'] = reconciled.get('source_urls', [])
    return hop



def page_save_claims(hop, link, reconciled=None, ev=None):
    # What a step for a file saved from the web page of a message states, part by part (3.6.1; verification of the change):
    # which program wrote it, which page its mark names - and whether it was an attachment. Each is built from the records
    # found, never from a template (review of the 3.6.1 change: the writer's Sysmon events were cited where none existed, the
    # mark's ReferrerUrl and the file-save API where neither was recorded, and "no mail store was read" beside a stored message
    # with the file attached).
    page = hop['saved_from_pages'][0]
    swap = link.get('file_save_api')
    claims = []
    saved_as = (f"; the journal records the file written as {swap['old_name']} and renamed into place - the way Chromium's file-save "
                'API, used by a web page, writes a file' if swap else '')
    if page.get('client'):
        records = '; '.join(f"Sysmon event {r.get('EventID')} (record {r.get('EventRecordID')})"
                            + (f" on its {r['stream']} stream" if r.get('stream') else '') + f" by {r.get('Image')}"
                            for r in page.get('writer_records') or [])
        wrote = 'the file' if wrote_the_file(page.get('writer_records') or []) else 'its Mark-of-the-Web'
        claims.append({'claim': f"{page['client']} wrote {wrote}", 'label': 'directly recorded',
                       'basis': records + ' - its process is recorded as new Outlook\'s (olk.exe hosting WebView2)' + saved_as})
    elif page.get('recorded_writer'):
        named = base_name(page['recorded_writer']) or page['recorded_writer']
        record = page.get('writer_locator') or {}
        claims.append({'claim': f"{named} wrote the file", 'label': 'directly recorded',
                       'basis': f"Sysmon event 11 (record {record.get('EventRecordID')}) by {page['recorded_writer']} - "
                                + recorded_writer_words(page)
                                + '; whether it saved the file from the page or copied it with its mark is not recorded' + saved_as})
    elif reconciled is not None and ev is not None:
        browsers = [e for e in (ev.get('download') or {}).get('sysmon') or [] if e.get('browser_process')]
        written = [e for e in browsers if (e['event_id'] == 11 and not e.get('stream'))
                   or (e['event_id'] == 15 and (e.get('motw') or {}).get('kind') == 'webmail_page')]
        if written:
            wrote = 'the file' if any(e['event_id'] == 11 and not e.get('stream') for e in written) else 'its Mark-of-the-Web'
            claims.append({'claim': f"{', '.join(hop.get('browsers') or []) or 'a browser'} wrote {wrote}", 'label': 'directly recorded',
                           'basis': '; '.join(f"Sysmon event {e['event_id']} (record {(e.get('locator') or {}).get('EventRecordID')})"
                                              + (f" on its {e['stream']} stream" if e.get('stream') else '') + f" by {e['image']}"
                                              for e in written) + saved_as})
    mark = ('HostUrl and ReferrerUrl, the same address' if page.get('referrer_url') and page['referrer_url'] == page['url'] else
            f"HostUrl (ReferrerUrl {page['referrer_url']})" if page.get('referrer_url') else 'HostUrl; no ReferrerUrl')
    claims.append({'claim': f"its Mark-of-the-Web names {page_text(page)}", 'label': 'directly recorded',
                   'basis': f"the mark's {mark}"
                            + (": a page saving through the file-save API is recorded by the address it had when it first used "
                               "the API, so this is probably, not certainly, the page shown when the file was saved" if swap else
                               ': the page a file is saved from by the page itself; which page was shown when it was saved is not '
                               'recorded')})
    messages = hop.get('messages') or []
    caches = hop.get('cache_paths') or []
    if messages:
        first = messages[0]
        claims.append({'claim': 'its content is that of an attachment of a stored message', 'label': 'directly recorded',
                       'basis': f"identical SHA-256 to the attachment '{first.get('attachment_name')}' of a message in {first.get('store')}"
                                + ({'conversation id': '; whether that message is in the conversation the page shows is not recorded',
                                    'message id': '; whether that message is the one the page shows is not recorded'}.get(
                                        page.get('id_kind'), '; whether that message is the one the page shows, or in it, is not recorded')
                                   if page.get('item_id') else '')})
    elif caches:
        claims.append({'claim': "a copy of its content is in a mail client's attachment folder", 'label': 'directly recorded',
                       'basis': f"identical content at {caches[0]}"})
    return claims



def page_save_locators(link, ev):
    # The records a save from a page rests on besides its Sysmon events and its mark: the journal's creation of the swap file
    # and its rename into place (Chromium's file-save API), and the start of the process that wrote the file, which shows it
    # was the mail client's (3.7, audit of the team's 3.6.1 reports, AU11: the claims relied on them, the evidence list did not
    # name them).
    found = []
    swap = link.get('file_save_api') or {}
    if swap.get('new_usn') is not None:
        found.append({'artifact': '$UsnJrnl:$J', 'new_usn': swap.get('new_usn'), 'old_usn': swap.get('old_usn'),
                      'reference': swap.get('reference'), 'old_name': swap.get('old_name'), 'new_name': swap.get('new_name'),
                      'volume_offset': ((ev.get('node') or {}).get('volume') or {}).get('offset')})
    create = journal_locator((ev.get('life') or {}).get('create_event'), ev)
    if create:
        found.append(create)
    start = ((ev or {}).get('creator') or {}).get('eid1_locator')
    if start:
        found.append(start)
    return found



def attachment_question(hop):
    # Whether a file saved from a mail page was an attachment or a file linked in a message, when no stored message, attachment
    # address or copy in an attachment folder answers it: not established, listed with the step and counted neither for nor
    # against it (3.7, audit of the team's 3.6.1 reports: it was a part of the step labelled 'inferred', although its own
    # basis says a linked file leaves the same records - two explanations equally supported). [] when the question is answered.
    pages = hop.get('saved_from_pages') or []
    if not pages or hop.get('messages') or hop.get('cache_paths'):
        return []
    return [{'record': None, 'statement': f"Whether it was an attachment of {page_item(pages[0])} or a file linked in one: no "
                                          "stored message, attachment address or copy in a mail client's attachment folder was "
                                          'found, and a file linked in a message and saved by the page leaves the same records.'}]



def page_item(page):
    # What a file saved from a page would have been an attachment of, by the id in the page's address: that message, a message
    # in that conversation, a message on that page for an id of another kind, or a message when the address names no item
    # (check of the 3.6.1 documents: 'that message' was said of the team's page, which shows a conversation).
    if not page.get('item_id'):
        return 'a message'
    return {'conversation id': 'a message in that conversation', 'message id': 'that message'}.get(page.get('id_kind'),
                                                                                                  'a message on that page')



def wrote_the_file(records):
    # Whether Sysmon records a write of the file itself among a program's records (an event 11 on the file, not on a stream):
    # without one, only its Mark-of-the-Web is recorded (last check of the 3.6.1 changes).
    return any(str(r.get('EventID')) == '11' and not r.get('stream') for r in records)



def webview_host(writer):
    # The program a web engine's process (msedgewebview2.exe) was started for, by its start event: the name its command line
    # gives (--webview-exe-name), or its parent. None for another program, or without a start event (3.6.1).
    if (base_name(writer.get('image') or '') or '').casefold() != 'msedgewebview2.exe' or not writer.get('eid1_locator'):
        return None
    named = re.search(r'--webview-exe-name=("[^"]+"|\S+)', writer.get('command_line') or '')
    return (named.group(1).strip('"') if named else None) or base_name(writer.get('parent_image') or '') or None



def recorded_writer_words(page):
    # What a program Sysmon records writing a page's file is, when it is neither the page's mail client nor a browser: a web
    # engine's process, with the program hosting it when its start event names one, or another program (3.6.1).
    named = (base_name(page.get('recorded_writer') or '') or '').casefold()
    if named != 'msedgewebview2.exe':
        return 'a program this tool does not know as a mail client or a browser'
    if page.get('writer_host'):
        return f"a web engine's process hosted by {page['writer_host']}, not new Outlook"
    if page.get('writer_started'):
        return "a web engine's process whose start event names no program hosting it"
    return "a web engine's process whose start event, which names the program hosting it, is not in the log"



def page_noun(page):
    # What the page a mark names shows, by the kind of id in its address: a conversation, a message - or, for an id of another
    # kind, which this tool does not tell apart (a consumer account's, say), either of them (check of the 3.6.1 documents:
    # such an id was called a message's).
    return {'conversation id': 'a conversation', 'message id': 'a message'}.get(page.get('id_kind'), 'a message or a conversation')



def page_text(page):
    # The page a mark names, in words: the page of a conversation or of a message, by the id in its address - or a page of the
    # service, when the address names no item (review of the 3.6.1 change: 'the page of a message' for an address with none).
    if not page.get('item_id'):
        return f"a page of {page['service']}"
    noun = page_noun(page)
    return f"the {page['service']} page of {noun} ({page['id_kind']} {page['item_id']})"



def ambiguous_hop(ev):
    # Only a URL-less internet-zone Mark-of-the-Web exists. A browser in private mode and an email
    # client both write that, so the hop says so instead of picking a side (pattern-level: inferred).
    link = ev['email']
    return {'kind': 'acquisition', 'chosen': 'ambiguous', 'label': 'inferred', 'families': ['zone_identifier'],
            'relationship': ('acquired from the Internet (browser download or email attachment; '
                             'Mark-of-the-Web has no source URL)'),
            'source_urls': [], 'browsers': [], 'support': link['support'], 'conflicts': [], 'notes': []}



def path_support(ev, when):
    # How the path a Sysmon event was recorded under is tied to this record at that moment:
    # 'journal' when the path interval covering the event is fully supported by journal records,
    # 'assumed' when it rests on the MFT or a Recycle Bin $I record for a time the journal does not cover.
    covering = [h for h in ev.get('path_history') or []
                if when is None or ((h['start'] is None or h['start'] - CREATE_TOLERANCE <= when)
                                    and (h['end'] is None or when <= h['end']))]
    return 'journal' if any(h.get('complete') for h in covering) else 'assumed'



def write_kind(ev, writer):
    # How a recorded write relates to the creation of the file record (EVIDENCE_MODEL.md, section 4). Sysmon event 11 is
    # logged when a file is created AND when an existing one is overwritten, so only the journal can tell the two apart:
    #  'created'     the journal records the creation of the record at the moment of the write;
    #  'overwrite'   the journal records the creation at another time, or an overwrite at the moment of the write;
    #  'unconfirmed' no journal record of the creation survives, and the file's own creation time differs from the write;
    #  'agrees'      no journal record of the creation survives, and the file's $STANDARD_INFORMATION creation time is the
    #                moment of the write (a time a program can set);
    #  'unrecorded'  no journal record of the creation, and no file record or no creation time in it to tell.
    # One decision for the creator step and the copy step (3.6, review of the copy step: a copy made over an existing file
    # was 'created' by the program that had created the record).
    create = ev['life']['create_event']
    t_write = parse_time(writer['eid11']['utc_time'])
    t_create = parse_time(create['timestamp_utc']) if create else None
    si_created = parse_time(((ev['node']['record'] or {}).get('si_times') or {}).get('created'))
    found = {'write_utc': writer['eid11']['utc_time'], 'create_utc': create['timestamp_utc'] if create else None,
             'create_usn': create.get('usn') if create else None, 'si_created_utc': si_created.isoformat() if si_created else None}
    if create and (t_create is None or t_write is None or abs(t_create - t_write) <= CREATE_TOLERANCE):
        return dict(found, kind='created')
    if create:
        return dict(found, kind='overwrite', because='creation')
    overwrites = [e for e in ev['history']['events'] if e['reason'] & 0x5 and not e['reason'] & 0x100]
    hit = next((e for e in overwrites if t_write is None or parse_time(e['timestamp_utc']) is None
                or abs(parse_time(e['timestamp_utc']) - t_write) <= CREATE_TOLERANCE), None)
    if hit is not None:
        return dict(found, kind='overwrite', because='overwrite', overwrite_utc=hit['timestamp_utc'], overwrite_usn=hit.get('usn'))
    # No file record, or one whose $STANDARD_INFORMATION creation time could not be read: nothing to tell a creation from an
    # overwrite (review of the 3.6 fixes: the second case was 'agrees', directly recorded on no record that can show it).
    if ev['node']['record'] is None or si_created is None or t_write is None:
        return dict(found, kind='unrecorded', no_record=ev['node']['record'] is None, no_write_time=t_write is None)
    if abs(si_created - t_write) > CREATE_TOLERANCE:
        return dict(found, kind='unconfirmed')
    return dict(found, kind='agrees')



def existed_before(kind):
    # The claim that the file existed before a write that overwrote it, with what it rests on: the journal's record of its
    # creation at another time, or of an overwrite at the moment of the write without any record of a creation.
    if kind.get('because') == 'creation':
        return {'claim': f"the file existed before this write: the journal records its creation at {kind['create_utc']}",
                'label': 'directly recorded', 'basis': f"the journal's FILE_CREATE record (USN {kind['create_usn']})"}
    return {'claim': f"the file existed before this write: the journal records an overwrite of it at {kind['overwrite_utc']} "
                     'and no creation', 'label': 'directly recorded',
            'basis': f"the journal's overwrite record (USN {kind['overwrite_usn']})"}



def creator_claims(kind, name):
    # What a creator step states, part by part, each with its own label and what it rests on (3.6). The journal shows
    # whether the record was created at the moment of the write; only Sysmon event 11 names a process, and it is logged
    # for an overwrite as well, so it cannot show the first part (review of the 3.6 claims: they credited it with that).
    write = kind['write_utc']
    if kind['kind'] == 'created':
        return [{'claim': f"the file record was created at {kind['create_utc']}, not an existing file overwritten",
                 'label': 'directly recorded',
                 'basis': f"the journal's FILE_CREATE record (USN {kind['create_usn']}); Sysmon event 11 records a write at the "
                          'same moment, but it is logged for an overwrite as well'},
                {'claim': f'the process that created it was {name}', 'label': 'directly recorded',
                 'basis': 'Sysmon event 11 alone names the process; the journal cannot show a process'}]
    if kind['kind'] == 'agrees':
        return [{'claim': f"the file was created at {kind['si_created_utc'] or write}, the moment of the write", 'label': 'directly recorded',
                 'basis': ('its $STANDARD_INFORMATION creation time (a program can set it)' if kind['si_created_utc'] else
                           'no creation time of the record contradicts it') + '; no journal record of the creation survives, and '
                          'Sysmon event 11 is logged for an overwrite as well'},
                {'claim': f'the process that created it was {name}', 'label': 'directly recorded',
                 'basis': 'Sysmon event 11 alone names the process'}]
    wrote = {'claim': f'the process that wrote to it at {write} was {name}', 'label': 'directly recorded',
             'basis': 'Sysmon event 11 names the process; it is logged when a file is created and when it is overwritten'}
    if kind['kind'] == 'overwrite':
        return [existed_before(kind), wrote,
                {'claim': 'the program that created the file is not recorded', 'label': 'indeterminate',
                 'basis': 'no Sysmon event 11 records the creation'}]
    if kind['kind'] == 'unconfirmed':
        return [{'claim': f'whether the process created the file at {write} or overwrote one that existed is not established',
                 'label': 'inferred', 'basis': "no journal record of the creation survives, and the file's $STANDARD_INFORMATION "
                                               f"creation time ({kind['si_created_utc']}) differs from the write"}, wrote]
    return [{'claim': f'whether the process created the file at {write} or overwrote one that existed is not established',
             'label': 'inferred', 'basis': unrecorded_basis(kind)}, wrote]



def unrecorded_basis(kind):
    # Why a write cannot be told from a creation ('unrecorded' in write_kind): no file record survives, or its record holds
    # no creation time that could be read - and the journal holds no record of the creation either way.
    # The time of the write itself may be the one that could not be read (final check of the 3.6 fixes: the creation time was
    # blamed for it).
    if kind.get('no_record', True):
        return 'no journal record of the creation and no file record survive'
    if kind.get('no_write_time'):
        return 'no journal record of the creation survives, and the time of the recorded write could not be read'
    return "no journal record of the creation survives, and the file's $STANDARD_INFORMATION creation time could not be read"



def journal_locator(event, ev):
    # A pointer to one journal record of a step's file, in the shape core.sources reads: the record a claim of the step rests
    # on is among the step's evidence (3.7, audit of the team's 3.6.1 reports, AU11: the creation the claim cites, by its USN,
    # was missing from the step's evidence list). None without a record.
    if not event:
        return None
    return {'artifact': '$UsnJrnl:$J', 'usn': event.get('usn'), 'stream_offset': event.get('stream_offset'),
            'reference': event.get('reference'), 'parent_reference': event.get('parent_reference'), 'filename': event.get('filename'),
            'timestamp_utc': event.get('timestamp_utc'), 'volume_offset': ((ev.get('node') or {}).get('volume') or {}).get('offset')}



def creator_hop(ev):
    # Build the hop for "this file was written by program X" (e.g. a dropper or an editor).
    # Sysmon names the process; a journal FILE_CREATE at the same moment shows that the write created the record.
    # Sysmon logs event 11 when a file is created OR overwritten, so the claim "created by" is only
    # made when nothing contradicts it: if the journal shows the record was created at another time,
    # or shows an overwrite at the moment of the event, the process replaced the content of a file
    # that already existed and the hop is labelled indeterminate. Without any journal record of the
    # creation, the file's own creation time must agree with the event, otherwise the hop is inferred
    # (and so is a file known by its path only: nothing tells creation from overwrite then - 3.6).
    creator = ev['creator']
    kind = write_kind(ev, creator)
    t_eid = parse_time(creator['eid11']['utc_time'])
    families, notes = {'sysmon'}, []
    if kind['kind'] == 'created':
        families.add('usn')
    overwrite = kind['kind'] == 'overwrite'
    if overwrite and kind.get('because') == 'creation':
        notes.append(f"The journal records this file's creation at {kind['create_utc']}; the process wrote to it "
                     f"at {creator['eid11']['utc_time']}. Which program created the file is not recorded.")
    locators = [creator['eid11']['locator']] + ([creator['eid1_locator']] if creator['eid1_locator'] else [])
    if 'usn' in families and journal_locator(ev['life'].get('create_event'), ev):
        locators.append(journal_locator(ev['life']['create_event'], ev))
    support = path_support(ev, t_eid)
    # 3.6 (review of the 3.5.0 report, verified): the step states that a PROCESS created the file. Only Sysmon event 11 can
    # show that; the journal shows that the record was created at that moment - which settles creation against overwrite -
    # but cannot show a process (EVIDENCE_MODEL.md, section 4: 'each of which can show the stated relationship'). Until 3.6
    # the two were counted as two kinds and the step was 'corroborated'. What each part rests on is listed in 'claims'.
    hop = {'kind': 'creator', 'relationship': 'created on this host by a process', 'label': label_for(families & {'sysmon'}),
           'claims': creator_claims(kind, base_name(creator['image']) or creator['image'] or 'a process whose program is not '
                                                                                                'recorded'),
           'write_kind': kind['kind'],
           'families': sorted(families), 'creator_image': creator['image'], 'command_line': creator['command_line'],
           'process_guid': creator['process_guid'], 'parent_image': creator['parent_image'],
           'first_appearance': kind['kind'] == 'created', 'locators': locators, 'path_at_event': support,
           'notes': notes}
    if overwrite:
        hop.update(label='indeterminate', overwrite=True,
                   relationship='content written by a process, but the journal shows an overwrite of an existing '
                                'file, not its creation')
    elif kind['kind'] in ('unconfirmed', 'unrecorded'):
        hop.update(label='inferred', creation_unconfirmed=True,
                   relationship='content written by a process; whether it created the file is not established')
        if kind['kind'] == 'unrecorded':
            hop['unrecorded_because'] = unrecorded_basis(kind)
        notes.append(f"No journal record of this file's creation survives, and its $STANDARD_INFORMATION creation time "
                     f"({kind['si_created_utc']}) differs from the recorded write ({creator['eid11']['utc_time']}): the "
                     'process may have overwritten a file that already existed.' if kind['kind'] == 'unconfirmed' else
                     f'Whether the recorded write created this file is not established ({unrecorded_basis(kind)}): the '
                     'process may have overwritten a file that already existed.')
    elif support == 'assumed' and ev['node']['record'] is not None and kind['si_created_utc'] and t_eid is not None:
        notes.append('The path this event was recorded under is tied to this file through the MFT or a Recycle Bin '
                     "record, not through journal records; the event time agrees with the file's $STANDARD_INFORMATION "
                     'creation time.')
    return hop



def program_record(ctx, creator):
    # Which MFT record was the program file at the moment the process ran? A path can be reused: a
    # program is deleted or recycled and another file is later saved under the same path. The record
    # is therefore looked up by the path AND the time of the process start, never by today's path.
    # Returns (record, note) or (None, reason).
    when = parse_time(creator.get('process_start_utc')) or parse_time(creator['eid11']['utc_time'])
    return program_record_at(ctx, creator['image'], when)



SEVERAL_AT_PATH = 'file records are known at this path'   # program_record_at's words when it took one of several by assumption



def program_record_at(ctx, image, when):
    # The MFT record that held the path 'image' at the time 'when' (see program_record).
    # Used for the program named by a Sysmon event and for a program that is only associated in time.
    volume = ctx['volume']
    found = records_at_path(volume, image, when, lambda rec: journal_events(volume, rec))
    if not found:
        return None, 'creator program not found in this image; off-host or deleted'
    present = [f for f in found if f['at_time']]
    if not present:
        others = '; '.join((volume['paths'].get(f['record']['inode']) or ['?'])[0] for f in found[:3])
        at = f' at {when.isoformat()}' if when else ''
        return None, (f'the program that ran from this path{at} is not identifiable: the file record(s) known at that '
                      f'path ({others}) did not hold it at that time (created later, or already moved or deleted)')
    supported = [f for f in present if f['bounded']]
    if len(supported) == 1:
        return supported[0]['record'], None
    if supported:
        present = supported
    # Several records are placed at the path only by assumption (no journal records for that time):
    # the one created last before the process ran had the path then, because it displaced the others.
    present.sort(key=lambda f: (parse_time((f['record'].get('si_times') or {}).get('created')) is None,
                                -(parse_time((f['record'].get('si_times') or {}).get('created')).timestamp()
                                  if parse_time((f['record'].get('si_times') or {}).get('created')) else 0),
                                not f['record'].get('allocated', True), f['record']['inode']))
    note = None
    if not supported:
        note = ('The program file is tied to this path at that time through the MFT, not through journal records '
                '(the journal does not cover it).')
    if len(present) > 1:
        note = ((note + ' ') if note else '') + (f'{len(present)} {SEVERAL_AT_PATH}; the one created '
                                                  'last before the process started was taken as the program.')
    return present[0]['record'], note



def creation_moment(ev):
    # When the file record came into being, and on what basis: the journal's FILE_CREATE record when
    # it survives, otherwise the $STANDARD_INFORMATION creation time (which a program can set).
    create = ev['life']['create_event']
    if create and parse_time(create['timestamp_utc']):
        return parse_time(create['timestamp_utc']), 'journal FILE_CREATE record', 'usn'
    created = parse_time(((ev['node']['record'] or {}).get('si_times') or {}).get('created'))
    return created, '$STANDARD_INFORMATION creation time (no journal record of the creation survives)', 'mft'



def candidate_summary_run(cand):
    # One program of an association as it appears in the report: what ran, when, how that is known,
    # and anything that ties it to the file. Internal objects (the Prefetch trace) are left out.
    # The process id and GUID (where a source records them) tell two runs of the same program apart;
    # 'identity' says how the records of the run were tied together - which of them carry the process id
    # and which were attached by program and time only (execution.evidence.describe_identity). Entries of
    # a Prefetch trace or a Jump List whose volume could not be verified are listed apart: they are not ties.
    return {'image': cand['image'], 'start_utc': cand['start_utc'], 'end_utc': cand['end_utc'],
            'ended_by_utc': cand.get('ended_by_utc'), 'relation': cand['relation'],
            'relation_kind': cand['relation_kind'], 'seconds_before_creation': round(cand['seconds_before_creation'], 3),
            'recorded_by': cand['sources'], 'ties_to_the_file': cand['signals'],
            'unverified_ties': cand.get('unverified_ties') or [], 'command_line': cand['command_line'],
            'parent_image': cand['parent_image'], 'user': cand['user'], 'bam_time_utc': cand.get('bam_time_utc'),
            'process_id': cand.get('pid'), 'process_guid': cand.get('process_guid'), 'identity': cand.get('identity') or None,
            'program_path_known': cand['path_known'], 'refs': cand['refs']}



def rewrite_moment(text, verb, name):
    # The wording of an association made at the moment a file's content was written ('verb'), not at its creation.
    # Every phrase about the creation is reworded, whatever punctuation follows it.
    text = re.sub(r'\bwas created\b', f'was {verb}', text)
    text = re.sub(r'\bcreated shortly\b', f'{verb} shortly', text)
    return text.replace(' created it', ' wrote it').replace(f' created {name}', f' wrote {name}').replace('what created ', 'what wrote ')



def association_hop(ctx, ev, moment=None, verb='created'):
    # Without a record of the writing process, name the program(s) recorded as running when the file
    # appeared - as an ASSOCIATION IN TIME, never as the creator. One program is singled out only when
    # it alone has a recorded tie to the file (command line, Prefetch trace, Jump List), or when it is
    # the only one that started within the window before the creation; otherwise all are listed and
    # none is chosen. Returns (hop or None, chosen candidate or None, reasons the writer is unknown).
    # 'moment' (time, basis, key) replaces the creation of the file for a copy made into an existing file, whose content
    # arrived later than the record (3.6); 'verb' then says 'written' where the wording says 'created'.
    execution = ctx.get('execution')
    if execution is None or ev['node']['record'] is None:
        return None, None, []
    created, basis, creation_key = moment or creation_moment(ev)
    gaps, audit = execution_gaps(ctx['volume'], execution, created)
    if created is None:
        return None, None, gaps
    candidates = association_candidates(execution, created, ev['paths'], ev['node']['reference'])
    name = (ev['node']['paths'] or ['the file'])[0].rsplit('/', 1)[-1]
    if verb != 'created':
        # A copy made into an existing file: each program's distance is from the write, not the creation - in the gap below,
        # in the lead, in the run it names and in the JSON report (final check of the 3.6 fixes: those were left worded for
        # the creation; review of the 3.6 round: the run the lead names still was).
        candidates = [dict(c, relation=rewrite_moment(c['relation'], verb, name)) for c in candidates]
    # A tie counts for a program that started in the window or is recorded as running at that moment.
    # For a program whose end is simply not recorded, a tie is shown but does not single it out.
    signalled = [c for c in candidates if c['signals'] and (c['relation_kind'] != 'running' or c['end_utc'])]
    recent = [c for c in candidates if c['relation_kind'] in ('recent', 'activity')]
    if not signalled and not recent:
        # Programs that were merely running (Explorer, a browser left open) are context, not a lead.
        running = [f"{c['image']} ({c['relation']})" for c in candidates[:5]]
        if running:
            gap = (f'No program is recorded as started within {int(execution["window"].total_seconds())} s before the file was '
                   f'created. Recorded as possibly running then: {"; ".join(running)}'
                   + (f' and {len(candidates) - 5} more' if len(candidates) > 5 else '') + '.')
            gaps = gaps + [rewrite_moment(gap, verb, name) if verb != 'created' else gap]
        return None, None, gaps
    chosen, because, tier, only = None, None, None, None
    if len(signalled) == 1:
        chosen, because = signalled[0], 'it is the only program with a recorded tie to the file: ' + '; '.join(signalled[0]['signals'])
        tier = TIE
    elif not signalled and len(recent) == 1:
        seconds = int(execution['window'].total_seconds())
        chosen, tier = recent[0], TIME_ONLY
        because = (f'it is the only program with recorded activity within {seconds} s of the creation of the file (a BAM time, '
                   'which is the last recorded activity of the program, not a start time)' if chosen['relation_kind'] == 'activity'
                   else f'it is the only program recorded as started within {seconds} s before the file was created')
        only = (f'it is the only program with recorded activity within {seconds} s of that moment (a BAM time is the last '
                'recorded activity of a program, not a start time)' if chosen['relation_kind'] == 'activity'
                else f'it is the only program recorded as started in the {seconds} s before that')
    # A change of the system clock around the creation makes the recorded distance between a program's
    # start and the creation meaningless (core.clock): across one, no program is singled out.
    changes = (execution.get('audit') or {}).get('clock_changes') or []
    unsettled = crossing(changes, created - execution['window'], created + execution['window'])
    if chosen is not None:
        reach = [t for t in (parse_time(chosen['start_utc']), parse_time(chosen['end_utc']), created) if t is not None]
        unsettled += [c for c in crossing(changes, min(reach), max(reach)) if c not in unsettled]
    if unsettled:
        chosen, because, tier = None, None, None
    used = [chosen] if chosen else (signalled or recent)
    keys = sorted({key for c in used for key in c['source_keys']} | {creation_key})
    program = (chosen['image'] or '?').replace('/', '\\').rsplit('\\', 1)[-1] if chosen else None
    programs = ', '.join(sorted({(c['image'] or '?').replace('/', '\\').rsplit('\\', 1)[-1] for c in used}))
    if chosen and tier == TIME_ONLY:
        # Nothing but the time: potentially related activity, worded as a coincidence, never as a lead to a creator.
        relationship = 'a program ran close to the time the file was created (a coincidence in time; nothing ties it to the file)'
        others = other_programs(len(candidates) - 1)
        tied = sum(1 for c in candidates if c is not chosen and c['signals'])
        if tied:
            # A program with a tie to the file whose end is not recorded: not singled out, and not to be overlooked.
            others += (f" Of these, {tied} {'has' if tied == 1 else 'have'} a recorded tie to the file and no recorded end "
                       f"(see the processes listed): whether {'it was' if tied == 1 else 'they were'} still running is not known.")
        if not start_log_covers(execution, created):
            # 3.7 (check of the validation, V5): with Prefetch and BAM alone the count says little, and the sentence says so.
            others += ' ' + NOT_COVERED
        statement = COINCIDENCE_WORDING.format(file=name, program=program, relation=chosen['relation'], only=only, others=others)
    elif chosen:
        relationship = 'created shortly after a program ran (not established that the program created the file)'
        statement = ASSOCIATION_WORDING.format(file=name, program=program)
    elif unsettled:
        relationship = ('by the recorded times, created shortly after a program ran; the system clock was changed around then, so '
                        'the order and distance of the two times are not established')
        statement = (f'By the recorded times {name} was created shortly after {programs} ran, but the system clock was changed '
                     'around then (see the contradicting evidence): the recorded order and distance of these times may not be '
                     'the real ones, and no program is singled out.')
    elif len(used) > 1 and ', ' not in programs:
        # Several instances of ONE program: the name says nothing about which of them it was (review of 3.2.0).
        relationship = (f'{len(used)} instances of one program ran shortly before the file was created; the evidence does '
                        'not tie any of them to the file')
        statement = (f'{name} was created shortly after {len(used)} instances of {programs} ran; the available evidence does '
                     'not establish which instance, if any of them, created it.')
    else:
        relationship = (f'{len(used)} programs ran shortly before the file was created; the evidence does not tie any of '
                        'them to the file')
        statement = (f'{name} was created shortly after {len(used)} programs ran ({programs}); the available evidence does '
                     'not establish which program, if any of them, created it.')
    refs = [ref for cand in used[:10] for ref in cand['refs']]
    if verb != 'created':
        # A copy made into an existing file: its content was written then, the file was not created then - in every phrase,
        # whatever follows it (review of the 3.6 fixes: "started 2 s before the file was created;" was left as it was).
        statement = rewrite_moment(statement, verb, name)
        relationship = rewrite_moment(relationship, verb, name)
        gaps = [rewrite_moment(gap, verb, name) for gap in gaps]
    hop = {'kind': 'association', 'relationship': relationship, 'label': 'inferred' if tier == TIE else 'indeterminate',
           'families': keys, 'associated_image': chosen['image'] if chosen else None, 'association_basis': tier,
           'associated_run': candidate_summary_run(chosen) if chosen else None, 'statement': statement,
           'chosen_because': because, 'creation_time_utc': created.isoformat(), 'creation_basis': basis,
           'window_seconds': int(execution['window'].total_seconds()),
           'candidates': [candidate_summary_run(c) for c in candidates[:50]], 'candidate_count': len(candidates),
           'started_in_window': len(recent), 'with_a_tie_to_the_file': len(signalled),
           'claim': {'claim': 'program_created_file', 'support': claim_support('program_created_file', keys),
                     'needs': 'a record that ties the process to the file write (Sysmon event 11); none exists for this file'},
           'audit_state': audit, 'locators': refs, 'notes': []}
    if unsettled:
        hop['clock_changes'] = unsettled
    if audit['state'] == 'auditing_on':
        hop['notes'].append('Process-creation auditing was on at that time: programs that started then are in the '
                            'Security log. A program that was already running before the log begins is not.')
    if creation_key == 'mft':
        hop['notes'].append('The creation time used here is the $STANDARD_INFORMATION time of the file, because no journal '
                            'record of its creation survives. A program can set that time (extractors and copy tools sometimes '
                            'write an older one), so the association is only as reliable as that time.')
    return hop, chosen, gaps



SYSMON_ARTIFACTS = {1: 'sysmon_1', 11: 'sysmon_11', 15: 'sysmon_15', 23: 'sysmon_23_26', 26: 'sysmon_23_26'}


def hop_artifacts(hop):
    # The capability-model artifacts a hop rests on, from its evidence-family names. A family that is
    # itself an artifact key (the association hop uses those) maps to itself. For the Sysmon family the
    # event numbers actually cited by the hop decide which Sysmon artifacts are named.
    cited = [hop_locator for hop_locator in hop.get('locators') or []]
    cited += [item.get('locator') or {} for item in hop.get('support') or []]
    events = sorted({SYSMON_ARTIFACTS[int(loc['EventID'])] for loc in cited
                     if str(loc.get('EventID') or '').isdigit() and int(loc['EventID']) in SYSMON_ARTIFACTS
                     and 'Sysmon' in str(loc.get('artifact') or loc.get('id') or 'Sysmon')})
    keys = []
    for family in hop.get('families') or []:
        found = [family] if family in ARTIFACTS else artifacts_for_family(family)
        if family == 'sysmon' and events:
            found = events
        for key in found:
            if key not in keys:
                keys.append(key)
    if hop.get('mft_reference') and 'mft' not in keys:
        keys.append('mft')
    return keys



def step_capabilities(hop, keys):
    # What the step's records can show (capabilities_of), with the records of every family that a download, extraction or
    # e-mail step counts towards its label listed under 'acquisition' as well: the label counts them as records of that
    # acquisition (EVIDENCE_MODEL.md, section 4: a dedicated extractor's own event 11, a browser's beside its history row or
    # mark, a mail client's launch on a file in its cache), so the column says so too (verification of the 3.6 fixes, LCG-4:
    # it gave 'creation: sysmon_11' for the event 11 that made an extraction 'corroborated').
    grouped = capabilities_of(keys)
    if hop.get('kind') not in ('acquisition', 'archive', 'email'):
        return grouped
    counted = sorted(set(hop.get('families') or []) - set(hop.get('uncounted') or []))
    acquired = list(grouped.get(ACQUISITION) or [])
    for key in hop_artifacts(dict(hop, families=counted, mft_reference=None)):
        # A process exit records no acquisition (review of the 3.6 round: Security 4689 was listed for an e-mail step).
        if key not in acquired and key != 'security_4689':
            acquired.append(key)
    if acquired:
        grouped[ACQUISITION] = acquired
    return grouped



# The sources each test of the walk reads, in the order walk() tries the tests: a browser download, an archive
# extraction, an e-mail attachment, the program Sysmon recorded writing the file, the copy, the programs that ran when
# the file appeared. A step is decided by the first test that holds, so the sources of every test tried BEFORE it bear on
# it too: a file Explorer extracted from an archive that could not be examined reads exactly like a file Explorer wrote
# (review of the 3.5.0 report: "Every source that bears on this finding was read" beside an incomplete archive search).
TEST_SOURCES = (
    ('acquisition', ('Sysmon Operational log', 'Browser history databases', 'history database', 'Zone.Identifier stream')),
    ('archive', ('Archive member search', 'Sysmon Operational log', 'Archive named by the evidence', 'File content')),
    ('email', ('Mail stores', 'Mail store attachment', 'Mail attachment cache', 'Sysmon Operational log',
               'NTUSER.DAT registry hive (Office)', 'Security event log', 'Office Alerts event log', 'Exported event log',
               'Email attachment evidence')),
    ('creator', ('Sysmon Operational log',)),
    ('copy', ('File content',)),
    # 3.6: 'Shortcut files' left out - the .lnk search never ties a program to a file, only Jump List items do (review of
    # the 3.6 gaps); a supplied log (--extra-evtx) holds the Security events this test reads.
    ('association', ('Sysmon Operational log', 'Security event log', 'Exported event log', 'Prefetch files',
                     'Background Activity Moderator', 'Jump Lists')),
)
# The mail-client writer records: the download test reads them to find a conflict, and a member-hash-only archive step
# gives way to them (review of the 3.6 gaps). Named exactly: 'Mail attachment cache file' concerns content comparison only.
MAIL_WRITER_SOURCES = ('Mail attachment cache folders', 'Email attachment evidence')
# Sources whose states bear on no test of the walk: they add notes, or describe the case (review of the 3.6 gaps: every
# recorded source either bears on a test or is named here, so none can be left out of a finding by an oversight).
NO_TEST_SOURCES = ('Amcache.hve', 'Application Compatibility Cache', 'Recycle Bin index', 'USB', 'Execution association',
                   'Shortcut files', 'SYSTEM registry hive', 'NTUSER.DAT registry hive (USB)',
                   'NTUSER.DAT registry hive (MountPoints2)', 'MountedDevices',
                   '$UsnJrnl:$J records inside mail attachment caches', 'Mail attachment cache file', 'Target content',
                   '$UsnJrnl:$J history of the selected file')


def sources_up_to(kind):
    # The sources of every test up to and including the one that decided a step of this kind; for a step that no test
    # decided ('unknown'), the sources of all of them.
    names = []
    for test, sources in TEST_SOURCES:
        names += [name for name in sources if name not in names]
        if test == kind:
            break
    return tuple(names)



RELEVANT_SOURCES = {kind: sources_up_to(kind) for kind in ('acquisition', 'archive', 'email', 'creator', 'copy', 'association', 'unknown')}
ALWAYS_RELEVANT = ('$MFT', '$UsnJrnl:$J', 'Target content')


def wanted_sources(kind, decided_at=None, extra=()):
    # The sources that bear on a step: those of every test tried before the one that decided it, and those of its own
    # test. A step can be decided earlier than its kind's place in the order - a copy or a webmail attachment at the
    # download test, a copy at the archive test - and then the later tests were never tried for it (review of the 3.6
    # gaps: such a step listed an incomplete archive search no archive result could have changed).
    if decided_at:
        own = dict(TEST_SOURCES).get(kind, ())
        wanted = sources_up_to(decided_at) + tuple(name for name in own if name not in sources_up_to(decided_at))
    else:
        wanted = RELEVANT_SOURCES.get(kind, ())
    return wanted + tuple(name for name in extra if name not in wanted) + ALWAYS_RELEVANT



def missing_evidence(volume, kind, decided_at=None, extra=(), size=None):
    # The evidence sources that could have borne on this kind of hop but were not usable (absent,
    # damaged, read in part, skipped ...), as sentences. An empty list means every relevant source was read.
    # A state that concerns one file size (a mail store attachment of that size) is a gap of a step about a file of that
    # size only.
    wanted = wanted_sources(kind, decided_at, extra)
    found = []
    for entry in evidence_gaps(volume):
        sentence = gap_sentence(entry)
        if entry.get('size') is not None and size is not None and entry['size'] != size:
            continue
        if any(name in entry['artifact'] for name in wanted) and sentence not in found:
            found.append(sentence)
    return found



def searched_volume_gaps(ctx, ev, hop):
    # Since 3.6 every step searches the records of EVERY volume of the case - for identical earlier files, and for the
    # file a copy was made from - so a volume whose $MFT was read only in part bears on every step, and the journal of a
    # volume bears on a step whose search examined a file there (review of the 3.6 gaps: only the step's own volume's
    # $MFT and journal were listed). Each gap names its volume.
    volumes = case_volumes(ctx)
    own = ctx['volume']
    search = hop.get('copy_search') or {}
    examined = {entry.get('volume', {}).get('offset') if isinstance(entry.get('volume'), dict) else None
                for key in ('existed', 'gone', 'set_later', 'binned', 'name_differs', 'unreadable', 'mark_differs')
                for entry in search.get(key) or []}
    if search.get('chosen'):
        chosen = search['chosen'].get('volume')
        examined.add(chosen.get('offset') if isinstance(chosen, dict) else None)
    examined |= set(hop.get('twin_volumes') or ())
    # A file now in a Recycle Bin whose move there the journal does not record is placed by its $I record: the Recycle Bin
    # index of its volume bears on the step (review of the 3.6 fixes).
    binned = {entry.get('volume', {}).get('offset') if isinstance(entry.get('volume'), dict) else None
              for key in ('chosen', 'existed') for entry in ([search.get(key)] if key == 'chosen' else search.get(key) or [])
              if entry and entry.get('bin_then_unknown')}
    lines = []
    for volume in volumes:
        if volume.get('offset') not in binned:
            continue
        letter = (volume.get('identity') or {}).get('drive_letter')
        where = f"volume at byte offset {volume.get('offset')}" + (f", {letter}:" if letter else '')
        for entry in evidence_gaps(volume):
            if entry['artifact'].startswith('Recycle Bin index'):
                sentence = gap_sentence(dict(entry, source=(entry.get('source') + ', ' if entry.get('source') else '') + where))
                sentence += ' (it places the files now in a Recycle Bin that the copy search weighed)'
                if sentence not in lines:
                    lines.append(sentence)
    for volume in volumes:
        if volume is own:
            continue
        offset = volume.get('offset')
        letter = (volume.get('identity') or {}).get('drive_letter')
        where = f"volume at byte offset {offset}" + (f", {letter}:" if letter else '')
        for entry in evidence_gaps(volume):
            if entry['artifact'] == '$MFT' or (entry['artifact'] == '$UsnJrnl:$J' and offset in examined):
                sentence = gap_sentence(dict(entry, source=(entry.get('source') + ', ' if entry.get('source') else '') + where))
                sentence += (' (searched for identical earlier files and for the file this one may have been copied from)'
                             if entry['artifact'] == '$MFT' else ' (it dates the files the search examined there)')
                if sentence not in lines:
                    lines.append(sentence)
    return lines



def status_holder(ctx):
    # Where the states of the evidence sources are looked up for a step about a file on this volume.
    # In a case of several volumes: the sources about the system as a whole from whichever volume holds
    # them (a log on the system volume serves files on every volume), and this volume's own states for the
    # sources that are used per volume (its journal, its mail stores). Otherwise the volume itself.
    volumes = (ctx.get('case') or {}).get('volumes')
    return {'artifact_status': applicable_status(ctx['volume'], volumes)} if volumes else ctx['volume']



def unusable_for_want_of_a_letter(ctx):
    # One sentence for a step about a file on a volume whose drive letter could not be established, when
    # other volumes of the image hold the logs and databases: their records name files by drive letter
    # and could not be used for this volume. Without it the step would list no gap although the browser
    # history and the event logs, read elsewhere, were never compared with this file.
    volumes = (ctx.get('case') or {}).get('volumes')
    return letter_gap(ctx['volume'], volumes) if volumes else []



def prefix_digest(volume, inode):
    # SHA-256 of the first block of a record's content (1 MiB at most): two files of one size whose first blocks differ
    # cannot be identical, so a large file is read in full only when its first block matches (review of the 3.6 search:
    # every same-size file was hashed in full, on every volume, for every step).
    for block in iter_default_stream(volume, inode):
        return hashlib.sha256(block).hexdigest()
    return hashlib.sha256(b'').hexdigest()



TWIN_BYTES = 2 * 1024 ** 3        # bytes the search for identical earlier files hashes in full per step, at most


def cache_note(cached):
    # The note of a save from a mail page for new Outlook's web cache holding the file's bytes: the web engine's own fetches of
    # the content, dated, which bear out the step (3.7, audit of the team's 3.6.1 reports, AU14: they were listed as other
    # explanations). The address each came from is kept in the cache's entry records, which this tool does not read.
    # 3.7 (check of the cache, W7): the time is when the cache file was created (its MFT record), and the address is normally in
    # the cache's entry records - 256-byte blocks of the data_N block files (data_1 until it fills; a key of more than 927
    # characters stands apart), reached through the index file, which maps keys to entries - not in the index itself; an f_
    # file need not still have a live entry (second skeptic, W7).
    shown = '; '.join(f"{(twin['paths'] or ['?'])[0]}{'' if twin['allocated'] else ' (deleted record)'}, a cache file created "
                      f"{twin['created_utc']}" for twin in cached[:5])
    more = f'; and {len(cached) - 5} more' if len(cached) > 5 else ''
    return (f"New Outlook's web engine (WebView2) holds this content in its HTTP cache ({shown}{more}): its own fetches of the "
            "content, which bear out the save from the page; the address each came from is normally recorded in the cache's "
            'entry records (the data_N block files of Cache_Data, reached through its index file; an f_ file need not still '
            'have one), which this tool does not read.')



def content_twins(ctx, ev, limit=5, compared_at_most=200, exclude=()):
    # Other files with identical content that existed before this file was created, on any volume of the case.
    # A copy made from such a file would leave exactly this content, so each is an alternative the evidence does not
    # exclude. Only files of the same size are hashed; empty files are skipped, and a file under 64 bytes is compared
    # only with files that had one of its names (the rule archive members follow; until 3.6 such files were skipped
    # altogether, and the team's 4-byte document.exe was compared with nothing). Files of the same name are compared
    # first; how many of the rest were not compared is returned, never dropped without a word (until 3.6 the first 200
    # by record number were taken and the others were not counted) - and so are files that could not be read, and files
    # left over once TWIN_BYTES had been hashed. Earlier files of the size under another name, when this file is under 64
    # bytes, are counted apart (3.6.1: they were left out without a word). Returns (twins, total found, not compared, small
    # files of another name not compared).
    node = ev['node']
    if not ev['sha256'] or not ev['size'] or node['record'] is None:
        return [], 0, 0, 0
    names = {base_name(p).casefold() for p in ev['paths']}
    small = ev['size'] < SMALL_FILE
    created, _, _ = creation_moment(ev)
    pool, other_name = [], 0
    for volume in case_volumes(ctx):
        index = volume.get('_size_index')
        if index is None:
            index = {}
            for inode, rec in volume['records'].items():
                if rec.get('size') and not rec.get('directory'):
                    index.setdefault(rec['size'], []).append(inode)
            volume['_size_index'] = index
        for inode in sorted(index.get(ev['size'], [])):
            rec = volume['records'][inode]
            if volume is ctx['volume'] and rec['reference'] == node['reference']:
                continue
            if (volume.get('offset'), str(rec['reference'])) in exclude:
                continue                               # already named by the step (the files a copy search weighed)
            named = any(base_name(p).casefold() in names for p in volume['paths'].get(inode, []))
            # What needs no content comes first - when the record came into being and when it was deleted (its journal) - so
            # that a file its times rule out is neither read nor counted among the files not compared, before the cap as well
            # (review of the 3.6 fixes; final check: files beyond the cap were counted although their times ruled them out).
            events = journal_events(volume, rec)
            create = next((e for e in events if e['reason'] & 0x100), None)
            delete = next((e for e in reversed(events) if e['reason'] & 0x200), None)
            born = record_birth(rec, create)
            gone = parse_time(delete['timestamp_utc']) if delete else None
            if gone is not None and created is not None and gone < created:
                continue                               # deleted before this file was created: no copy from it then
            if created is None or born is None or born >= created:
                continue                               # not there before this file: not where its content came from
            if small and not named:
                # Compared only with files of its names (the rule archive members follow): an earlier file of another name is
                # counted, not compared (3.6.1, verification of the review of the team's 3.6.0 reports: such files were left
                # out without a word, though the limitation said that the files left over are counted).
                other_name += 1
                continue
            pool.append((not named, volume, rec, events, born))
    pool.sort(key=lambda item: item[0])
    twins, unread, spent, left = [], 0, 0, 0
    compared = False                                   # whether one file has been compared in full yet
    head = None
    if ev['size'] > CHUNK:
        try:
            head = prefix_digest(node['volume'] or ctx['volume'], node['inode'])
        except Exception:
            head = None
    for _, volume, rec, events, born in pool[:compared_at_most]:
        other = node_from_record(volume, rec)
        # Hashed without recording a state: an unrelated file that cannot be read is not a gap in this finding, but it
        # is counted among the files not compared (it may be the one the content came from).
        here = ctx_for(ctx, volume)
        cached = here['hashes'].get(rec['reference'])
        if cached is None:
            try:
                if head is not None and prefix_digest(volume, rec['inode']) != head:
                    continue
                # One full comparison is always made, whatever the size (review of the 3.6 fixes: a file over the budget
                # was compared with nothing, where 3.5.0 named its identical earlier file); the budget caps the rest.
                # A read that fails does not use up that one comparison (final check of the 3.6 fixes); its bytes count.
                if compared and spent + ev['size'] > TWIN_BYTES:
                    left += 1
                    continue
                spent += ev['size']
                cached = sha256_inode(volume, rec['inode'])
                compared = True
            except Exception:
                unread += 1
                continue
            here['hashes'][rec['reference']] = cached
        if cached.get('sha256') != ev['sha256']:
            continue
        # It held this content from its creation, or from a later write that brought the content in (content_dating): one that
        # came after this file was created is no source of its content (final check of the 3.6 fixes: a robocopy copy that
        # Sysmon dates after this file was listed 'since' the creation time it had carried over).
        modified = parse_time((rec.get('si_times') or {}).get('modified'))
        arrived, _, gone_by = content_dating(ctx, volume, rec, other, events, modified)
        # Gone before this file was made: deleted before another record took the path it last had (held_spans; review of
        # the 3.6 round: such a file was listed as 'already existed').
        if gone_by is not None and gone_by < created:
            continue
        since = max(born, arrived) if arrived else born
        if since >= created:
            continue
        twins.append({'paths': other['paths'], 'mft_reference': rec['reference'], 'allocated': bool(rec.get('allocated', True)),
                      'created_utc': since.isoformat(), 'volume': volume_tag(volume),
                      'modified_utc': (rec.get('si_times') or {}).get('modified')})
    twins.sort(key=lambda t: (t['created_utc'], t['mft_reference']))
    return twins[:limit], len(twins), max(0, len(pool) - compared_at_most) + unread + left, other_name



# ---- Copies (3.6). A copy made by Explorer, cmd copy, xcopy, robocopy or any program that calls CopyFile is a NEW file
# record: it gets its own creation time (the moment of the copy) and keeps the content, the last-write time and the
# alternate data streams of its source. Nothing on the disk records where a copy came from - Sysmon event 11 names the
# writing program and the destination only - so the source is found the other way round: the earlier file whose content
# AND last-write time the file carries. That is an inferred relationship, never a recorded one. Until 3.6 the walk ended
# at the program that wrote such a file (the team's real case: Explorer copied a file that notworm.exe had written, then
# it was renamed document.exe; the report stopped at "Created on this host by Explorer.EXE").
SMALL_FILE = MIN_UNNAMED_MATCH_SIZE          # the size under which archive members must also match by name
# Programs whose usual work is copying files (lower case), besides Explorer: the source of what they write is not recorded.
COPYING_PROGRAMS = ('xcopy.exe', 'robocopy.exe', 'cmd.exe', 'powershell.exe', 'pwsh.exe', 'dllhost.exe')
# Writers whose files count as holding older content when only the journal shows it: a copier that keeps the creation time
# as well (robocopy by default) leaves the two $STANDARD_INFORMATION times equal (review of the 3.6 copy step).
COPIERS = ('explorer.exe',) + COPYING_PROGRAMS
MOVE_WINDOW = timedelta(seconds=60)          # a source deleted this soon after the copy, on another volume: a move
READINGS = 256                               # the readings of writes that may be a later file's weighed for one choice, at most
MARK_WINDOW = timedelta(seconds=60)          # a stream written this long after a deleted file's last write may be another's
# E-mail evidence that follows a file's content wherever it is copied - identical bytes in a stored message, the
# Mark-of-the-Web a copy keeps - unlike a record of THIS file (its writer, its place in a cache, a TrustRecord of its path).
CONTENT_FOLLOWING = {'mailbox', 'zone_identifier'}
# A file was written as itself when its last-write time is not earlier than its creation. Both times come from one clock,
# so only its tick is allowed for (review of the copy step: with 2 s, a copy made 2 s after its source's last write passed
# as a file written as itself).
ORIGINAL_TOLERANCE = timedelta(milliseconds=100)
# The text Explorer puts between the stem and the extension of a copy's name: ' - Copy' in the display language of the
# system (one or two words after a hyphen or dash: ' - Kopie', ' — копия', ' - Bản sao'), with or without ' (n)',
# or ' (n)' alone when 'Keep both' was chosen.
COPY_SUFFIX = re.compile(r' [-\u2013\u2014] [^\s.\\/()]+(?: [^\s.\\/()]+)?(?: \(\d+\))?| \(\d+\)')


def base_name(path):
    # The last component of a path in either notation ('' for none), in its own letter case: the name a report shows
    # for a file or a program (comparisons casefold it themselves).
    return (path or '').replace('\\', '/').rstrip('/').rsplit('/', 1)[-1]



def names_agree(copy_name, source_name):
    # True when the name a copy was created under agrees with its source's name at that time: the same name, or the
    # source's name with the text Explorer inserts before the extension (COPY_SUFFIX). The copy's name is compared with
    # the source's, not parsed alone: 'nothing - Copy (2).exe', a 'Keep both' copy of 'nothing - Copy.exe', was read as
    # a copy of 'nothing.exe', and the words were English only (review of the 3.6 copy step).
    copy_name, source_name = (copy_name or '').casefold(), (source_name or '').casefold()
    if not copy_name or not source_name:
        return False
    if copy_name == source_name:
        return True
    stem, dot, extension = source_name.rpartition('.')
    if not dot:
        stem, extension = source_name, ''
    else:
        extension = dot + extension
    if not (copy_name.startswith(stem) and copy_name.endswith(extension) and len(copy_name) > len(stem) + len(extension)):
        return False
    return bool(COPY_SUFFIX.fullmatch(copy_name[len(stem):len(copy_name) - len(extension)]))



def copy_index(volume):
    # (size, $STANDARD_INFORMATION last-write time) -> record numbers of every file record of a volume, live or
    # deleted. Built once per volume, when a copy is first looked for. The time is compared as parsed (to the
    # microsecond; NTFS keeps 100 ns).
    index = volume.get('_copy_index')
    if index is None:
        index = {}
        for inode, rec in volume['records'].items():
            modified = (rec.get('si_times') or {}).get('modified')
            if rec.get('size') and modified and not rec.get('directory'):
                index.setdefault((rec['size'], modified), []).append(inode)
        volume['_copy_index'] = index
    return index



def first_name(ev):
    # The name a file was created under: its journal FILE_CREATE record, else its oldest known path, else its name now.
    # A copy is created under its source's name (or Explorer's '- Copy' form of it) and may be renamed afterwards.
    create = ev['life']['create_event']
    if create and create.get('filename'):
        return create['filename']
    dated = [h for h in ev.get('path_history') or [] if h.get('path')]
    return base_name(dated[0]['path'] if dated else (ev['node']['paths'] or [''])[0])



def mark_signature(hit):
    # The Mark-of-the-Web a record carries, as one comparable value: its raw bytes (or, for a mark supplied by the analyst,
    # its fields); '' for none; None when it could not be read. A copy keeps its source's alternate data streams, so a copy
    # and its source carry the same mark - and a file whose mark differs from another's was not copied from it by a program
    # that keeps them (Explorer, CopyFile, robocopy).
    if hit.get('status') == 'present':
        return hit.get('raw_hex') or '|'.join(str(hit.get(key)) for key in ('zone_id', 'host_url', 'referrer_url'))
    return '' if hit.get('status') in ('absent', 'unavailable', None) else None



def zone_signature(ctx, volume, rec):
    # mark_signature of one record of the case: its stream as read, or the mark the analyst supplied for it (the same
    # precedence gather() applies to the file itself).
    hit = read_zone(volume, rec)
    supplied = ((ctx.get('injected') or {}).get('zone') or {})
    if hit.get('status') != 'present' and rec['reference'] in supplied:
        hit = supplied[rec['reference']]
    return mark_signature(hit)



def path_at(cand, when):
    # The full path a candidate had at the moment 'when' (from its path history), else the path it has now: a source moved
    # or recycled after the copy is named by where it was when the copy was made (review of the copy step).
    if when is not None:
        for item in cand['_history']:
            if covers(item, when):
                return item['path']
    return cand['where']



def copy_candidate(ctx, volume, rec, ev, created):
    # One record with the size and the last-write time of the file: does it hold the same content, when did it come
    # into being, when was it deleted, was its last-write time set later than any write (a time no write left), what was
    # its path when the file was created, and was it written as itself ('original': its content is not older than its
    # record) or is it a copy too? Returns None when the content differs; a candidate that cannot be read carries
    # 'unreadable'. The hash is cached only when it could be computed: an unreadable candidate is not a gap of the finding.
    here = ctx_for(ctx, volume)
    node = node_from_record(volume, rec)
    where = (node['paths'] or [f"MFT record {rec['inode']}"])[0]
    events = journal_events(volume, rec)
    create = next((e for e in events if e['reason'] & 0x100), None)
    delete = next((e for e in reversed(events) if e['reason'] & 0x200), None)
    si = rec.get('si_times') or {}
    # When it came into being: the journal's record of the creation; without one, the latest of its creation times - the
    # $STANDARD_INFORMATION one, which robocopy sets to its source's, and those of $FILE_NAME, which programs do not
    # normally set (review of the copy step: a robocopy copy passed as a file written as itself).
    born = record_birth(rec, create)
    died = parse_time(delete['timestamp_utc']) if delete else None
    modified = parse_time(si.get('modified'))
    # A last-write time no write left was set: one later than every write the journal records (set by the first change
    # of its times after that write, BASIC_INFO_CHANGE, or at some moment after the write when none is recorded), or one
    # later than the record's own change time, which every write moves on as well (review of the copy step).
    writes = [t for t in (parse_time(e['timestamp_utc']) for e in events if e['reason'] & 0x107) if t]
    set_at, time_set = None, False
    if writes and modified and modified > max(writes) + CREATE_TOLERANCE:
        changes = [t for t in (parse_time(e['timestamp_utc']) for e in events if e['reason'] & 0x8000 and not e['reason'] & 0x100)
                   if t and t >= max(writes)]
        set_at, time_set = (min(changes) if changes else max(writes)), True
    changed = parse_time(si.get('mft_changed'))
    if modified and changed and modified > changed + CREATE_TOLERANCE:
        time_set = True
    history = node_path_history(volume, node, events)
    # A write recorded after its last-write time - by the journal, or by Sysmon event 11 under a path it had then - means
    # that its present content came in at that write: copied over it, or by a copy that kept the times. It did not hold that
    # content before, and was not written as itself (review of the 3.6 fixes: a robocopy copy whose creation the journal no
    # longer held, moved since, passed as written as itself 3 h before the copy that Sysmon records).
    content_from, doubtful, gone_by = content_dating(ctx, volume, rec, node, events, modified, history)
    facts = {'node': node, 'paths': node['paths'], 'where': where, 'mft_reference': rec['reference'], 'volume': volume_tag(volume),
             'volume_object': volume, 'allocated': node['allocated'], 'created_utc': born.isoformat() if born else None,
             'created_from': 'journal' if create else ('$FILE_NAME' if born is not None and born != parse_time(si.get('created'))
                                                        else '$STANDARD_INFORMATION'),
             'deleted_utc': died.isoformat() if died else None, 'time_set_utc': set_at.isoformat() if set_at else None,
             'time_set': time_set,
             'original': bool(born and modified and modified >= born - ORIGINAL_TOLERANCE and not time_set
                              and not (content_from and born and content_from > born + CREATE_TOLERANCE)),
             'content_written_utc': content_from.isoformat() if content_from else None,
             'content_doubtful_utc': doubtful[-1].isoformat() if doubtful else None,
             # Deleted before another record is known to have taken the path it last had, when the journal does not date its
             # deletion (held_spans; review of the 3.6 round).
             'deleted_by_utc': gone_by.isoformat() if gone_by and not died else None,
             'first_name': create['filename'] if create and create.get('filename') else
                           base_name(history[0]['path'] if history and history[0].get('path') else where),
             'mark': None, '_born': born, '_died': died, '_set_at': set_at, '_history': history, '_content_from': content_from,
             '_gone_by': gone_by, '_doubtful': doubtful}
    facts.update(relative_facts(facts, created))
    cached = here['hashes'].get(rec['reference'])
    if cached is None or not cached.get('sha256'):
        try:
            cached = sha256_inode(volume, rec['inode'])
        except Exception as exc:
            return dict(facts, unreadable=str(exc))
        here['hashes'][rec['reference']] = cached
    if cached.get('sha256') != ev['sha256']:
        return None
    return dict(facts, mark=zone_signature(ctx, volume, rec))



def content_dating(ctx, volume, rec, node, events, modified, history=None):
    # When a record's present content came in, if a later write than its last-write time records it: the latest write the
    # journal records, or Sysmon event 11 under a path the record held then - a copy over it, or a copy that kept the times
    # (review of the 3.6 fixes) - with the Sysmon writes that may instead be a later file's, at the last path of a deleted
    # record whose leaving it nothing dates (held_spans; they leave a choice open), and the moment by which such a record is
    # known to have been deleted: (time or None, [times], time or None).
    here = ctx_for(ctx, volume)
    # The records of the creating open all carry FILE_CREATE: that open is the creation, however long it ran (review of the
    # 3.6 round: an extraction whose creating open ran 5 s was 'itself a copy').
    writes = [t for t in (parse_time(e['timestamp_utc']) for e in events if e['reason'] & 0x7 and not e['reason'] & 0x100) if t]
    history = history if history is not None else node_path_history(volume, node, events)
    held, open_ended, gone_by = held_spans(volume, rec, history)
    recorded = sysmon_writes(here['events'], held, list(node['paths']) if not (held or open_ended) else [])
    # A write at the moment the record came into being is its own creation, wherever its time at the path ended (review of the
    # 3.6 round: a deleted copy's own creation was taken for a write that might be a later file's).
    born = record_birth(rec, next((e for e in events if e['reason'] & 0x100), None))
    unsure = sysmon_writes(here['events'], open_ended, [])
    recorded += [t for t in unsure if t and born and abs(t - born) <= CREATE_TOLERANCE]
    later = [t for t in writes + recorded if t and modified and t > modified + CREATE_TOLERANCE]
    content_from = max(later) if later else None
    # The own creation, now among the record's writes, dates its content from then: no write up to it is in doubt.
    doubtful = [t for t in unsure if t and modified and t > modified + CREATE_TOLERANCE and not (content_from and t <= content_from)]
    return content_from, sorted(set(doubtful)), gone_by



def held_from(cand):
    # When a candidate came to hold its present content: its creation, or the later write that brought the content in -
    # what tells a later copy from its source (final check of the 3.6 fixes: the creation time a copier carried over was
    # compared, and a robocopy copy made after its source was not seen to be later). None when neither is known.
    stamps = [t for t in (cand.get('_born'), cand.get('_content_from')) if t]
    return max(stamps) if stamps else None



def held_spans(volume, rec, history):
    # The paths a candidate had and when, split into those it is known to have held for that time and those of a deleted
    # record whose leaving the path nothing dates, and the moment by which a deleted record was gone: ([(path, start, end)],
    # [(path, start, end)], time or None). A span with no recorded end of a deleted record ends where another record is known
    # to have taken the path (next_arrival), so a later file's Sysmon event at the reused path is not this record's (final
    # check of the 3.6 fixes); without such a record the span stays open-ended, and an event in it may be this record's or
    # another's; so it may up to such an arrival, which ends the span. Such a path is the one the record had when it was
    # deleted: it left it only then, so it was deleted before another record took it (review of the 3.6 round: such a record
    # was still taken as there for a copy made later).
    held, open_ended, taken = [], [], []
    for item in history:
        if not item.get('path'):
            continue
        path, start, end = item['path'].casefold(), item['start'], item['end']
        if end is None and not rec.get('allocated', True):
            end = next_arrival(volume, path, start, rec['inode'])
            if end is None:
                open_ended.append((path, start, None))
                continue
            taken.append(end)
            # It was there at most until then: when it left is not recorded, so a write there before that may be its own or
            # a later file's all the same (review of the 3.6 round: such a write was taken as its own).
            open_ended.append((path, start, end - CREATE_TOLERANCE))
            continue
        held.append((path, start, end))
    return held, open_ended, (min(taken) - CREATE_TOLERANCE if taken else None)



def next_arrival(volume, path, after, inode):
    # The moment another record arrived at 'path' to hold it until now, when the journal records that arrival: the record
    # whose time there ended unrecorded had left the path by then. Only such a record tells: one that left the path again -
    # a deleted one too, whose time there path_history ends with its last record - or whose arrival there is known only by
    # its creation times, may have been there before it (review of the 3.6 round: an earlier occupant's arrival cut the
    # span of a file moved there later, and dropped that file's own write). None when no such record is known.
    moments = []
    for found in records_at_path(volume, path, None, lambda other: journal_events(volume, other)):
        other = found['record']
        if other['inode'] == inode:
            continue
        for item in path_history(volume, other, volume['paths'].get(other['inode'], []), journal_events(volume, other)):
            held_now = (item.get('path') or '').casefold() == path and item.get('end') is None
            if held_now and item.get('start') is not None and item.get('complete') and (
                    after is None or item['start'] > after + CREATE_TOLERANCE):
                moments.append(item['start'])
    return min(moments) if moments else None



def sysmon_writes(events, spans, paths):
    # The times of the Sysmon events 11 that wrote a file's content under one of its paths while it held that path ('spans',
    # see held_spans) - or, with no spans, under any of 'paths'. An event on a named stream is not a write of the content.
    if not spans and not paths:
        return []
    found = sysmon_evidence(events, [p for p, _, _ in spans] + list(paths), None, spans or None)
    return [parse_time(e['utc_time']) for e in found if e['event_id'] == 11 and not e.get('stream')]



def record_birth(rec, create):
    # When a file record came into being: the journal's record of its creation; without one, the later of its
    # $STANDARD_INFORMATION creation time - which robocopy sets to its source's - and the EARLIEST of its $FILE_NAME
    # creation times, which programs do not normally set and which a name added later does not move back (review of
    # the copy step: a robocopy copy passed as a file written as itself; the rule of time_stamp_anomalies).
    if create and parse_time(create['timestamp_utc']):
        return parse_time(create['timestamp_utc'])
    si = parse_time((rec.get('si_times') or {}).get('created'))
    named = [t for t in (parse_time((name.get('times') or {}).get('created')) for name in rec.get('names') or []) if t]
    stamps = [t for t in (si, min(named) if named else None) if t]
    return max(stamps) if stamps else None



def relative_facts(cand, when):
    # What a candidate was at the moment 'when' a file was created: there already, deleted already, with its present
    # last-write time already (a time set later was not the one a copy made then took over), and its path then.
    then = path_at(cand, when)
    covering = next((item for item in cand['_history'] if when is not None and covers(item, when)), None)
    # Where it was then is established by a dated record of the path (a move into the Recycle Bin, its $I record) or by
    # the journal's coverage; a path known only as the present one is an assumption. A file now in a Recycle Bin whose move
    # there is not recorded may have been sent there after the copy (review of the 3.6 fixes: it was excluded as 'in the
    # Recycle Bin then' when its $I record could not be read).
    recycled = [item['end'] for item in cand['_history'] if item.get('end') and item.get('recycle_index')]
    placed = (bool(covering and (covering.get('complete') or covering.get('start_known')))
              or any(when is not None and moved <= when for moved in recycled))
    binned = '/$recycle.bin/' in then.casefold()
    return {'path_then': then, 'name_then': base_name(then), 'path_then_assumed': not (covering or {}).get('complete'),
            # It held this content from its creation, or from the write that brought the content in (see copy_candidate).
            'before': bool(cand['_born'] and when and max(t for t in (cand['_born'], cand.get('_content_from')) if t) < when),
            'deleted_before': bool(when and ((cand['_died'] and cand['_died'] < when)
                                             or (cand.get('_gone_by') and cand['_gone_by'] < when))),
            'time_set_after': bool(cand['_set_at'] and when and cand['_set_at'] > when),
            'in_recycle_bin_then': binned and placed, 'bin_then_unknown': binned and not placed}



def existed_then(cand, when, name, small):
    # True when a file created at 'when' under 'name' can have been copied from this candidate: it was there, not yet
    # deleted, already carried the last-write time, was not in a Recycle Bin (whose files Explorer does not copy), and -
    # for a file under 64 bytes - had the same name then.
    facts = relative_facts(cand, when)
    return (facts['before'] and not facts['deleted_before'] and not facts['time_set_after'] and not facts['in_recycle_bin_then']
            and (not small or names_agree(name, facts['name_then'])))



def undecidable(there, mark):
    # True when no candidate may be taken: this file's mark, or the content or the mark of one of the files it can have come
    # from, could not be read - the one not read may be the source, or may rule another out. (A write recorded at the path of
    # one of them that may be its own or a later file's is weighed by copy_sources: it leaves the choice open only when the
    # two readings choose differently.)
    return mark is None or any(c.get('unreadable') or c.get('mark') is None for c in there)



def readings(cand):
    # The ways the writes Sysmon records at the last path of a deleted candidate after its last-write time - each its own or
    # another file's (content_dating) - can be read, as the candidate each reading makes (review of the 3.6 round: only
    # 'none of them' and 'all of them' were weighed). That path is the one it had when it was deleted, so a write there that
    # is not its own came after its deletion or before it came there: its own writes run up to one of them (its content
    # then came in at that one) and the next is a later file's, after its deletion; or
    # none is its own, and it was deleted before one of them or came there after all of them.
    # (Whether it was written as itself does not change in a reading of its own write: the reading in which it was gone by
    # then makes the choice open already wherever that would tell.)
    times = cand.get('_doubtful') or []
    own = lambda t: dict(cand, _content_from=max(x for x in (cand.get('_content_from'), t) if x))
    gone = lambda c, t: dict(c, _gone_by=min(x for x in (c.get('_gone_by'), t - CREATE_TOLERANCE) if x))
    found = [cand] + [gone(cand, t) for t in times]
    for i, t in enumerate(times):
        found.append(gone(own(t), times[i + 1]) if i + 1 < len(times) else own(t))
    return found



def undecided_reason(there, mark):
    # Why no source is taken among the files a copy can have come from, in words: this file's mark, or the content or the
    # mark of some of them, could not be read.
    if mark is None:
        return "this file's own Mark-of-the-Web could not be read"
    content = sum(1 for c in there if c.get('unreadable'))
    marks = sum(1 for c in there if not c.get('unreadable') and c.get('mark') is None)
    if len(there) == 1:
        return 'its content could not be read' if content else 'its Mark-of-the-Web could not be read'
    parts = ([f'the content of {content} of them' ] if content else []) + ([f'the Mark-of-the-Web of {marks} of them'] if marks else [])
    return ' and '.join(parts) + ' could not be read'



def doubt_reason(weighed, capped):
    # Why no source is taken when writes recorded at the last path of files it can have come from may be their own or a later
    # file's, and the readings of them choose differently - or are more than READINGS (copy_sources) - in words, naming the
    # file when it is one (review of the 3.6 round: 'its path' named the one file there, which had no such write).
    one = (weighed[0].get('path_then') or weighed[0]['where']) if len(weighed) == 1 else None
    where = f'the path of {one}' if one else f'the path of each of {len(weighed)} files it can have come from'
    return (f'Sysmon records a write at {where} after its last-write time, which may be its own or that of a later file at that '
            'path (when it left the path is not recorded)'
            + ('; the readings of those writes are too many to weigh' if capped else ''))



def copy_choice(pool, when, name, mark, small, depth=0):
    # The candidate a file created at 'when' under 'name', carrying the mark 'mark', was copied from - or None - with the
    # candidates it can have been copied from at all and those ruled out by their mark. Nothing records which file a copy
    # was made from, so one is taken only when no other explanation is left (review of the 3.6 copy step: a decoy written
    # as itself was taken over the true source when that source was itself an extraction):
    #  * the one file of them written as itself, when every other one is a later copy of it (created after it); or
    #  * the only file there was, when it is itself a copy whose own source is established in the same way (a copy of a
    #    copy). A single candidate that is a copy of something no longer on the image - a stick both were copied from, an
    #    archive member extracted twice - is not followed: that common source explains both as well.
    # A copy keeps its source's Mark-of-the-Web, so a file whose mark differs from this one's is not its source; when this
    # file's mark could not be read, or a candidate's content could not be read, none is taken.
    present = [c for c in pool if existed_then(c, when, name, small)]
    # A mark that could not be read - this file's or a candidate's - is unknown, not different (review of the 3.6 fixes: an
    # unreadable stream read as 'no Mark-of-the-Web' and ruled the true source out).
    there = [c for c in present if mark is None or c.get('unreadable') or c.get('mark') is None or c.get('mark') == mark]
    differs = [c for c in present if c not in there]
    if undecidable(there, mark):
        return None, there, differs
    originals = [c for c in there if c['original']]
    if len(originals) == 1:
        first = originals[0]
        rest = [c for c in there if c is not first]
        if all(held_from(c) and held_from(first) and held_from(c) > held_from(first) for c in rest):
            return first, there, differs
        return None, there, differs
    if not originals and len(there) == 1 and depth < 4:
        only = there[0]
        source, _, _ = copy_choice([c for c in pool if c is not only], held_from(only), only['first_name'], only['mark'], small,
                                   depth + 1)
        if source is not None:
            return only, there, differs
    return None, there, differs



def copy_sources(ctx, ev, recorded_mark=None):
    # Look for the file this one was copied from (3.6). Applies only to a file whose content is older than its record
    # (its last-write time earlier than the journal's record of its creation, else than its $STANDARD_INFORMATION
    # creation time): a copy, a move from another volume, an extraction, or times set by a program. Every record of the
    # case with the same size and the same last-write time is a candidate; its content must be identical. A file of
    # fewer than 64 bytes must also have had the same name (or Explorer's '<name> - Copy<ext>'): a few bytes say little
    # about identity (the rule archive members follow). copy_choice decides which, if any, is the source. Returns None
    # when the search does not apply, else {'chosen', 'existed', 'unresolved', 'copies', 'mark_differs', 'gone',
    # 'set_later', 'binned', 'name_differs', 'unreadable', 'candidates', ...}.
    node = ev['node']
    record = node['record']
    if record is None or not ev['sha256'] or not ev['size']:
        return None
    modified = (record.get('si_times') or {}).get('modified')
    # When the file came into being: the journal, else the later of its $STANDARD_INFORMATION and earliest $FILE_NAME
    # creation times - a copier that keeps its source's creation time leaves only the latter (review of the copy step).
    created = record_birth(record, ev['life']['create_event'])
    # The moment the copy was made: its creation, or - for a copy made over an existing file - the later write that brought
    # the content in. The source must have existed, with its time and mark, at THAT moment (review of the 3.6 fixes: a
    # backup deleted between the creation and the overwrite was still taken, and a copy of it made in between was not).
    arrived = content_arrival(ctx, ev)[0]
    written_later = bool(arrived and created and arrived - created > CREATE_TOLERANCE)
    moment = arrived if written_later else created
    # A content older than the write that brought it in, though not older than the record - copied over the file from one
    # written after it was created, or by a copier that kept its source's creation time too - is a copy's as well (final
    # check of the 3.6 fixes: such a file was 'Created by' its first writer, and such a source was not followed).
    stamp = parse_time(modified)
    predates_arrival = bool(written_later and stamp and stamp < arrived - CREATE_TOLERANCE)
    if not (ev.get('content_predates_record') or predates_arrival):
        return None
    wanted = first_name(ev)
    found = []
    for volume in case_volumes(ctx):
        for inode in sorted(copy_index(volume).get((ev['size'], modified), [])):
            if volume is ctx['volume'] and inode == node['inode']:
                continue
            cand = copy_candidate(ctx, volume, volume['records'][inode], ev, moment)
            if cand is not None:
                found.append(cand)
    small = ev['size'] < SMALL_FILE
    for cand in found:
        cand['same_name'] = names_agree(wanted, cand['name_then'])
        # 3.7 (check of the review of the team's 3.6.1 reports, SK2): the name itself, apart from the name Explorer gives a copy.
        cand['exact_name'] = bool(cand['name_then']) and str(wanted or '').casefold() == str(cand['name_then']).casefold()
    mark = mark_signature(ev.get('zone') or {})
    if mark == '' and recorded_mark:
        # The file carries no mark now, but Sysmon recorded one written onto it: which mark it carried when it was copied is not
        # known, so marks do not tell the candidates apart (review of the 3.6.1 change: an unblocked copy of an extracted file
        # lost its 'copy possible' and became a corroborated extraction).
        mark = None
    chosen, there, differs = copy_choice(found, moment, wanted, mark, small)
    # A write at the path of a deleted candidate that may be its own or a later file's: the choice stands when both readings
    # make the same one, and is left open when they differ (review of the 3.6 round: any such write blocked the choice, also
    # where the records decide it either way).
    doubt = None
    # Readings only date a candidate's content later or end it sooner, and change no mark, no time set later and no name: one
    # that held the content only after this file was made, or that those rule out, matters in none, and a unique original
    # with no such write stays the one in each (review of the 3.6 round, twice: those were weighed, and their number left a
    # decided choice open).
    can_be = lambda c: (c['before'] and not c['time_set_after'] and (c['same_name'] or not small)
                        and (mark is None or c.get('mark') is None or c.get('mark') == mark))
    weighed = [c for c in found if c.get('_doubtful') and can_be(c)]
    settled = chosen is not None and chosen['original'] and not chosen.get('_doubtful')
    if weighed and not settled:
        # Every reading of every such candidate, together (readings): the choice stands only when each makes the same one,
        # and more than READINGS of them leave it open as well.
        ident = lambda c: (str(c['volume']), str(c['mft_reference'])) if c is not None else None
        options = [readings(c) if any(c is w for w in weighed) else [c] for c in found]
        capped = math.prod(len(o) for o in options) > READINGS
        same = not capped and all(
            ident(copy_choice(list(pool), moment, wanted, mark, small)[0]) == ident(chosen) for pool in itertools.product(*options))
        if not same:
            doubt, chosen = doubt_reason(weighed, capped), None
    order = lambda c: (c['created_utc'] or '', str(c['mft_reference']))
    there = sorted(there, key=order)
    readable = [c for c in there if not c.get('unreadable')]
    blocked = chosen is None and bool(there) and (undecidable(there, mark) or bool(doubt))
    usable = [c for c in found if (c['same_name'] or not small) and not c.get('unreadable')]
    through = False
    lost_open = False
    if chosen is None and not there:
        # No file of that content and time existed when this one was made, but one written as itself had been deleted
        # shortly before: the content is that file's, and it reached this file through a copy that is no longer on the image
        # (review of the copy step: the copy was said to be made 'from' a file deleted before it).
        # Both marks must have been read: two that could not be are unknown, not the same (final check of the 3.6 fixes).
        # Not where a write at the path of a file it can have come from may be its own: the readings of it may not agree
        # (review of the 3.6 round), and that is said.
        lost = [c for c in usable if c['before'] and c['deleted_before'] and not c['time_set_after'] and mark is not None
                and c.get('mark') is not None and c.get('mark') == mark]
        if len(lost) == 1 and lost[0]['original'] and weighed:
            doubt, lost_open = doubt or doubt_reason(weighed, False), lost[0]
        elif len(lost) == 1 and lost[0]['original']:
            chosen, through = lost[0], True
    return {'chosen': chosen, 'existed': there, 'through_a_lost_copy': through,
            # Every file it can have come from, those not read included (review of the 3.6 fixes: a readable source beside
            # an unreadable one was counted as one of one, and the verdict said that none was found).
            'unresolved': there if chosen is None and len(there) > 1 else [],
            'copies': [c for c in readable if c is not chosen] if (chosen is not None or len(there) == 1) and not blocked else [],
            'undecided': ((doubt if doubt and not undecidable(there, mark) else undecided_reason(there, mark)) if blocked else
                          doubt if lost_open else None),
            'mark_differs': sorted(differs, key=order),
            'gone': sorted([c for c in usable if c['before'] and c['deleted_before'] and c is not chosen], key=order),
            'set_later': sorted([c for c in usable if c['before'] and not c['deleted_before'] and c['time_set_after']], key=order),
            'binned': sorted([c for c in usable if c['before'] and not c['deleted_before'] and c['in_recycle_bin_then']
                              and not c['time_set_after']], key=order),
            'name_differs': sorted([c for c in found if small and not c['same_name'] and not c.get('unreadable')], key=order),
            # Only files there when the copy was made (review of the 3.6 fixes: one deleted before, or created after, was
            # offered as 'it may be the source').
            'unreadable': [c for c in there if c.get('unreadable')],
            'candidates': len(found), 'name_at_creation': wanted, 'modified_utc': modified,
            'created_utc': created.isoformat() if created else None, 'written_later': written_later,
            'moment_utc': moment.isoformat() if moment else None,
            'predates_arrival': predates_arrival and not ev.get('content_predates_record'),
            # The file deleted before that it may come from through a lost copy, when that is left open (review of the round).
            'lost_open': lost_open or None}



def copy_entry(cand):
    # One candidate source as the report lists it: where it is and was, whether it was written as itself, when it came
    # into being, whether it was deleted or its time set later - the facts the choice between candidates rests on.
    return {'where': cand['where'], 'path_then': cand.get('path_then'), 'paths': cand['paths'],
            'mft_reference': cand['mft_reference'], 'volume': cand['volume'], 'allocated': cand['allocated'],
            'created_utc': cand.get('created_utc'), 'created_from': cand.get('created_from'), 'deleted_utc': cand.get('deleted_utc'),
            'deleted_by_utc': cand.get('deleted_by_utc'),
            'time_set_utc': cand.get('time_set_utc'), 'name_then': cand.get('name_then'), 'same_name': cand.get('same_name'),
            'exact_name': cand.get('exact_name'),
            'original': cand.get('original'), 'time_set': bool(cand.get('time_set')), 'unreadable': cand.get('unreadable'),
            'content_written_utc': cand.get('content_written_utc'), 'content_doubtful_utc': cand.get('content_doubtful_utc'),
            'carries_a_mark': bool(cand.get('mark')), 'mark_unread': cand.get('mark') is None and not cand.get('unreadable'),
            'in_recycle_bin_then': cand.get('in_recycle_bin_then'), 'bin_then_unknown': cand.get('bin_then_unknown')}



def content_arrival(ctx, ev):
    # The write that brought in the content a file holds now: (time, how that is known, the process Sysmon recorded making
    # it or None). A copy keeps its source's last-write time, so the copy was the record's last write to its content. When
    # that came after the record's creation - a copy made over an existing file ('Replace', copy /y, robocopy) - it is not
    # the creation, and the program that created the record is not the one that copied (review of the copy step). The
    # journal's records of the creating open all carry FILE_CREATE, so a long copy's own records are not a later write.
    created, basis, _ = creation_moment(ev)
    # A write to a named stream - the mark Explorer copies at the end of a copy, a sync client's data added later - is not a
    # write of the content (final check of the 3.6 fixes: it moved the moment of the copy and named the wrong writer).
    writes = [e for e in ev['download']['sysmon'] if e['event_id'] == 11 and not e.get('stream') and parse_time(e['utc_time'])]
    later = [(parse_time(e['timestamp_utc']), f"the journal's record of a write to its content (USN {e.get('usn')})")
             for e in ev['history']['events'] if e['reason'] & 0x7 and not e['reason'] & 0x100 and parse_time(e['timestamp_utc'])
             and (created is None or parse_time(e['timestamp_utc']) > created + CREATE_TOLERANCE)]
    later += [(parse_time(e['utc_time']), 'Sysmon event 11') for e in writes
              if created is None or parse_time(e['utc_time']) > created + CREATE_TOLERANCE]
    if not later:
        writer = creator_of(ctx, ev['download']['sysmon'], ev['life']['lifetime'])
        if writer and parse_time(writer['eid11']['utc_time']):
            return parse_time(writer['eid11']['utc_time']), 'Sysmon event 11', writer
        return created, basis, writer
    when, how = max(later, key=lambda item: item[0])
    # Sysmon logs event 11 when the file is opened for the write; the journal's records of that open run on to its close,
    # which for a large copy comes seconds later (review of the 3.6 fixes: a copy whose records ran 3 s past Explorer's
    # event 11 was 'by a program that is not recorded'). The event is looked for from the start of that open.
    start = open_start(ev['history']['events'], when)
    near = [e for e in writes if start - CREATE_TOLERANCE <= parse_time(e['utc_time']) <= when + CREATE_TOLERANCE]
    if near:
        writer = writer_from_event(ctx, max(near, key=lambda e: parse_time(e['utc_time'])))
        return parse_time(writer['eid11']['utc_time']), 'Sysmon event 11', writer
    # Without Sysmon's record, the write is dated by the first record of that open that changed the content: its last write
    # falls anywhere from there to the close, and a last-write time within that span is not older than the write (review of
    # the 3.6 round: a file held open 30 s past its last write was 'older than that write', as a copy over it is).
    first = min((item for item in later if start - CREATE_TOLERANCE <= item[0] <= when), key=lambda item: item[0])
    return first[0], first[1], None



def open_start(events, when):
    # The time of the first journal record of the open that wrote at 'when': the records of one open run from the first
    # record after a CLOSE up to the next CLOSE (USN order). 'when' itself when the journal holds nothing earlier.
    start, closed = when, True
    for event in sorted(events, key=lambda e: (e.get('usn') or 0, e.get('timestamp_utc') or '')):
        stamp = parse_time(event['timestamp_utc'])
        if stamp is None or stamp > when:
            continue
        if closed:
            start = stamp
        closed = bool(event['reason'] & 0x80000000)
    return min(start, when)



def copier_claims(kind, name, creator=None, named=True):
    # What a copy step states about the program that wrote the copy, by how its write relates to the file's creation
    # (write_kind): the creation, a write the creation of which is not confirmed, or an overwrite of a file that existed.
    # 'creator' names the program Sysmon recorded creating the file, for an overwrite (review of the 3.6 fixes: the step
    # said no program was recorded creating it beside Sysmon's record of Word doing so).
    write = kind['write_utc']
    # Event 11 names the program - or, when it carries none, records only that a process wrote (review of the 3.6 fixes).
    names = 'Sysmon event 11 names the program' if named else 'Sysmon event 11 records the write but not the program'
    if kind['kind'] == 'created':
        return [{'claim': f'{name} wrote this file when its record was created ({write})', 'label': 'directly recorded',
                 'basis': f'{names}; the journal records the creation of the record at the same moment'}]
    if kind['kind'] == 'agrees':
        return [{'claim': f'{name} wrote this file at {write}, the moment of its creation', 'label': 'directly recorded',
                 'basis': f'{names}; no journal record of the creation survives, and the creation time '
                          'in $STANDARD_INFORMATION (which a program can set) is the moment of the write'}]
    wrote = {'claim': f'{name} wrote this content into the file at {write}', 'label': 'directly recorded',
             'basis': f'{names}; it is logged when a file is created and when it is overwritten'}
    before = {'claim': 'what the file held before this write is not recorded', 'label': 'indeterminate',
              'basis': 'an overwrite leaves no record of the content it replaced'}
    if kind['kind'] == 'overwrite' and creator and creator['at'] == 'journal' and creator['program']:
        return [existed_before(kind), wrote,
                {'claim': f"{creator['program']} created the file at {kind['create_utc']}", 'label': 'directly recorded',
                 'basis': "Sysmon event 11 names the program, at the moment of the journal's record of the creation"}, before]
    if kind['kind'] == 'overwrite' and creator and creator['at'] == 'journal':
        return [existed_before(kind), wrote,
                {'claim': 'which program created the file is not recorded', 'label': 'indeterminate',
                 'basis': "Sysmon event 11 records the creation, at the moment of the journal's record of it, but not the program"},
                before]
    if kind['kind'] == 'overwrite' and creator and creator['program']:
        # At the $STANDARD_INFORMATION creation time, as the 'agrees' rule of write_kind reads it for a creator step (final
        # check of the 3.6 fixes: the two steps said different things of the same records).
        return [existed_before(kind), wrote,
                {'claim': f"{creator['program']} created the file at {creator['time_utc']}", 'label': 'directly recorded',
                 'basis': "Sysmon event 11 names the program, at the file's $STANDARD_INFORMATION creation time (which a program "
                          'can set); no journal record of the creation survives'}, before]
    if kind['kind'] == 'overwrite' and creator:
        return [existed_before(kind), wrote,
                {'claim': 'which program created the file is not recorded', 'label': 'indeterminate',
                 'basis': f"Sysmon event 11 records a write at the file's $STANDARD_INFORMATION creation time "
                          f"({creator['time_utc']}), but not the program; no journal record of the creation survives"}, before]
    if kind['kind'] == 'overwrite':
        return [existed_before(kind), wrote,
                {'claim': 'which program created the file, and what it held before, is not recorded', 'label': 'indeterminate',
                 'basis': 'no Sysmon event 11 records the creation'}]
    if kind['kind'] == 'unconfirmed':
        return [wrote, {'claim': 'whether that write created the file is not established', 'label': 'inferred',
                        'basis': "no journal record of the creation survives, and the file's $STANDARD_INFORMATION creation time "
                                 f"({kind['si_created_utc']}) differs from the write - which a copier that keeps its source's "
                                 'creation time also leaves'}]
    if kind['kind'] == 'unrecorded':
        return [wrote, {'claim': 'whether that write created the file is not established', 'label': 'inferred',
                        'basis': unrecorded_basis(kind)}]
    return [wrote]



def creator_at_creation(ev, writer):
    # What Sysmon recorded of the creation of a file that was later overwritten: an event 11 other than the overwriting one,
    # at the moment of the journal's record of the creation - or, without one, at the file's $STANDARD_INFORMATION creation
    # time, which cannot show that the write was the creation. {'program': its name or None when the event names none,
    # 'at': 'journal' or 'si'}; None when no such event exists (final check of the 3.6 fixes: an event that named no
    # program, or lay at the $SI time, was reported as no event at all).
    made = ev.get('creator')
    if not made or (writer and made['eid11'] is writer['eid11']):
        return None
    create = ev['life']['create_event']
    if create:
        t_create, at = parse_time(create['timestamp_utc']), 'journal'
    else:
        t_create, at = parse_time(((ev['node']['record'] or {}).get('si_times') or {}).get('created')), 'si'
    t_made = parse_time(made['eid11']['utc_time'])
    if t_create is None or t_made is None or abs(t_made - t_create) > CREATE_TOLERANCE:
        return None
    return {'program': (base_name(made['image']) or made['image']) if made.get('image') else None, 'at': at,
            'time_utc': t_create.isoformat()}



def copy_rules(ev):
    # The rules by which the copy search takes a file as the one a copy was made from, in words (3.7): what the claim of a
    # copy step names its source by. A file under 64 bytes must also have had the same name (or the name Explorer gives a
    # copy).
    # Worded as the limitation 'copies' words the rules (check of the 3.7 change: a list of its own left out what the search
    # also requires, and Explorer's copy name).
    small = ev.get('size') is not None and ev['size'] < SMALL_FILE
    return ('by the rules for copies (identical content and last-write time; it held that content when the copy was made, carried '
            'that time then, was not in a Recycle Bin then by any record and carries the same Mark-of-the-Web'
            + (f'; this file being under {SMALL_FILE} bytes, it had the same name or the name Explorer gives a copy' if small else '')
            + ')')



def set_aside(found):
    # The files of the content and last-write time of a copy that the rules set aside - in a Recycle Bin then, under another
    # name (a small file), with another Mark-of-the-Web - counted for the claim (3.7: "the only file of that content and time"
    # was said beside them); each is listed among the other explanations. '' when there are none.
    count = sum(len(found.get(key) or []) for key in ('binned', 'name_differs', 'mark_differs'))
    return (f'; {count} other file(s) with that content and last-write time are set aside by those rules (see the other '
            'explanations)') if count else ''



def copy_hop(ctx, ev, found):
    # The step "this file is a copy of an earlier file": the program that wrote the copy when Sysmon recorded it (the
    # record's LAST event 11: a copy keeps its source's last-write time, so its write was the last one), how that write
    # relates to the record's creation, and the source - the file copy_choice settled on. The step is 'inferred': no record
    # states that a copy was made. What it rests on is listed per claim, so the label of each part can be checked (review
    # of 3.5.0: one label for a step that makes several claims).
    chosen = found['chosen']
    when, when_basis, writer = content_arrival(ctx, ev)
    then, now = chosen['path_then'] or chosen['where'], chosen['where']
    volume = chosen['volume'] or {}
    locators, families, notes, claims = [], ['copy_match'], [], []
    kind = write_kind(ev, writer) if writer else None
    name = (base_name(writer['image']) or writer['image']) if writer and writer.get('image') else 'a process whose program is not recorded'
    created, _, _ = creation_moment(ev)
    later_write = bool(when and created and when - created > CREATE_TOLERANCE)
    if writer:
        locators.append(writer['eid11']['locator'])
        if writer['eid1_locator']:
            locators.append(writer['eid1_locator'])
        families.append('sysmon')
        if kind['kind'] == 'created':
            families.append('usn')
            if journal_locator(ev['life'].get('create_event'), ev):
                locators.append(journal_locator(ev['life']['create_event'], ev))
        maker = creator_at_creation(ev, writer) if kind['kind'] == 'overwrite' else None
        claims += copier_claims(kind, name, maker, named=bool(writer.get('image')))
        if kind['kind'] == 'overwrite':
            notes.append((f"The journal records this file's creation at {kind['create_utc']}" if kind.get('because') == 'creation' else
                          f"The journal records an overwrite of this file at {kind['overwrite_utc']} and no creation")
                         + (f" (by {maker['program']}, as Sysmon records)" if maker and maker['at'] == 'journal' and maker['program']
                            else f"; Sysmon records {maker['program']} writing it at its $STANDARD_INFORMATION creation time "
                                 f"({maker['time_utc']})" if maker and maker['program'] else '')
                         + f"; {name} copied this content into it at {kind['write_utc']}. "
                         + ('What it held before is not recorded.' if maker and maker['program'] else
                            'Which program created the file, and what it held before, is not recorded.'))
    elif later_write:
        # No program is recorded, but the journal shows the content was written into the file after its creation.
        create = ev['life']['create_event']
        if create:
            claims.append(existed_before({'because': 'creation', 'create_utc': create['timestamp_utc'], 'create_usn': create.get('usn')}))
        claims.append({'claim': f'its present content was written into it at {when.isoformat()}; the program is not recorded',
                       'label': 'directly recorded', 'basis': when_basis})
    locators.append({'artifact': '$MFT', 'reference': chosen['mft_reference'], 'attribute': '$STANDARD_INFORMATION',
                     'paths': chosen['paths'], 'record_allocated': chosen['allocated'], 'volume_offset': volume.get('offset')})
    claims.append({'claim': f"its content and last-write time are those of {then}",
                   'label': 'directly recorded',
                   'basis': f"identical SHA-256 ({ev['sha256']}), size ({ev['size']} bytes) and $STANDARD_INFORMATION last-write "
                            f"time ({found['modified_utc']}) in both records"
                            + (', and the same name' if chosen.get('exact_name') else
                               f", and the name Explorer gives a copy of it ('{base_name((ev['node']['paths'] or ['?'])[0])}')"
                               if chosen['same_name'] else '')})
    others = [c for c in found['existed'] if c is not chosen]
    how = ('was written as itself' if chosen['original'] else 'is a copy whose own source is established in the same way')
    # When it came to hold the content: its creation, or the write that brought the content in (review of the 3.6 round: the
    # creation time a copier had carried over was given).
    since = chosen['content_written_utc'] if written_in_later(chosen) else chosen['created_utc']
    # 3.7 (review of the team's 3.6.1 reports, point A): the source is the one file the search can take by its rules, not "the
    # only file of that content and time" - files of that content and time that the rules set aside are counted, and listed
    # among the other explanations.
    rules, aside = copy_rules(ev), set_aside(found)
    if found.get('through_a_lost_copy'):
        before = 'its present content was written into this file' if found.get('written_later') else 'this file was created'
        notes.append(f"{then} was deleted {deleted_when(chosen)}, before {before}: this file was made from a copy of it that is "
                     'no longer on the image.')
        claims.append({'claim': f'its content comes from {then}, through a copy of it that is no longer on the image', 'label': 'inferred',
                       'basis': 'no record states that a copy was made; a copy keeps the content and the last-write time of its '
                                f"source, {then} was written as itself ({chosen['created_utc']}), and no other file on the NTFS volumes "
                                f'of this image that were read that it can have come from {rules} is known' + aside})
    else:
        claims.append({'claim': f'it was copied from {then}', 'label': 'inferred',
                   'basis': 'no record states that a copy was made; a copy keeps the content, the last-write time and the '
                            f"alternate data streams of its source, and {then} {how} ({since})"
                                + (f"; the {len(others)} other file(s) on the NTFS volumes of this image that were read that it can "
                                   f'have come from {rules} are later copies of it' if others else
                                   f'; it is the only file on the NTFS volumes of this image that were read that it can have come from '
                                   f'{rules}') + aside})
    if now != then:
        notes.append(f'The source was at {then} when this file was made; it is now at {now}.')
    if chosen.get('bin_then_unknown'):
        notes.append(f'{then} is in a Recycle Bin now, and no record says when it was sent there (the journal holds no record of the '
                     'move and its $I record was not read): it may have been sent there after this file was made, as the source of a '
                     'copy often is, so it is not ruled out.')
    elif chosen.get('path_then_assumed'):
        notes.append(f'Where {base_name(then)} was when this file was made rests on the MFT, not on journal records (the journal does '
                     'not reach back that far).')
    if not chosen['allocated']:
        notes.append(f'{then} is a deleted file record; its content could still be read and is identical.')
    died, born = parse_time(chosen.get('deleted_utc')), parse_time(found.get('created_utc'))
    if died and born and timedelta(0) <= died - born <= MOVE_WINDOW and chosen['volume_object'] is not ctx['volume']:
        # Windows moves a file to another volume by copying it and deleting the original.
        notes.append(f"{then} was deleted {(died - born).total_seconds():.0f} s after this file was created, on another volume: "
                     'the file was probably moved here (a move to another volume is a copy followed by a deletion).')
    if writer and writer.get('image') and not is_os_component(writer['image']) and not is_browser_image(writer['image']):
        notes.append(f"{writer['image']} wrote the file; its content is that of {then}. The origin traced next is that of the "
                     'content; the program that copied it can be traced by selecting its own file.')
    over = bool(kind and kind['kind'] == 'overwrite') or (not writer and later_write)
    hop = {'kind': 'copy', 'relationship': ('content copied into an existing file from an earlier file' if over else
                                            'copied on this host from an earlier file')
                                           + (' by a process' if writer else ' (the copying program is not recorded)'),
           'label': 'inferred', 'families': families, 'copied_from': then, 'copied_from_now': now if now != then else None,
           'source_reference': chosen['mft_reference'],
           'source_volume': chosen['volume'], 'source_allocated': chosen['allocated'], 'source_created_utc': chosen['created_utc'],
           # 3.7 (check of the review of the team's 3.6.1 reports, A3): when the source's content was written after its creation,
           # the claim dates the source by that write - shown beside its creation.
           'source_content_written_utc': chosen['content_written_utc'] if written_in_later(chosen) else None,
           'source_created_from': chosen['created_from'], 'source_name': chosen['name_then'], 'same_name': chosen['same_name'],
           'source_written_as_itself': chosen['original'], 'through_a_lost_copy': bool(found.get('through_a_lost_copy')),
           'name_at_creation': found['name_at_creation'], 'modified_utc': found['modified_utc'],
           'copy_time_utc': when.isoformat() if when else None, 'copy_time_basis': when_basis,
           'write_kind': kind['kind'] if kind else None, 'overwrite': over,
           'creator_image': writer['image'] if writer else None, 'command_line': (writer or {}).get('command_line'),
           'process_guid': (writer or {}).get('process_guid'), 'parent_image': (writer or {}).get('parent_image'),
           'locators': locators, 'notes': notes, 'claims': claims, 'copy_search': copy_search_summary(found)}
    if not writer or not writer.get('image'):
        # No program is recorded - also when Sysmon's event 11 does not name one (review of the 3.6 fixes).
        copier_lead(ctx, ev, hop, when)
    return hop



def copier_lead(ctx, ev, hop, when):
    # With no record of the program that made a copy, the programs that ran when the content was copied in are still worth
    # naming - as a lead to who made it, never as a record of it (3.6). Looked for at the moment of the copy, not at the
    # record's creation, which is earlier for a copy made over an existing file (review of the copy step).
    created, _, key = creation_moment(ev)
    moment = None
    written = bool(when and created and when - created > CREATE_TOLERANCE)
    if written:
        moment = (when, hop.get('copy_time_basis') or 'the last recorded write', 'usn')
    associated, _, gaps = association_hop(ctx, ev, moment=moment, verb='written' if written else 'created')
    # What the lead rests on, and what is missing from it, is part of the step that names it (review of the 3.6 fixes: the
    # lead said it was the only program recorded as started while the gaps of that record were dropped).
    hop['writer_unknown_because'] = list(hop.get('writer_unknown_because') or []) + [gap for gap in gaps or []
                                                                                       if gap not in (hop.get('writer_unknown_because') or [])]
    if associated is not None and associated.get('statement'):
        # The programs the lead lists go with it, as with an association step, so that what a reader is shown can be counted
        # program by program (review of the 3.6 fixes: a lead of two programs was measured as one).
        hop['copier_lead'] = {'statement': associated['statement'], 'label': associated.get('label'),
                              'program': associated.get('associated_image'), 'basis': associated.get('association_basis'),
                              'candidates': associated.get('candidates') or [], 'candidate_count': associated.get('candidate_count'),
                              # The run it names, so that a reader - and the oracle - can tell it from another run of the same
                              # program (final check of the 3.6 fixes: only the name could be compared).
                              'run': associated.get('associated_run')}
        hop['notes'] = hop['notes'] + ['Which program made the copy is not recorded. ' + lead_intro(associated.get('association_basis'))
                                       + associated['statement']]



def copy_search_summary(found):
    # What the search for the source of a copy found, for the report: the files it weighed and why each was or was not
    # taken. Kept on the step (and in the JSON report) so the choice can be checked.
    listed = lambda key: [copy_entry(c) for c in found.get(key) or []]
    return {'name_at_creation': found['name_at_creation'], 'modified_utc': found['modified_utc'],
            'candidates': found['candidates'], 'chosen': copy_entry(found['chosen']) if found['chosen'] else None,
            'existed': listed('existed'), 'unresolved': listed('unresolved'), 'copies': listed('copies'), 'gone': listed('gone'),
            'set_later': listed('set_later'), 'binned': listed('binned'), 'name_differs': listed('name_differs'),
            'unreadable': listed('unreadable'), 'mark_differs': listed('mark_differs'),
            'written_later': bool(found.get('written_later')), 'moment_utc': found.get('moment_utc'),
            'undecided': found.get('undecided'), 'lost_open': copy_entry(found['lost_open']) if found.get('lost_open') else None}



def deleted_when(cand):
    # When a candidate was deleted, in words: at the time the journal records, or by the moment another file took the path
    # it last had (held_spans; review of the 3.6 round).
    if cand.get('deleted_utc'):
        return f"at {cand['deleted_utc']}"
    return f"by {cand.get('deleted_by_utc')} (another file took the path it last had then)"



def written_in_later(cand):
    # True when a recorded write brought a candidate's content in after the record came into being: a copy over it, or a copy
    # that kept the times. A write at its creation (the journal's record of it) is no such thing: an extraction leaves that
    # too (review of the 3.6 round: an extraction whose creation the journal records was called 'itself a copy').
    written, created = parse_time(cand.get('content_written_utc')), parse_time(cand.get('created_utc'))
    return bool(written and (created is None or written > created + CREATE_TOLERANCE))



def copy_state(cand):
    # What a candidate that is not written as itself is, in words: a copy whose content a later recorded write brought in, or
    # a copy or an extraction whose content is older than its record.
    return 'itself a copy' if written_in_later(cand) else 'itself a copy or an extraction'



def copy_basis(cand):
    # Why a candidate is taken for a copy, in words: the write the journal or Sysmon records bringing its content in after
    # its last-write time, or its content older than its record (final check of the 3.6 fixes: a candidate dated by such a
    # write was said to be older than its record, 'created' at the time a copier had carried over).
    if written_in_later(cand):
        return f"its content was written into it at {cand['content_written_utc']}, after its last-write time"
    return f"its content is older than its record, created {cand['created_utc']}"



def copy_alternatives(search):
    # The files a copy may also have been made from, as alternative explanations (from the summary of the search kept
    # on the step): several files it can have come from (the source unresolved), other copies of the same file, files of
    # the same content and time under another name (a small file), files whose content could not be read, and - as
    # context - files of that content deleted before it was made or whose time was set only later. The moment is the
    # file's creation, or the later write that brought its content in (a copy made over an existing file).
    if not search:
        return []
    chosen, lines = search.get('chosen'), []
    then = 'its present content was written into it' if search.get('written_later') else 'this file was created'
    made = 'its present content was written into this file' if search.get('written_later') else 'this file was made'
    unresolved = search.get('unresolved') or []
    unread = sum(1 for cand in unresolved if cand.get('unreadable'))
    if (search.get('undecided') or '').startswith("this file's own"):
        lines.append("This file's own Mark-of-the-Web could not be read: a copy keeps its source's marks, so without it the files of "
                     'that content and time cannot be told apart by them, and none is taken as the source.')
    existed = search.get('existed') or []
    if search.get('undecided') and len(existed) == 1 and not existed[0].get('unreadable'):
        # The one file it can have come from, not taken because a mark could not be read.
        lines.append(f"Copied from {existed[0].get('path_then') or existed[0]['where']}: the only file on the NTFS volumes of this image "
                     f"that were read that it can have come from by the rules for copies when {made}, but {search['undecided']}, so it "
                     'is not taken as the source.')
    for cand in unresolved:
        if cand.get('unreadable'):
            continue                      # named below, with the reason its content is not known
        state = ('written as itself' if cand.get('original') else
                 f"its last-write time was set at {cand.get('time_set_utc') or 'a moment the journal does not give'} (no write "
                 'left it)' if cand.get('time_set') else copy_state(cand))
        if cand.get('mark_unread'):
            state += ', its Mark-of-the-Web could not be read'
        if cand.get('bin_then_unknown'):
            state += ', now in a Recycle Bin - where it was then is not recorded'
        lines.append(f"Copied from {cand.get('path_then') or cand['where']} ({state}, created {cand['created_utc']}; identical content "
                     f"and last-write time): {len(unresolved)} such files existed when {made}"
                     + (f' ({unread} of them could not be read)' if unread else '')
                     + ', and nothing recorded tells which one it came from.')
    for cand in search.get('copies') or []:
        state = (f"its last-write time was set at {cand.get('time_set_utc') or 'a moment the journal does not give'} (no write left "
                 'it), so it is not taken as written as itself' if cand.get('time_set') else
                 f"{copy_state(cand)} ({copy_basis(cand)})")
        lines.append(f"Copied from {cand.get('path_then') or cand['where']} instead - {state} - with the same content and last-write "
                     'time' + (f"; it and this file may both have been made from {chosen.get('path_then') or chosen['where']}." if chosen
                               else '; this file and it may both come from a file that is no longer on the image.'))
    for cand in search.get('name_differs') or []:
        lines.append(f"{cand['where']} has the same content and last-write time under another name ('{cand['name_then']}'); with a "
                     'file this small that is not taken as the source.')
    for cand in search.get('unreadable') or []:
        lines.append(f"{cand['where']} has the same size and last-write time, but its content could not be read "
                     f"({cand['unreadable']}): it may be the source.")
    for cand in search.get('mark_differs') or []:
        lines.append(f"{cand.get('path_then') or cand['where']} has the same content and last-write time but "
                     + ('carries a Mark-of-the-Web this file does not' if cand.get('carries_a_mark') else
                        'no Mark-of-the-Web, which this file carries')
                     + ': a copy keeps its source\'s marks, so the two were not copied one from the other by a program that keeps them.')
    for cand in search.get('gone') or []:
        lines.append(f"{cand.get('path_then') or cand['where']} held the same content and last-write time and was deleted "
                     f"{deleted_when(cand)}, before {then}: this file may come from it through a copy that is no longer on the "
                     'image.')
    for cand in search.get('set_later') or []:
        lines.append(f"{cand['where']} has the same content and last-write time now, but that time was set at {cand['time_set_utc']}, "
                     f'after {then}: it did not carry it then, so this file was not copied from it.')
    for cand in search.get('binned') or []:
        lines.append(f"{cand.get('path_then') or cand['where']} has the same content and last-write time; it was in the Recycle Bin "
                     f'when {then}, and is not taken as its source.')
    return lines



def hop_alternatives(ctx, ev, hop):
    # Other ways the file may have arrived that the recorded evidence leaves open. Every entry points
    # at something that was observed; nothing is listed merely because it is conceivable, and nothing
    # is said to be excluded unless a record excludes it.
    kind, alternatives = hop.get('kind'), []
    if kind == 'acquisition' and hop.get('chosen') == 'ambiguous':
        alternatives += ['Downloaded by a browser in a private window (which leaves a Mark-of-the-Web without a URL and no history row).',
                         'Saved from an e-mail client (which writes the same URL-less Mark-of-the-Web).']
    if kind == 'acquisition' and (ev.get('email') or {}).get('families') and hop.get('chosen') not in ('webmail', 'conflict'):
        alternatives.append('E-mail evidence also exists for this content (' + ', '.join(ev['email']['families']) +
                            '): the same content may have reached the host by e-mail as well.')
    if kind == 'archive':
        for cand in hop.get('candidates') or []:
            if not cand.get('selected') and not cand.get('excluded') and not hop.get('unresolved_alternatives'):
                alternatives.append(f"Extracted from the identical copy {(cand.get('archive_paths') or ['?'])[0]} instead "
                                    f"(ranked lower because {cand.get('not_selected_because')}).")
        for option in hop.get('unresolved_alternatives') or []:
            alternatives.append(f"Extracted from {(option.get('archive_paths') or ['?'])[0]} (its own origin: {option.get('verdict')}).")
    if kind == 'creator' and image_name(hop.get('creator_image')) == 'explorer.exe':
        alternatives.append('Windows Explorer writes a file when it is copied, moved or extracted: the content may come from '
                            'another folder, another volume or removable media. The source is not recorded.')
    elif kind == 'creator' and image_name(hop.get('creator_image')) in COPYING_PROGRAMS:
        # 3.6: the other programs that copy files say the same (review of 3.5.0: only Explorer did).
        alternatives.append(f"{base_name(hop.get('creator_image'))} copies files: the content may come from another folder, "
                            'another volume, removable media or a network share. The source is not recorded.')
    if kind == 'creator' and hop.get('page_mark'):
        webview = image_name(hop.get('creator_image') or '') == 'msedgewebview2.exe'
        alternatives.append(f"Saved by the program that created it from {page_text(hop['page_mark'])}: its Mark-of-the-Web names that "
                            'page' + (' - msedgewebview2.exe is the web engine new Outlook shows that page in, and which application '
                                      'hosted this process is named only by its start event, which is not in the log' if webview else '')
                            + '.')
    elif kind == 'creator' and hop.get('email_inference'):
        alternatives.append('A file with the same name is associated with a mail client (name-only match, content not confirmed).')
    if kind == 'association':
        named = hop.get('associated_image')
        others = [c for c in hop.get('candidates') or [] if c['image'] != named and c['relation_kind'] != 'running']
        for cand in others[:5]:
            alternatives.append(f"{cand['image']} {cand['relation']} (recorded by {', '.join(cand['recorded_by'])}).")
        running = sum(1 for c in hop.get('candidates') or [] if c['relation_kind'] == 'running')
        if running:
            alternatives.append(f'{running} further program(s) are recorded as already running at that moment; any running '
                                'program can create a file.')
    if kind == 'email' and set(hop.get('families') or []) == {'mailbox'}:
        alternatives.append('The stored message carries identical content, which shows the content was e-mailed, not that this '
                            'copy was saved from that message: both may derive from a third source.')
    if kind == 'acquisition' and hop.get('rewritten_later'):
        alternatives.append('Its present content written over the downloaded file later by '
                            + (hop['rewritten_later'].get('program') or 'a program that is not recorded')
                            + ', from a file that is not identified (a copy keeps the content\'s last-write time): the records of the '
                            'download concern the content the file held before.')
    if kind == 'acquisition' and hop.get('writer_not_a_browser'):
        alternatives.append(f"Copied here with its Mark-of-the-Web by {hop['writer_not_a_browser']}, which Sysmon records writing the "
                            + ('mark' if hop.get('writer_wrote_mark_only') else 'file')
                            + ' and which this tool does not know as a browser: the mark is the only record of a download, and a '
                            'copy keeps it.')
    if kind == 'copy' and hop.get('email_alternative'):
        alternatives.append(f"Saved from an e-mail itself rather than copied: its content is also recorded as an attachment "
                            f"({', '.join(hop['email_alternative'])}) - evidence that follows the content, not this file.")
    if kind == 'copy' and hop.get('archive_alternative'):
        alternatives.append(f"Extracted from {hop['archive_alternative']} instead: a member of that archive holds the same content "
                            '(nothing else ties the file to it).')
    if kind == 'archive' and hop.get('creator_alternative'):
        named = base_name(hop['creator_alternative']) or hop['creator_alternative']
        # An overwrite is no creation, and an unconfirmed one is not said to be one (final check of the 3.6.1 changes: "Sysmon
        # records it creating the file" of a write the journal shows was not the creation).
        how = hop.get('creator_alternative_write')
        lead = (f"Created by {named} instead: Sysmon records it creating the file" if how in (None, 'created', 'agrees') else
                f"Written by {named} instead: Sysmon records it writing the file, a write the journal shows was not the file's "
                'creation' if how == 'overwrite' else
                f"Created by {named} instead: Sysmon records it writing the file, whose creation at that moment is not confirmed")
        alternatives.append(f"{lead}, identical content is all that ties the file to the archive, and {named} is not a program this "
                            'tool knows to extract archives.')
    if kind == 'email' and hop.get('archive_alternative'):
        alternatives.append(f"Extracted from {hop['archive_alternative']} instead: a member of that archive holds the same content "
                            '(nothing else ties the file to it).')
    if kind == 'creator' and hop.get('archive_alternative'):
        alternatives.append(f"Extracted from {hop['archive_alternative']} instead: a member of that archive holds the same content "
                            f"(nothing else ties the file to it; {base_name(hop.get('creator_image') or '') or 'the program'}, "
                            'recorded creating it, could have read that archive - a program this tool does not know as an extractor '
                            'is not recorded reading one).')
    search = hop.get('copy_search') or {}
    alternatives += copy_alternatives(search)
    # Records are numbered per volume: a file is the same only when volume AND reference agree (review of the 3.6 copy step).
    ident = lambda c: ((c.get('volume') or {}).get('offset') if isinstance(c.get('volume'), dict) else c.get('volume'),
                       str(c.get('mft_reference')))
    named = {ident(c) for key in ('chosen', 'existed', 'unresolved', 'copies', 'name_differs', 'unreadable', 'gone', 'set_later',
                                  'binned', 'mark_differs')
             for c in ([search.get(key)] if key == 'chosen' else search.get(key) or []) if c}
    # The files the step already names are left out before the list is cut and counted (review of the copy step: a named
    # source ranked sixth was counted among the 'further files').
    found, total, uncompared, other_name = content_twins(ctx, ev, limit=10 ** 9, exclude=named)
    # 3.7 (audit of the team's 3.6.1 reports, AU14): beside a save from a mail page, new Outlook's web cache holding the same
    # bytes records the web engine's own fetches of the content - it bears out the step and is noted with it, not offered as
    # another explanation, nor counted among the files of identical content.
    cached = ([twin for twin in found if WEBVIEW_CACHE.search(((twin['paths'] or ['?'])[0]).casefold())]
              if hop.get('saved_from_pages') else [])
    if cached:
        found = [twin for twin in found if not any(twin is entry for entry in cached)]
        total -= len(cached)
        hop['notes'] = (hop.get('notes') or []) + [cache_note(cached)]
    twins = found[:5]
    # The journals of the volumes these files are on dated them (kept or dropped by their creation and deletion): their gaps
    # bear on the step (review of the 3.6 fixes, LCG-6) - for every such file, not only the five listed (final check of the
    # 3.6 fixes). Read by searched_volume_gaps, then dropped from the step.
    hop['twin_volumes'] = sorted({(twin.get('volume') or {}).get('offset') for twin in found}, key=str)
    for twin in twins:
        state = '' if twin['allocated'] else ' (deleted record)'
        where = (twin['paths'] or ['?'])[0]
        if WEBVIEW_CACHE.search(where.casefold()):
            # New Outlook's web cache holds the bytes its web engine fetched, not a file a user copies (verification of the
            # 3.6.1 change: listed as a possible copy source).
            alternatives.append(f"Identical content is in new Outlook's web cache at {where}{state}, a cache file created "
                                f"{twin['created_utc']}: the bytes its web engine (WebView2) fetched - a cache entry, not a file a "
                                "user copies; the address they came from is normally recorded in the cache's entry records (the "
                                "data_N block files of Cache_Data, reached through its index file; an f_ file need not still have "
                                "one), which this tool does not read.")
            continue
        if hop.get('kind') == 'copy' and hop.get('copy_search'):
            # 3.7: beside a copy step every file the copy search named is left out above, so a file listed here has another
            # (or no readable) last-write time now. That rules it out only if its time did not change after the copy (check of
            # the review of the team's 3.6.1 reports, A6: 'was not made from it' overstated).
            alternatives.append(f"Identical content already existed at {where}{state} since {twin['created_utc']}: its last-write "
                                f"time now ({twin.get('modified_utc') or 'not readable'}) is not this file's; a copy that keeps the "
                                'last-write time, as the one this step infers does, was made from it only if that time changed after '
                                'the copy. No record of a copy operation was found.')
            continue
        alternatives.append(f"Identical content already existed at {where}{state} since "
                            f"{twin['created_utc']}: a copy made from that file would leave the same content. No record of a "
                            'copy operation was found.')
    if total > len(twins):
        alternatives.append(f'{total - len(twins)} further file(s) with identical, earlier content exist in the image.')
    if uncompared:
        alternatives.append(f'{uncompared} further file(s) of the same size were not compared with this file (at most 200 are '
                            'compared, files that cannot be read are not, and hashing stops after 2 GiB); one of them may hold the '
                            'same content.')
    if other_name:
        alternatives.append(f'{other_name} further file(s) of this size under another name existed before it and were not compared '
                            f'with it: a file under {SMALL_FILE} bytes is compared only with files that had one of its names (so few bytes '
                            'are often the same by chance); one of them may hold the same content.')
    return alternatives



# The HTTP cache of new Outlook's WebView2 profile (Olk\EBWebView\<profile>\Cache\Cache_Data).
WEBVIEW_CACHE = re.compile(r'/microsoft/olk/ebwebview/[^/]+/cache/')



def label_basis(hop, contradictions):
    # Say in words why a hop carries its label, so the label can be checked against the documented
    # rule (EVIDENCE_MODEL.md): families that agree, a pattern only, a conflict, or an association.
    families = hop.get('families') or []
    kind, label = hop.get('kind'), hop.get('label')
    if kind == 'association' and hop.get('clock_changes') and label == 'indeterminate':
        return ('indeterminate: the system clock was changed around the creation of the file, so program starts cannot be '
                'placed in time against it')
    if kind == 'association' and hop.get('association_basis') == TIME_ONLY:
        return ('indeterminate: one program started shortly before the file was created, and nothing but the time connects '
                'the two; a coincidence in time does not say what created the file')
    if kind == 'association':
        return ('inferred: one program has a recorded tie to the file and ran when it appeared; nothing records which program '
                'wrote the file' if label == 'inferred' else
                'indeterminate: several programs are associated with the creation in time and none is tied to the file')
    if kind == 'copy':
        how = ('was written as itself' if hop.get('source_written_as_itself', True) else
               'is a copy whose own source is established')
        # Before the moment the copy was looked for: the creation, or the later write that brought the content in - an
        # overwrite, or a write whose creation is not confirmed (review of the 3.6 round: 'before this file was created' of
        # a source written after the file's creation, before that write).
        later = hop.get('overwrite') or (hop.get('copy_search') or {}).get('written_later')
        return ('inferred: no record states that this file was copied; it holds the content and the last-write time of '
                f"{hop.get('copied_from')}, which {how} before this file was " + ('written' if later else 'created'))
    if kind == 'acquisition' and hop.get('rewritten_later') and label == 'inferred':
        return ('inferred: the records of the download concern the file\'s earlier content: its present content, older than '
                'the write that brought it in, was written into it later by '
                + (hop['rewritten_later'].get('program') or 'a program that is not recorded'))
    if kind == 'acquisition' and hop.get('writer_not_a_browser') and label == 'inferred':
        return (f"inferred: the Mark-of-the-Web records a download of this content, but Sysmon records {hop['writer_not_a_browser']}, "
                'a program this tool does not know as a browser, writing '
                + ('its Mark-of-the-Web' if hop.get('writer_wrote_mark_only') else 'this file')
                + ' - a copy keeps the mark, so the download it names may be that of the file this one was copied from')
    if kind == 'acquisition' and 'sysmon' in (hop.get('uncounted') or []) and label == 'inferred':
        # The browser's own event 11 is the only record: it shows the browser writing the file, not a download (verification
        # of the 3.6 fixes, LCG-4).
        browsers = ', '.join(hop.get('browsers') or []) or 'a browser'
        marked = ('no history row records a download of it, and its Mark-of-the-Web gives the Internet zone without naming a '
                  'source' if hop.get('mark_without_url') else 'no history row or Mark-of-the-Web records a download of it')
        wrote = (f'Sysmon event 11 records {browsers} writing this file, which a browser does for a page it saves or prints as '
                 'well' if hop.get('browser_wrote_content', True) else
                 f"Sysmon records {browsers} writing a stream of this file other than its mark (SmartScreen's data, for one), which "
                 'is no record of the download')
        return f'inferred: {wrote}; {marked}'
    if kind == 'archive' and label == 'inferred' and not hop.get('archive_reference') and hop.get('extraction_recorded_by'):
        # The extraction is recorded, the archive is not identified (review of the 3.6.1 change: 'no record states it').
        named = base_name(hop.get('extractor_image') or '') or 'an extracting program'
        return f'inferred: {named} is recorded extracting it, but the archive it was extracted from is not identified'
    if (kind == 'archive' and label == 'inferred' and hop.get('member_hash') == 'match' and not hop.get('copy_possible')
            and not hop.get('extraction_recorded_by')):
        # 3.6.1: identical content is all that ties the file to the archive.
        writer = ('; ' + (base_name(hop.get('extractor_image') or '') or 'Explorer') + ', recorded writing it, copies and moves files '
                  'as well as extracting them' if 'sysmon_extractor' in (hop.get('uncounted') or []) else '')
        elsewhere = ' from this archive' if hop.get('mark_names_other') or hop.get('extractor_names_other') else ''
        return (f"inferred: no record states that this file was extracted{elsewhere}; its content is that of a member of the "
                f"archive (identical SHA-256), which shows where the content is found - a copy of an extracted file has it too{writer}")
    if kind == 'archive' and hop.get('copy_possible') and label == 'inferred':
        # The program named is the one recorded writing the file - Explorer or 7-Zip's file manager (review of the 3.6 fixes:
        # Explorer was named for a file 7zFM.exe wrote).
        named = base_name(hop.get('extractor_image') or '') or 'Explorer'
        writer = (f'{named}, recorded writing this file, copies files as well as extracting them'
                  if 'sysmon_extractor' in (hop.get('uncounted') or []) else 'no extracting program is recorded writing this file')
        return ('inferred: the content is that of an archive member, but an earlier file with the same content and last-write '
                f"time ({hop['copy_possible']}) exists, and nothing recorded shows an extraction rather than a copy of it ({writer})")
    if kind == 'archive' and label in ('corroborated', 'directly recorded') and hop.get('extraction_recorded_by'):
        # 3.7 (audit of the team's 3.6.1 reports, AU4): the label counts the records of the extraction; the member hash is the
        # other part of the statement (the content is that of the member), not a second kind of evidence that agrees.
        records = hop['extraction_recorded_by']
        hashed = ('; the member hash records the other part of the statement, that its content is that of the member'
                  if hop.get('member_hash') == 'match' else '')
        cited = (f"; {', '.join(hop['uncounted'])} is cited but not counted - "
                 f"{base_name(hop.get('extractor_image') or '') or 'Explorer'} copies and moves files as well as extracting them"
                 if hop.get('uncounted') else '')
        if label == 'corroborated':
            return f"corroborated: {len(records)} independent records of the extraction agree ({', '.join(records)}){hashed}{cited}"
        return f"directly recorded: one record of the extraction ({', '.join(records)}){hashed}{cited}"
    # Only a conflict makes a step indeterminate; an anomaly does not change the label (EVIDENCE_MODEL.md, section 4) and is
    # not the reason for it (review of the 3.6 labels).
    conflicts = [c for c in contradictions if c.get('kind') == 'conflict']
    if conflicts and label == 'indeterminate':
        return f'indeterminate: the evidence conflicts ({len(conflicts)} conflict(s) listed)'
    if kind == 'email' and hop.get('saved_from_pages') and label in ('corroborated', 'directly recorded', 'inferred'):
        # A save from a page states two things, each recorded once - the program that saved it (Sysmon) and the page (its mark):
        # two parts of one statement, not two kinds of evidence that agree (final check of the 3.6.1 changes: the generic
        # reasons counted them as two kinds, or said one kind beside two).
        page = hop['saved_from_pages'][0]
        others = ', '.join(f for f in families if f not in ('sysmon', 'zone_identifier')) or 'another Sysmon record of the mail client'
        saver = page.get('client') or ', '.join(hop.get('browsers') or [])
        if label == 'corroborated':
            return (f"corroborated: a record of the e-mail ({others}) agrees with the save from the page"
                    + (f" by {saver}" if saver else ''))
        if label == 'directly recorded' and saver:
            return (f"directly recorded: Sysmon records {saver} writing {hop.get('saver_wrote') or 'the file'} and its "
                    'Mark-of-the-Web names the page - two parts of one statement, each recorded once')
        if label == 'directly recorded':
            return (f"directly recorded: a record of the e-mail ({others}) beside the page's Mark-of-the-Web; the program that "
                    'saved it is ' + ('not identified' if page.get('recorded_writer') else 'not recorded'))
        return ("inferred: only the page's Mark-of-the-Web records the save; the program that saved it is "
                + ('not identified' if page.get('recorded_writer') else 'not recorded'))
    if hop.get('overwrite'):
        return 'indeterminate: the process wrote to a file that already existed; its creation is not attributed'
    if hop.get('creation_unconfirmed') and hop.get('write_kind') == 'unrecorded':
        # No creation time to disagree with (final check of the 3.6 fixes: the reason said the file's own one disagreed).
        return f"inferred: the write is recorded; nothing tells whether it created the file ({hop.get('unrecorded_because')})"
    if hop.get('creation_unconfirmed'):
        return 'inferred: the write is recorded, the creation is not, and the file\'s own creation time disagrees'
    if hop.get('uncounted') and label in ('corroborated', 'directly recorded'):
        counted = [family for family in families if family not in hop['uncounted']]
        program = base_name(hop.get('extractor_image') or '') or 'Explorer'
        return (f"{label}: {len(counted)} kind(s) of evidence record it ({', '.join(counted)}); "
                f"{', '.join(hop['uncounted'])} is cited but not counted - {program} copies and moves files as well as extracting them")
    if kind == 'creator' and label == 'directly recorded':
        return ('directly recorded: only Sysmon event 11 records the process creating the file'
                + ('; the journal records the creation of the file record at that moment, which cannot show a process'
                   if 'usn' in families else ''))
    if label == 'corroborated':
        return f"corroborated: {len(families)} independent kinds of evidence agree ({', '.join(families)})"
    if label == 'directly recorded':
        return f"directly recorded: one kind of evidence records it ({', '.join(families) or 'see support'})"
    if label == 'inferred':
        return 'inferred: a pattern supports it, no record states it'
    return 'indeterminate: no evidence, or evidence that does not decide'



# What an anomaly bears on (3.7, review of the team's 3.6.1 reports, point C: anomalies were listed as contradicting
# evidence). An anomaly is listed apart from the conflicts, with what it concerns; only where 'decides_label' is set does it
# change a label (a change of the clock across the times an association weighs).
CONSISTENT = 'consistent with the step'
OWN_TIMES = "the file's own time stamps"


def times_set_in_creating_open(ev):
    # The journal record that shows the file's times being set before the file was first closed (FILE_CREATE and
    # BASIC_INFO_CHANGE in one record, as an extractor or a copier that keeps the stored times leaves it), or None.
    # A record of BASIC_INFO_CHANGE alone is a later open's change.
    events = (ev.get('history') or {}).get('events') or []
    return next((event for event in events if event.get('reason', 0) & 0x8100 == 0x8100), None)



def time_stamp_anomalies(ev, hop=None):
    # Signs that the time stamps of a file were changed after its record was created: the creation
    # time in $STANDARD_INFORMATION (which any program can set) is earlier than the journal's record of
    # the creation, or - without such a record - earlier than the creation time in $FILE_NAME (which
    # programs do not normally set). Copy and extraction tools that keep the original times do this
    # too, so it is reported as an anomaly, not as proof of tampering. The journal time is what the
    # chain uses; nothing here changes a label. 3.7: what it bears on - when the journal records the times being set in the
    # open that created the file and the step is an extraction a record states, it is what that extraction leaves
    # ('consistent with the step'); otherwise it concerns the file's own time stamps.
    record = ev['node']['record'] or {}
    si_created = parse_time((record.get('si_times') or {}).get('created'))
    create = ev['life']['create_event']
    journal = parse_time(create['timestamp_utc']) if create else None
    named = [t for t in (parse_time((name.get('times') or {}).get('created')) for name in record.get('names') or []) if t]
    if si_created and journal and si_created < journal - CREATE_TOLERANCE:
        head = (f'The $STANDARD_INFORMATION creation time of this file ({si_created.isoformat()}) is earlier than the '
                f"journal's record of its creation ({journal.isoformat()}, USN {create['usn']}).")
        stamped = times_set_in_creating_open(ev)
        extraction = (hop or {}).get('kind') == 'archive' and (hop or {}).get('label') in ('corroborated', 'directly recorded')
        # 3.7 (check of the review of the team's 3.6.1 reports, C1/C2): a journal record's reasons gather until the file is
        # last closed, so FILE_CREATE beside BASIC_INFO_CHANGE shows the times set before the file was first closed - and the
        # journal cannot show which process set them; Sysmon's record of the writer is named apart.
        writer = base_name(((ev.get('creator') or {}).get('image')) or '')
        if stamped is not None and extraction:
            return [{'kind': 'anomaly', 'bears_on': CONSISTENT, 'text':
                     f"{head} The journal records its times being set before the file was first closed (USN {stamped.get('usn')} "
                     'carries FILE_CREATE)' + (f', and Sysmon records {writer} writing the file then' if writer else '') + '. An '
                     'extractor that restores the times an archive stores does this, so it is consistent with the extraction '
                     'this step states (a time can also be set deliberately); whether it is the time the archive stores for the '
                     'member was not compared. The journal time is used here.'}]
        how = (f" The journal records its times being set before the file was first closed (USN {stamped.get('usn')} carries "
               'FILE_CREATE).' if stamped is not None else '')
        return [{'kind': 'anomaly', 'bears_on': OWN_TIMES, 'text':
                 f'{head}{how} A file record cannot be older than its creation: the time stamp was set after the file was '
                 'created (by a tool that keeps original times when copying or extracting, or deliberately). The journal time '
                 'is used here.'}]
    if si_created and named and not journal and si_created < min(named) - CREATE_TOLERANCE:
        return [{'kind': 'anomaly', 'bears_on': OWN_TIMES, 'text':
                 f'The $STANDARD_INFORMATION creation time of this file ({si_created.isoformat()}) is earlier than the creation '
                 f'time in its $FILE_NAME attribute ({min(named).isoformat()}), and no journal record of the creation survives. '
                 'The $STANDARD_INFORMATION time can be set by a program; times taken from it for this file are unreliable.'}]
    return []



CLOCK_TIME_FIELDS = ('UtcTime', 'timestamp_utc', 'time_utc', 'start_utc', 'end_utc', 'start_time_utc', 'end_time_utc')


PROCESS_STARTS = (1, 4688)


def compared_times(ev, hop):
    # The recorded times a step weighs against each other: when its file was created, and the times of the
    # records the step rests on (Sysmon file events, journal records, the download rows, the extraction).
    # The start of the program that acted is not among them: the step ties the program by its process, not
    # by the distance in time (a long-running Explorer started hours earlier extracts an archive just as well).
    times = [creation_moment(ev)[0], parse_time(hop.get('extraction_time_utc'))]
    for locator in list(hop.get('locators') or []) + [item.get('locator') or {} for item in hop.get('support') or []]:
        if isinstance(locator, dict) and int(locator.get('EventID') or locator.get('event_id') or 0) not in PROCESS_STARTS:
            times += [parse_time(locator.get(field)) for field in CLOCK_TIME_FIELDS]
    if hop.get('kind') == 'acquisition':
        for hit in (ev.get('download') or {}).get('browser_rows') or []:
            times += [parse_time(hit['row'].get('start_time_utc')), parse_time(hit['row'].get('end_time_utc'))]
    return [t for t in times if t is not None]



def clock_anomalies(ctx, ev, hop):
    # Changes of the system clock between the times a step compares (core.clock), as anomalies. An
    # association has weighed them already (no program is singled out across one); any other step keeps its
    # label, because its records do not rest on the distance between two times alone. The changes stay
    # with the hop, so that the timeline shows them and their records are listed with the finding.
    if hop.get('kind') == 'association':
        crossed, what = hop.get('clock_changes') or [], 'the start of the programs and the creation of the file'
    else:
        changes = ((ctx.get('execution') or {}).get('audit') or {}).get('clock_changes') or []
        times = compared_times(ev, hop) if changes else []
        crossed = crossing(changes, min(times), max(times)) if len(times) > 1 else []
        what = 'the creation of the file and the records this step rests on'
        if crossed:
            hop['clock_changes'] = crossed
    return [{'kind': 'anomaly', 'bears_on': 'the clock', 'decides_label': hop.get('kind') == 'association',
             'text': crossing_note(crossed, what)}] if crossed else []



def unresolved_hashes(ev):
    # The events 15 on a stream of this file whose hash is not established (3.7, review of the team's 3.6.1 reports, point
    # B): from the download and the e-mail tests, whatever program wrote them, each once. Counted neither for nor against
    # the step; listed with it so that they stay in view.
    found, seen = [], set()
    for item in list((ev.get('download') or {}).get('not_established') or []) + list((ev.get('email') or {}).get('not_established') or []):
        if item.get('record') not in seen:
            seen.add(item.get('record'))
            found.append({key: item.get(key) for key in ('record', 'locator', 'writer', 'recorded_sha256', 'stream_now', 'statement')})
    return found



def annotate_hop(ctx, ev, hop):
    # Complete a hop for the report: the evidence that contradicts it, the alternatives the evidence
    # leaves open, the sources that were not usable, what kind of statement each artifact supports,
    # the artifacts' own limits, interaction records for the file, and the reason for the label.
    contradictions = [{'kind': 'conflict', 'text': text} for text in hop.get('conflicts') or []]
    contradictions += hop.get('contradictions_found') or []
    contradictions += time_stamp_anomalies(ev, hop)
    contradictions += clock_anomalies(ctx, ev, hop)
    hop.pop('contradictions_found', None)
    keys = hop_artifacts(hop)
    hop['contradictions'] = contradictions
    hop['not_established'] = unresolved_hashes(ev) + hop.pop('open_questions', [])
    hop['alternatives'] = hop_alternatives(ctx, ev, hop)
    # A download or e-mail step reached only after the program test (weak evidence, decided late in walk()) depends on the
    # sources of every test before it, like a copy step (verification of the review of 3.5.0).
    relevance = 'copy' if hop.pop('decided_late', False) else hop.get('kind')
    hop['missing_evidence'] = (missing_evidence(status_holder(ctx), relevance, hop.pop('decided_at', None),
                                                hop.pop('extra_sources', ()), ev.get('size'))
                               + unusable_for_want_of_a_letter(ctx)
                               + [line for line in searched_volume_gaps(ctx, ev, hop)]
                               + list(hop.pop('writer_unknown_because', [])))
    hop.pop('twin_volumes', None)
    # Writes at a deleted file's last path that may be another file's, left out of its evidence (deleted_record_spans).
    hop['notes'] = (hop.get('notes') or []) + [
        f"Sysmon records {write['image'] or 'a process'} writing at this deleted file's last path"
        + (f" (its {write['stream']} stream)" if write.get('stream') else '') + f" at {write['utc_time']}, after its "
        'last-write time: that may be its own write or that of a later file at that path (when it left the path is not '
        'recorded), and is not counted as a record of this file.' for write in ev.get('foreign_writes') or []]
    hop['notes'] = (hop.get('notes') or []) + replaced_name_notes(ev)
    hop['capabilities'] = step_capabilities(hop, keys)
    hop['artifact_limits'] = limits_for(keys)
    hop['label_basis'] = label_basis(hop, contradictions)
    if any(item.get('decides_label') and item.get('bears_on') == 'the mark now' for item in contradictions):
        # The anomaly that decides the label is named in the reason for it (check of the review, C4).
        hop['label_basis'] += ('; the Mark-of-the-Web now on the file was rewritten after the download and is not counted (see '
                               'the anomalies)')
    hop['interaction'] = interaction_of(ev)
    hop['notes'] = (hop.get('notes') or []) + interaction_notes(ev)
    return hop



def interaction_of(ev):
    # The shell records of a step's file as the step lists them: how each was matched, when it was last (and, when it
    # was made for this file, first) recorded, and whether it was made at the file's creation (near_creation).
    # A shortcut first made for an earlier file at the path gives no first time (3.7, audit of the team's reports, AU1).
    return [{'kind': i['kind'], 'application': i.get('application'), 'source_path': i['source_path'],
             'target_path': i.get('target_path'), 'matched_by': i['matched_by'],
             'last_access_utc': i.get('last_access_utc'), 'access_count': i.get('access_count'),
             'first_recorded_utc': None if i.get('created_for_another_file') else i.get('shortcut_created_utc'),
             'near_creation': bool(i.get('near_creation'))} for i in (ev.get('interaction') or [])[:20]]



def interaction_notes(ev):
    # The note a step gets for shell records that name a path of its file but concern another file there (items_for's
    # left_out): named, with the reason, and not counted (3.7, audit of the team's 3.6.1 reports, AU1). [] when none.
    other = ev.get('interaction_other_file') or []
    if not other:
        return []
    return [f"{len(other)} shell record(s) name a path of this file but concern another file there, and are not counted for it: "
            + '; '.join(f"{i['source_path']} ({i['not_this_file']})" for i in other[:3]) + ('; ...' if len(other) > 3 else '') + '.']



PROGRAM_EXTENSIONS = ('.exe', '.dll', '.sys', '.scr', '.cpl', '.ocx')   # not '.com': a DOS program has no 'MZ' header
DOS_HEADER = 64                      # bytes; a Windows (PE) program starts with a DOS header at least this long


def content_note(ev):
    # A word on what a file named like a Windows program holds (3.6; review of the 3.5.0 report: the team's document.exe is
    # 4 bytes long). A name proves nothing: a file shorter than a DOS header, or one whose data does not begin with the 'MZ'
    # signature, is not a Windows (PE) program whatever it is called. Said only when the bytes are the file's own: its
    # record in use, its content in its main stream - not WOF-compressed (compact /exe), not a cloud placeholder, not
    # EFS-encrypted (review of the 3.6 note: it was stated from clusters a deleted record may no longer own). None otherwise.
    node = ev['node']
    record = node['record']
    name = base_name((node['paths'] or [''])[0]).casefold()
    if record is None or not name.endswith(PROGRAM_EXTENSIONS) or ev.get('size') is None or not node['allocated']:
        return None
    if record.get('reparse_point') or record.get('encrypted') or any(
            (stream.get('name') or '').casefold() == 'wofcompresseddata' for stream in record.get('streams') or []):
        return None
    # A record whose attribute list could not be joined in full may hold such an attribute in a part that is missing (final
    # check of the 3.6 fixes: the note was given beside an extension record that could not be joined).
    if record.get('attribute_list') and record.get('extension_status', 'complete') != 'complete':
        return None
    try:
        head = next(iter(iter_default_stream(node['volume'] or {}, node['inode'])), b'')[:DOS_HEADER]
    except Exception:
        return None
    if ev['size'] < DOS_HEADER:
        return (f"{ev['size']} byte(s): shorter than the {DOS_HEADER}-byte DOS header every Windows (PE) program begins with, so "
                'not a Windows program whatever its name' + (" (it begins with the 'MZ' signature of one)" if head[:2] == b'MZ' else ''))
    if head[:2] != b'MZ':
        return ("its data does not begin with the 'MZ' signature every Windows (PE) program begins with, so it is not a Windows "
                'program whatever its name')
    return None



def describe_node(ev):
    # Summarise a node for the report: paths, MFT identity, hash, record state.
    # Kept separate from the hop so the timeline can be rebuilt from the same data.
    node = ev['node']
    dated = [{'path': h['path'], 'from_utc': h['start'].isoformat() if h['start'] else None,
              'to_utc': h['end'].isoformat() if h['end'] else None, 'supported_by_records': bool(h.get('complete')),
              'end_recorded': bool(h.get('end_known', True)), 'basis': list(h.get('basis') or [])}
             for h in ev.get('path_history') or []]
    return {'node': node['paths'], 'mft_reference': node['reference'], 'record_allocated': node['allocated'],
            'volume': volume_tag(node.get('volume')), 'virtual': node['virtual'], 'sha256': ev['sha256'], 'size': ev['size'],
            'historical_paths': [p for p in ev['paths'] if p not in node['paths']],
            'path_history': dated, 'path_history_notes': list(ev.get('path_gaps') or []), 'content_note': content_note(ev)}



# Where Windows keeps its own programs (lower case, '/' separators, no drive letter): a program there was installed with
# the system, and its origin is not traced. Folders under them that users or services can write to are not such places
# (review of 3.5.0: a payload written by C:\Windows\Temp\stage1.exe ended the chain as 'an operating-system component').
OS_PROGRAM_FOLDERS = ('/windows/system32/', '/windows/syswow64/', '/windows/sysnative/', '/windows/winsxs/',
                      '/windows/systemapps/', '/windows/immersivecontrolpanel/', '/windows/servicing/')
WRITABLE_SYSTEM_FOLDERS = ('/windows/system32/tasks/', '/windows/syswow64/tasks/', '/windows/system32/spool/',
                           '/windows/system32/fxstmp/', '/windows/syswow64/fxstmp/', '/windows/system32/com/dmp/',
                           '/windows/syswow64/com/dmp/', '/windows/system32/microsoft/crypto/', '/windows/system32/logfiles/',
                           '/windows/system32/config/systemprofile/', '/windows/syswow64/config/systemprofile/')
# The programs Windows keeps directly in its own folder; any other file there is traced.
OS_PROGRAMS_IN_WINDOWS = ('explorer.exe', 'notepad.exe', 'regedit.exe', 'hh.exe', 'splwow64.exe', 'write.exe', 'winhlp32.exe',
                          'bfsvc.exe', 'helppane.exe')


def is_os_component(image):
    # Operating-system programs have no download origin worth tracing on this host: their own creation predates the
    # Sysmon log, so tracing them only adds noise. Only the folders where Windows keeps its programs count (3.6; until then
    # anything under \Windows\, its Temp folder included).
    path = normalize_path(image or '').casefold()
    if any(path.startswith(folder) for folder in WRITABLE_SYSTEM_FOLDERS):
        return False
    if any(path.startswith(folder) for folder in OS_PROGRAM_FOLDERS):
        return True
    return path.startswith('/windows/') and path.count('/') == 2 and path.rsplit('/', 1)[-1] in OS_PROGRAMS_IN_WINDOWS



def changed_after(ctx, record, when):
    # Journal records showing that the content of a file was changed after the moment 'when'
    # (the first such record), or None. A program file that was rewritten after it ran no longer
    # holds the content that ran.
    return content_changed_after({'events': journal_events(ctx['volume'], record)}, when)



def program_checks(ctx, record, image, sysmon_sha256, when):
    # Is the file found at the program's path the program the records describe? Three comparisons:
    #  * the SHA-256 Sysmon logged when the process started against the file's content;
    #  * the journal, for a change of the file's content after the process started;
    #  * the SHA-1 Amcache holds for the path (noted only: the inventory may describe an earlier file).
    # A hash difference that the journal explains (content rewritten after the run) is an anomaly: the
    # record is still the program's file and its origin is traced. A difference nothing explains is a
    # direct conflict: the file may not be the program at all, and its origin is not traced.
    # Returns (conflict text or None, notes, contradictions).
    execution = ctx.get('execution')
    node = node_from_record(ctx['volume'], record)
    content, _ = node_hash(ctx, node)
    where = (node['paths'] or [image or '?'])[0]
    notes, contradictions, conflict = [], [], None
    if sysmon_sha256 and not re.fullmatch(r'[0-9a-fA-F]{64}', sysmon_sha256):
        # Not a SHA-256 value (cut short or damaged): there is nothing sound to compare with.
        notes.append(f'The hash Sysmon recorded for the process ({sysmon_sha256}) is not a complete SHA-256 value; it was '
                     'not compared with the program file.')
        sysmon_sha256 = None
    change = changed_after(ctx, record, when)
    differs = bool(sysmon_sha256 and content and sysmon_sha256.lower() != content.lower())
    if differs and change:
        contradictions.append({'kind': 'anomaly', 'bears_on': 'the program file', 'text':
                               f'The file at {where} no longer holds the content that ran: Sysmon recorded SHA-256 '
                               f'{sysmon_sha256.lower()} when the process started, the file now holds {content}. The journal '
                               f'records a change of its content at {change["timestamp_utc"]} (USN {change["usn"]}), after the '
                               'run. The origin traced next is that of this file record; the content that ran is gone.'})
    elif differs:
        conflict = (f'the file now at {where} (MFT {record["reference"]}) is not the program that ran: Sysmon recorded '
                    f'SHA-256 {sysmon_sha256.lower()} for the process, the file holds {content}, and no record explains '
                    'the difference; its origin was not traced as the origin of the program')
        contradictions.append({'kind': 'conflict', 'text': conflict[0].upper() + conflict[1:] + '.'})
    elif sysmon_sha256 and content:
        notes.append(f'The program file at {where} has the SHA-256 Sysmon recorded when the process started.')
    elif change:
        contradictions.append({'kind': 'anomaly', 'bears_on': 'the program file', 'text':
                               f'The journal records a change of the content of {where} at {change["timestamp_utc"]} '
                               f'(USN {change["usn"]}), after the program ran: the file now at that path may not hold the '
                               'content that ran. No hash of the running program is recorded to compare with.'})
    if execution is not None:
        identity = program_identity(ctx['volume'], execution, record, None, None)
        entry = identity.get('amcache_entry') or {}
        if identity['amcache_sha1'] == 'match':
            notes.append(f'Amcache holds the same SHA-1 for this path ({entry.get("sha1")}); Amcache shows the file was '
                         'present, not that it ran.')
        elif identity['amcache_sha1'] == 'mismatch':
            contradictions.append({'kind': 'anomaly', 'bears_on': 'the program file', 'text':
                                   f'Amcache holds SHA-1 {entry.get("sha1")} for {where}, which is not the SHA-1 of the file '
                                   'now at that path: a different content was at this path when Windows took its inventory. '
                                   'This does not show which of them ran.'})
        listed = presence_records(execution, normalize_path(where))['shimcache']
        if listed:
            notes.append(f'Shimcache lists {where} (file last modified {listed[0].get("file_modified_utc")}): the file was present. '
                         'On Windows 10/11 this does not show that it ran.')
    return conflict, notes, contradictions



def follow_program(ctx, chain, image, when, sysmon_sha256, lead=False, serial=None):
    # Find the record of a program that ran (the creator, or a program associated in time) and decide
    # whether its own origin can be traced. Returns the next node, or None after appending the reason
    # to the chain. 'lead' marks an association: the program is followed as a lead, not as the creator.
    # The program file is looked up on the volume its recorded path means (its drive letter, or the
    # volume serial a Prefetch file stores), which need not be the volume of the file it wrote.
    holder, problem = recorded_volume(ctx, image, serial)
    if holder is None:
        chain.append({'kind': 'stop', 'label': 'indeterminate', 'node': [image], 'cause': 'program_not_in_image',
                      'reason': f'the program file cannot be examined: {problem}'})
        return None
    ctx = ctx_for(ctx, holder)
    program, why = program_record_at(ctx, image, when)
    if program is None:
        chain.append({'kind': 'stop', 'label': 'indeterminate', 'node': [image], 'reason': why, 'cause': 'program_not_found'})
        return None
    conflict, notes, contradictions = program_checks(ctx, program, image, sysmon_sha256, when)
    hop = chain[-1]
    hop['notes'] = (hop.get('notes') or []) + ([why] if why else []) + notes
    # 3.7: the conflict over which program ran concerns the program file, not the step that names the process (its label
    # stands): it goes with the stop it makes, and the step keeps a note of it (review of the team's 3.6.1 reports: a
    # conflict was listed beside a step labelled 'directly recorded').
    hop['contradictions'] = (hop.get('contradictions') or []) + [item for item in contradictions if item['kind'] != 'conflict']
    if conflict:
        hop['notes'].append(f'{conflict[0].upper() + conflict[1:]}: see the next step.')
        chain.append({'kind': 'stop', 'label': 'indeterminate', 'node': [image], 'reason': conflict,
                      'cause': 'program_identity',
                      'contradictions': [item for item in contradictions if item['kind'] == 'conflict']})
        return None
    return node_from_record(ctx['volume'], program)



def same_program_file(ctx, first, second):
    # Whether two recorded runs - the one that created a file and the one that wrote its content later - are of one program
    # file: (True, None), (False, why) or, when nothing tells, (None, why). The same run is. Otherwise differing hashes
    # recorded for the two runs are two programs; the same file record at each run's path - by the journal, or as the only
    # record known there - with no change of its content recorded in between is one program, wherever it ran from; another
    # record is another program, but not one that wrote other content if the hashes are equal (review of the 3.6 round, twice:
    # a different setup.exe at the same path, a program replaced in place, moved between the runs, or placed by assumption).
    if first.get('process_guid') and first.get('process_guid') == second.get('process_guid'):
        return True, None
    hashes = [sysmon_hash(sysmon_field(ctx['processes'].get(run.get('process_guid')) or {}, 'Hashes')) for run in (first, second)]
    if all(hashes) and hashes[0] != hashes[1]:
        return False, 'Sysmon records different hashes for the two runs'
    same_path = normalize_path(first.get('image') or '').casefold() == normalize_path(second.get('image') or '').casefold()
    found = []
    for run in (first, second):
        holder, _ = recorded_volume(ctx, run['image'])
        when = parse_time(run.get('process_start_utc')) or parse_time(run['eid11']['utc_time'])
        record, note = program_record_at(ctx_for(ctx, holder), run['image'], when) if holder is not None else (None, None)
        # Placed there only by assumption among several records known at the path, it tells nothing.
        found.append((holder, None if SEVERAL_AT_PATH in (note or '') else record, when))
    (holder, one, t1), (other_holder, two, t2) = found
    # Both hashes recorded and equal: the same bytes ran both times (review of the round: equal hashes did not count).
    equal = all(hashes)
    if one and two and (one['reference'] != two['reference'] or holder is not other_holder):
        if equal:
            return None, 'another file record with the same hash'
        return False, 'another file record held that path at the later run' if same_path else 'another program'
    if one and two:
        if equal:
            return True, None
        early, late = sorted(t for t in (t1, t2) if t) if t1 and t2 else (None, None)
        changed = [e for e in journal_events(holder, one) if e['reason'] & 0x7 and not e['reason'] & 0x100 and early
                   and parse_time(e['timestamp_utc']) and early < parse_time(e['timestamp_utc']) < late]
        if changed:
            return None, "the journal records a change of the program file's content between the two runs"
        return True, None
    if equal:
        return None, 'which file record held the program at each run is not known'
    if not same_path:
        return False, 'another program'
    return None, 'which file record held that path at each run is not known'



def not_traced(image, ctx, association=False):
    # Reason a program's own origin is not traced: operating-system components, browsers and mail
    # clients were installed, not delivered; tracing them says nothing about the selected file.
    mail_client = client_for_image(image)
    role = 'The program' if association else 'Creator'
    if mail_client:
        skipped = 'email analysis was skipped (--skip-email), so ' if ctx.get('email_ctx') is None else ''
        return f'{role} is a mail client ({mail_client}); {skipped}its own origin is not traced.'
    if is_browser_image(image) or is_os_component(image):
        return f'{role} is an operating-system component or browser; its own origin is not traced.'
    return None



def walk(ctx, start_node, max_depth=16, seen=None):
    # Follow hops from the selected file until an acquisition, a dead end, a loop or the depth limit.
    # Returns the chain plus the gathered evidence per node (used for the timeline).
    # 'seen' carries the records already visited when an alternative branch is traced separately.
    chain, evidence, seen = [], [], set() if seen is None else seen
    node = start_node
    for _ in range(max_depth):
        ctx = ctx_for(ctx, node.get('volume'))
        key = ((node.get('volume') or {}).get('offset'), node['reference'] or tuple(node['paths']))
        if key in seen:
            chain.append({'kind': 'stop', 'label': 'indeterminate', 'reason': 'loop detected; stopping'})
            break
        seen.add(key)
        ev = gather(ctx, node)
        evidence.append(ev)
        base = describe_node(ev)
        d = ev['download']
        arch = archive_evidence(ctx, ev)
        creator_image = ev['creator'] and ev['creator'].get('image')
        # Strong download evidence = a browser DB row, a browser process writing the file, or the
        # family rule returning corroborated/directly recorded. A merely 'inferred' download
        # (a temp->final rename and nothing else) is weak and must yield to a creating process:
        # a dropper writes temp.tmp then renames it, which is not a browser download.
        strong_download = ('browser_db' in d['families']
                           or any(e['browser_process'] and e['event_id'] == 11 for e in d['sysmon'])
                           or d['label'] in ('corroborated', 'directly recorded'))
        em = ev['email']
        # The email module reconciles the two routes: a browser download from a webmail attachment URL
        # is an email attachment; a browser and a mail client both recorded as the writer is a conflict.
        rec = reconcile_acquisition(d, em) if em else dict(d, chosen='browser')
        # 3.6: a copy keeps its source's Mark-of-the-Web (Explorer copies the stream) and its last-write time. A file
        # whose only download evidence is such a mark, and whose content and time are those of an earlier file written
        # as itself, is a copy of that file: the browser's records concern the source, not this file.
        copied = copy_sources(ctx, ev, arch.get('recorded_mark'))
        # The content is older than the file: older than the journal's record of its creation (else than its creation
        # times), and - for a program that does not copy files - by its own two times as well (review of the 3.6 copy step:
        # a copier that keeps the creation time too leaves the two equal; a file the journal shows was written when it was
        # created, whose creation time was set forward later, is not older; times both set back, Y3, say nothing alone).
        # The program recorded writing the file - or, with none, the one recorded writing its mark (an event 11 on its
        # Zone.Identifier stream, or an event 15): a copier writes the mark it copies (review of the 3.6 round: Explorer's
        # write of a copied mark, recorded alone, made the copy a 'directly recorded' download again; so did robocopy's).
        mark_writer = ev['creator'] or mark_writer_of(ctx, d['sysmon'])
        writer_image = creator_image or (mark_writer or {}).get('image')
        older = bool(ev['content_predates_record'] and (ev['content_predates_creation'] or (writer_image
                                                                                         and image_name(writer_image) in COPIERS)))
        # Or older than the later write that brought it in, though not than the record (copy_sources; final check of the 3.6
        # fixes): the verdict then says so of that write, not of the file.
        older_than_write = bool(not older and copied and copied.get('predates_arrival'))
        older = older or older_than_write
        if strong_download and d['families'] == ['zone_identifier'] and copied and copied['chosen']:
            chain.append(annotate_hop(ctx, ev, dict(base, decided_at='acquisition', **copy_hop(ctx, ev, copied))))
            node = copied['chosen']['node']
            continue
        # The same without the source: a mark that names a download, on a file a program other than a browser wrote and
        # whose content is older than the file, came with the content from the file it was copied from. It is not a
        # record that THIS file was downloaded (until 3.6: "Browser download, directly recorded" - review of 3.5.0).
        # Content older only than a later write: so when Sysmon records a program other than a browser creating the file and
        # a program known to copy files writing that content, or writing the mark too in that run - a file whose creation it
        # does not record may have been downloaded, and a rewrite in place keeps the file's own mark (review of the 3.6 round,
        # three times: a download rewritten in place, its time kept, was 'Content overwritten' and its own mark 'copied'; so
        # was a download manager's file; and TeraCopy's copy, with its mark, read as a download again).
        arrival = content_arrival(ctx, ev) if older_than_write else (None, None, None)
        copier = arrival[2]
        marked = mark_writer_of(ctx, d['sysmon']) if copier else None
        copied_in = bool(copier and (image_name(copier.get('image')) in COPIERS or (
            marked and copier.get('process_guid') and marked.get('process_guid') == copier.get('process_guid'))))
        mark_copied = bool(strong_download and d['families'] == ['zone_identifier'] and older
                           and mark_writer and not mark_writer['is_browser']
                           and (not older_than_write or bool(ev['creator'] and write_kind(ev, ev['creator'])['kind'] in ('created', 'agrees')
                                                             and copied_in)))
        if mark_copied:
            strong_download = False
        if strong_download:
            # A webmail download, or a file new Outlook saved from the web page of a message, whose mark names that page: the
            # mark is the mail client's own, and no browser is recorded writing the file (3.6.1: such a file was a "contested
            # acquisition (browser vs email)" on the team's image). New Outlook's save reaches this test when a browser's event
            # 15 on the file's Zone.Identifier stream is logged without its event 11 - a Sysmon configuration that filters the
            # two apart - which makes the download side 'directly recorded' on its own (review of the 3.6.1 tests).
            if rec.get('chosen') == 'webmail' or (rec.get('chosen') == 'email' and (em or {}).get('saved_from_pages')):
                chain.append(annotate_hop(ctx, ev, dict(base, decided_at='acquisition', **email_hop(ev, rec))))
                break
            hop = acquisition_hop(ev)
            if rec.get('chosen') == 'conflict':
                hop.update(label='indeterminate', relationship=rec['relationship'], conflicts=rec['conflicts'], chosen='conflict')
            elif em and em['families']:
                hop['notes'] = hop['notes'] + [f"Email evidence also exists for this content: {', '.join(em['families'])}."]
            if arch['candidates']:
                inside = (arch['candidates'][0]['archive_paths'] or ['an archive'])[0]
                hop['notes'] = hop['notes'] + [f'Identical content also exists inside {inside}.']
            writer = mark_writer
            if writer and writer.get('image') and not writer['is_browser'] and d['families'] == ['zone_identifier']:
                # A mark is the only record of the download, and Sysmon names another program writing the file: a copier
                # this tool does not know by name (a renamed robocopy, TeraCopy) leaves exactly this (review of 3.6). Writing
                # only its mark, when none is recorded writing the file, is said as such (review of the 3.6 round).
                hop['writer_not_a_browser'] = writer['image']
                hop['writer_wrote_mark_only'] = not ev['creator']
                # The download of THIS file is then not recorded: the mark may have come with the content (review of the 3.6
                # fixes: such a step stayed 'directly recorded'). Earlier files of that content, time and mark are listed.
                hop['label'] = weakest([hop['label'], 'inferred'])
                if copied:
                    hop['copy_search'] = copy_search_summary(copied)
            if older_than_write and not hop.get('writer_not_a_browser') and not (copier and copier['is_browser']):
                # Its present content, older than the write that brought it in, came after the download - whoever wrote it, Sysmon
                # recording that program, only its write of the mark, or nothing: the records of the download concern the file's
                # earlier content, and the mark may be that of the content written over it (review of the 3.6 round, twice).
                marker = mark_writer_of(ctx, d['sysmon'])
                later = copier or (marker if marker and not marker['is_browser'] else None)
                hop['rewritten_later'] = {'program': later['image'] if later else None,
                                          'time_utc': arrival[0].isoformat() if arrival[0] else None}
                hop['label'] = weakest([hop['label'], 'inferred'])
                hop['notes'] = hop['notes'] + [
                    f"Its present content was written into it at {hop['rewritten_later']['time_utc']} ({arrival[1]})"
                    + (f" by {later['image']}" if later else ', by a program Sysmon did not record')
                    + ', after it was downloaded, and that content is older than the write: the records of the download concern its '
                    'earlier content, and its Mark-of-the-Web may have come with the content written over it.']
                if copied:
                    hop['copy_search'] = copy_search_summary(copied)
            # The download test reads the mail-client writer records as well (the conflict check): their gaps bear on it.
            chain.append(annotate_hop(ctx, ev, dict(base, extra_sources=MAIL_WRITER_SOURCES, **hop)))
            break
        # Extraction wins over email, except when a mail client is recorded writing THIS record and
        # the only archive link is identical content (the same bytes can sit in a zip and a mailbox).
        email_writer = bool(em and em.get('email_writer'))
        # What ties the file to the archive, without Explorer's write, which is cited but not counted (Explorer copies too).
        tied = set(arch['families']) - set(arch.get('uncounted') or ())
        # The same for a program that does not extract archives, recorded creating THIS record (Sysmon event 11, with the
        # journal's - or, without a journal, the file's own - record of the creation at that moment), when identical content
        # is all that ties the file to the archive and the file is too small for identical content to say much (under 64
        # bytes, where a member must also share its name): the record of the write decides, and the archive is an alternative
        # (3.6.1, verification of the review of the team's 3.6.0 reports: a same-named 4-byte member of an old archive
        # outranked Sysmon's record of notworm.exe creating nothing.exe). Extractors are known by program name, whatever
        # their command line, and one that wrote the content the file holds now, over another's file, keeps the extraction
        # (review of the 3.6.1 change: PowerShell, an elevated Explorer, 7zr.exe and 7-Zip overwriting a file lost it).
        # A pointer to the archive is another tie: Explorer started on the archive (its command line names it), writing the
        # content over a file another program created, is cited and not counted, and the creator is then no alternative
        # (review of the 3.6.1 tests: the test was taken out as redundant, and that creator was listed).
        member_only = tied == {'member_hash'} and not arch['pointer'] and bool(creator_image)
        arrival_writer = content_arrival(ctx, ev)[2] if member_only else None
        writer_not_extractor = bool(member_only and (ev['size'] or 0) < SMALL_FILE
                                    and not extracts_archives(ev['creator'])
                                    and not (arrival_writer and extracts_archives(arrival_writer))
                                    and write_kind(ev, ev['creator'])['kind'] in ('created', 'agrees'))
        archive_inside = ((arch['candidates'][0]['archive_paths'] or ['an archive'])[0] if arch['candidates'] else 'an archive')
        if arch['families'] and not (email_writer and arch['families'] == {'member_hash'}) and not writer_not_extractor:
            if tied == {'member_hash'} and not arch['pointer'] and copied and copied['chosen']:
                # Identical content is all that ties the file to the archive, while an earlier file holds the same content
                # AND the same last-write time (to the microsecond): the more specific match. A file zipped on this host
                # and then copied was called an extraction from that zip (review of the 3.6 copy step).
                hop = copy_hop(ctx, ev, copied)
                inside = (arch['candidates'][0]['archive_paths'] or ['an archive'])[0] if arch['candidates'] else 'an archive'
                hop['archive_alternative'] = inside
                if arch['families'] == {'member_hash'}:
                    # The mail-client writer records decided whether this test was reached at all (the condition above):
                    # their gaps bear on the step (review of the 3.6 fixes).
                    hop['extra_sources'] = MAIL_WRITER_SOURCES
                chain.append(annotate_hop(ctx, ev, dict(base, decided_at='archive', **hop)))
                node = copied['chosen']['node']
                continue
            next_node, how, details = resolve_archive(ctx, ev, arch)
            hop = archive_hop(ev, arch, next_node, how, details)
            if member_only and not extracts_archives(ev['creator']):
                # A program that does not extract archives is recorded creating the file, and identical content is all that ties
                # it to the archive: the record of the write is an alternative the step lists (3.6.1, review of the change) -
                # worded by what the journal says of that write (final check of the 3.6.1 changes).
                hop['creator_alternative'] = creator_image
                hop['creator_alternative_write'] = write_kind(ev, ev['creator'])['kind']
            if arch['families'] == {'member_hash'}:
                # Only identical content ties the file to the archive; a mail client writing it would have made it an
                # attachment, so the mail-client writer records bear on this step too (review of the 3.6 gaps) - on the
                # condition walk() itself tests: with Explorer's write recorded, a mail client changes nothing (review of
                # the 3.6 fixes).
                hop['extra_sources'] = MAIL_WRITER_SOURCES
            earlier = (copied or {}).get('existed') or []
            counted = set(hop.get('families') or []) - set(hop.get('uncounted') or [])
            if earlier and 'sysmon_extractor' not in counted:
                # An earlier file holds the same content and last-write time, and no extracting program is recorded writing
                # this one: a copy of that file leaves the same marks and member match as an extraction (a copy keeps the
                # mark). The extraction stays the step, but at most inferred (review of 3.5.0: a copy of an extracted file
                # was a corroborated extraction).
                hop['copy_search'] = copy_search_summary(copied)
                hop['copy_possible'] = (earlier[0].get('path_then') or earlier[0]['where'])
                hop['label'] = weakest([hop['label'], 'inferred'])
                # The claims say so too (review of the 3.6.1 change: they were built before the step was lowered).
                hop['claims'] = archive_claims(hop, arch, ev)
            if arch['unresolved']:
                chain.append(annotate_hop(ctx, ev, dict(base, **unresolved_archive_hop(ctx, ev, arch, hop, seen))))
                break
            chain.append(annotate_hop(ctx, ev, dict(base, **hop)))
            if next_node is None:
                chain.append({'kind': 'stop', 'label': 'indeterminate',
                              'reason': 'extraction indicated but the source archive could not be identified'})
                break
            node = next_node
            continue
        if em and rec.get('chosen') == 'email' and em['label'] in ('corroborated', 'directly recorded'):
            if copied and copied['chosen'] and set(em['families']) <= CONTENT_FOLLOWING:
                # Only evidence that follows the content - a stored message with the same bytes, a mark copied with them -
                # ties this file to an e-mail, while an earlier file holds the same content and last-write time: the step is
                # the copy, and the e-mail is that file's (verification of the review of the 3.6 copy step).
                hop = copy_hop(ctx, ev, copied)
                hop['email_alternative'] = sorted(em['families'])
                chain.append(annotate_hop(ctx, ev, dict(base, decided_at='email', **hop)))
                node = copied['chosen']['node']
                continue
            hop = email_hop(ev, rec)
            if writer_not_extractor:
                # The archive holding the same content is an alternative here too (review of the 3.6.1 change).
                hop['archive_alternative'] = archive_inside
            chain.append(annotate_hop(ctx, ev, dict(base, **hop)))
            break
        if (creator_image or ev['creator']) and copied and copied['chosen']:
            # The writing program is recorded and the content is that of an earlier file: the step is the copy, and the
            # walk goes on with the source of the content (3.6; until then it stopped at Explorer, for instance).
            hop = copy_hop(ctx, ev, copied)
            if writer_not_extractor:
                hop['archive_alternative'] = archive_inside
            chain.append(annotate_hop(ctx, ev, dict(base, **hop)))
            node = copied['chosen']['node']
            continue
        if creator_image:
            hop = dict(base, **creator_hop(ev))
            if writer_not_extractor:
                hop['archive_alternative'] = archive_inside
                hop['notes'] = (hop.get('notes') or []) + [
                    f"Identical content also exists inside {archive_inside}; nothing else ties the file to that archive, and "
                    f"{base_name(creator_image) or creator_image}, recorded creating it, is not a program this tool knows to extract "
                    'archives: the record of the write decides the step.']
            if em and (em['label'] == 'inferred' or em['candidates']):
                hop['email_inference'] = email_summary(em)
            if em and em.get('saved_from_pages'):
                # The file's mark names a page it was saved from, and no mail client is recorded saving it: the program that
                # created it saved it from that page - for msedgewebview2.exe, the web engine new Outlook hosts, whose host is
                # named only by its start event (review of the 3.6.1 change: the page went unsaid).
                hop['page_mark'] = {key: em['saved_from_pages'][0].get(key) for key in ('url', 'service', 'item_id', 'id_kind')}
            if copied:
                hop['copy_search'] = copy_search_summary(copied)
            # The verdict's 'its content is older than the file' and the step's own record of it (review of the 3.6 copy step:
            # robocopy's copies, whose two $STANDARD_INFORMATION times are equal, read as created there).
            hop['content_predates_creation'] = older
            hop['content_older_than_write'] = older_than_write
            arrived, how, writer = content_arrival(ctx, ev)
            t_eid = parse_time(ev['creator']['eid11']['utc_time'])
            if older and arrived and t_eid and arrived - t_eid > CREATE_TOLERANCE:
                # The older content came in by a later write - a copy over the file - not by the program that created it
                # (review of the copy step: the verdict named the creator as the writer of that content).
                who = writer.get('image') if writer and writer.get('image') else None
                # What the step's program did: create the file, or - an overwrite, a write whose creation is not confirmed -
                # write to it (review of the 3.6 round: a program that overwrote a file was said to have created it).
                made = hop.get('write_kind') in ('created', 'agrees')
                did = 'created the file' if made else f"wrote to the file at {ev['creator']['eid11']['utc_time']}"
                # The same program file, not one of the same name elsewhere, nor another file put at its path since (review of
                # the 3.6 round, twice: a program of the same name in another folder, and a different setup.exe at the same
                # path, were taken for the creator, and the creator's origin for the content's).
                same, why_not = same_program_file(ctx, ev['creator'], writer) if who else (False, None)
                same_path = bool(who and normalize_path(who).casefold() == normalize_path(creator_image).casefold())
                if same:
                    # Sysmon records the program that created the file writing that content too: it is the origin of the
                    # content, and is followed (final check of the 3.6 fixes: it was said not to have written it, and its own
                    # download was no longer traced, which 3.5.0 traced).
                    hop['notes'] = (hop.get('notes') or []) + [
                        f"Its present content was written into it at {arrived.isoformat()} ({how}) by {who}, the program that "
                        + did.replace(' the file', ' it') + '.']
                else:
                    hop['content_rewritten'] = {'time_utc': arrived.isoformat(), 'basis': how, 'program': who,
                                                'same_path': same_path, 'same_file': same}
                    hop['notes'] = (hop.get('notes') or []) + [
                        f"Its present content was written into it at {arrived.isoformat()} ({how})"
                        + (f" by {who}, at the path of the program that {did.replace(' the file', ' it')} but not shown to be the "
                           f"same program file ({why_not}): {creator_image} {did}, and may not have written the content it holds now."
                           if same is None and same_path else
                           f" by {who}, not shown to be the program file that {did.replace(' the file', ' it')} ({why_not}): "
                           f"{creator_image} {did}, and may not have written the content it holds now." if same is None and who else
                           f" by {who}, another program file at the path of the one that {did.replace(' the file', ' it')} "
                           f"({why_not}): {creator_image} {did}, but did not write the content it holds now." if same_path else
                           f" by {who}: {creator_image} {did}, but did not write the content it holds now." if who else
                           f", by a program Sysmon did not record (it logs no event for a write that neither creates nor "
                           f"overwrites the file): {creator_image} {did}, and may not have written the content it holds "
                           'now.')]
            if mark_copied:
                urls = d['source_urls']
                hop['copied_mark_urls'] = urls
                # Content older only than the later write that brought it in: the mark came with THAT content (review of the
                # 3.6 round: the note said the program that created the file wrote the content, and older than the file).
                hop['notes'] = (hop.get('notes') or []) + [
                    f"The file carries a Mark-of-the-Web that names {', '.join(urls) or 'a download'}, but {creator_image} - not a "
                    + ('browser - created it, and its present content, written into it later, is older than that write: the mark '
                       'came with that content' if older_than_write else
                       'browser - wrote it, and its content is older than the file: the mark came with the content')
                    + ' from the file it was copied from (a copy keeps the alternate data streams). That this file itself was '
                    'downloaded is not recorded.']
            chain.append(annotate_hop(ctx, ev, hop))
            if hop.get('content_rewritten'):
                # The program that created the file did not write the content it holds now: its own origin is not that of
                # the content, and is not followed as if it were (review of the 3.6 fixes: "Created by setup_tool.exe, which
                # was itself downloaded" for content that Explorer copied in later from elsewhere).
                writer_known = hop['content_rewritten'].get('program')
                chain[-1]['notes'] = (chain[-1].get('notes') or []) + [
                    f'The origin of {creator_image} is not traced: '
                    + ('it may not have written the content this file holds now' if writer_known and
                       hop['content_rewritten'].get('same_file', False) is None else
                       'it did not write the content this file holds now' if writer_known else
                       'the content this file holds now came in by a later write whose program is not recorded')
                    + ' (select its own file to trace it).']
                break
            stop_note = ('Creator is an operating-system component or browser; its own origin is not traced.'
                         if ev['creator']['is_browser'] else not_traced(creator_image, ctx))
            if stop_note:
                chain[-1]['notes'] = (chain[-1].get('notes') or []) + [stop_note]
                break
            started = ctx['processes'].get(ev['creator'].get('process_guid'))
            ran_hash = sysmon_hash(sysmon_field(started, 'Hashes')) if started else None
            when = parse_time(ev['creator'].get('process_start_utc')) or parse_time(ev['creator']['eid11']['utc_time'])
            node = follow_program(ctx, chain, creator_image, when, ran_hash)
            if node is None:
                break
            continue
        if copied and copied['chosen'] and not d['conflicts']:
            # No record of the writing program, but the content and its last-write time are those of an earlier file
            # (3.6): the copy is the step, and the walk goes on with that file. It comes before the weak evidence below - a
            # URL-less mark, a name-only cache match, a rename pattern - which a copy carries over from its source (review
            # of the 3.6 copy step: a copy of a saved attachment was 'Internet origin'). copy_hop names the programs that
            # ran when the copy appeared as a lead to who made it, never as a record of it.
            chain.append(annotate_hop(ctx, ev, dict(base, **copy_hop(ctx, ev, copied))))
            node = copied['chosen']['node']
            continue
        # Weak email evidence comes after a recorded creating process: a URL-less mark alone is
        # ambiguous (private browsing writes the same), a name-only cache match is merely inferred.
        if em and rec.get('chosen') == 'ambiguous':
            chain.append(annotate_hop(ctx, ev, dict(base, decided_late=True, **ambiguous_hop(ev))))
            break
        if em and rec.get('chosen') == 'email' and em['label'] == 'inferred':
            chain.append(annotate_hop(ctx, ev, dict(base, decided_late=True, **email_hop(ev, rec))))
            break
        if (d['label'] != 'indeterminate' or d['conflicts']) and not mark_copied:
            chain.append(annotate_hop(ctx, ev, dict(base, decided_late=True, **acquisition_hop(ev))))
            break
        searched = {'copy_search': copy_search_summary(copied)} if copied else {}
        # A mark copied with the content, and no record of the program that wrote the content: no download of this file, and
        # said so on the step that ends the chain (review of the 3.6 round).
        mark_note = ([f"The file carries a Mark-of-the-Web that names {', '.join(d['source_urls']) or 'a download'}, but Sysmon "
                      f"records {mark_writer['image']} - not a browser - writing that mark, and the file's content is older than "
                      'the file: the mark came with the content from the file it was copied from (a copy keeps the alternate data '
                      'streams). That this file itself was downloaded is not recorded.'] if mark_copied else [])
        if mark_copied:
            searched['copied_mark_urls'] = d['source_urls']
        # Nothing records how this file was written. Execution evidence can still name the program(s)
        # that ran when it appeared: an association in time, reported as such and never as the creator.
        hop, chosen, gaps = association_hop(ctx, ev)
        if hop is None:
            chain.append(annotate_hop(ctx, ev, dict(base, kind='unknown', label='indeterminate', creator_image=None,
                                                    families=[], writer_unknown_because=gaps,
                                                    reason='no browser-download, archive-extraction or email evidence, and '
                                                           + ('Sysmon event 11 records a write to this file by a process whose program '
                                                              'it does not name' if ev['creator'] else
                                                              f"Sysmon records only {mark_writer['image']} writing its "
                                                              + ('Mark-of-the-Web, which came with its content, not the content '
                                                                 'itself' if mark_copied else
                                                                 'Zone.Identifier stream, not its content') if mark_writer else
                                                              'no Sysmon EID 11 recorded a write to this file'), **searched)))
            chain[-1]['notes'] = (chain[-1].get('notes') or []) + mark_note
            break
        chain.append(annotate_hop(ctx, ev, dict(base, writer_unknown_because=gaps, **searched, **hop)))
        chain[-1]['notes'] = (chain[-1].get('notes') or []) + mark_note
        if chosen is None:
            break
        stop_note = not_traced(chosen['image'], ctx, association=True)
        if stop_note is None and not chosen['path_known']:
            stop_note = ('Only the name of the program is recorded (its Prefetch file does not list its own path), so the '
                         'program file cannot be identified and its origin is not traced.')
        if stop_note is None and chosen.get('on_this_volume') is False and not ctx.get('case'):
            stop_note = 'The program ran from another volume according to its Prefetch file; its origin is not traced here.'
        if stop_note:
            chain[-1]['notes'] = (chain[-1].get('notes') or []) + [stop_note]
            break
        named = chosen['image'] if drive_letter(chosen['image']) else (chosen['image_path'] or chosen['image'])
        node = follow_program(ctx, chain, named, parse_time(chosen['start_utc']), chosen.get('sha256'), lead=True,
                              serial=chosen.get('program_serial'))
        if node is None:
            break
    else:
        chain.append({'kind': 'stop', 'label': 'indeterminate', 'reason': 'maximum depth reached; chain may be incomplete'})
    return chain, evidence



def replaced_by(dead, live):
    # A deleted record whose path was taken over by another record within a second of its deletion
    # was replaced (a browser placeholder, a file saved over), so it is not an independent file.
    # Returns the replacing record and time, or None.
    delete = dead['life']['delete_event']
    when = parse_time(delete['timestamp_utc']) if delete else None
    if when is None or live['node']['reference'] == dead['node']['reference']:
        return None
    dead_paths = {p.casefold() for p in dead['node']['paths']}
    for path, start, _ in live['spans']:
        if path in dead_paths and start is not None and abs((start - when).total_seconds()) <= 1:
            return {'mft_reference': live['node']['reference'], 'deleted_utc': delete['timestamp_utc'],
                    'path_taken_over_utc': start.isoformat()}
    return None



def make_context(volume, sysmon_events, hashes, scan_archives=True, email_ctx=None, execution=None, case=None,
                 processes=None):
    # Shared per-volume state for all lineage walks (Sysmon process index, hash cache, email artifacts).
    # Caches on the volume (USN index, browser rows, archive index, MOTW) are reused by every walk;
    # email_ctx is collected once per volume (caches, Office registry, mail stores, Security/OAlerts);
    # execution is the combined execution/presence/interaction evidence (execution.evidence), or None.
    # 'sysmon_events' are the events that concern files on this volume; 'processes' is the index of
    # process starts of the whole case (a process is not bound to a volume). 'case' links the contexts
    # of the volumes of one image: {'model': core.case, 'volumes': [...], 'context': volume -> context}.
    return {'volume': volume, 'events': sysmon_events, 'hashes': hashes, 'scan_archives': scan_archives,
            'processes': processes if processes is not None else process_index(sysmon_events),
            'email_ctx': email_ctx, 'execution': execution, 'case': case, 'injected': {'zone': {}, 'browser': {}, 'usn': {}}}



def build_lineage(volume, matches, sysmon_events, history, hashes, zone_hits, browser, max_depth=16,
                  scan_archives=True, email_ctx=None, hop_evidence=True):
    # Earlier API: lineage for the first allocated candidate only (allocated beats deleted).
    # New code calls walk() per candidate through main.py; every hop always reads its own evidence,
    # so hop_evidence is accepted for compatibility and has no further effect.
    ctx = make_context(volume, sysmon_events, hashes, scan_archives, email_ctx)
    ctx['injected'] = injected_evidence(zone_hits, browser, history)
    ordered = sorted(matches, key=lambda r: not r.get('allocated', True))
    if not ordered:
        return []
    chain, _ = walk(ctx, node_from_record(volume, ordered[0]), max_depth)
    return chain
