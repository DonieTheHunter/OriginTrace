"""Chain of events: merge timestamped evidence from every lineage hop into one ordered story,
then state the origin verdict in plain words."""
from __future__ import annotations

from core.capability import COINCIDENCE_VERDICT, TIME_ONLY, lead_intro
from core.clock import change_line
from core.sources import archive_source, collect_sources, mft_source, normalize_locator, place, usn_source
from datetime import timedelta
from core.utils import parse_time, short_time

from provenance import page_item, page_noun, recorded_writer_words, weakest


def entry(when, text, source, locator=None, hop=None, flag=None, ref=None):
    # One timeline line: when, what happened, which artifact says so, and where to verify it.
    # 'flag' marks lines that deserve the analyst's attention (e.g. a modified time earlier than the creation).
    # 'source_ref' is the same pointer in the common reference shape (see core.sources).
    return {'time_utc': when, 'event': text, 'source': source, 'locator': locator or {}, 'hop': hop, 'flag': flag,
            'source_ref': ref or normalize_locator(locator, source)}



def program(image):
    # Executable name as written in the event (original letter case), for readable sentences.
    # Matching elsewhere is case-insensitive; this is display only.
    return (image or '?').replace('/', '\\').rsplit('\\', 1)[-1]



def file_name(path):
    # Last path component, for compact timeline sentences.
    # Accepts image paths ('/Users/..') and Windows paths ('C:\\Users\\..').
    return (path or '').replace('\\', '/').rstrip('/').rsplit('/', 1)[-1]



def node_volume(ev):
    # The byte offset of the volume that holds a step's file (its journal and its MFT record lie there),
    # or None for a file known only by a recorded path.
    return ((ev.get('node') or {}).get('volume') or {}).get('offset')



def usn_milestones(ev, hop):
    # Reduce raw journal records to the operations a reader cares about.
    # Windows writes several records per operation (create, extend, close); one line each is enough - per open of the file:
    # 3.7 (check of the review of the team's 3.6.1 reports, SK1) a record with CLOSE ends an open, and a change of the times
    # or of the named streams in a later open (an Unblock that removes the mark) gets a line of its own.
    lines, pending, seen = [], None, set()
    volume = node_volume(ev)
    for e in ev['history']['events']:
        reason, when, name = e['reason'], e['timestamp_utc'], e['filename']
        loc = {'artifact': '$UsnJrnl:$J', 'usn': e['usn'], 'reference': e['reference'], 'volume_offset': volume}
        ref = usn_source(e, volume)
        if reason & 0x100 and 'create' not in seen:
            seen.add('create')
            lines.append(entry(when, f"File record created as '{name}'", 'USN journal', loc, hop, ref=ref))
        if reason & 0x1000:
            pending = e
        elif reason & 0x2000 and pending is not None:
            moved = pending['parent_reference'] != e['parent_reference']
            text = (f"Moved to another folder as '{name}' (was '{pending['filename']}')" if moved
                    else f"Renamed '{pending['filename']}' -> '{name}'")
            lines.append(entry(when, text, 'USN journal', loc, hop, ref=dict(ref, paired_usn=pending['usn'])))
            pending = None
        if reason & 0x8000 and 'basic' not in seen and 'create' in seen:
            seen.add('basic')
            # 3.6: what the record says, and no more (review of the 3.5.0 report). Until then "Timestamps of '<name>' changed
            # (e.g. set from the archive member)", which pointed at an extraction for a copy too; BASIC_INFO_CHANGE is also
            # written for a change of attributes. What a step makes of it is said in the step, not in the observations.
            lines.append(entry(when, f"Attributes or time stamps of '{name}' changed (BASIC_INFO_CHANGE)", 'USN journal', loc, hop,
                               ref=ref))
        if reason & 0x200000 and 'stream' not in seen:
            seen.add('stream')
            # What the record says (3.6): STREAM_CHANGE is written when a named stream is added, removed or renamed, and the
            # record does not say which stream; until then "Alternate data stream added ... (Zone.Identifier/MOTW)", which
            # showed a mark being written at the moment it was removed (Unblock).
            lines.append(entry(when, f"A named data stream of '{name}' was added, removed or renamed (STREAM_CHANGE)", 'USN journal',
                               loc, hop, ref=ref))
        if reason & 0x200:
            lines.append(entry(when, f"'{name}' deleted", 'USN journal', loc, hop, flag='deleted', ref=ref))
        if reason & 0x80000000:
            seen -= {'basic', 'stream'}
    return lines



def path_lines(ev, hop):
    # Changes of the file's full path caused by a parent folder being renamed, moved or recycled.
    # The file's own journal records show nothing at those moments, so they are listed separately.
    lines, previous = [], None
    for item in ev.get('path_history') or []:
        if previous is not None and item['start'] is not None and item['path'] != previous['path'] \
                and file_name(item['path']) == file_name(previous['path']) and previous['end'] == item['start']:
            basis = ', '.join(item.get('basis') or [])
            lines.append(entry(item['start'].isoformat(), f"Full path changed (a parent folder was renamed or moved): "
                                                           f"{previous['path']} -> {item['path']}",
                               'Path history', {'basis': basis}, hop,
                               ref=dict(place(f"PATH:{item['path']}@{item['start'].isoformat()}", node_volume(ev)),
                                        artifact='DERIVED', derived_from=basis,
                                        note='rebuilt from folder journal records (core.paths)')))
        previous = item
    return lines



def event15_hash_text(item, now):
    # What the hash in one Sysmon event 15 is, for its timeline row (3.6.1). An event on the file itself records its content,
    # an event on a named stream records that stream: only the first is compared with the file's content, and a hash that
    # differs is shown in full so that the examiner can check it against the log.
    check, recorded = item.get('hash_check'), item.get('recorded_sha256')
    if check == 'mismatch':
        return f' - content SHA-256 then {recorded}, not that of the file now ({now})'
    if check == 'empty':
        return ' - the file was still empty then (the SHA-256 of no bytes)'
    if check == 'stream':
        # 3.7: which form of the stream it is - the stream as it is now, or the mark the event shows when the stream is gone
        # (on the team's system: the mark's text ended by one NUL byte).
        form = item.get('hash_form')
        gone = ('; the file no longer has this stream' if item.get('stream_now') == 'absent' else
                '; the stream could not be read' if item.get('stream_now') == 'unreadable' else '')
        return " - its hash is that of this stream's own content" + (f' ({form}{gone})' if form else '') + ", not the file's"
    if check == 'other':
        # 3.7: worded by what is known of the stream now (review of the team's 3.6.1 reports: "as it is now" was said of a
        # stream no longer on the file); flagged as not established (sysmon_lines).
        content = "not the file's content now" if now else "not compared with the file's content (it could not be read)"
        shown = item.get('contents_shown')
        state = item.get('stream_now')
        if state == 'present':
            rest = ", nor this stream's as it is now" + (', nor the mark the event shows' if shown else '')
        elif state == 'unreadable':
            rest = (', nor the mark the event shows' if shown else '') + '; this stream could not be read'
        elif state == 'absent':
            rest = ((', nor the mark the event shows' if shown else '') + '; the file no longer has this stream'
                    + ('' if shown else ' and the event shows no Contents'))
        else:
            rest = (', nor the mark the event shows' if shown else '') + '; this stream was not read'
        return f" - what its hash ({recorded}) is of is not established: {content}{rest}"
    if check == 'unchecked':
        # A hash that nothing could be compared with is shown, not called missing (review of the 3.6.1 change).
        return (f" - its hash ({recorded}) was not compared: neither the file's content nor this stream could be read"
                if item.get('stream') else f" - content SHA-256 then {recorded}; not compared: the file's content could not be read")
    if check == 'match':
        return " - its hash is that of the file's content now" if item.get('stream') else ' - content SHA-256 then as now'
    if not item.get('stream'):
        # A missing hash is said as such, so that it is never read as agreement (verification of the 3.6.1 change) - and the
        # algorithms the event does record are named (review of the change: SHA1 and MD5 read as no hash at all).
        others = [name for name in item.get('hash_algorithms') or [] if name != 'SHA256']
        return f" - no SHA-256 recorded (the event records {', '.join(others)})" if others else ' - no content hash recorded'
    return ''



def sysmon_lines(ctx, ev, hop):
    # Sysmon lines for this node: the creating process start (EID 1), file creates (EID 11)
    # and stream writes (EID 15, with the Zone.Identifier fields Sysmon captured).
    lines = []
    creator = ev['creator']
    if creator and creator.get('process_start_utc'):
        lines.append(entry(creator['process_start_utc'], f"Process started: {creator['image']}"
                           + (f"  [{creator['command_line']}]" if creator.get('command_line') else '')
                           + (f"  (parent {program(creator['parent_image'])})" if creator.get('parent_image') else ''),
                           'Sysmon EID 1', creator['eid1_locator'], hop))
    for item in ev['download']['sysmon']:
        who = program(item['image'])
        if item['event_id'] == 11:
            # Sysmon event 11 is logged when a file is created and when an existing one is overwritten (3.6).
            text = f"{who} created or overwrote {item['target']}"
        else:
            zone = item.get('zone') or {}
            detail = ', '.join(f'{k}={v}' for k, v in (('ZoneId', zone.get('zone_id')), ('HostUrl', zone.get('host_url')),
                                                      ('ReferrerUrl', zone.get('referrer_url'))) if v is not None)
            # 3.7 (audit of the team's 3.6.1 reports, AU17): the event on the file itself records a named stream being created
            # on it, with the hash of the file's content; only the event on 'file:stream' names the stream it wrote.
            text = (f"{who} wrote stream {item['target']}" if item.get('stream') else
                    f"{who} created a named stream on {item['target']} (the event on the file, with the hash of its content)")
            text += f" ({detail})" if detail else ''
            text += event15_hash_text(item, ev.get('sha256'))
        flag = 'hash not established' if item['event_id'] == 15 and item.get('hash_check') == 'other' else None
        lines.append(entry(item['utc_time'], text, f"Sysmon EID {item['event_id']}", item['locator'], hop, flag=flag))
    return lines



def browser_lines(ev, hop):
    # Download start/finish from the browser history row(s) for this node.
    # The URL chain and referrer show where the browser fetched the file from.
    lines = []
    for hit in ev['browser_hits']:
        if hit['match'] != 'exact path':
            continue
        row, loc = hit['row'], hit['locator']
        url = row.get('source_url') or '?'
        referrer = f" (referrer {row['referrer']})" if row.get('referrer') else ''
        lines.append(entry(row.get('start_time_utc'), f"{loc.get('browser')} download started: {url} -> {row.get('target_path')}{referrer}",
                           f"{loc.get('browser')} history", loc, hop))
        if row.get('end_time_utc'):
            size = f"{row.get('total_bytes')} bytes, " if row.get('total_bytes') else ''
            lines.append(entry(row['end_time_utc'], f"{loc.get('browser')} download finished ({size}{row.get('state_name') or 'state ?'})",
                               f"{loc.get('browser')} history", loc, hop))
    return lines



def mft_lines(ev, hop, step=None):
    # $STANDARD_INFORMATION times for the node; a modified time earlier than the creation time
    # is flagged because extractors and copy operations carry the original content time over.
    # 'step' is the step of the chain this evidence belongs to, for what it says of the content's age.
    rec = ev['node']['record']
    if rec is None:
        return []
    si, name = rec.get('si_times', {}), file_name((ev['node']['paths'] or ['?'])[0])
    loc = {'artifact': '$MFT', 'reference': rec['reference'], 'record_allocated': rec.get('allocated'), 'volume_offset': node_volume(ev)}
    ref = mft_source(rec['reference'], '$STANDARD_INFORMATION', ev['node']['paths'], rec.get('allocated'), si, volume=node_volume(ev))
    # 3.7 (audit of the team's 3.6.1 reports, AU17): a creation time earlier than the journal's record of the creation is
    # flagged - a program set it, or a rename into place or a replace carried another file's over (tunnelling).
    made = parse_time(((ev.get('life') or {}).get('create_event') or {}).get('timestamp_utc'))
    early = bool(made and parse_time(si.get('created')) and parse_time(si.get('created')) < made - timedelta(seconds=2))
    lines = [entry(si.get('created'), f"$STANDARD_INFORMATION created time of '{name}'", 'MFT', loc, hop, ref=ref,
                   flag="earlier than the journal's record of the creation: set by a program, or carried over by a rename or a "
                        'replace' if early else None)]
    # 3.6: what the record shows (review of the 3.5.0 report). Until then "Content timestamp of '<name>' (SI modified)
    # predates its arrival on this volume" - but a copy made on the same volume brings nothing from elsewhere, and why the
    # time is older (a copy, an extraction, a program that set it) is for the step to say, not the observation. Which
    # creation time it is earlier than is said: a copier that keeps the creation time too leaves only the journal's.
    if ev['content_predates_creation']:
        lines.append(entry(si.get('modified'), f"$STANDARD_INFORMATION modified time of '{name}' is earlier than its "
                                               '$STANDARD_INFORMATION creation time', 'MFT', loc, hop, flag='modified before created',
                           ref=ref))
    elif ev.get('content_predates_record'):
        # Which record of the creation it is earlier than: the journal's when it survives, else the $FILE_NAME creation
        # time (record_birth; review of the 3.6 fixes: the line named the journal for a file it held no record of).
        than = ("the journal's record of the creation of this file record" if (ev.get('life') or {}).get('create_event')
                else "its $FILE_NAME creation time (the journal holds no record of the creation)")
        lines.append(entry(si.get('modified'), f"$STANDARD_INFORMATION modified time of '{name}' is earlier than {than}", 'MFT', loc,
                           hop, flag='modified before created', ref=ref))
    elif (step or {}).get('content_older_than_write'):
        # Older only than the later write that brought the content in: the record the verdict's "older than that write"
        # rests on (review of the 3.6 round: the last-write time was not among the observations).
        written = (step.get('content_rewritten') or {}).get('time_utc')
        than = f'the write that brought its present content in ({written})' if written else 'the later write that brought its present content in'
        lines.append(entry(si.get('modified'), f"$STANDARD_INFORMATION modified time of '{name}' is earlier than {than}", 'MFT', loc,
                           hop, flag='modified before written', ref=ref))
    return lines



def undated_lines(ev, hop, step=None):
    # Evidence without its own timestamp: the on-disk Zone.Identifier and archive member matches.
    # Listed after the dated events so nothing that supports a hop is hidden. 'hop' is the step's number, 'step' the step.
    lines, zone = [], ev['zone']
    if zone.get('status') == 'present':
        detail = ', '.join(f'{k}={v}' for k, v in (('ZoneId', zone.get('zone_id')), ('HostUrl', zone.get('host_url')),
                                                  ('ReferrerUrl', zone.get('referrer_url'))) if v is not None)
        kind = (zone.get('motw') or {}).get('kind', '').replace('_', ' ')
        # A mark naming the web page of a message that new Outlook wrote is no web download (3.6.1). The page is named as the
        # verdict names it (check of the 3.6.1 documents: the row called the team's page, a conversation's, a message's).
        pages = [page for page in (step or {}).get('saved_from_pages') or [] if page.get('url') == zone.get('host_url')]
        mark = (step or {}).get('page_mark') or {}
        if pages:
            kind = (f"{page_words(pages[0])}, written by the mail client" if pages[0].get('client')
                    else f"{page_words(pages[0])} it was saved from")
        elif mark.get('url') and mark['url'] == zone.get('host_url'):
            # A creator step whose mark names the page it was saved from, no mail client recorded saving it: named as its verdict
            # names it (last check of the 3.6.1 changes: the row said "webmail page" whatever the id).
            kind = f"{page_words(mark)} it was saved from"
        lines.append(entry(None, f"Zone.Identifier on '{file_name(ev['node']['paths'][0])}': {detail} [{kind}]",
                           'Zone.Identifier ADS', zone['locator'], hop))
    return lines



def email_lines(ev, hop):
    # Email evidence with its own timestamps or locations: stored-message delivery, cache history,
    # Office trust/MRU records, Security 4688 launches and Sysmon launches/deletions by the mail client.
    # Mail-client EID 11/15 writes are already listed by sysmon_lines, so they are not repeated here.
    # Each line points at the record itself, with where it lies (volume or supplied file): the support
    # item's own locator is passed on whole, never cut down to a record number that another volume or
    # log could share.
    link = ev.get('email') or {}
    lines = []
    where = {key: value for key, value in (('volume_offset', node_volume(ev)),) if value is not None}
    for item in link.get('support', []):
        kind, loc = item.get('kind'), item.get('locator') or {}
        origin = {key: loc[key] for key in ('volume_offset', 'evidence_item') if loc.get(key) is not None}
        if kind == 'mailbox_match':
            message, attachment = loc.get('message') or {}, loc.get('attachment') or {}
            when = message.get('delivery_time') or message.get('date')
            lines.append(entry(when, f"Stored email {message_text(message) or '(no headers)'} carries attachment "
                                     f"'{attachment.get('name')}' with identical SHA-256 ({loc.get('store')})",
                               'Mail store', dict({'store': loc.get('store'), 'attachment': attachment.get('name'),
                                                   'message': message}, **origin), hop))
        elif kind in ('cache_history', 'moved_out_of_cache'):
            for event in (loc.get('events') or [])[:1]:
                lines.append(entry(event.get('timestamp_utc'), f"Same MFT record written inside the attachment cache: "
                                                               f"{event.get('path')} ({', '.join(event.get('reasons') or [])})",
                                   'USN journal (cache)', dict({'artifact': '$UsnJrnl:$J', 'usn': event.get('usn'),
                                                                'reference': ev['node'].get('reference'),
                                                                'reasons': event.get('reasons'),
                                                                'timestamp_utc': event.get('timestamp_utc')}, **origin), hop))
            if kind == 'moved_out_of_cache':
                lines.append(entry(None, 'File was later moved out of the attachment cache', 'USN journal (cache)', {}, hop))
        elif kind == 'target_in_cache':
            # The file itself lies in the cache: its own record is the evidence.
            lines.append(entry(None, item.get('detail') or kind, 'Attachment cache',
                               dict({'artifact': '$MFT', 'reference': ev['node'].get('reference'), 'paths': [loc.get('path')]},
                                    **(origin or where)), hop))
        elif kind == 'identical_copy_in_cache':
            lines.append(entry(None, item.get('detail') or kind, 'Attachment cache',
                               dict({'path': loc.get('path'), 'mft_reference': loc.get('mft_reference')}, **origin), hop))
        elif kind == 'registry_cache_path':
            when = loc.get('trusted_utc') or loc.get('opened_utc')
            lines.append(entry(when, f"Office {loc.get('artifact')}: {loc.get('application') or 'Office'} opened/trusted "
                                     f"{loc.get('path')} (attachment cache)", 'NTUSER.DAT',
                               dict({'key': loc.get('key_path'), 'hive_path': loc.get('hive_path'),
                                     'value_name': loc.get('value_name') or loc.get('raw_path')}, **origin), hop))
        elif kind == 'audit_opened':
            lines.append(entry(loc.get('TimeCreated'), f"{program(loc.get('ParentProcessName'))} launched "
                                                       f"{program(loc.get('NewProcessName'))} on the file [{loc.get('CommandLine')}]",
                               'Security 4688', dict({'EventID': 4688, 'EventRecordID': loc.get('EventRecordID'),
                                                      'TimeCreated': loc.get('TimeCreated')}, **origin), hop))
        elif kind in ('opened_from_client', 'executed_from_client'):
            lines.append(entry(loc.get('UtcTime'), f"{loc.get('client')} launched {program(loc.get('Image'))} "
                                                   f"[{loc.get('CommandLine')}]", 'Sysmon EID 1', dict(loc, artifact='Sysmon'), hop))
        elif kind == 'deleted_cache_copy':
            lines.append(entry(loc.get('UtcTime'), f"Byte-identical copy deleted from the attachment cache: "
                                                   f"{loc.get('TargetFilename')}", f"Sysmon EID {loc.get('EventID')}",
                               dict(loc, artifact='Sysmon'), hop, flag='deleted'))
    return lines



def execution_lines(link, hop):
    # Program runs recorded around the creation of a file whose writer is not recorded (association
    # hops only). Each line says which source recorded the run; none of them says the program wrote the file.
    lines = []
    # Programs that merely have no recorded end are context; they are listed with the step, not here.
    near = [c for c in link.get('candidates') or [] if c.get('relation_kind') != 'running' or c.get('ties_to_the_file')]
    for cand in near[:10]:
        recorded = ', '.join(cand.get('recorded_by') or [])
        ties = f" - {'; '.join(cand['ties_to_the_file'])}" if cand.get('ties_to_the_file') else ''
        what = 'Activity of' if cand.get('relation_kind') == 'activity' else 'Program started:'
        detail = f"  [{cand['command_line']}]" if cand.get('command_line') else ''
        lines.append(entry(cand.get('start_utc'), f"{what} {cand.get('image')}{detail} ({cand.get('relation')}){ties}",
                           recorded or 'Execution evidence', None, hop, flag='association in time, not a recorded write',
                           ref=(cand.get('refs') or [None])[0]))
        if cand.get('end_utc'):
            lines.append(entry(cand['end_utc'], f"Program ended: {cand.get('image')}", 'Security event 4689', None, hop,
                               ref=(cand.get('refs') or [None])[-1]))
    return lines



def interaction_lines(ev, hop):
    # Shortcuts and Jump List entries that point at this file: records of the file being opened, or saved, through
    # the shell (the Open/Save dialog adds the file it saves to Recent Items). They show interaction, not how the file
    # was created. 3.7: a shortcut first made for an earlier file at the path gives no 'first recorded' row (AU1).
    lines = []
    for item in (ev.get('interaction') or [])[:20]:
        through = item['kind'] + (f" of {item['application']}" if item.get('application') else '')
        count = f", opened {item['access_count']} time(s)" if item.get('access_count') else ''
        text = (f"Recorded as opened or saved through the shell ({through}): {item['source_path']}{count} "
                f"[matched by {item['matched_by']}]")
        flag = "made within 2 s of the file's creation: may be the Save dialog's own entry" if item.get('near_creation') else None
        first = None if item.get('created_for_another_file') else item.get('shortcut_created_utc')
        if first and first != item.get('last_access_utc'):
            lines.append(entry(first, f"First recorded as opened or saved through the shell (shortcut created): {item['source_path']} "
                                      f"[matched by {item['matched_by']}]", 'Shortcut (.lnk)', None, hop, flag=flag, ref=item.get('ref')))
        lines.append(entry(item.get('last_access_utc') or first, text,
                           'Shortcut (.lnk)' if item['kind'] == 'shortcut' else 'Jump List', None, hop, flag=flag, ref=item.get('ref')))
    return lines



def clock_lines(link, hop):
    # Changes of the system clock that lie between times this step compares (core.clock), at the place
    # in the order where they were recorded. Lines before and after one are not on the same clock.
    return [entry(change.get('recorded_utc'), change_line(change), 'Security event 4616', None, hop,
                  flag='clock changed: the times before and after this line are not on the same clock', ref=change.get('ref'))
            for change in link.get('clock_changes') or []]



def build_timeline(ctx, chain, evidence):
    # Merge the evidence of every hop into one list ordered by UTC time.
    # Hop numbers tie each line back to the lineage step it supports.
    dated, undated = [], []
    for hop, ev in enumerate(evidence):
        ran = execution_lines(chain[hop], hop) if hop < len(chain) and chain[hop].get('kind') == 'association' else []
        ran += clock_lines(chain[hop], hop) if hop < len(chain) else []
        for line in (usn_milestones(ev, hop) + path_lines(ev, hop) + sysmon_lines(ctx, ev, hop) + browser_lines(ev, hop)
                     + mft_lines(ev, hop, chain[hop] if hop < len(chain) else None) + email_lines(ev, hop) + ran
                     + interaction_lines(ev, hop)):
            (dated if parse_time(line['time_utc']) else undated).append(line)
        undated += undated_lines(ev, hop, chain[hop] if hop < len(chain) else None)
        if hop < len(chain) and chain[hop].get('kind') == 'archive' and chain[hop].get('member_hash') == 'match':
            for loc in [l for l in chain[hop].get('locators') or [] if l.get('artifact') == 'ZIP member hash']:
                where = (loc.get('archive_paths') or [chain[hop].get('extracted_from') or '?'])[0]
                undated.append(entry(None, f"SHA-256 of '{file_name(ev['node']['paths'][0])}' equals member "
                                           f"'{loc.get('member') or '?'}' of {where}", 'Archive member hash', loc, hop,
                                     ref=archive_source(loc.get('archive_reference'), loc.get('archive_paths'), loc.get('member'),
                                                        loc.get('sha256'), loc.get('member_size'), loc.get('member_modified'),
                                                        loc.get('archive_allocated'), volume=loc.get('archive_volume_offset'),
                                                        member_index=loc.get('member_index'))))
        for loc in (chain[hop].get('other_copies') or []) if hop < len(chain) and chain[hop].get('kind') == 'archive' else []:
            where = (loc.get('archive_paths') or ['?'])[0]
            undated.append(entry(None, f"Identical content is also member '{loc.get('member') or '?'}' of {where}; it was "
                                       f"not taken as the source: {loc.get('not_selected_because') or 'ranked lower'}",
                                 'Archive member hash', loc, hop, flag='other copy',
                                 ref=archive_source(loc.get('archive_reference'), loc.get('archive_paths'), loc.get('member'),
                                                    loc.get('sha256'), loc.get('member_size'), loc.get('member_modified'),
                                                    loc.get('archive_allocated'), volume=loc.get('archive_volume_offset'),
                                                    member_index=loc.get('member_index'))))
    unique, seen = [], set()
    for line in sorted(dated, key=lambda l: (parse_time(l['time_utc']), l['hop'])):
        key = (line['time_utc'], line['event'])
        if key not in seen:
            seen.add(key)
            unique.append(line)
    return unique + undated



def creator_story(name, hop, ev, at):
    # The narrative's sentence for a creator step: the program and the moment, the creation timed as its claim times it
    # (creation_time; 3.7, audit of the team's 3.6.1 reports, AU16) and any other write by Sysmon's event 11 ('at').
    verb = ('had its content overwritten by' if hop.get('overwrite') else
            'was written by' if hop.get('creation_unconfirmed') else 'was created by')
    return f"'{name}' {verb} {hop.get('creator_image')}{creation_time(ev, hop) or at}"


def creation_time(ev, hop):
    # The time of a creator step's creation as its claim states it: the journal's FILE_CREATE, with the time of Sysmon's
    # event 11 beside it when the two differ (3.7, audit of the team's 3.6.1 reports, AU16: the narrative gave event 11's
    # 07:16:07.423, the claim the journal's 07:16:07.421 - two times for one creation). None when the creation does not
    # rest on the journal (an overwrite, an unconfirmed creation, no journal record).
    create = (ev.get('life') or {}).get('create_event')
    if hop.get('write_kind') != 'created' or not create or not ev.get('creator'):
        return None
    journal, sysmon = short_time(create['timestamp_utc']), short_time(ev['creator']['eid11']['utc_time'])
    return f" at {journal} UTC" + (f" (the journal's record of the creation; Sysmon event 11 records the write at {sysmon})"
                                   if sysmon and sysmon != journal else '')


def hop_time(evidence_item, kind, hop=None):
    # Representative time for a hop: extraction = creating EID 11 or journal create; a program's write = its EID 11 (an
    # overwrite is later than the record's creation); a copy = the moment its content was copied in (3.6);
    # download = browser row window, else journal create to rename.
    ev = evidence_item
    if kind == 'copy' and hop and hop.get('copy_time_utc'):
        return short_time(hop['copy_time_utc'])
    if kind == 'creator' and ev['creator']:
        return short_time(ev['creator']['eid11']['utc_time'])
    if kind in ('archive', 'email'):
        creator = ev['creator']
        if creator:
            return short_time(creator['eid11']['utc_time'])
        create = ev['life']['create_event']
        return short_time(create['timestamp_utc']) if create else None
    rows = [h['row'] for h in ev['browser_hits'] if h['match'] == 'exact path']
    if rows and rows[0].get('start_time_utc'):
        end = f" - {short_time(rows[0]['end_time_utc'])[11:]}" if rows[0].get('end_time_utc') else ''
        return short_time(rows[0]['start_time_utc']) + end
    create = ev['life']['create_event']
    return short_time(create['timestamp_utc']) if create else None



def email_story(name, hop, at):
    # The narrative's sentence for an e-mail step: what happened to the file and in which client, with its message when one is
    # stored. A file saved from the web page of a message (new Outlook) names the page, not a download address: a stored message
    # with the same content, or a copy in an attachment folder, is said; without either, that the file was an attachment is not
    # established (review of the 3.6.1 change: that was said beside a stored message, whose text was left out).
    where = f" (cache copy {hop['cache_paths'][0]})" if hop.get('cache_paths') else ''
    urls = f" from {hop['webmail_urls'][0]}" if hop.get('webmail_urls') else ''
    message = f"; message {message_text(hop['messages'][0])}" if hop.get('messages') else ''
    page = (hop.get('saved_from_pages') or [None])[0]
    if not page:
        return f"'{name}' arrived as an email attachment, {email_phrase(hop)}{urls}{where}{at}{message}"
    named = f" ({page['id_kind']} {page['item_id']} in its address)" if page.get('item_id') else ''
    return f"'{name}' was {email_phrase(hop)}{named}{at}" + (
        f"; its content is that of an attachment of a stored message: {message_text(hop['messages'][0])}" if hop.get('messages')
        else f"; a copy of its content is in a mail client's attachment folder ({hop['cache_paths'][0]})" if hop.get('cache_paths')
        else f'; whether it was an attachment of {page_item(page)} or a file linked in it is not established: no stored message, '
             "attachment address or copy in a mail client's attachment folder was found")



def page_words(page):
    # The page a file was saved from, in a verdict: of a conversation or of a message, by the id in its address - or a page of
    # the service when the address names no item (review of the 3.6.1 change: the team's address names a conversation, and an
    # address with no id was called the page of a message). An id of another kind names either (provenance.page_noun).
    if not page.get('item_id'):
        return f"a page of {page['service']}"
    return f"the {page['service']} page of {page_noun(page)}"



def page_save_words(hop, written='the file'):
    # A save from a page, in a verdict: by whom, from which page, what the file was to it - and the program Sysmon records
    # writing the file when it is neither the page's mail client nor a browser (final check of the 3.6.1 changes: such a
    # program was said not to be recorded). 'written' names the file it wrote where the verdict is about another file (last
    # check of the 3.6.1 changes: "writing the file" of the program or archive a step down).
    page = (hop.get('saved_from_pages') or [{}])[0]
    writer = page.get('recorded_writer')
    named = f"; Sysmon records {program(writer)} writing {written}, {recorded_writer_words(page)}" if writer else ''
    return f'{email_phrase(hop)} {page_tail(hop)}{named}'



def page_tail(hop):
    # What the verdict of a save from a page adds: what the file was to the message or conversation the page shows - which
    # the records do not settle; with no item in the page's address, that it names no message.
    page = (hop.get('saved_from_pages') or [{}])[0]
    return '(an attachment or a file linked in it)' if page.get('item_id') else '(the page names no message)'



def email_phrase(hop):
    # Describe an email hop in a few words: what happened to the attachment and in which client.
    # Webmail names the service and the browser that saved it; a mailbox-only match says so plainly.
    client = ', '.join(hop.get('clients') or []) or 'a mail client'
    how = hop.get('how') or 'received'
    if hop.get('saved_from_pages'):
        # New Outlook saved it from a message's page: an attachment, or a file linked in the message (3.6.1).
        page = hop['saved_from_pages'][0]
        if not page.get('client') and hop.get('browsers'):
            return f"saved by {', '.join(hop['browsers'])} from {page_words(page)}"
        if not page.get('client') and page.get('recorded_writer'):
            return f"saved from {page_words(page)} by a program that is not identified"
        if not page.get('client'):
            return f"saved from {page_words(page)} by a program that is not recorded"
        return f"saved by {page['client']} from {page_words(page)}"
    if how == 'downloaded from webmail':
        return f"downloaded from {client} via {', '.join(hop.get('browsers') or []) or 'a browser'}"
    if how == 'found in a stored email':
        return 'identical to an attachment in a stored email'
    return f'{how} in {client}'



def message_text(message):
    # One-line summary of a stored email for the narrative: sender, subject and delivery time.
    # Missing fields are skipped rather than guessed; display names can be spoofed, so the address wins.
    sender = message.get('from') or message.get('sender_smtp') or message.get('sender_email') or message.get('sender_name')
    when = message.get('delivery_time') or message.get('date')
    bits = [f'from {sender}' if sender else '', f"subject '{message['subject']}'" if message.get('subject') else '',
            f'delivered {when}' if when else '']
    return ', '.join(b for b in bits if b)



def unresolved_verdict(hop, nested, label):
    # Wording and label when identical archives cannot be told apart. If every copy has the same
    # origin the conclusion about how the content arrived still stands and only the copy is open;
    # if their origins differ, the origin itself is unresolved.
    options = hop['unresolved_alternatives']
    distinct = {(a['verdict'], tuple(a.get('source_urls') or [])) for a in options}
    if len(distinct) == 1:
        common = options[0]['verdict']
        how = ('that was downloaded by a browser' if common == 'Browser download' else
               'that arrived as an email attachment' if common.startswith('Email attachment') else
               f'whose own origin is "{common}"')
        joint = weakest([label] + [a['label'] for a in options])
        # A label set by the origins of the copies, not by a step of this chain, is given its reason (review of the 3.6
        # fixes: the confidence section read "decided by step(s) -" with no reason).
        # Equal verdicts of 'Origin not established' are no shared origin (final check of the 3.6 fixes: they were called one).
        kin = (', none of them of an established origin' if common.startswith('Origin not established') else
               ' of the same origin')
        reason = (None if joint == label else
                  f'the file equals a member of {len(options)} identical archives{kin}; how they arrived is '
                  f'established at most as "{joint}", and the conclusion is no stronger')
        return (f'Extracted from {nested} {how} (which of {len(options)} identical copies was extracted is unresolved)',
                joint, reason)
    return (f'Extracted from {nested}; the source archive is unresolved between {len(options)} identical copies '
            'with different origins', 'indeterminate',
            f'the file equals a member of {len(options)} identical archives whose own origins differ, and nothing recorded tells '
            'which one it was extracted from')



def association_lead(chain, evidence):
    # Describe an association in time (chain[0]) and, when one program was singled out, the origin of
    # that program as found by following it. This is a lead for the examiner: it says a program ran
    # when the file appeared, never that the program created the file.
    hop = chain[0]
    named = hop.get('associated_image')
    lead = {'file': file_name((hop.get('node') or ['?'])[0]), 'program': named, 'statement': hop.get('statement'),
            'label': hop.get('label'), 'chosen_because': hop.get('chosen_because'), 'origin_of_program': None,
            'origin_narrative': None, 'program_not_traced_because': None,
            'programs_considered': hop.get('candidate_count'), 'basis': hop.get('association_basis')}
    if not named:
        return lead
    rest = origin_verdict(chain[1:], evidence[1:]) if len(chain) > 1 else None
    if rest is not None and not rest['verdict'].startswith('Origin not established'):
        lead.update(origin_of_program=rest['verdict'], origin_narrative=rest['narrative'],
                    label=weakest([hop.get('label'), rest['label']]))
        if rest.get('label_reason') and lead['label'] == rest['label'] != hop.get('label'):
            # The program's own origin set the label, for the reason its verdict gives (review of the 3.6 fixes: the reason
            # was dropped when the chain began with the association).
            lead['label_reason'] = rest['label_reason']
    else:
        stops = [n for n in hop.get('notes') or [] if 'not traced' in n]
        lead['program_not_traced_because'] = (rest['narrative'] if rest is not None else None) or (stops[0] if stops else None)
    return lead



def untraced(name, reason):
    # Why the program named beside a finding was not followed further, as one sentence of the narrative.
    # A note that already is a sentence about the program is kept; a bare reason is given its subject.
    if 'not traced' in reason:
        return ' ' + reason
    # The reason was worded for the program's own file: say whose file it is.
    reason = reason.rstrip('.').replace('a write to this file', f'a write to {name}')
    return f' Where {name} itself came from is not established: {reason}.'



def origin_verdict(chain, evidence):
    # The verdict for a chain. Hops up to the first association in time are what the evidence
    # establishes; the association and everything followed from it are a lead and are worded as one.
    # When the association is all there is about the selected file, the verdict says exactly that.
    split = next((i for i, h in enumerate(chain) if h.get('kind') == 'association'), None)
    if split is None:
        return dict(established_verdict(chain, evidence), lead=None)
    lead = association_lead(chain[split:], evidence[split:])
    if split > 0:
        head = established_verdict(chain[:split], evidence[:split])
        extra = lead['statement'] + (f" Origin of {program(lead['program'])}: {lead['origin_of_program']}."
                                     if lead['origin_of_program'] else '')
        return dict(head, narrative=head['narrative'] + ' ' + lead_intro(lead['basis']) + extra, lead=lead)
    if not lead['program']:
        return {'verdict': 'Origin not established', 'label': 'indeterminate', 'narrative': lead['statement'], 'lead': lead}
    name = program(lead['program'])
    if lead['basis'] == TIME_ONLY:
        # A coincidence in time is not a headline: the verdict does not name the program. Where the program
        # itself came from is still worth knowing and is given as what it is - potentially related.
        narrative = lead['statement']
        if lead['origin_of_program']:
            narrative += f" {lead_intro(TIME_ONLY)}where {name} itself came from - {lead['origin_narrative']}"
        elif lead['program_not_traced_because']:
            narrative += untraced(name, lead['program_not_traced_because'])
        return {'verdict': COINCIDENCE_VERDICT, 'label': 'indeterminate', 'narrative': narrative, 'lead': lead}
    verdict = f'Created shortly after {name} ran (not established that {name} created the file)'
    narrative = lead['statement']
    if lead['origin_of_program']:
        verdict += f"; origin of {name}: {lead['origin_of_program']}"
        narrative += f" Origin of {name}: {lead['origin_narrative']}"
    elif lead['program_not_traced_because']:
        narrative += untraced(name, lead['program_not_traced_because'])
    found = {'verdict': verdict, 'label': lead['label'], 'narrative': narrative, 'lead': lead}
    if lead.get('label_reason'):
        found['label_reason'] = lead['label_reason']
    return found



def copy_verdict(chain, evidence):
    # The verdict of a chain whose first decisive step is a copy (3.6): the copy is named with its program when Sysmon
    # recorded it, and the origin of the source follows as it was found for that file - the way the origin of a program
    # follows a lead. The label is the weakest of the copy and of what is established about the source. The source is
    # named by the path it had when the copy was made, and where it is now when that differs (review of the copy step).
    hop = next(h for h in chain if h.get('kind') == 'copy')
    at = chain.index(hop)
    source = file_name(hop.get('copied_from'))
    by = f" by {program(hop['creator_image'])}" if hop.get('creator_image') else ''
    into = ' into an existing file' if hop.get('overwrite') else ''
    rest = established_verdict(chain[at + 1:], evidence[at + 1:]) if len(evidence) > at + 1 else None
    # 3.7 (review of the team's 3.6.1 reports, point A): the write of the program is recorded, the copy and its source are
    # inferred - the verdict says "written by X as a copy of", not "copied by X from", and the narrative keeps the two apart.
    # Without a recorded program there is no write to keep apart from the copy: "Copied from".
    written = f'Written{by}{into} as a copy of' if hop.get('creator_image') else f'Copied{into} from'
    lost_verb = f'Written{by}{into} from' if hop.get('creator_image') else f'Copied{into} from'
    head = (f'{lost_verb} a copy of {source} that is no longer on the image ({source} was deleted before; the copy and its '
            'source are inferred: identical content and last-write time)' if hop.get('through_a_lost_copy') else
            f'{written} {source} (the copy and its source are inferred: identical content and last-write time)')
    ev = evidence[at]
    when = hop_time(ev, 'copy', hop)
    now = f" (now at {hop['copied_from_now']})" if hop.get('copied_from_now') else ''
    lost = 'a copy of ' if hop.get('through_a_lost_copy') else ''
    name = file_name((hop.get('node') or ['?'])[0])
    under = (f" under the name {hop['name_at_creation']}" if hop.get('name_at_creation')
             and str(hop['name_at_creation']).casefold() != name.casefold() else '')
    made = (f'written{by}{into}' if hop.get('creator_image') else 'written into an existing file' if into else 'created')
    narrative = (f"'{name}' was {made}" + (f' at {when} UTC' if when else '') + under
                 + f"; it holds the content and the last-write time of {lost}{hop.get('copied_from')}{now} and is taken for a copy "
                   'of it - inferred: no record names the file it was copied from.')
    if rest is None or rest['verdict'].startswith('Origin not established'):
        why = (rest or {}).get('narrative') or next((h.get('reason') for h in chain[at + 1:] if h.get('reason')), None)
        return {'verdict': f'{head}; where {source} came from is not established', 'label': hop['label'],
                'narrative': narrative + (f' Where {source} came from is not established: {why}' if why else '')}
    label = weakest([hop['label'], rest['label']])
    found = {'verdict': f"{head}; origin of {source}: {rest['verdict']}", 'label': label,
             'narrative': f"{narrative} Origin of {source}: {rest['narrative']}"}
    if rest.get('label_reason') and label == rest['label']:
        found['label_reason'] = rest['label_reason']
    return found



def established_verdict(chain, evidence):
    # One plain-language classification plus a short narrative of how the file got here.
    # The label is the weakest label among the decisive hops (acquisition/archive/creator).
    decisive = [h for h in chain if h.get('kind') in ('acquisition', 'archive', 'creator', 'email', 'copy')]
    unresolved = next((h for h in decisive if h.get('unresolved_alternatives')), None)
    kinds = [h['kind'] for h in decisive]
    if not decisive:
        reason = next((h.get('reason') for h in chain if h.get('reason')), 'no evidence')
        return {'verdict': 'Origin not established', 'label': 'indeterminate', 'narrative': reason}
    if kinds[0] == 'copy':
        return copy_verdict(chain, evidence)
    label = weakest([h['label'] for h in decisive])
    reason = None
    archives = kinds.count('archive')
    email_hop = next((h for h in decisive if h['kind'] == 'email'), None)
    client = (', '.join(email_hop['clients']) if email_hop and email_hop.get('clients') else 'a mail client')
    # How the chain's root file first reached the host: a browser download, or an email attachment.
    arrival = 'downloaded by a browser' if 'acquisition' in kinds else ('an email attachment' if 'email' in kinds else None)
    if kinds[0] == 'acquisition':
        chosen = decisive[0].get('chosen')
        verdict = ('Internet origin: browser download or email attachment (Mark-of-the-Web has no source URL)'
                   if chosen == 'ambiguous' else
                   'Contested: browser download vs email attachment' if chosen == 'conflict' else
                   # A mark is the only record of the download and Sysmon names another program writing the file (review of
                   # the 3.6 fixes: a renamed robocopy's copy of a download read as a browser download, directly recorded).
                   # A browser this tool does not know by its program name reads the same: the 'browsers' limitation lists those
                   # it knows (final check of the 3.6 fixes: such a program was called 'not a browser').
                   f"Browser download by its Mark-of-the-Web alone ({program(decisive[0]['writer_not_a_browser'])}, a program this "
                   'tool does not know as a browser, '
                   + ('wrote its Mark-of-the-Web' if decisive[0].get('writer_wrote_mark_only') else 'wrote this file')
                   + ': a copy of a downloaded file leaves the same)'
                   if decisive[0].get('writer_not_a_browser') else
                   # Its present content came later, older than that write (review of the 3.6 round).
                   'Browser download; its present content was written into it later by '
                   + program(decisive[0]['rewritten_later'].get('program') or 'a program that is not recorded')
                   + ' and is older than that write (a copy over it, an extraction, or times set afterwards)'
                   if decisive[0].get('rewritten_later') else 'Browser download')
    elif kinds[0] == 'email':
        verdict = (f'E-mail: {page_save_words(email_hop)}' if email_hop.get('saved_from_pages')
                   else f'Email attachment: {email_phrase(email_hop)}')
    elif kinds[0] == 'archive':
        nested = 'nested archives' if archives > 1 else 'an archive'
        # The acquisition hop at the end of an archive chain is not always a plain browser download:
        # a URL-less Mark-of-the-Web is ambiguous (private browsing or email both write it), and two
        # recorded writers are a conflict. Carry that distinction into the one-line verdict instead of
        # flattening it to "downloaded by a browser".
        acq = next((h for h in decisive if h['kind'] == 'acquisition'), None)
        acq_chosen = acq.get('chosen') if acq else None
        if unresolved is not None:
            verdict, label, reason = unresolved_verdict(unresolved, nested, label)
        elif 'acquisition' in kinds and acq_chosen == 'ambiguous':
            verdict = f'Extracted from {nested} that came from the Internet (Mark-of-the-Web has no source URL)'
        elif 'acquisition' in kinds and acq_chosen == 'conflict':
            verdict = f'Extracted from {nested} with a contested origin (browser download vs email attachment)'
        elif 'acquisition' in kinds:
            verdict = f'Extracted from {nested} that was downloaded by a browser'
        elif 'email' in kinds and email_hop.get('saved_from_pages'):
            verdict = f"Extracted from {nested} {page_save_words(email_hop, file_name((email_hop.get('node') or [''])[0]))}"
        elif 'email' in kinds:
            verdict = f'Extracted from {nested} that arrived as an email attachment ({client})'
        else:
            verdict = f'Extracted from {nested} (how the archive arrived was not established)'
            label = capped(label)
            reason = reason or ARRIVAL_REASON
    else:
        creator = program(decisive[0].get('creator_image'))
        # A save from a page is said as the step says it - by whom, from which page, and what the file was to it (final check
        # of the 3.6.1 changes: a program saved from a page "was itself an email attachment", which the step leaves open).
        page_saved = bool(email_hop and email_hop.get('saved_from_pages'))
        saved_name = file_name(((email_hop or {}).get('node') or [''])[0])
        origin_phrase = ('extracted from a browser-downloaded archive' if 'archive' in kinds and 'acquisition' in kinds else
                         f'extracted from an archive {page_save_words(email_hop, saved_name)}' if 'archive' in kinds and page_saved else
                         f'extracted from an archive that arrived as {arrival}' if 'archive' in kinds and 'email' in kinds else
                         'itself downloaded' if 'acquisition' in kinds else
                         f'itself {page_save_words(email_hop, saved_name)}' if page_saved else
                         'itself an email attachment' if 'email' in kinds else
                         'extracted from an archive (how the archive arrived was not established)' if 'archive' in kinds else None)
        if unresolved is not None:
            phrase, label, reason = unresolved_verdict(unresolved, 'an archive', label)
            origin_phrase = phrase[0].lower() + phrase[1:]
        elif origin_phrase == 'extracted from an archive (how the archive arrived was not established)':
            # The same cap as for an archive at the start of the chain (review of the 3.6 labels: it applied there only).
            label, reason = capped(label), ARRIVAL_REASON
        # Programs between the first one and the origin: the origin is theirs, not the first program's (last check of the 3.6.1
        # changes: "Created by setup.exe, which was itself downloaded" of a setup.exe that a downloaded installer.exe created).
        between = []
        for hop in decisive[1:]:
            if hop['kind'] != 'creator' or not hop.get('creator_image'):
                break
            between.append(program(hop['creator_image']))
        if between and origin_phrase:
            origin_phrase = ''.join(f'created by {name}, which was ' for name in between) + origin_phrase
        older = not origin_phrase and decisive[0].get('content_predates_creation')
        tail = older_content(decisive[0]) if older else ''
        # Older than the file, or - copied over it from a file written after it was created - than the write that brought it
        # in; and, when a later write by another program brought it in, that program - for an overwrite or an unconfirmed
        # creation as well (final check of the 3.6 fixes: those verdicts left the later writer out).
        rewritten = decisive[0].get('content_rewritten')
        than_write = decisive[0].get('content_older_than_write')
        if rewritten:
            writer = program(rewritten['program']) if rewritten.get('program') else 'a program that is not recorded'
            if rewritten.get('program') and writer.casefold() == creator.casefold():
                # Another program file of the same name: named by its path (review of the 3.6 round), and at the same path,
                # said to be another file, or not shown to be the same one (review of the 3.6 round, again).
                did = 'created it' if decisive[0].get('write_kind') in ('created', 'agrees') else 'wrote to it before'
                writer = rewritten['program'] + (
                    '' if not rewritten.get('same_path') else ' (another program file at that path)'
                    if rewritten.get('same_file') is False else f' (not shown to be the program file that {did})')
            aged = (f'; its present content was written into it later by {writer} and is older than '
                    + ('that write' if than_write else 'the file') + ' (a copy over it, an extraction, or times set afterwards)')
        else:
            aged = ('; its content is older than ' + ('the write that brought it in' if than_write else 'the file')
                    + ' (a copy, an extraction, or times set afterwards)')
        if decisive[0].get('overwrite'):
            lead = f'Content overwritten by {creator} (the file existed before; its creation is not recorded)'
            verdict = (f'{lead}, which was {origin_phrase}' if origin_phrase else lead) + (aged + tail if older else '')
        elif decisive[0].get('creation_unconfirmed'):
            # The content-older part and the copied mark belong here too (review of the 3.6 fixes: a robocopy copy whose
            # creation the journal no longer held lost both).
            lead = f'Written by {creator} (the file may have existed before; its creation is not recorded)'
            verdict = (f'{lead}, which was {origin_phrase}' if origin_phrase else lead) + (aged + tail if older else '')
        elif not origin_phrase and any(h.get('cause') == 'program_identity' for h in chain):
            verdict = (f'Created on this host by {creator} (origin of {creator} not traced: the file now at its path is '
                       'not the program that ran)')
        elif older:
            # 3.6: the program wrote a file whose content is older than the file itself - a copy, a move from another
            # volume, an extraction, or times set by the program - and no earlier file of that content and time was
            # found to follow. Until 3.6 this read "Created on this host by Explorer.EXE (no download or archive origin
            # found)", as if the content had begun there (review of the 3.5.0 report on the team's image).
            # The content came in by a later write over the file, not by the program that created it (3.6): 'aged' names it.
            verdict = (f'Created on this host by {creator}' if rewritten else f'Written on this host by {creator}') + aged + tail
            if decisive[0].get('archive_alternative'):
                # The archive holding the same content is named here too (review of the 3.6.1 change: only when the content
                # was not older, which an extraction makes it).
                verdict += f"; a member of {file_name(decisive[0]['archive_alternative'])} holds the same content"
        elif not origin_phrase and decisive[0].get('page_mark'):
            # Its mark names a page it was saved from, and no mail client is recorded saving it (review of the 3.6.1 change: the
            # verdict said "no download or archive origin found" of a file new Outlook's web engine saved from a message).
            verdict = (f"Created on this host by {creator} (no download origin found; its Mark-of-the-Web names "
                       f"{page_words(decisive[0]['page_mark'])}, the page it was saved from)")
        elif not origin_phrase and decisive[0].get('archive_alternative'):
            # A member of an archive holds the same content, and nothing else ties the file to it (3.6.1): "no archive origin
            # found" would contradict the alternative the step lists.
            verdict = (f"Created on this host by {creator} (no download origin found; a member of "
                       f"{file_name(decisive[0]['archive_alternative'])} holds the same content, which nothing else ties to it)")
        else:
            verdict = (f'Created by {creator}, which was {origin_phrase}' if origin_phrase
                       else f'Created on this host by {creator} (no download or archive origin found)')
    later = [h for h in decisive[1:] if h['kind'] == 'copy']
    if later:
        verdict += (f" - through a copy of {file_name(later[0].get('copied_from'))} (inferred: identical content and last-write "
                    'time; no record states the copy)')
    parts = []
    for hop, ev in zip(chain, evidence):
        name = file_name((hop.get('node') or ['?'])[0])
        when = hop_time(ev, hop.get('kind'), hop)
        at = f" at {when} UTC" if when else ''
        if hop.get('kind') == 'archive' and hop.get('unresolved_alternatives'):
            listed = '; '.join(f"{(a['archive_paths'] or ['?'])[0]} [{a['verdict']}]" for a in hop['unresolved_alternatives'])
            parts.append(f"'{name}' equals a member of {len(hop['unresolved_alternatives'])} identical archives and was "
                         f"extracted from one of them by {hop.get('extractor') or 'an unidentified program'}{at}; the "
                         f"recorded evidence does not establish which: {listed}")
        elif hop.get('kind') == 'archive':
            member = f" (member '{hop['member']}', identical SHA-256)" if hop.get('member_hash') == 'match' and hop.get('member') else ''
            state = ' [archive record now deleted]' if hop.get('archive_record_deleted') else ''
            then = hop.get('archive_path_at_extraction')
            was = f" (then at {then})" if then and then != hop.get('extracted_from') else ''
            parts.append(f"'{name}' was extracted from {hop.get('extracted_from') or 'an unidentified archive'}{was}{member}{state}"
                         f" by {hop.get('extractor') or 'an unidentified program'}{at}")
        elif hop.get('kind') == 'acquisition' and hop.get('chosen') == 'ambiguous':
            # A URL-less mark says the content came from the Internet, not how (verification of the review of the 3.6 copy
            # step: the summary said "was downloaded with a browser" for it).
            parts.append(f"'{name}' came from the Internet (a browser download or an e-mail attachment: its Mark-of-the-Web "
                         f"names no source){at}")
        elif hop.get('kind') == 'acquisition':
            browsers = ', '.join(hop.get('browsers') or []) or 'a browser'
            urls = f" from {hop['source_urls'][0]}" if hop.get('source_urls') else ''
            parts.append(f"'{name}' was downloaded with {browsers}{urls}{at}")
        elif hop.get('kind') == 'email':
            parts.append(email_story(name, hop, at))
        elif hop.get('kind') == 'creator':
            parts.append(creator_story(name, hop, ev, at))
        elif hop.get('kind') == 'copy':
            # 3.7: the write is recorded, the copy inferred (point A).
            by = f" by {hop['creator_image']}" if hop.get('creator_image') else ''
            lost = 'a copy of ' if hop.get('through_a_lost_copy') else ''
            now = f" (now at {hop['copied_from_now']})" if hop.get('copied_from_now') else ''
            parts.append(f"'{name}' was written{by}{at} and holds the content and last-write time of {lost}{hop.get('copied_from')}{now}: "
                         'taken for a copy of it (inferred; no record names the file it was copied from)')
    tail = [h.get('reason') for h in chain[len(evidence):] if h.get('reason')]
    narrative = '; '.join(parts + tail) + '.'
    found = {'verdict': verdict, 'label': label, 'narrative': narrative}
    if reason and label not in [h.get('label') for h in decisive]:
        # The label is not that of any step: say why (review of the 3.6 labels: 'decided by step(s) -').
        found['label_reason'] = reason
    return found



def older_content(step):
    # The end of a verdict about a file whose content is older than the file and whose source was not followed: what the
    # search for an earlier file of that content and time found, and the download its copied Mark-of-the-Web names.
    search = step.get('copy_search') or {}
    unresolved = search.get('unresolved') or []
    single = search.get('copies') or []
    unread = sum(1 for cand in unresolved if cand.get('unreadable'))
    if search.get('undecided'):
        # A file it can have come from is there, but a mark or a content that could not be read leaves the choice open
        # (review of the 3.6 fixes: the verdict said that no earlier file was found).
        count = len(search.get('existed') or [])
        gone = search.get('lost_open')
        # None there, but one deleted before it could be the source through a lost copy - that one (review of the 3.6 round).
        found = ((f" and it may come from {file_name(gone.get('path_then') or gone['where'])}, deleted before, through a copy that "
                  f"is no longer on the image, but {search['undecided']}, so none is taken") if not count and gone else
                 f" and it may come from {'the one earlier file' if count == 1 else f'any of {count} earlier files'} with the same "
                 f"last-write time, but {search['undecided']}, so none is taken")
    elif len(unresolved) > 1:
        found = (f' and it is unresolved which of {len(unresolved)} earlier files with the same '
                 + ('last-write time' if unread else 'content and last-write time') + ' it came from'
                 + (f' ({unread} of them could not be read)' if unread else ''))
    elif single:
        # One earlier file of that content and time was there, itself a copy (or an extraction) of something that is not
        # established: not followed, because that common source explains both as well (3.6).
        which = file_name(single[0].get('path_then') or single[0]['where'])
        found = (f' and the one earlier file with the same content and last-write time ({which}) '
                 + ('had its last-write time set, not written, so it is not taken as written as itself' if single[0].get('time_set')
                    else 'is itself a copy or an extraction whose own source is not established'))
    elif search.get('gone'):
        # For a copy made over an existing file, the moment is the write that brought the content in, not the creation (final
        # check of the 3.6 fixes: a file deleted between the two was said to be deleted before the file was created).
        moment = 'its present content was written into it' if search.get('written_later') else 'it was created'
        found = (" and no earlier file it came from was found (one with the same content and last-write time, "
                 f"{file_name(search['gone'][0].get('path_then') or search['gone'][0]['where'])}, was deleted before {moment})")
    elif not step.get('copy_search'):
        # No search was made - the file's content could not be read (review of the 3.6 copy step: the verdict said that none
        # was found).
        found = '; no earlier file it came from was looked for (its content could not be read)'
    else:
        found = ' and no earlier file it came from was found'
    if step.get('copied_mark_urls'):
        # The download its Mark-of-the-Web names was not recorded for this file: it came with the copied content.
        found += f"; its Mark-of-the-Web, copied with the content, names a download from {step['copied_mark_urls'][0]}"
    return found



# Why a chain whose archive's arrival is not established is at most 'inferred': identical content shows the file and the
# member are the same, and the extraction shows the direction - but without a record of how the archive arrived, the
# content's arrival from outside the host is not shown (the archive may have been made on this host). Applied wherever
# the archive stands in the chain (3.6; until then only when the chain began with it).
ARRIVAL_REASON = ('how the archive arrived is not established, so the chain is at most inferred (the archive may have been made '
                  'on this host)')


def capped(label):
    # A label no stronger than 'inferred' (ARRIVAL_REASON): the weaker of the two, so an 'indeterminate' chain stays
    # indeterminate.
    return weakest([label, 'inferred'])



def hop_references(hop):
    # Every evidence pointer a hop rests on, in the common reference shape.
    # Collected from the hop's own locators and from its supporting-evidence list.
    refs = []
    for locator in hop.get('locators') or []:
        refs.append(normalize_locator(locator, hop.get('kind')))
    for item in hop.get('support') or []:
        if item.get('locator'):
            refs.append(normalize_locator(item['locator'], item.get('family')))
    if hop.get('mft_reference'):
        refs.append(mft_source(hop['mft_reference'], None, hop.get('node'), hop.get('record_allocated'),
                               volume=(hop.get('volume') or {}).get('offset')))
    return refs



def attach_sources(chain, timeline):
    # Give every hop the ids of the records it rests on and return the table id -> reference
    # for the whole finding, so the report describes each underlying record exactly once.
    everything, per_hop = [], []
    for hop in chain:
        refs = hop_references(hop)
        per_hop.append(refs)
        everything += refs
    everything += [line['source_ref'] for line in timeline if line.get('source_ref')]
    table = collect_sources(everything)
    # The ids are read only now: collect_sources may have renamed a reference that shared its id with
    # another record.
    for hop, refs in zip(chain, per_hop):
        hop['evidence_refs'] = sorted({r['id'] for r in refs if r.get('id')})
    return table
