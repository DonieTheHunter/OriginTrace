"""Overall report display; delegates USB-specific output to usb.reporting."""
from __future__ import annotations

import json
from core.capability import TIME_ONLY, lead_heading
from findings import ANOMALY_LEGEND, CONFLICT_LEGEND, UNRESOLVED_LEGEND, gap_line, overview_lines, step_line
from core.clock import change_line
from core.status import GAP_STATES, gap_sentence, per_volume, coverage_place
from core.utils import clock_text, member_place, parse_time, process_identity, short_time
from usb.reporting import print_shortcut_report, print_usb_registry
from email_attachments.reporting import print_email_context, print_message


def print_volume_report(report):
    # Show the file metadata, device history and name changes together.
    # Keep the evidence source visible so someone can check the conclusions.
    identity = report.get('identity') or {}
    letter = f" ({identity['drive_letter']}:)" if identity.get('drive_letter') else ''
    print(f"\nNTFS volume at byte offset {report['offset']}{letter}")
    print(f"MFT: {report['mft_stats'].get('base_records', 0):,} base records indexed")
    print(f"Target search: {report['match_type']}; {len(report['matches'])} candidate(s)")
    if report.get('searched') is False:
        # The selected path names another volume. This volume's records were read for the case (the
        # sources it holds are listed), but nothing here is about the selected file: a source that is
        # used per volume and that this volume lacks is no gap for a file that lies elsewhere.
        print_artifact_status(report, own_file=False)
        for warning in report['warnings']:
            print('NOTE: ' + warning)
        return
    for rec in report['matches']:
        print(f"  MFT {rec['inode']}:{rec['sequence']} | {'allocated' if rec['allocated'] else 'deleted/unallocated'} | size={rec['size']}")
        for path in rec['paths']:
            print(f'    {path}')
        print('    $STANDARD_INFORMATION: ' + json.dumps(rec['si_times']))
        for name in rec['names']:
            print(f"    $FILE_NAME {name['name']!r} (namespace {name['namespace']}): {json.dumps(name['times'])}")
    if not report['matches']:
        print('  No matching base MFT record. Checking surviving journal names independently.')
    print_candidate_selection(report.get('candidate_selection'))
    print_usb_registry(report)
    history = report['history']
    print(f"\nUSN history: {history['status']}; {len(history['events'])} matching events")
    for rec in history['journal_linked_mft_records']:
        print(f"  Historical filename candidate now links to MFT {rec['inode']}:{rec['sequence']}: {rec['paths']}")
    for rename in history['renames']:
        print(f"  Candidate rename: {rename['old_name']} -> {rename['new_name']} at {rename['timestamp_utc']}")
        print(f"    File reference {rename['reference']}; USNs {rename['old_usn']} -> {rename['new_usn']}")
    if not history['renames']:
        print('  No pairable rename events recovered; this does not establish that the file was never renamed.')
    for event in history['events'][:100]:
        print(f"  {event['timestamp_utc']} | {event['filename']} | {','.join(event['reasons'])} | ref={event['reference']} | {event['association']}")
    if len(history['events']) > 100:
        print('  Console limited to 100 events; --json includes all collected events.')
    print_shortcut_report(report)
    if 'email_context' in report:
        print_email_context(report['email_context'])
    status = report.get('sysmon_status') or {}
    elsewhere = [item for item in report.get('sources_on_other_volumes') or []
                 if item['artifact'] == 'Sysmon Operational log' and item['state'] not in GAP_STATES]
    if elsewhere and status.get('status') == 'not found':
        # No log on this volume, but the log of another volume was read for the whole image.
        print(f"\nSysmon: no log on this volume; the log on the volume at byte offset {elsewhere[0]['volume_offset']} "
              "was read for the image and its events about this volume's files are used")
    else:
        print(f"\nSysmon: {status.get('status', 'not read')}"
              + (f" via {status['backend']}" if status.get('backend') else '')
              + f"; {status.get('events_kept', 0)} events kept (EID 1/2/11/15/23/26)")
    print_artifact_status(report)
    for origin in report.get('origin', []):
        print_origin(origin)
    for warning in report['warnings']:
        print('NOTE: ' + warning)



def print_case(case):
    # Print the volumes of the image with the drive letter each one had and how that is known, so the
    # reader can check which volume a recorded path such as 'D:\\x' was taken to mean.
    if not case:
        return
    print('\nVolumes of the image and their drive letters:')
    for volume in case.get('volumes') or []:
        letter = f"{volume['drive_letter']}:" if volume.get('drive_letter') else 'no letter established'
        print(f"  byte offset {volume['offset']} | {volume.get('label') or ''} | NTFS serial {volume.get('ntfs_serial')} | {letter}"
              + (f" - {volume['drive_letter_basis']}" if volume.get('drive_letter_basis') else ''))
    for letter, why in (case.get('drive_letters_not_in_image') or {}).items():
        print(f'  {letter}: is not a volume of this image ({why})')
    for note in case.get('notes') or []:
        print('  NOTE: ' + note)
    print_clock(case)



def print_clock(case):
    # What the Security logs record about changes of the system clock (core.clock), and the time zone of
    # each Windows installation. Every time in the report is UTC; the steps a clock change touches say so.
    clock = case.get('clock') or {}
    print('\nSystem clock:')
    if not clock.get('examined'):
        print(f"  changes of the system clock were not examined: {clock.get('reason') or 'no Security log was read'}")
    else:
        changes = clock.get('changes') or []
        small = clock.get('small_corrections_not_listed')
        print(f"  {len(changes)} change(s) of {clock.get('listed_from_seconds', 2):.0f} s or more recorded (Security event 4616)"
              + (f'; {small} smaller correction(s) not listed' if small else ''))
        for change in changes:
            where = source_origin(change.get('ref') or {})
            also = change.get('also_recorded_in') or []
            print(f"  {change.get('recorded_utc')}  {change_line(change)} [record {(change.get('ref') or {}).get('event_record_id')}"
                  + (f', {where}' if where else '') + (f"; the same record is also in {', '.join(also)}" if also else '') + ']')
        print('  NOTE: ' + clock.get('note', ''))
        if clock.get('note_on_several_logs'):
            print('  NOTE: ' + clock['note_on_several_logs'])
    for zone in case.get('time_zones') or []:
        print(f"  Time zone (SYSTEM hive on the volume at byte offset {zone.get('volume_offset')}): {zone.get('zone_name') or 'not named'}, "
              f"{zone.get('utc_offset') or 'offset unknown'} when the key was last written ({zone.get('key_last_write_utc')}). "
              'All times in this report are UTC.')



def print_candidate_selection(selection):
    # Say how many records match, which of them were analysed, and whether (and why) one was singled out.
    # A record that was not analysed is listed with the reason, so nothing disappears without a trace.
    if not selection or not selection.get('total'):
        return
    others = (selection.get('on_other_volumes') or {}).get('selected')
    print(f"Candidates: {selection['total']} matching record(s)" + (f" on this volume and {others} on other volumes of the image" if others else '')
          + f"; {selection['analysed']} analysed" + (f"; {selection['not_analysed']} left for another run" if selection.get('not_analysed') else ''))
    if selection.get('singled_out'):
        print(f"  Singled out: MFT {selection['singled_out']} - {selection['reason']}")
    elif selection.get('reason'):
        print(f"  No record is singled out: {selection['reason']}")
    for item in selection.get('candidates') or []:
        if not item.get('analysed'):
            print(f"  NOT ANALYSED: MFT {item['mft_reference']} {(item.get('paths') or ['?'])[0]} - {item.get('not_analysed_because')}")



def print_artifact_status(report, own_file=True):
    # The state of every evidence source that was consulted: read, read with nothing relevant, absent,
    # damaged, read in part, unreadable, or skipped. Sources in a state other than the first two are
    # then repeated as gaps, with the reminder that a gap is not a negative finding.
    # own_file=False is for a volume the selected file was not looked for on: the sources this volume
    # lacks and that are used per volume are left out there (the JSON report keeps them).
    entries = report.get('artifact_status') or []
    if not entries:
        return
    left_out = [] if own_file else [entry for entry in entries if entry['state'] == 'absent' and per_volume(entry['artifact'])]
    entries = [entry for entry in entries if entry not in left_out]
    print('\nEVIDENCE SOURCES (state of each source consulted on this volume)')
    for entry in entries:
        where = f" [{entry['source']}]" if entry.get('source') else ''
        print(f"  {entry['state']:<20} {entry['artifact']}{where}")
        if entry.get('detail'):
            print(f"  {'':<20}   {entry['detail']}")
        for example in (entry.get('examples') or [])[:10]:
            print(f"  {'':<20}   example: {example.get('text')}")
        for example in (entry.get('leftover_examples') or [])[:3]:
            print(f"  {'':<20}   example, not a gap: {example.get('text')}")
        for item in (entry.get('unexamined') or [])[:10]:
            deleted = ' (deleted record)' if item.get('allocated') is False else ''
            print(f"  {'':<20}   not examined: {item.get('path')}{deleted} - {item.get('reason')}")
        extra = (entry.get('unexamined_total') or 0) - min(10, len(entry.get('unexamined') or []))
        if extra > 0:
            print(f"  {'':<20}   ... and {extra} more (see artifact_status in the JSON report)")
    letter_known = bool((report.get('identity') or {}).get('drive_letter')) or 'identity' not in report
    print_sources_elsewhere((report.get('sources_on_other_volumes') or []) if own_file else [], letter_known)
    gaps = report.get('evidence_gaps') or []
    if not own_file:
        gaps = [gap_sentence(entry) for entry in entries if entry['state'] in GAP_STATES]
        if left_out:
            print(f"\n  {len(left_out)} source(s) that are used per volume are not present on this volume. The selected file "
                  'was not looked for here, so they are not listed (see the JSON report).')
        if not gaps:
            return
    if gaps:
        print('\n  EVIDENCE GAPS - nothing is concluded from the lack of records in these sources:')
        for gap in gaps:
            print(f'    - {gap}')
    else:
        print('\n  No evidence gaps: every source consulted was read completely.')



def print_sources_elsewhere(sources, letter_known=True):
    # Sources about the system as a whole that this volume does not hold but another volume of the image
    # does. They are named here so that "not on this volume" is not read as "not available": the tool
    # uses them for the files of every volume. A source that is unusable where it lies is said to be so.
    # When this volume's drive letter is not established, their records that name a file by drive letter
    # could not be tied to it, and the heading says that instead.
    by_volume = {}
    for item in sources:
        usable = item['state'] not in GAP_STATES
        by_volume.setdefault((item['volume_offset'], usable), []).append(item['artifact'] if usable else f"{item['artifact']} ({item['state']})")
    for (offset, usable), names in sorted(by_volume.items(), key=lambda pair: (pair[0][0] or 0, not pair[0][1])):
        names = list(dict.fromkeys(names))
        if usable and letter_known:
            print(f"\n  Read from the volume at byte offset {offset} and used for the files of this volume as well:")
        elif usable:
            print(f"\n  Read from the volume at byte offset {offset}. The drive letter of THIS volume could not be established, so the "
                  "records in them\n  that name a file by a path with a drive letter were NOT used for the files of this volume:")
        else:
            print(f"\n  On the volume at byte offset {offset}, but not usable there (a gap for this volume as well):")
        print('    ' + ', '.join(names))



def volume_prefix(volume):
    # The volume of a step's file in front of its path: 'D: ' when the drive letter was established,
    # otherwise '[volume at byte N] ', and nothing for a file known only by a recorded path.
    if not volume:
        return ''
    return f"{volume['drive_letter']}: " if volume.get('drive_letter') else f"[volume at byte {volume.get('offset')}] "



def print_hop(step, hop, numbers=None):
    # One lineage hop: the file, what happened to it, the label and the evidence families.
    # Archive hops also show the archive, member and extractor so they can be re-checked.
    where = hop.get('node', ['?'])[0] if hop.get('node') else hop.get('reason', '')
    deleted = ' [deleted MFT record]' if hop.get('record_allocated') is False else ''
    families = f": {', '.join(hop['families'])}" if hop.get('families') else ''
    print(f"  [{step}] {volume_prefix(hop.get('volume'))}{where}{deleted}")
    print(f"        {hop.get('relationship') or hop.get('kind')}  [{hop.get('label', '-')}{families}]")
    if hop.get('kind') == 'archive':
        member = f"member '{hop.get('member')}'{member_place(hop.get('member_index'))}, " if hop.get('member') else ''
        state = ' (archive record deleted; content recovered)' if hop.get('archive_record_deleted') else ''
        print(f"        archive: {hop.get('extracted_from') or 'UNRESOLVED (see the alternatives below)'}{state}")
        then = hop.get('archive_path_at_extraction')
        if then and then != hop.get('extracted_from'):
            print(f"        archive path at the time of extraction: {then}")
        print(f"        {member}hash {'MATCH' if hop.get('member_hash') == 'match' else 'not confirmed'}; found by {hop.get('archive_found_by')}")
        if hop.get('extractor') or hop.get('extractor_image'):
            print(f"        extractor: {hop.get('extractor') or '?'} ({hop.get('extractor_image')})")
        print_archive_candidates(hop)
    if hop.get('kind') == 'acquisition':
        if hop.get('browsers'):
            print(f"        browser: {', '.join(hop['browsers'])}")
        for url in hop.get('source_urls', []):
            print(f"        source URL: {url}")
    if hop.get('kind') == 'email':
        if hop.get('clients'):
            print(f"        mail client/service: {', '.join(hop['clients'])}")
        for method in hop.get('methods', []):
            print(f"        method: {method}")
        for path in hop.get('cache_paths', []):
            print(f"        attachment cache copy: {path}")
        for url in hop.get('webmail_urls', []):
            print(f"        webmail attachment URL: {url}")
        if hop.get('browsers'):
            # A browser that saved the file from a webmail page did not download it (review of the 3.6.1 change).
            print(f"        {'saved by' if hop.get('saved_from_pages') else 'downloaded by'}: {', '.join(hop['browsers'])}")
        for message in hop.get('messages', [])[:5]:
            print_message('        ', message)
        if hop.get('name_only_candidates'):
            print(f"        name-only candidates (not counted): {hop['name_only_candidates']} - see JSON")
    if hop.get('kind') == 'creator':
        # 'written by' when the journal shows the process did not create the file, or its creation is not established (3.6).
        verb = 'written' if hop.get('overwrite') or hop.get('creation_unconfirmed') else 'created'
        print(f"        {verb} by process: {hop.get('creator_image')}" + (f"  [{hop['command_line']}]" if hop.get('command_line') else ''))
    if hop.get('kind') == 'copy':
        state = ' (deleted record)' if hop.get('source_allocated') is False else ''
        now = f" (now at {hop['copied_from_now']})" if hop.get('copied_from_now') else ''
        written = (f", its content written {hop['source_content_written_utc']}" if hop.get('source_content_written_utc') else '')
        print(f"        copied from (inferred): {hop.get('copied_from')}{now}{state}, created {hop.get('source_created_utc')}{written}; both "
              f"have last-write time {hop.get('modified_utc')}")
        if hop.get('creator_image'):
            print(f"        written by process: {hop.get('creator_image')}" + (f"  [{hop['command_line']}]" if hop.get('command_line') else ''))
    for claim in hop.get('claims') or []:
        print(f"        claim [{claim['label']}]: {claim['claim']} - {claim['basis']}")
    if hop.get('kind') == 'association':
        print_association(hop)
    now = {p.rsplit('/', 1)[-1].casefold() for p in hop.get('node') or []}
    earlier = []
    for path in hop.get('historical_paths') or []:
        name = path.rsplit('/', 1)[-1]
        if name.casefold() not in now and name not in earlier:
            earlier.append(name)
    if earlier:
        print(f"        earlier names: {', '.join(earlier)}")
    if hop.get('content_note'):
        print(f"        content: {hop['content_note']}")
    print_path_history(hop)
    if numbers and hop.get('evidence_refs'):
        print(f"        evidence: {', '.join(numbers[i] for i in hop['evidence_refs'] if i in numbers)}")
    for conflict in hop.get('conflicts', []) or []:
        print(f"        CONFLICT: {conflict}")
    for item in hop.get('not_established', []) or []:
        print(f"        NOT ESTABLISHED: {item.get('statement')}")
    for note in hop.get('notes', []) or []:
        print(f"        note: {note}")
    if hop.get('reason') and hop.get('node'):
        print(f"        note: {hop['reason']}")
    print_hop_reasoning(hop)



def print_association(hop):
    # An association in time: the statement in its fixed wording, then the programs recorded as
    # running or just started when the file appeared, with the source of each record.
    print(f"        {hop.get('statement')}")
    print(f"        file created: {hop.get('creation_time_utc')} ({hop.get('creation_basis')}); programs looked for "
          f"up to {hop.get('window_seconds')} s before")
    if hop.get('chosen_because'):
        how = 'listed as potentially related because' if hop.get('association_basis') == TIME_ONLY else 'singled out because'
        print(f"        {how} {hop['chosen_because']}")
    meant = hop.get('associated_run') or {}
    if process_identity(meant):
        # Which instance of the program: a name alone does not say (two instances can start together).
        print(f"        the process meant: {process_identity(meant)}, started {short_time(meant.get('start_utc'))} UTC")
    if (meant.get('identity') or {}).get('statement'):
        print(f"        how that process is known: {meant['identity']['statement']}")
    listed = hop.get('candidates') or []
    shown = [c for c in listed if c.get('relation_kind') != 'running' or c.get('ties_to_the_file')]
    for cand in shown[:8]:
        ties = f"; {'; '.join(cand['ties_to_the_file'])}" if cand.get('ties_to_the_file') else ''
        which = f" ({process_identity(cand)})" if process_identity(cand) else ''
        print(f"        - {cand.get('image')}{which} {cand.get('relation')} [{', '.join(cand.get('recorded_by') or [])}]{ties}")
        if not process_identity(cand) and (cand.get('identity') or {}).get('level') == 'executable only':
            print('          which process: not recorded (no source of this run carries a process id)')
        for doubt in cand.get('unverified_ties') or []:
            print(f"          not counted as a tie: {doubt}")
    rest = hop.get('candidate_count', len(listed)) - min(len(shown), 8)
    if rest > 0:
        print(f"        ... and {rest} further program(s), most of them possibly still running then (context only) - see JSON")



def print_hop_reasoning(hop):
    # Why the hop has its label, and records of the file being opened or saved through the shell. What weighs against
    # the hop, what else is possible and what is missing are printed once for the whole chain (see
    # print_finding), so that a reader finds them in one place.
    if hop.get('label_basis'):
        print(f"        why this label: {hop['label_basis']}")
    for item in (hop.get('interaction') or [])[:4]:
        through = item['kind'] + (f" of {item['application']}" if item.get('application') else '')
        print(f"        opened or saved through the shell ({through}, matched by {item['matched_by']}): "
              f"{item.get('last_access_utc') or '?'} - {item['source_path']}"
              + (" - made within 2 s of the file's creation: the Open/Save dialog adds the file it saves to Recent Items, "
                 'so this may record the save itself' if item.get('near_creation') else ''))



def print_list(title, items, empty=None, limit=12):
    # One titled list of the finding block; an empty list prints the note that says what "none" means.
    # Long lists are cut on screen only - the JSON and HTML reports hold every entry.
    print(f'    {title}')
    if not items:
        print(f"      {empty or '(none)'}")
    for text in items[:limit]:
        print(f'      - {text}')
    if len(items) > limit:
        print(f'      ... and {len(items) - limit} more - see the JSON or HTML report')



def print_finding(origin, numbers):
    # The finding in seven parts: observations are kept apart from what is concluded from them.
    # The observations themselves are the chain of events printed below this block.
    finding = origin.get('finding')
    if not finding:
        return
    dated = sum(1 for item in finding['observations'] if item.get('time_utc'))
    print('\n  Finding (observations are kept apart from interpretation):')
    print(f"    1. Observations: {dated} dated and {len(finding['observations']) - dated} undated record(s), listed under "
          "'Chain of events' below, each with its source")
    print(f"    2. Inference: {finding['inference']['conclusion']}")
    for step in finding['inference']['steps']:
        print(f"         [{step['step']}] {step['statement']}  [{step.get('label')}]")
    supporting = []
    for step in finding['supporting_evidence']:
        refs = ', '.join(numbers[i] for i in step['source_ids'] if i in numbers) or 'no record'
        supporting.append(f"step {step['step']} ({step['file']}): {', '.join(step['kinds_of_evidence']) or 'no evidence family'}"
                          f" - sources {refs}")
    print_list('3. Supporting evidence:', supporting)
    # 3.7: conflicts and anomalies apart (review of the team's 3.6.1 reports, point C), each list with how to read it.
    print_list('4. Contradicting evidence (' + CONFLICT_LEGEND + '):',
               [f"step {c['step']} ({c['file']}): {c['statement']}" for c in finding['contradicting_evidence']],
               finding['contradicting_evidence_note'])
    print_list('5. Anomalies (' + ANOMALY_LEGEND + '):',
               [f"step {a['step']} ({a['file']}; bears on: {a.get('bears_on') or 'not recorded'}"
                + ('; decides the label' if a.get('decides_label') else '') + f"): {a['statement']}"
                for a in finding.get('anomalies') or []], finding.get('anomalies_note'))
    print_list('6. Alternative explanations:', [step_line(a) for a in finding['alternative_explanations']],
               finding['alternative_explanations_note'])
    limits = finding['limitations']
    print_list('7. Limitations - evidence that was not available:', [gap_line(g) for g in limits['evidence_not_available']],
               'every source that bears on this finding was read')
    print_list('   Limitations - what the evidence used cannot show:', limits['what_the_evidence_used_cannot_show'], limit=8)
    if limits.get('not_established'):
        print_list('   Limitations - ' + UNRESOLVED_LEGEND,
                   [f"step {item['step']} ({item['file']}): {item['statement']}" for item in limits['not_established']])
    confidence = finding['confidence']
    steps = ', '.join(str(n) for n in confidence['decided_by_steps']) or '-'
    print(f"    8. Confidence: {str(confidence['label']).upper()} - decided by step(s) {steps}")
    for reason in confidence['reasons']:
        if reason:
            print(f'         {reason}')



def short_reference(reference):
    # 'record:sequence' form of a full NTFS file reference, as other tools display it.
    # Returns '?' for a missing or malformed reference instead of raising in the middle of a report.
    try:
        number = int(reference)
    except (TypeError, ValueError):
        return '?'
    return f'{number & ((1 << 48) - 1)}:{number >> 48}'



def print_archive_candidates(hop):
    # Every archive that holds the same content, with the recorded fact that selected it, ranked it
    # lower or excluded it; and, when nothing recorded tells the best candidates apart, each
    # alternative with its own origin. A hash match alone is never shown as the reason for a choice.
    candidates = hop.get('candidates') or []
    alternatives = hop.get('unresolved_alternatives') or []
    if alternatives:
        print(f"        SOURCE ARCHIVE UNRESOLVED between {len(alternatives)} identical copies - each could be the source:")
        for letter, alt in zip('abcdefghijklmnopqrstuvwxyz', alternatives):
            urls = f" <- {alt['source_urls'][0]}" if alt.get('source_urls') else ''
            print(f"          ({letter}) {(alt.get('archive_paths') or ['?'])[0]} (MFT {short_reference(alt.get('archive_reference'))}): "
                  f"{alt.get('verdict')} [{alt.get('label')}]{urls}")
    if len(candidates) < 2 and not any(c.get('excluded') for c in candidates):
        return
    print('        archives holding identical content:')
    unresolved = {a.get('archive_reference') for a in alternatives}
    for cand in candidates:
        where = (cand.get('archive_paths') or ['?'])[0]
        ident = f"{where} (MFT {short_reference(cand.get('archive_reference'))})"
        then = (cand.get('paths_at_extraction') or [None])[0]
        was = f' [then at {then}]' if then and then != where else ''
        if cand.get('archive_reference') in unresolved:
            print(f'          ? possible   {ident}{was}')
        elif cand.get('selected'):
            print(f"          * SELECTED   {ident}{was} - {cand.get('decided_by') or 'the only copy not ruled out'}")
        elif cand.get('excluded'):
            print(f"          x excluded   {ident} - {cand['excluded']}")
        else:
            print(f"          - not used   {ident}{was} - {cand.get('not_selected_because')}")



def print_path_history(hop):
    # The dated paths of a file when it had more than one, or when part of its history rests on an
    # assumption. A path that the journal does not fully support is marked, never shown as fact.
    history = hop.get('path_history') or []
    if len(history) < 2 and all(item.get('supported_by_records') for item in history):
        return
    print('        path history (UTC):')
    for item in history:
        start = short_time(item['from_utc']) if item.get('from_utc') else '(unknown, possibly earlier) '
        end = short_time(item['to_utc']) if item.get('to_utc') else 'now'
        mark = '' if item.get('supported_by_records') else '  [assumed - not fully supported by filesystem records]'
        if not item.get('end_recorded', True):
            mark += '  [end not recorded]'
        print(f"          {start} -> {end:<23}  {item['path']}{mark}")



def source_origin(ref):
    # Where a record lies, in words, for the source list: the volume (by byte offset, which every report
    # uses for volumes) or the evidence file supplied on the command line.
    if ref.get('evidence_item'):
        return f"supplied file {ref['evidence_item'][5:] if ref['evidence_item'].startswith('file:') else ref['evidence_item']}"
    if ref.get('volume_offset') is not None:
        return f"volume at byte offset {ref['volume_offset']}"
    return None



def describe_source(ref):
    # One line that tells another examiner where to find a record again in another tool:
    # where it lies (volume or supplied file), then record and sequence numbers, journal offsets, event
    # record IDs, database rows, registry keys.
    where = source_origin(ref)
    text = describe_record(ref)
    return f'{where}: {text}' if where else text



def describe_record(ref):
    # The record itself, as describe_source gives it after naming where it lies.
    # Each artifact kind is described with the fields another tool would ask for.
    kind = ref.get('artifact')
    if kind == 'MFT':
        attribute = f" attribute {ref['attribute']}" if ref.get('attribute') else ''
        state = '' if ref.get('allocated', True) else ' (deleted record)'
        return f"$MFT record {ref.get('record')} sequence {ref.get('sequence')}{attribute}{state}: {(ref.get('paths') or ['?'])[0]}"
    if kind == 'USN':
        return (f"$UsnJrnl:$J USN {ref.get('usn')} at journal offset {ref.get('journal_offset')}: '{ref.get('filename')}' "
                f"{'|'.join(ref.get('reasons') or [])}, file reference {short_reference(ref.get('file_reference'))}, "
                f"parent {short_reference(ref.get('parent_reference'))}, {ref.get('timestamp_utc')}")
    if kind == 'EVTX':
        process = f", ProcessGuid {ref['process_guid']}" if ref.get('process_guid') else ''
        return f"{ref.get('channel')} event ID {ref.get('event_id')}, EventRecordID {ref.get('event_record_id')}{process}"
    if kind == 'SQLITE':
        return (f"{ref.get('browser') or 'SQLite'} database {ref.get('database_path')}, table {ref.get('table')}, "
                f"row {ref.get('row_id')}" + (' (WAL included)' if ref.get('wal_included') else ''))
    if kind == 'REGISTRY':
        value = f", value {ref['value_name']}" if ref.get('value_name') else ''
        return f"registry hive {ref.get('hive_path')}, key {ref.get('key_path')}{value}"
    if kind == 'ARCHIVE':
        return (f"member '{ref.get('member')}'{member_place(ref.get('member_index'))} of {(ref.get('archive_paths') or ['?'])[0]} "
                f"(MFT {short_reference(ref.get('archive_reference'))}), SHA-256 {ref.get('member_sha256')}")
    if kind == 'EMAIL':
        # A store can hold two messages with one Message-ID, a message two attachments of one name: say which.
        where = f" (at {ref['message_position']} in the store)" if ref.get('message_position') else ''
        which = f" (attachment {ref['attachment_index']} of the message, counted from 0)" if ref.get('attachment_index') is not None else ''
        return f"mail store {ref.get('store')}, Message-ID {ref.get('message_id')}{where}, attachment {ref.get('attachment')}{which}"
    if kind == 'FILE':
        return f"{ref.get('kind')} {ref.get('path')}" + (f" at offset {ref['offset']}" if ref.get('offset') is not None else '')
    return ref.get('note') or ref.get('derived_from') or ref.get('id') or 'derived by the tool'



def source_numbers(origin):
    # Give every underlying record of a finding a short number (S1, S2, ...) in order of first use,
    # so timeline lines and hops can point to the source list printed below them.
    numbers = {}
    for line in origin.get('timeline', []):
        ident = (line.get('source_ref') or {}).get('id')
        if ident and ident not in numbers:
            numbers[ident] = f'S{len(numbers) + 1}'
    for ident in origin.get('sources') or {}:
        if ident not in numbers:
            numbers[ident] = f'S{len(numbers) + 1}'
    return numbers



def print_origin(origin):
    # The answer to "where did this file come from": verdict, narrative, hops, chain of events.
    # A record is headed 'selected file' only when it was singled out for a stated reason; when the
    # evidence was not verified, or failed verification, every result says so under its heading.
    tag = 'SELECTED FILE' if origin.get('primary') else 'candidate, not singled out'
    state = 'allocated' if origin.get('record_allocated') else 'DELETED record'
    print('\n' + '=' * 78)
    print(f"ORIGIN ({tag}): MFT {origin['candidate_mft_reference']} [{state}]")
    if origin.get('evidence_integrity'):
        print(f"  *** {origin['evidence_integrity']} ***")
    print(f"  Verdict: {origin['verdict']}  [{origin['label'].upper()}]")
    # Which step decides the label, and every step's own (3.6.1).
    for line in overview_lines(origin.get('finding') or {}):
        print(f"  {line}")
    print(f"  Summary: {origin['narrative']}")
    lead = origin.get('lead')
    if lead and (origin.get('chain') or [{}])[0].get('kind') != 'association':
        about = f"; origin of that program: {lead['origin_of_program']}" if lead.get('origin_of_program') else ''
        print(f"  {lead_heading(lead.get('basis'))} [{str(lead.get('label')).upper()}]: {lead.get('statement')}{about}")
    numbers = source_numbers(origin)
    print('\n  Chain (selected file -> origin):')
    for step, hop in enumerate(origin['chain']):
        print_hop(step, hop, numbers)
    notes = origin.get('path_history_notes') or []
    if notes:
        print('\n  Path history notes:')
        for note in notes:
            print(f"    [{note.get('hop')}] {note.get('file')}: {note.get('note')}")
    print_finding(origin, numbers)
    timeline = origin.get('timeline', [])
    if timeline:
        print('\n  Chain of events (UTC) - the S-number points to the source list below:')
        for line in timeline:
            when = short_time(line['time_utc']) if parse_time(line['time_utc']) else '(undated)'.ljust(23)
            flag = f"  <{line['flag']}>" if line.get('flag') else ''
            number = numbers.get((line.get('source_ref') or {}).get('id'), '')
            print(f"    {when}  [{line['hop']}] {line['source']:<22} {line['event']}{flag}  {{{number}}}")
    sources = origin.get('sources') or {}
    if sources:
        print('\n  Sources (where each record can be found again):')
        for ident, number in sorted(numbers.items(), key=lambda item: int(item[1][1:])):
            if ident in sources:
                print(f"    {number:<5} {ident}")
                print(f"          {describe_source(sources[ident])}")
    print('=' * 78)



def sector_line(evidence):
    # What the reports say about the sector size of an MBR disk, or None when there is nothing to say:
    # 512 bytes confirmed by a partition's own boot sector is the usual case and is not mentioned.
    # A size that had to be assumed, and any other size, is stated with how it is known.
    sector = evidence.get('sector_size') or {}
    if sector and (sector.get('bytes') != 512 or str(sector.get('basis')).startswith('assumed')):
        return f"sectors of {sector.get('bytes')} bytes - {sector.get('basis')}"
    return None



def reader_line(audit):
    # What the reports say about the separate process that reads archives, or None when no archive
    # needed it: the limits the operating system applied to it - or that it applied none - and how much
    # it may send back. When no such process could be started, the line says whether the archives were
    # left unexamined (the rule since 3.4) or read in the main process because the analyst asked for that.
    # 3.7 (fourth check of the archive search breakdown, V1): when reader processes ran before a later start failed, the
    # line gave the failure alone and hid the processes that ran; it now gives them, and the failure as a note. Fifth check:
    # the readers of their own too (X2), and the failure's text where the note says that a start failed (X6: it was put
    # after the whole note, after its words on the memory limit); a report of an earlier version, whose note does not hold
    # it, still has it at the end.
    reader = (audit or {}).get('archive_reader') or {}
    allowed = ' The analyst allowed reading inside the main process (--archive-reader-in-process).' if reader.get('in_process_allowed') else ''
    cause = reader.get('unavailable')
    note = reader.get('note') or ''
    if cause and str(cause) not in note:
        note = f'{note} ({cause})' if note else str(cause)
    if reader.get('unavailable') and not reader.get('used'):
        return note
    if not reader.get('used'):
        return ('not needed in this run.' + allowed) if allowed else None
    limits = [str(reader[key]) for key in ('memory', 'cpu', 'files') if reader.get(key)]
    if reader.get('reply_limit_bytes'):
        limits.append(f"reply limited to {reader['reply_limit_bytes'] // (1024 * 1024)} MiB and {reader.get('entries_limit')} entries")
    # 'stopped_after_seconds' is the limit, not a time measured in the run (until 3.6: "ended from outside after 135 s",
    # read in the review of the 3.5.0 report as a reader that had been stopped).
    # And it applies to each archive a batch reader works through, not to the reader's whole run (review of the 3.6 wording).
    text = '; '.join([f"used; an archive that keeps a reader busy for more than {reader.get('stopped_after_seconds') or 0:.0f} s is "
                      'stopped from outside (each archive of a batch has its own limit)']
                     + limits)
    if reader.get('reader_processes'):
        # 3.5: archives are read in batches; how many processes read them, and how many were read again alone. The batch
        # readers only: the archive search's line counts every reader process (3.7, third check of the archive search
        # breakdown, N7: both said 'reader process(es)' for two different counts).
        text += (f"; {reader['reader_processes']} batch reader process(es), up to {reader.get('batch_archives')} archive(s) each"
                 + (f", {reader['read_again_alone']} archive(s) read again by a reader of its own after their batch's "
                    'reader failed' if reader.get('read_again_alone') else ''))
    if reader.get('own_reader_processes'):
        # The readers of their own: an archive a batch could not report on, a ZIP member of an unusual method, an archive the
        # evidence names (3.7, fifth check of the archive search breakdown, X2).
        text += f"; {reader['own_reader_processes']} reader process(es) of their own, one archive each"
    if reader.get('archive_search_file'):
        # 3.7 (check of batch mode, DB4): the readers of a case-wide archive search an earlier file of the batch made.
        text += (f"; the case-wide archive search this file used was read during file {reader['archive_search_file']} of the "
                 'batch, and its reader processes are counted here as a run of this file alone counts them')
    return text + (f" - NOTE: {note}" if note else '') + allowed



def print_evidence(evidence):
    # Print how the evidence image was identified: format, hash computed in this run, and any hash
    # stored inside the image at acquisition. Stored and computed values are shown separately.
    print(f"Evidence: {evidence.get('image_name')} | {evidence.get('format_detail') or evidence.get('format')}"
          f" | media size {evidence.get('media_size')} bytes")
    if evidence.get('segments') and len(evidence['segments']) > 1:
        print(f"  Segment files: {len(evidence['segments'])} ({evidence['segments'][0]} ... {evidence['segments'][-1]})")
    for name, value in sorted((evidence.get('computed_hashes') or {}).items()):
        print(f'  Computed {name}: {value}')
    for name, value in sorted((evidence.get('stored_hashes') or {}).items()):
        print(f'  Stored in image at acquisition {name}: {value}')
    for name, value in sorted((evidence.get('expected_hashes') or {}).items()):
        print(f'  Given by the analyst from the acquisition record {name}: {value}')
    check = evidence.get('verification')
    if check:
        detail = f" ({check['detail']})" if check.get('detail') else ''
        print(f"  Acquisition-hash verification: {check.get('status')}{detail}")
    if sector_line(evidence):
        print(f"  Partition table (MBR): {sector_line(evidence)}")
    if evidence.get('partition_table_note'):
        print(f"  NOTE: {evidence['partition_table_note']}")
    for part in evidence.get('partitions_not_readable') or []:
        print(f"  Partition at byte {part['offset']} ({part['label']}) NOT ANALYSED: {part['reason']}")
    if evidence.get('hash_error'):
        print(f"  Hashing failed: {evidence['hash_error']} - the image could not be read in full; the run is incomplete")
    elif not evidence.get('computed_hashes'):
        print(f"  Image hash: {evidence.get('hash_method')}")
    for entry in evidence.get('external') or []:
        # Evidence files given on the command line, by the tag the report uses for them and their hash.
        what = (f"SHA-256 {entry['sha256']}, {entry['size']} bytes" if entry.get('state') == 'hashed'
                else f"COULD NOT BE READ: {entry.get('error')}")
        print(f"  Supplied {entry['role']} ({entry['option']}): {entry['item']} | {what}"
              + (f" | read from {entry['read_from']}" if entry.get('read_from') else ''))



def time_line(audit, longest=4, label=True):
    # One line that says how long the run took and which of its phases took longest: the first place to look
    # when a run on a large image is slow. None when the run recorded no phases. Without 'label' the line does not
    # start with 'Time taken:' (the HTML report gives it under that heading; 3.7, audit, AU20).
    steps = [step for step in audit.get('steps') or [] if step.get('seconds') is not None]
    if not steps:
        return None
    slowest = sorted(steps, key=lambda step: -step['seconds'])[:longest]
    return (('Time taken: ' if label else '') + f"{clock_text(audit.get('run_seconds'))} in all; longest phases: "
            + '; '.join(f"{step['step']} {clock_text(step['seconds'])}" for step in slowest))



def batch_lines(audit):
    # What the audit section of a file of a batch says about the batch (3.7, check of batch mode, DB5): the file's place, the
    # steps done once for all files before the first, and the case-wide archive searches the file used, each with the file
    # that made it (a search is in the time of the file that made it). [] for a run that is no batch.
    batch = (audit or {}).get('batch') or {}
    if not batch:
        return []
    shared = time_line({'steps': batch.get('shared_steps'), 'run_seconds': batch.get('shared_seconds')}, label=False)
    lines = [('File of a batch', f"{batch.get('position')} of {batch.get('files')}"),
             ('Done once for all files of the batch, before the first', shared or clock_text(batch.get('shared_seconds')))]
    for search in batch.get('archive_searches') or []:
        made = search.get('made_during_file')
        whose = ('made by this file, in its time' if made == batch.get('position')
                 else f"made during file {made} of the batch, in that file's time and not in this one's")
        lines.append(('Case-wide archive search used', f"volume at byte {search.get('volume_offset')}: "
                                                         f"{clock_text(search.get('seconds'))} ({whose})"))
    return lines



# How the archives of one kind that a batch reader did not read whole were read, as the breakdown of an archive search
# counts them (archive.kind_row), with the words the audit section uses. An archive read by a reader of its own may never
# have had a batch reader: none could be started (3.7, third check of the archive search breakdown, N7).
KIND_WAYS = (('copy_failed', 'could not be copied out'), ('stopped', 'stopped over time'),
             ('read_alone', "read by a reader of its own (its batch's reader failed or could not start)"),
             ('read_in_process', 'read in the main process (--archive-reader-in-process)'),
             ('not_read', 'not read (its reader process could not be started)'))


def search_lines(audit):
    # What the audit section says of each case-wide archive search the run used (3.7, second skeptic, SK2): how long it took
    # and what of it (search_text). [] when no search was used, or none has a breakdown or met an archive. A breakdown that
    # cannot be put into words says so and stops nothing (3.7, third check of the archive search breakdown, N1: a reader's
    # member size of 10**400 ended the run before any report was written).
    lines = []
    for search in (audit or {}).get('archive_searches') or []:
        parts = search.get('breakdown') or {}
        kinds = parts.get('kinds') or {}
        if not (parts.get('zip_directories') or parts.get('zip_unreadable') or kinds or parts.get('not_copied')):
            continue
        try:
            text = search_text(parts, kinds)
        except Exception as exc:
            text = f'its breakdown could not be put into words ({type(exc).__name__})'
        lines.append(('Archive search, what its time is made of', f"volume at byte {search.get('volume_offset')}: {text}"))
    return lines



def search_text(parts, kinds):
    # The words of one archive search's breakdown (search_lines): the ZIP directories read and those that could not be; the
    # other archives copied out of the image, with their bytes and the seconds of copying them out and of removing the copies;
    # the reader processes (reader_words); the archives stopped over time, read by a reader of their own, read in the main
    # process or not read; each kind with its archives, bytes, members and seconds; and the time no part accounts for (check
    # of the breakdown, F1-F3, F8, F10).
    said = [f"{parts.get('zip_directories', 0)} ZIP directory(ies) read in {parts.get('zip_seconds', 0):.1f} s"
            + (f", {parts['zip_unreadable']} unreadable ({parts.get('zip_unreadable_seconds', 0):.1f} s)"
               if parts.get('zip_unreadable') else '')]
    if kinds:
        total = lambda key: sum(row.get(key, 0) for row in kinds.values())
        said.append(f"{total('archives')} other archive(s) ({mib(total('bytes'))}) copied out of the image in "
                    f"{parts.get('copy_seconds', 0):.1f} s and their copies removed in {parts.get('remove_seconds', 0):.1f} s")
        said.append(reader_words(parts, total))
        said += [f"{total(key)} archive(s) {words}" for key, words in KIND_WAYS if total(key)]
        said.append('by kind: ' + '; '.join(
            f"{row['archives']} {kind} ({mib(row['bytes'])}; {row['members']} member(s), {mib(row['member_bytes'])}; "
            f"copied out in {row['copy_seconds']:.1f} s, read in {row['read_seconds']:.1f} s"
            + ''.join(f", {row[key]} {words.split(' (')[0]}" for key, words in KIND_WAYS if row.get(key)) + ')'
            for kind, row in sorted(kinds.items(), key=lambda item: (-item[1]['copy_seconds'] - item[1]['read_seconds'],
                                                                      item[0]))))
    if parts.get('not_copied'):
        said.append(f"{parts['not_copied']} archive(s) not copied (over the per-archive limit or the archive byte budget)")
    said.append(f"the rest ({parts.get('other_seconds', 0):.1f} s) is finding the archives among the records, reading "
                'their Zone.Identifier streams and indexing the members by size')
    return f"{parts.get('seconds', 0):.1f} s - " + '; '.join(said)



def reader_words(parts, total):
    # What the breakdown says of the reader processes: how many ran in all (batch readers and readers of their own) and for
    # how long, of which the archives' own reading - an archive read by a reader of its own, and the first archive of a batch
    # reader that failed on it, have that reader's start in their time (3.7, third check of the archive search breakdown,
    # N6, N7) -, and the starts that failed; or why none ran: no archive was copied out, so none was needed, or no start
    # succeeded, and then the seconds of reading in the main process as such (N3).
    # 3.7 (fourth check of the archive search breakdown, V2): the seconds of reading in the main process are given apart
    # ('main_seconds'), also when reader processes ran before a later start failed - they were given as the processes' own.
    failed = parts.get('reader_starts_failed') or 0
    seconds = parts.get('reader_seconds', 0)
    main = parts.get('main_seconds') or 0.0
    here = (f"; {main:.1f} s of reading in the main process (--archive-reader-in-process), each archive's failed reader "
            'start included' if main or total('read_in_process') else '')
    if parts.get('reader_processes'):
        return (f"{parts['reader_processes']} reader process(es) in all ran for {seconds:.1f} s, "
                f"{max(total('read_seconds') - main, 0.0):.1f} s of it on the archives (an archive read by a reader of its own "
                "includes that reader's start, as does the first archive of a batch reader that failed on it); the rest is "
                'starting the batch readers and taking their replies' + (f'; {failed} reader start(s) failed' if failed else '')
                + here)
    if not total('archives'):
        return 'no archive was copied out of the image, so no reader process was started'
    if not failed:
        return f'no reader process was started ({seconds:.1f} s)' + here
    return f'no reader process could be started ({failed} start(s) tried, {seconds:.1f} s)' + here



def mib(count):
    # A number of bytes in MiB to a tenth (an archive search's breakdown). Zero bytes is '0.0 MiB'. A count too large for a
    # float is given in whole MiB, by whole numbers (3.7, third check of the archive search breakdown, N1: a reader's member
    # size of 10**400 stopped the run before any report was written).
    count = count or 0
    try:
        return f"{count / (1024 * 1024):.1f} MiB"
    except OverflowError:
        return f"{count // (1024 * 1024)} MiB"



def print_audit(report):
    # Print the short audit footer: which build produced the report and the digest of the findings.
    # Two runs over the same evidence with the same options must show the same findings digest.
    audit = report.get('audit') or {}
    tool = audit.get('tool') or {}
    print(f"\n{tool.get('name')} {tool.get('version')} | code SHA-256 {str(tool.get('code_sha256'))[:16]}..."
          f" | limitations version {tool.get('limitations_version')}")
    print(f"Findings SHA-256: {report.get('findings_sha256')}")
    failures = audit.get('parse_failures') or []
    if failures:
        print(f'Evidence sources with problems: {len(failures)} (see artifact_status in the JSON report)')
    if reader_line(audit):
        print(f"Archive reader process: {reader_line(audit)}")
    for title, text in batch_lines(audit) + search_lines(audit):
        print(f'{title}: {text}')
    coverage = report.get('evidence_coverage') or {}
    for title, key in (('Evidence sources present but NOT read in full', 'not_read_in_full'),
                       ("Evidence sources left out at the analyst's request", 'left_out_at_request')):
        if coverage.get(key):
            print(f'{title}: {len(coverage[key])}')
            letters = {v.get('offset'): (v.get('identity') or {}).get('drive_letter') for v in report.get('volumes') or []}
            for entry in coverage[key]:
                print(f"  - {entry.get('artifact')}" + (f" [{entry.get('source')}]" if entry.get('source') else '') + coverage_place(entry, letters)
                      + f" ({str(entry.get('state')).replace('_', ' ')})" + (f": {entry.get('detail')}" if entry.get('detail') else ''))
