"""Process auditing in the Security log: events 4688 (a process started), 4689 (a process ended),
4719 (the audit policy was changed) and 1102 (the log was cleared). Changes of the system clock (4616)
are read from the same records (core.clock).

Event 4688 exists only if "Audit Process Creation" was switched on before the activity; it is off by
default. A Security log without 4688 events therefore says nothing about which programs ran. This
module keeps five situations apart for any moment of interest:

  log_unavailable     the Security log is absent, unreadable or was not read;
  log_incomplete      the log does not reach back to that moment (wrapped, cleared, truncated, damaged);
  auditing_known_off  the log itself records that process-creation auditing was switched off then;
  auditing_on         process-creation events exist around that moment;
  auditing_unknown    the log covers the moment but holds nothing that shows the setting.

Only under 'auditing_on' does "no 4688 for program X" mean anything.
"""
from __future__ import annotations

from datetime import timedelta
from core.clock import clock_changes
from core.evtx import SECURITY_LOG, exported_events, log_artifact, security_events, unique_events
from core.sources import evtx_source
from core.status import status_of
from core.utils import normalize_path, parse_time

PROCESS_CREATION = '{0cce922b-69ae-11d9-bed3-505054503030}'
SUCCESS_ADDED, SUCCESS_REMOVED = '%%8449', '%%8448'
UNREADABLE_STATES = ('absent', 'unsupported', 'access_failed', 'parse_failed', 'skipped')
# Events before and after a moment count as "around" it when they lie within this span of it.
NEIGHBOURHOOD = timedelta(hours=12)


def number(value):
    # Process IDs and logon IDs are written as hexadecimal text ('0x1a2c'); return an int or None.
    # A value that is not a number is left out rather than guessed.
    try:
        return int(str(value), 0)
    except (TypeError, ValueError):
        return None



def process_from_event(event):
    # One 4688 record as a process: who started what, when, from which parent, with which command line.
    # The command line is empty unless its logging was enabled as well; that is recorded, not hidden.
    image = event.get('NewProcessName') or ''
    command = event.get('CommandLine')
    return {'pid': number(event.get('NewProcessId')), 'image': image, 'image_path': normalize_path(image) if image else None,
            'start_utc': event.get('_TimeCreated'), 'end_utc': None, 'parent_pid': number(event.get('ProcessId')),
            'parent_image': event.get('ParentProcessName') or None, 'command_line': command or None,
            'user_sid': event.get('SubjectUserSid'), 'user': event.get('SubjectUserName'),
            'logon_id': event.get('SubjectLogonId'), 'log_source': event.get('_source') or 'image:' + SECURITY_LOG,
            'ref': evtx_source('Security', 4688, event.get('EventRecordID'), event.get('_TimeCreated'),
                               event.get('_source') or 'image:' + SECURITY_LOG, process_id=number(event.get('NewProcessId')),
                               image=image or None, volume=event.get('_volume_offset'), item=event.get('_evidence_item'))}



def pair_exits(processes, exits):
    # Give each process its end time from the 4689 records. Process ids are reused, and a process id is not
    # given out again while its process lives. Two things follow, both within one log:
    #   * an exit belongs to the LATEST start of that process id and image that precedes it. (Until 3.4 the
    #     earliest start without an end took the first exit after it: with a start whose exit was never
    #     logged, the exit of a later process of the same id was given to it - and the later process, which
    #     did end, was left "possibly still running".)
    #   * a start whose exit is not recorded had still ended by the time its process id was given to the next
    #     process: 'ended_by_utc'. It is a bound, not an end time, and is reported as such.
    # An exit is used once, and records of different logs are never paired.
    by_pid = {}
    for process in sorted(processes, key=lambda p: p['start_utc'] or ''):
        by_pid.setdefault((process['pid'], process.get('log_source')), []).append(process)
    for event in sorted(exits, key=lambda e: e.get('_TimeCreated') or ''):
        log, ended = event.get('_source') or 'image:' + SECURITY_LOG, event.get('_TimeCreated') or ''
        earlier = [process for process in by_pid.get((number(event.get('ProcessId')), log), [])
                   if process['end_utc'] is None and (process['start_utc'] or '') <= ended
                   and (event.get('ProcessName') or '').casefold() == process['image'].casefold()]
        if not earlier:
            continue
        process = earlier[-1]
        process['end_utc'] = event.get('_TimeCreated')
        process['end_ref'] = evtx_source('Security', 4689, event.get('EventRecordID'), event.get('_TimeCreated'),
                                         event.get('_source') or 'image:' + SECURITY_LOG, process_id=process['pid'],
                                         volume=event.get('_volume_offset'), item=event.get('_evidence_item'))
    for (pid, _), group in by_pid.items():
        if pid is None:
            continue
        for process, following in zip(group, group[1:]):
            if process['end_utc'] is None and following['start_utc']:
                process['ended_by_utc'] = following['start_utc']



def policy_changes(events):
    # 4719 records that concern the "Process Creation" subcategory, oldest first, as
    # {'time_utc', 'enabled'}: True when success auditing was added, False when it was removed.
    changes = []
    for event in sorted(events, key=lambda e: e.get('_TimeCreated') or ''):
        # Parsers render the GUID with or without braces and in either letter case.
        if (event.get('SubcategoryGuid') or '').strip('{}').casefold() != PROCESS_CREATION.strip('{}'):
            continue
        what = event.get('AuditPolicyChanges') or ''
        if SUCCESS_ADDED in what or SUCCESS_REMOVED in what:
            changes.append({'time_utc': event.get('_TimeCreated'), 'enabled': SUCCESS_ADDED in what,
                            'ref': evtx_source('Security', 4719, event.get('EventRecordID'), event.get('_TimeCreated'),
                                               event.get('_source') or 'image:' + SECURITY_LOG, volume=event.get('_volume_offset'),
                                               item=event.get('_evidence_item'))})
    return changes



def collect_process_audit(volume, extra_paths=(), read_security=True):
    # Build the process-audit view of a volume once: processes with start and (where logged) end,
    # audit-policy changes, log clearings, changes of the system clock and the time span the log covers.
    cached = volume.get('_process_audit')
    if cached is not None:
        return cached
    events, duplicates = unique_events(list(security_events(volume, read_security)) + [e for e in exported_events(volume, extra_paths)
                                                                                         if int(e['EventID']) != 300])
    by_id = {}
    for event in events:
        by_id.setdefault(int(event['EventID']), []).append(event)
    processes = [process_from_event(e) for e in by_id.get(4688, [])]
    pair_exits(processes, [dict(e) for e in by_id.get(4689, [])])
    processes.sort(key=lambda p: (p['start_utc'] or '', p['pid'] or 0))
    log = (volume.get('log_status') or {}).get('Security') or {}
    entry = status_of(volume, log_artifact('Security'), 'image:' + SECURITY_LOG) or {}
    changes, small = clock_changes(by_id.get(4616, []))
    result = {'processes': processes, 'policy_changes': policy_changes(by_id.get(4719, [])),
              'clock_changes': changes, 'clock_corrections_not_listed': small,
              'cleared_utc': sorted(e.get('_TimeCreated') for e in by_id.get(1102, []) if e.get('_TimeCreated')),
              'first_record_utc': log.get('first_record_utc'), 'last_record_utc': log.get('last_record_utc'),
              'log_state': entry.get('state'), 'log_detail': entry.get('detail'),
              'exits_logged': bool(by_id.get(4689)),
              'command_lines_logged': (any(p['command_line'] for p in processes) if processes else None),
              'duplicate_records_dropped': duplicates}
    volume['_process_audit'] = result
    return result



def audit_state_at(audit, when):
    # Which of the five situations in the module description holds at the moment 'when':
    # returns {'state', 'detail'}. The order of the tests matters: an unreadable log is reported
    # before anything is said about the audit policy, and the policy before the absence of events.
    state = audit.get('log_state')
    if state is None and not audit['processes'] and not audit.get('first_record_utc'):
        return {'state': 'log_unavailable', 'detail': 'the Security log was not read'}
    if state in UNREADABLE_STATES:
        return {'state': 'log_unavailable', 'detail': f"Security log: {audit.get('log_detail') or state}"}
    first, last = parse_time(audit.get('first_record_utc')), parse_time(audit.get('last_record_utc'))
    if when is None:
        return {'state': 'auditing_unknown', 'detail': 'no time of interest is known for this file'}
    cleared = [c for c in (parse_time(t) for t in audit.get('cleared_utc') or []) if c and c > when]
    if cleared:
        return {'state': 'log_incomplete', 'detail': f'the Security log was cleared at {cleared[0].isoformat()}, after the '
                                                      'time of interest; earlier records are gone'}
    if first is not None and when < first:
        return {'state': 'log_incomplete', 'detail': f'the oldest record in the Security log is from {first.isoformat()}, '
                                                      'after the time of interest (older records were overwritten or removed)'}
    if last is not None and when > last + NEIGHBOURHOOD:
        return {'state': 'log_incomplete', 'detail': f'the newest record in the Security log is from {last.isoformat()}, '
                                                      'before the time of interest'}
    damaged = state in ('damaged', 'incomplete')
    earlier = [c for c in audit['policy_changes'] if parse_time(c['time_utc']) and parse_time(c['time_utc']) <= when]
    if earlier and not earlier[-1]['enabled']:
        return {'state': 'auditing_known_off', 'detail': 'event 4719 at ' + str(earlier[-1]['time_utc']) +
                ' records that success auditing of process creation was switched off, and no later change precedes the time of interest'}
    starts = [parse_time(p['start_utc']) for p in audit['processes'] if parse_time(p['start_utc'])]
    before = [t for t in starts if when - NEIGHBOURHOOD <= t <= when]
    after = [t for t in starts if when < t <= when + NEIGHBOURHOOD]
    if (before and after) or (earlier and earlier[-1]['enabled'] and (before or after)):
        note = ' (the log is damaged or incomplete, so single events may be missing)' if damaged else ''
        return {'state': 'auditing_on', 'detail': 'process-creation events (4688) are recorded before and after the time of interest' + note}
    if damaged:
        return {'state': 'log_incomplete', 'detail': f"Security log: {audit.get('log_detail')}"}
    if not starts:
        return {'state': 'auditing_unknown', 'detail': 'the Security log covers the time of interest but holds no process-creation '
                                                        'events (4688) at all; this is what a system with process auditing switched '
                                                        'off looks like, but the log does not record the setting'}
    return {'state': 'auditing_unknown', 'detail': 'the Security log holds process-creation events, but none within 12 hours '
                                                    'on both sides of the time of interest; whether auditing was on at that time is not recorded'}



def running_at(audit, when):
    # Processes the log shows as started at or before 'when' and not ended before it.
    # Without 4689 records end times are unknown, so only the start can be used (see execution.evidence).
    # A process whose id was given to another process before 'when' had ended by then (pair_exits).
    alive = []
    for process in audit['processes']:
        start, end = parse_time(process['start_utc']), parse_time(process['end_utc'])
        bound = parse_time(process.get('ended_by_utc'))
        if start is not None and start <= when and (end is None or end >= when) and not (end is None and bound is not None and bound < when):
            alive.append(process)
    return alive
