"""One view of everything that says a program ran, a program file was present, or a file was opened.

The collectors (Sysmon event 1, Security 4688/4689, Prefetch, BAM, Amcache, Shimcache, shortcuts and
Jump Lists) are read once per volume and combined here. The correlation engine then asks two
questions of it for a file whose writing process is not recorded:

  * which programs are recorded as running, or as started shortly before, the moment the file was created;
  * what else is recorded about a program file (was it present, does its content match what was inventoried).

Nothing in this module ties a program to a file write. It can only say that a program ran at about
the time a file appeared - an association in time (see core.capability, 'program_created_file').
"""
from __future__ import annotations

import re
from bisect import bisect_left
from datetime import timedelta
from core.clock import merge_changes
from core.sources import evtx_source, stamp
from core.status import record_status
from core.utils import normalize_path, parse_time
from execution.amcache import amcache_sha1, collect_amcache
from execution.bam import collect_bam
from execution.prefetch import collect_prefetch
from execution.process_audit import audit_state_at, collect_process_audit
from execution.shell_items import collect_shell_items, items_for
from execution.shimcache import collect_shimcache
from network_downloads.correlation import sysmon_field, sysmon_hash

# Two records of the same start (for example Sysmon 1 and Prefetch) are merged when they name the same
# program and lie within this span; Prefetch writes its time a little after the process starts.
SAME_RUN = timedelta(seconds=3)
DEFAULT_WINDOW = timedelta(seconds=120)
EDGE = timedelta(seconds=2)
# Executables behind the Jump List application identifiers the tool knows (see execution.shell_items).
APPLICATION_IMAGES = {'Notepad': 'notepad.exe', 'Microsoft Word': 'winword.exe', 'Microsoft Excel': 'excel.exe',
                      'Microsoft Outlook': 'outlook.exe', 'Adobe Reader': 'acrord32.exe', 'Paint': 'mspaint.exe',
                      'Google Chrome': 'chrome.exe', 'Microsoft Edge': 'msedge.exe', 'Mozilla Firefox': 'firefox.exe',
                      'WinZip': 'winzip64.exe', 'WinRAR': 'winrar.exe'}
SOURCE_NAMES = {'sysmon_1': 'Sysmon event 1', 'security_4688': 'Security event 4688', 'prefetch': 'Prefetch', 'bam': 'BAM'}
# What a record says about ONE process (taken over only from a record that is shown to be that process) and
# what it says about the PROGRAM (true of every run of it): see merge_runs.
INSTANCE_FIELDS = ('end_utc', 'end', 'ended_by_utc', 'ended_by', 'pid', 'command_line', 'parent_image', 'user', 'sha256', 'process_guid')
PROGRAM_FIELDS = ('run_count', 'prefetch', 'on_this_volume', 'program_serial')
# On what basis two records are taken for one process, strongest first.
BY_GUID, BY_PID, BY_TIME = 'the same ProcessGuid', 'the same process id', 'the same program and start time only'
OWN_RECORD = 'own record'


def base_name(path):
    # File name of a Windows or image path in lower case, for comparing program names.
    # Only names are compared here; full paths are compared where the caller has both.
    return (path or '').replace('\\', '/').rstrip('/').rsplit('/', 1)[-1].casefold()



def run(source, image, start, ref, **fields):
    # One record of a program run from one source. 'start_exact' says whether the time is the start
    # itself (Sysmon 1, Security 4688, Prefetch) or only a time of recorded activity (BAM).
    entry = {'source': source, 'image': image, 'image_path': normalize_path(image) if image else None,
             'name': base_name(image), 'start_utc': start, 'start': parse_time(start), 'end_utc': None, 'end': None,
             'ended_by_utc': None, 'ended_by': None,
             'start_exact': source != 'bam', 'pid': None, 'command_line': None, 'parent_image': None, 'user': None,
             'sha256': None, 'process_guid': None, 'run_count': None, 'refs': [ref] if ref else []}
    entry.update(fields)
    return entry



def sysmon_runs(events):
    # Program starts from Sysmon event 1. The event carries the image's hash, which later lets the
    # tool check that the program file in the image is the program that ran.
    runs = []
    for event in events:
        if int(sysmon_field(event, 'EventID') or 0) != 1 or not sysmon_field(event, 'Image'):
            continue
        ref = evtx_source('Microsoft-Windows-Sysmon/Operational', 1, sysmon_field(event, 'EventRecordID'),
                          sysmon_field(event, 'UtcTime'), None, sysmon_field(event, 'ProcessGuid'),
                          sysmon_field(event, 'ProcessId'), sysmon_field(event, 'Image'),
                          volume=event.get('_volume_offset'), item=event.get('_evidence_item'))
        runs.append(run('sysmon_1', sysmon_field(event, 'Image'), sysmon_field(event, 'UtcTime'), ref,
                        pid=sysmon_field(event, 'ProcessId'), command_line=sysmon_field(event, 'CommandLine'),
                        parent_image=sysmon_field(event, 'ParentImage'), user=sysmon_field(event, 'User'),
                        sha256=sysmon_hash(sysmon_field(event, 'Hashes')), process_guid=sysmon_field(event, 'ProcessGuid')))
    return runs



def audit_runs(audit):
    # Program starts (and ends, where 4689 was logged) from the Security log.
    # The end time bounds the period the process was running; without it only the start is known.
    runs = []
    for process in audit['processes']:
        if not process['image']:
            continue
        item = run('security_4688', process['image'], process['start_utc'], process['ref'], pid=process['pid'],
                   command_line=process['command_line'], parent_image=process['parent_image'], user=process['user'])
        if process.get('end_utc'):
            item.update(end_utc=process['end_utc'], end=parse_time(process['end_utc']))
            item['refs'].append(process['end_ref'])
        elif process.get('ended_by_utc'):
            # No end is recorded, but the log shows the process id given to another process later: it had ended by then.
            item.update(ended_by_utc=process['ended_by_utc'], ended_by=parse_time(process['ended_by_utc']))
        runs.append(item)
    return runs



def prefetch_runs(prefetch):
    # One run per recorded start time of every Prefetch file. The program path comes from the file's
    # own list of loaded files; when the executable is not in that list only its name is known.
    runs = []
    for entry in prefetch['entries']:
        image = entry['program_path'] or entry['executable']
        for item in entry['runs']:
            runs.append(run('prefetch', image, item['time_utc'], item['ref'], run_count=entry['run_count'],
                            prefetch=entry, path_known=bool(entry['program_path']),
                            on_this_volume=entry['on_this_volume'], program_serial=entry.get('program_volume_serial')))
    return runs



def bam_runs(bam):
    # One record per program and user from BAM. The time is the last activity Windows recorded for
    # the program, which may be later than its start: it is never treated as a start time.
    return [run('bam', entry['image_path'] or entry['program'], entry['time_utc'], entry['ref'], user=entry['user_sid'])
            for entry in bam['entries']]



def process_number(item):
    # The process id of a run record as a number (Sysmon writes it in decimal, the Security log in
    # hexadecimal), or None for a source that records none (Prefetch, BAM) or a value that is no number.
    text = str(item.get('pid')).strip()
    for base in (0, 10):                # base 0 reads '0x1004'; it refuses a decimal with leading zeros
        try:
            return int(text, base)
        except ValueError:
            continue
    return None



def same_program(item, other):
    # Do two run records name the same program: the same file name, and the same path unless one of
    # them records only the name (a Prefetch file that does not list its own executable)?
    same_path = (item['image_path'] or '').casefold() == (other['image_path'] or '').casefold()
    partial = '/' not in (item['image'] or '').replace('\\', '/') or '/' not in (other['image'] or '').replace('\\', '/')
    return other['name'] == item['name'] and (same_path or partial)



def record_origin(item):
    # The volume the artifact of a run record lies on (its reference names it), or None for a record that
    # was read from a file the analyst supplied and for a record without a reference.
    for ref in item.get('refs') or []:
        if isinstance(ref, dict) and ref.get('volume_offset') is not None:
            return ref['volume_offset']
    return None



def installation_of(item, installations):
    # The Windows installation that recorded a run, as the byte offset of its volume. It is known only
    # when the image holds several installations and the record's artifact lies on the volume of one of
    # them. None means "not known" and fits any installation - the usual case, an image with one.
    origin = record_origin(item)
    return origin if len(installations or ()) > 1 and origin in installations else None



def guid_of(item):
    # The ProcessGuid of a run record in a form that can be compared (lower case, without braces), or
    # None. Only Sysmon records one.
    text = str(item.get('process_guid') or '').strip().strip('{}').casefold()
    return text or None



def carries_identity(item):
    # Does a run record say WHICH process it means - a process id or a ProcessGuid? Prefetch and BAM
    # do not: they describe the program, and a time.
    return process_number(item) is not None or guid_of(item) is not None



def same_process(item, other):
    # Can a run record and an execution built from earlier records be ONE process, and on what basis?
    # Returns None when a recorded fact speaks against it, otherwise (strength, basis):
    #   2  the same ProcessGuid   both carry one and they are equal (one start, seen in two logs);
    #   1  the same process id    both carry one and they are equal;
    #   0  program and time only  one of them carries no process id (Prefetch, or an id that cannot be read).
    # Against it speak ProcessGuids that differ - also when the process ids are equal, for Windows reuses
    # them - process ids that differ, and records that come from two different Windows installations
    # (review of 3.3.0, finding E: until 3.4 neither the GUID nor the installation was looked at).
    mine, theirs = guid_of(item), guid_of(other)
    if mine and theirs:
        return (2, BY_GUID) if mine == theirs else None
    if None not in (item.get('installation'), other.get('installation')) and item['installation'] != other['installation']:
        return None
    mine, theirs = process_number(item), process_number(other)
    if mine is not None and theirs is not None:
        return (1, BY_PID) if mine == theirs else None
    return 0, BY_TIME



def merge_runs(runs, installations=()):
    # Combine records of the same start seen by several sources into one execution, keeping every
    # source and reference. Records are the same start when the program agrees, the exact start times
    # lie within SAME_RUN and nothing recorded speaks against it (same_process): two instances of one
    # program started within the tolerance are two executions and stay two (review of 3.2.0: they could
    # be given each other's records, and with them each other's end time).
    # Among several possible partners the strongest tie is preferred (ProcessGuid, process id), then the
    # nearest in time. A record without a process id - a Prefetch time - goes to the nearest execution of
    # that program, and that is an ASSOCIATION, not an identity (review of 3.3.0, finding E). What such a
    # record knows about the program (the Prefetch trace, the run count) holds for every run of it. What it
    # knows about a process (a command line, a user, a hash - only an event record whose process id cannot
    # be read has such details without an id) is taken over only where the execution has nothing of its own,
    # and is then listed as borrowed. Every execution lists how each of its records was tied to it ('tied'),
    # which details are borrowed ('borrowed') and what that amounts to ('identity', see describe_identity).
    # 'installations' are the volumes that hold a Windows installation (several only in a multi-boot image).
    # BAM records stay apart.
    merged = []
    # Order by the parsed time: the sources write times in different text forms, which do not sort alike.
    for item in sorted(runs, key=lambda r: (r['start'] is None, r['start'].timestamp() if r['start'] else 0.0,
                                            r['source'], r['image'] or '')):
        item = dict(item, installation=installation_of(item, installations))
        best = None
        if item['start_exact'] and item['start'] is not None:
            for other in reversed(merged):
                if other['start'] is None or item['start'] - other['start'] > SAME_RUN:
                    break
                if not (other['start_exact'] and same_program(item, other)):
                    continue
                tie = same_process(item, other)
                # One source records one start once: a second record of the same source is the same start only
                # when the ProcessGuid says so (the same event read from two copies of a log).
                if tie is None or (item['source'] in other['sources'] and tie[0] < 2):
                    continue
                rank = (-tie[0], item['start'] - other['start'])
                if best is None or rank < best[0]:
                    best = (rank, other, tie)
        entry = {'source': item['source'], 'carries_process_id': carries_identity(item), 'time_utc': item['start_utc']}
        if best is None:
            merged.append(dict(item, sources=[item['source']], tied=[dict(entry, basis=OWN_RECORD)], borrowed=[]))
            continue
        target, (strength, basis) = best[1], best[2]
        if item['source'] not in target['sources']:
            target['sources'].append(item['source'])
        target['refs'] += item['refs']
        target['tied'].append(dict(entry, basis=basis))
        adopts = strength == 0 and carries_identity(item) and not carries_identity(target)
        if adopts:
            # The execution was known from a record without a process id; this record says which process it
            # is. Its details are the execution's; what only the earlier record knew stays, marked as borrowed.
            target['borrowed'] = [field for field in INSTANCE_FIELDS if target.get(field) is not None and item.get(field) is None]
            target.update(start_utc=item['start_utc'], start=item['start'])
            target.update({field: item[field] for field in INSTANCE_FIELDS if item.get(field) is not None})
        for field in PROGRAM_FIELDS + INSTANCE_FIELDS:
            if target.get(field) is None and item.get(field) is not None:
                target[field] = item[field]
                if strength == 0 and not adopts and field in INSTANCE_FIELDS:
                    target['borrowed'].append(field)
        if target.get('installation') is None:
            target['installation'] = item['installation']
        named = '/' in (item['image'] or '').replace('\\', '/') and item.get('path_known', True)
        if named and ('/' not in (target['image'] or '').replace('\\', '/') or not target.get('path_known', True)):
            target.update(image=item['image'], image_path=item['image_path'], path_known=True)
    index = program_index(merged)
    for item in merged:
        item['identity'] = describe_identity(item, merged, index)
    return merged



def program_index(executions):
    # The executions with an exact start, by the file name of their program, each list in order of start,
    # with the list of those starts beside it: {name: (starts, executions)}. describe_identity looks for the
    # rivals of a record among the executions of one name around one time only. (Until 3.4.1 it compared
    # every record with every execution: on a real system with tens of thousands of process starts that took
    # hours - found on a 68 GB image; the synthetic image has a few hundred.)
    groups = {}
    for other in executions:
        if other['start_exact'] and other['start'] is not None:
            groups.setdefault(other['name'], []).append(other)
    index = {}
    for name, group in groups.items():
        group.sort(key=lambda other: other['start'])
        index[name] = ([other['start'] for other in group], group)
    return index



def describe_identity(item, executions, index=None):
    # What is known about WHICH process an execution was, from the way its records were tied together:
    #   level 'confirmed'        two or more sources carry the same process id (or ProcessGuid);
    #         'single record'    one record carries a process id; nothing confirms or contradicts it;
    #         'executable only'  no record carries one: a program is known to have run at about that time,
    #                            and nothing says which instance of it.
    # Records without a process id are listed as 'associated' - attached by program and time - and marked
    # 'ambiguous' when another execution of the same program started within the tolerance of their time.
    # 'index' is program_index(executions); merge_runs builds it once for all executions.
    index = program_index(executions) if index is None else index
    carriers = [tie for tie in item['tied'] if tie['carries_process_id']]
    loose = [tie for tie in item['tied'] if not tie['carries_process_id']]
    confirmed = sorted({SOURCE_NAMES[tie['source']] for tie in carriers})
    associated = []
    starts, group = index.get(item['name'], ([], []))
    for tie in loose:
        when = parse_time(tie['time_utc'])
        rivals = []
        if when is not None:
            # Only executions of the same file name can be the same program; among them, only those that
            # started within the tolerance of this record's time.
            position = bisect_left(starts, when - SAME_RUN)
            while position < len(group) and starts[position] <= when + SAME_RUN:
                other = group[position]
                if other is not item and same_program(item, other) and tie['source'] not in other['sources']:
                    rivals.append(other)
                position += 1
        associated.append({'source': SOURCE_NAMES[tie['source']], 'basis': BY_TIME, 'ambiguous': bool(rivals)})
    level = 'confirmed' if len(confirmed) > 1 else 'single record' if confirmed else 'executable only'
    number, guid = process_number(item), item.get('process_guid')
    if confirmed:
        which = f'process id {number}' if number is not None else 'process'
        which += f', ProcessGuid {guid}' if guid else ''
        words = (f"{which} - recorded by {' and '.join(confirmed)}" + (', which agree' if len(confirmed) > 1 else ' only'))
    else:
        words = ('no process id is recorded: the run is known from ' + ' and '.join(sorted({a['source'] for a in associated}))
                 + ' only, which cannot tell one instance of a program from another')
    if confirmed and associated:
        names = ' and '.join(sorted({a['source'] for a in associated}))
        unsure = '; another instance of the program started within the same seconds' if any(a['ambiguous'] for a in associated) else ''
        words += f'. {names} attached by program and start time only (an association, not a confirmed identity{unsure})'
    borrowed = sorted({field.replace('_utc', '').replace('_', ' ') for field in item.get('borrowed') or [] if field not in ('end', 'ended_by')})
    if borrowed:
        words += f". Taken from a record that carries no process id: {', '.join(borrowed)}"
    return {'level': level, 'process_id': number, 'process_guid': guid, 'confirmed_by': confirmed, 'associated': associated,
            'details_from_records_without_process_id': borrowed,
            'installation_volume_offset': item.get('installation'), 'statement': words}



def execution_sources(volume, options=None):
    # Read the execution, presence and interaction sources of ONE volume (Prefetch, BAM, Shimcache,
    # Amcache, shortcuts and Jump Lists, the Security log). 'options' may switch sources off ('prefetch',
    # 'registry', 'shell_items', 'security'); a switched-off source is recorded as skipped at the
    # analyst's request, which is a gap and not a negative finding.
    options = options or {}
    empty = {'entries': [], 'by_path': {}, 'status': 'skipped'}
    if options.get('prefetch') is False:
        record_status(volume, 'Prefetch files', 'skipped', '--skip-prefetch', source='image:/Windows/Prefetch')
        prefetch = dict(empty)
    else:
        prefetch = collect_prefetch(volume)
    if options.get('registry') is False:
        for name in ('Background Activity Moderator (BAM)', 'Application Compatibility Cache (Shimcache)',
                     'Amcache.hve (application inventory)'):
            record_status(volume, name, 'skipped', '--skip-registry-execution')
        bam, shimcache, amcache = dict(empty), dict(empty), dict(empty)
    else:
        bam, shimcache, amcache = collect_bam(volume), collect_shimcache(volume), collect_amcache(volume)
    if options.get('shell_items') is False:
        record_status(volume, 'Jump Lists', 'skipped', '--skip-shell-items')
        shell = {'items': [], 'by_path': {}, 'by_reference': {}, 'status': 'skipped'}
    else:
        shell = collect_shell_items(volume)
    audit = collect_process_audit(volume, options.get('extra_evtx') or (), options.get('security', True))
    # Prefetch files, hives, shortcuts and Jump Lists lie on this volume: their references say so.
    for source in (prefetch, bam, shimcache, amcache):
        for entry in source.get('entries') or []:
            stamp(entry.get('ref'), volume.get('offset'))
            for run_ in entry.get('runs') or []:
                stamp(run_.get('ref'), volume.get('offset'))
    for item in shell.get('items') or []:
        stamp(item.get('ref'), volume.get('offset'))
    return {'prefetch': prefetch, 'bam': bam, 'shimcache': shimcache, 'amcache': amcache, 'shell': shell, 'audit': audit,
            'volume_offset': volume.get('offset')}



def merged_index(parts, name, key):
    # One lookup table from the same table of several volumes ('by_path', 'by_reference'): the lists
    # under equal keys are joined in volume order, so nothing read from any volume is lost.
    table = {}
    for part in parts:
        for entry_key, entries in (part[name].get(key) or {}).items():
            table.setdefault(entry_key, []).extend(entries)
    return table



def combine_execution(parts, sysmon_events, options=None):
    # One body of execution evidence for the whole case from the sources of every volume. A program
    # start is a fact about the computer, not about a volume: starts from all logs are merged. Presence
    # and interaction records keep the volume their artifact was read from ('source_offset'). The
    # Security log that is used for the audit state is the first one that could be read; changes of the
    # system clock are taken from all of them.
    options = options or {}
    for part in parts:
        for name in ('prefetch', 'bam', 'shimcache', 'amcache'):
            for entry in part[name].get('entries') or []:
                entry.setdefault('source_offset', part.get('volume_offset'))
        for item in part['shell'].get('items') or []:
            item.setdefault('source_offset', part.get('volume_offset'))
    readable = [p['audit'] for p in parts if p['audit'].get('processes') or p['audit'].get('first_record_utc')]
    audit = dict((readable or [p['audit'] for p in parts])[0])
    for other in readable[1:]:
        audit['processes'] = audit['processes'] + other['processes']
    # A start read from two copies of one Security log (the image's and an exported copy, or the logs of a
    # cloned installation) is one start. Two records are that only when they agree in EVERYTHING the
    # record states (record_key). Until 3.4 the record number, the time, the process id and the image
    # decided: two different logs that happened to agree in those four lost one of their records
    # (review of 3.3.0, finding E). The record that is kept names the other logs that hold it.
    seen, unique = {}, []
    for process in audit.get('processes') or []:
        ref_ = process.get('ref') or {}
        key = record_key(process)
        if ref_.get('event_record_id') is not None and key in seen:
            seen[key].setdefault('also_recorded_in', []).append(ref_.get('id'))
            continue
        seen[key] = process
        unique.append(process)
    audit['duplicate_records_dropped'] = (sum(p['audit'].get('duplicate_records_dropped') or 0 for p in parts)
                                          + len(audit.get('processes') or []) - len(unique))
    audit['processes'] = unique
    # A change of the system clock disturbs every time recorded around it, whichever log records it.
    audit['clock_changes'] = merge_changes([p['audit'].get('clock_changes') for p in parts])
    audit['clock_corrections_not_listed'] = sum(p['audit'].get('clock_corrections_not_listed') or 0 for p in parts)
    joined = {}
    for name in ('prefetch', 'bam', 'shimcache', 'amcache'):
        joined[name] = dict(parts[0][name], entries=[e for p in parts for e in p[name].get('entries') or []],
                            by_path=merged_index(parts, name, 'by_path'))
    shell = dict(parts[0]['shell'], items=[i for p in parts for i in p['shell'].get('items') or []],
                 by_path=merged_index(parts, 'shell', 'by_path'), by_reference=merged_index(parts, 'shell', 'by_reference'))
    runs = merge_runs(sysmon_runs(sysmon_events) + audit_runs(audit) + prefetch_runs(joined['prefetch']) + bam_runs(joined['bam']),
                      options.get('installations') or ())
    return dict(joined, runs=runs, shell=shell, audit=audit, about=None, installations=sorted(options.get('installations') or ()),
                window=timedelta(seconds=options.get('window_seconds') or DEFAULT_WINDOW.total_seconds()))



def record_key(process):
    # Everything a 4688 record states, as one comparable value: its number in the log, the time, the
    # process and its parent, the command line, the account and the logon session. Two logs agree in all
    # of it only when one is a copy of the other.
    ref_ = process.get('ref') or {}
    return (str(ref_.get('event_record_id')), process.get('start_utc'), process.get('pid'), (process.get('image') or '').casefold(),
            process.get('parent_pid'), (process.get('parent_image') or '').casefold(), process.get('command_line'),
            process.get('user_sid'), process.get('user'), process.get('logon_id'))



def collect_execution_evidence(volume, sysmon_events, options=None):
    # Read every execution, presence and interaction source of one volume and combine them (the
    # single-volume form of execution_sources + combine_execution).
    return combine_execution([execution_sources(volume, options)], sysmon_events, options)



def about_volume(evidence, volume, letter=None, serial=None):
    # The same evidence, seen for files on one volume: the ties between a program and a file (command
    # line, Prefetch trace, Jump List) are then only accepted when the record means that volume.
    # 'letter' is the volume's drive letter and 'serial' the low half of its NTFS serial, where known.
    return dict(evidence, about={'offset': volume.get('offset'), 'letter': letter, 'serial': serial})



def span(seconds):
    # A length of time in words: seconds up to three minutes, then minutes, hours or days.
    # Used in sentences; the exact number of seconds is kept beside it in the data.
    seconds = abs(seconds)
    if seconds < 180:
        return f'{seconds:.0f} s'
    if seconds < 7200:
        return f'{seconds / 60:.0f} min'
    if seconds < 172800:
        return f'{seconds // 3600:.0f} h {seconds % 3600 // 60:.0f} min'
    return f'{seconds // 86400:.0f} d {seconds % 86400 // 3600:.0f} h'



def relation_to(item, created, window, exits_logged=False):
    # How one execution relates in time to a file's creation: (kind, text, seconds before) or None.
    #   'recent'   - the program started within the window before the file was created;
    #   'running'  - it started earlier and was running at that moment (its end is logged later), or
    #                may have been (process exits are being logged and none is recorded for it);
    #   'activity' - BAM recorded activity of the program within the window around that moment.
    # A program that started after the file existed, or ended before it, is not related.
    start, end = item['start'], item['end']
    if start is None or created is None:
        return None
    if end is None and item.get('ended_by') is not None and item['ended_by'] < created - EDGE:
        # No end is recorded, but its process id was given to another process before the file appeared.
        return None
    if not item['start_exact']:
        gap = (start - created).total_seconds()
        if abs(gap) <= window.total_seconds():
            return ('activity', 'activity recorded by BAM %s %s the file was created' %
                    (span(gap), 'after' if gap >= 0 else 'before'), -gap)
        return None
    if start > created + EDGE or (end is not None and end < created - EDGE):
        return None
    before = max((created - start).total_seconds(), 0.0)
    if before <= window.total_seconds():
        still = ' and was still running then' if end is not None else ''
        return 'recent', f'started {span(before)} before the file was created{still}', before
    if end is not None:
        return 'running', f'was running when the file was created (started {span(before)} before, ended later)', before
    if exits_logged and 'security_4688' in item.get('sources', []):
        return ('running', f'started {span(before)} before the file was created and no end is recorded for it, so it may '
                           'still have been running', before)
    return None



def names_path(command, path, letter=None):
    # True when a command line (lower case, forward slashes) names exactly this path: the path must end
    # there - at a quote, a space or the end of the text, with at most one trailing slash. A longer path
    # that merely starts with it (a sub-folder, 'name.ext.bak') does not count. When the drive letter of
    # the file's volume is known ('letter'), a path written with another drive letter does not count.
    for match in re.finditer(r'(?:([a-z]):)?' + re.escape(path) + r'/?(?=["\'\s]|$)', command):
        if letter is None or match.group(1) in (None, letter.casefold()):
            return True
    return False



def link_signals(evidence, item, node_paths, node_reference, created, program_trace=None, unverified=None):
    # Recorded facts that tie this program to this particular file, beyond the two times lying close:
    # its command line names the file or its folder, its Prefetch trace lists the file (the program
    # loaded or read it), or a Jump List of that application lists the file at about that time.
    # 'program_trace' is the Prefetch file of the program when this run's own record carries none: a
    # Prefetch file describes the program, not one of its runs.
    # A Prefetch entry or a Jump List entry is a tie only when the volume it means is VERIFIED to be the
    # file's volume (review of 3.3.0, finding F): paths and file record numbers repeat from volume to
    # volume. Until 3.4 an entry whose volume was not known was taken for the file's. Such an entry is now
    # put into 'unverified' (a list the caller passes) - it is shown, and singles no program out. Where no
    # volume is described at all ('about' is None: one volume examined outside a case) nothing can be
    # confused and entries count as before.
    signals = []
    lowered = [p.casefold() for p in node_paths]
    about = evidence.get('about')
    command = (item.get('command_line') or '').replace('\\', '/').casefold()
    letter = (about or {}).get('letter')
    if command:
        for path in lowered:
            folder = path.rsplit('/', 1)[0]
            if names_path(command, path, letter):
                signals.append('its command line names the file')
                break
            if folder.count('/') >= 2 and names_path(command, folder, letter):
                signals.append("its command line names the file's folder")
                break
    trace = item.get('prefetch') or program_trace
    doubtful = None
    for listed in (trace['files'] if trace else []):
        same_reference = node_reference and listed.get('file_reference') and str(listed['file_reference']) == str(node_reference)
        same_path = (listed['path'] or '').casefold() in lowered
        if not (same_reference or same_path):
            continue
        mine, theirs = (about or {}).get('serial'), listed.get('volume_serial')
        if about is None or (mine and theirs and mine == theirs):
            signals.append('its Prefetch trace lists the file (the program loaded or read it)')
            doubtful = None
            break
        if mine and theirs:
            continue            # the trace lists a file with this path or record number on another volume
        doubtful = doubtful or ('its Prefetch trace lists a file of the same ' + ('path' if same_path else 'file record number')
                                + ' on a volume that could not be verified to be this one ('
                                + ('the trace does not state the volume serial number of that entry' if mine else
                                   'the serial number of the file\'s volume is not known') + ')')
    if doubtful and unverified is not None:
        unverified.append(doubtful)
    for shown in items_for(evidence['shell'], node_paths, node_reference, about):
        application = APPLICATION_IMAGES.get(shown.get('application') or '')
        when = parse_time(shown.get('last_access_utc'))
        if application == item['name'] and when is not None and created is not None and abs(when - created) <= evidence['window']:
            if about is None or shown.get('volume_verified'):
                signals.append(f"a Jump List of {shown['application']} lists the file at {shown['last_access_utc']}")
                break
            if unverified is not None:
                unverified.append(f"a Jump List of {shown['application']} lists a file of the same path at {shown['last_access_utc']}, "
                                  'on a volume that could not be verified to be this one')
    return signals



def start_log_covers(evidence, created):
    # Whether a log of every process start covers the moment 'created': the Security log's process-creation auditing was on
    # then (audit_state_at), or Sysmon event 1 records starts on both sides of it. Prefetch and BAM keep only a program's last
    # runs: without such a log, which processes ran at a moment is not known (3.7, check of the validation, V5).
    if created is None:
        return False
    if audit_state_at(evidence['audit'], created)['state'] == 'auditing_on':
        return True
    starts = [parse_time(item.get('start_utc')) for item in evidence['runs'] if 'sysmon_1' in (item.get('sources') or [])]
    starts = [when for when in starts if when is not None]
    return bool(starts) and min(starts) <= created <= max(starts)



def association_candidates(evidence, created, node_paths, node_reference):
    # Programs recorded as running at, or started shortly before, the moment the file was created.
    # Each candidate carries its sources, its relation in time and any signals that tie it to the
    # file. Order: candidates with signals first, then recent starts, then the closest start.
    # The file itself is left out; a BAM record is folded into the same program's exact record.
    own = {p.casefold() for p in node_paths}
    exits_logged = bool(evidence['audit'].get('exits_logged'))
    # A Prefetch file is kept per program: its list of loaded files counts for every run of that program,
    # so it can never single out one of two instances of it (review of 3.2.0).
    traces = {}
    for item in evidence['runs']:
        if item.get('prefetch') and item.get('image_path') and item.get('path_known', True):
            traces.setdefault(item['image_path'].casefold(), item['prefetch'])
    found = []
    for item in evidence['runs']:
        if (item['image_path'] or '').casefold() in own:
            continue
        relation = relation_to(item, created, evidence['window'], exits_logged)
        if relation is None:
            continue
        unverified = []
        signals = link_signals(evidence, item, node_paths, node_reference, created, traces.get((item['image_path'] or '').casefold()),
                               unverified)
        found.append({'image': item['image'], 'image_path': item['image_path'], 'start_utc': item['start_utc'],
                      'end_utc': item['end_utc'], 'ended_by_utc': item.get('ended_by_utc'),
                      'relation_kind': relation[0], 'relation': relation[1],
                      'seconds_before_creation': relation[2],
                      'sources': [SOURCE_NAMES[s] for s in item['sources']], 'source_keys': list(item['sources']),
                      'signals': signals, 'unverified_ties': unverified, 'identity': dict(item.get('identity') or {}),
                      'command_line': item['command_line'], 'parent_image': item['parent_image'],
                      'user': item['user'], 'sha256': item['sha256'], 'run_count': item['run_count'],
                      'path_known': item.get('path_known', True), 'on_this_volume': item.get('on_this_volume'),
                      'program_serial': item.get('program_serial'), 'pid': item.get('pid'), 'process_guid': item.get('process_guid'),
                      'refs': list(item['refs'])})
    # BAM says that the PROGRAM was active, for one user; it knows no process. Its record is therefore shown
    # with every recorded instance of that program in the list, as an association at the level of the
    # executable (until 3.4 it was added to one of them, whichever came last).
    exact = {}
    for cand in found:
        if cand['relation_kind'] != 'activity':
            exact.setdefault((cand['image_path'] or '').casefold(), []).append(cand)
    kept = []
    for cand in found:
        twins = exact.get((cand['image_path'] or '').casefold(), []) if cand['relation_kind'] == 'activity' else []
        for twin in twins:
            twin['sources'] = twin['sources'] + [s for s in cand['sources'] if s not in twin['sources']]
            twin['source_keys'] = twin['source_keys'] + [s for s in cand['source_keys'] if s not in twin['source_keys']]
            twin['refs'] = twin['refs'] + cand['refs']
            twin['bam_time_utc'] = cand['start_utc']
            if twin.get('identity'):
                twin['identity'] = dict(twin['identity'], associated=list(twin['identity'].get('associated') or [])
                                        + [{'source': 'BAM', 'basis': 'the same program (BAM records no process)', 'ambiguous': len(twins) > 1}])
        if not twins:
            kept.append(cand)
    kept.sort(key=lambda c: (not c['signals'], c['relation_kind'] == 'running', abs(c['seconds_before_creation']),
                             c['image'] or '', c['start_utc'] or ''))
    return kept



def execution_gaps(volume, evidence, created):
    # How to read the Security log's silence about process starts at the moment a file was created.
    # Returns (sentences for the missing-evidence list, the audit state). A log that is simply absent is
    # already listed among the artifact states, so only the three situations that need their own wording
    # are returned here: the log does not cover the time, auditing was off, or its setting is unknown.
    audit = audit_state_at(evidence['audit'], created)
    wording = {'log_incomplete': 'the Security log does not cover that time',
               'auditing_known_off': 'process-creation auditing was switched off at that time',
               'auditing_unknown': 'whether process-creation auditing was on at that time is not known'}
    notes = []
    if audit['state'] in wording:
        notes.append(f"Security event 4688 (process starts): {wording[audit['state']]} ({audit['detail']}). "
                     'This is a gap in the record, not a sign that no process ran.')
    return notes, audit



def presence_records(evidence, image_path):
    # What Amcache and Shimcache hold for a program path: presence records, not execution records.
    # Returned for display beside a program so the reader sees them for what they are.
    key = (image_path or '').casefold()
    return {'amcache': evidence['amcache']['by_path'].get(key, []), 'shimcache': evidence['shimcache']['by_path'].get(key, [])}



def program_identity(volume, evidence, record, sysmon_sha256, content_sha256):
    # Check that the program file found in the image is the program that the records describe:
    # the SHA-256 Sysmon logged at process start against the file's content, and the SHA-1 Amcache
    # inventoried for that path against the SHA-1 of the file's first 31,457,280 bytes.
    # Returns {'sysmon_sha256', 'amcache_sha1'} with 'match', 'mismatch' or None (nothing to compare).
    result = {'sysmon_sha256': None, 'amcache_sha1': None, 'amcache_entry': None}
    if sysmon_sha256 and content_sha256:
        result['sysmon_sha256'] = 'match' if sysmon_sha256.lower() == content_sha256.lower() else 'mismatch'
    entries = []
    for path in volume['paths'].get(record['inode'], []):
        entries += [e for e in evidence['amcache']['by_path'].get(path.casefold(), []) if e.get('sha1')]
    if entries:
        try:
            own = amcache_sha1(volume, record['inode'])
        except Exception:
            own = None
        if own:
            result['amcache_sha1'] = 'match' if any(e['sha1'] == own for e in entries) else 'mismatch'
            result['amcache_entry'] = next((e for e in entries if e['sha1'] == own), entries[0])
    return result



def evidence_summary(evidence):
    # Counts of what each execution, presence and interaction source yielded, for the report.
    # The Security log's audit summary is included because it decides how a silence is to be read.
    by_source = {}
    for item in evidence['runs']:
        for source in item['sources']:
            by_source[SOURCE_NAMES[source]] = by_source.get(SOURCE_NAMES[source], 0) + 1
    audit = evidence['audit']
    return {'program_runs_by_source': dict(sorted(by_source.items())), 'program_runs_total': len(evidence['runs']),
            'prefetch_files': len(evidence['prefetch']['entries']), 'bam_entries': len(evidence['bam']['entries']),
            'amcache_entries': len(evidence['amcache']['entries']), 'shimcache_entries': len(evidence['shimcache']['entries']),
            'shell_items': len(evidence['shell']['items']), 'association_window_seconds': int(evidence['window'].total_seconds()),
            'process_auditing': {'security_log_state': audit.get('log_state'), 'detail': audit.get('log_detail'),
                                 'first_record_utc': audit.get('first_record_utc'),
                                 'last_record_utc': audit.get('last_record_utc'),
                                 'process_starts_logged': len(audit.get('processes') or []),
                                 'duplicate_records_dropped': audit.get('duplicate_records_dropped') or 0,
                                 'exits_logged': bool(audit.get('exits_logged')),
                                 'command_lines_logged': audit.get('command_lines_logged'),
                                 'policy_changes': audit.get('policy_changes') or [],
                                 'log_cleared_utc': audit.get('cleared_utc') or []}}
