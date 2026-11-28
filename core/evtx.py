"""Sysmon Operational log collection: copy the EVTX out of the image and parse events.

Backends: the Rust-based `evtx` package (pyevtx-rs, very fast) is used when it is
installed; otherwise the pure-Python `python-evtx` package. Both render each record as
XML, and both go through the same event_xml() parser, so results are identical.
"""
from __future__ import annotations
import os
import struct
import tempfile
import time
import zlib
import sys
from importlib import metadata
from pathlib import Path
from xml.etree import ElementTree as ET
from core.extract import copy_out
from core.status import record_status
from core.utils import progress, rate_text, ticker, warn

# Why a reader could not be loaded, by the name pip knows it under (3.5). Until then a reader that was
# installed but could not be loaded was reported as "not installed": on the team's Windows machine the
# 'evtx' package had most likely lost its evtx/__init__.py (python-evtx keeps its code in 'Evtx', which
# on NTFS is the same folder, and removing python-evtx deletes the file the two share), every event log
# of a 68 GB image was left unread, and the only hint printed named python-evtx.
IMPORT_PROBLEMS = {}
try:
    from evtx import PyEvtxParser as RustEvtxParser
except Exception as exc:          # an ImportError, also for a damaged package or a native library that does not load
    RustEvtxParser = None
    IMPORT_PROBLEMS['evtx'] = f'{type(exc).__name__}: {exc}'
try:
    import Evtx.Evtx as evtxlib
except Exception as exc:
    evtxlib = None
    IMPORT_PROBLEMS['python-evtx'] = f'{type(exc).__name__}: {exc}'

# The reader the requirements install (requirements.txt names the same version; a test compares the two),
# and how an installation without a working reader is repaired - with the Python that runs the tool.
EVTX_REQUIREMENT = 'evtx==0.15.0'
EVTX_REPAIR = ('python -m pip uninstall -y python-evtx (on Windows and macOS), then python -m pip install --force-reinstall '
               '--no-deps ' + EVTX_REQUIREMENT + ' - with the Python that runs OriginTrace')
# Systems whose file systems do not tell 'Evtx' from 'evtx' by default (NTFS; APFS as macOS formats it): there the two
# readers share one folder (second review of 3.5: until then only Windows was named, and the requirements installed
# python-evtx on macOS beside evtx; they install it on Linux only now).
CASE_FOLDING = ('win32', 'darwin')
# The words that begin the state of every event log left unread for want of a reader; reports look for them.
NO_READER = 'no EVTX reader could be loaded'

NS = '{http://schemas.microsoft.com/win/2004/08/events/event}'
SYSMON_LOG = '/windows/system32/winevt/logs/microsoft-windows-sysmon%4operational.evtx'
OALERTS_LOG = '/windows/system32/winevt/logs/oalerts.evtx'
SECURITY_LOG = '/windows/system32/winevt/logs/security.evtx'
# 1 process create, 2 file creation time changed, 11 file create, 15 stream (MOTW) created,
# 23/26 file delete (archived / detected). Only these feed origin correlation and the timeline.
DEFAULT_EVENT_IDS = (1, 2, 11, 15, 23, 26)
SYSMON_IDS = DEFAULT_EVENT_IDS
FILE_HEADER_SIZE, CHUNK_SIZE = 0x1000, 0x10000
# Security-log events used: process creation, process exit, audit-policy change, audit log cleared,
# system time changed.
SECURITY_IDS = (4688, 4689, 4719, 1102, 4616)
# A parser that keeps failing on the same position must not loop forever.
MAX_UNREADABLE = 1000000
# A log larger than this is worth a word when it is read with the slow python-evtx (about 250 records per second
# where the project measured it, against about 30,000 for the 'evtx' package).
SLOW_PARSER_NOTE_BYTES = 5 * 1024 * 1024


def event_xml(xml_text):
    # Turn one rendered event into a flat dict keyed by the event's own field names.
    # Unnamed <Data> values (classic providers such as Office Alerts) are kept in order under _Data;
    # records that are not well-formed XML are skipped (None) instead of stopping the scan.
    if isinstance(xml_text, str) and xml_text.lstrip().startswith('<?xml'):
        xml_text = xml_text.encode('utf-8')
    try:
        root = ET.fromstring(xml_text)
    except ET.ParseError:
        return None
    event = {}
    system = root.find(f'{NS}System')
    if system is not None:
        eid = system.find(f'{NS}EventID')
        record = system.find(f'{NS}EventRecordID')
        if eid is not None and eid.text and eid.text.strip().isdigit():
            event['EventID'] = int(eid.text)
        if record is not None:
            event['EventRecordID'] = (record.text or '').strip()
        created = system.find(f'{NS}TimeCreated')
        if created is not None and created.get('SystemTime'):
            event['_TimeCreated'] = created.get('SystemTime')
        provider = system.find(f'{NS}Provider')
        if provider is not None and provider.get('Name'):
            event['_Provider'] = provider.get('Name')
        channel = system.find(f'{NS}Channel')
        if channel is not None and channel.text:
            event['_Channel'] = channel.text
    data = root.find(f'{NS}EventData')
    if data is not None:
        for field in data.findall(f'{NS}Data'):
            name = field.get('Name')
            if name:
                event[name] = field.text
            else:
                event.setdefault('_Data', []).append(field.text or '')
    return event if 'EventID' in event else None


# The tests and older callers use this name for the same parser.
event_from_xml = event_xml



def evtx_backend():
    # Report which parser will be used so the report documents how events were read.
    # None means no EVTX parser is installed and Sysmon evidence is unavailable.
    if RustEvtxParser is not None:
        return 'evtx (pyevtx-rs)'
    if evtxlib is not None:
        return 'python-evtx'
    return None



def reader_text():
    # The reader named in a progress line: the back end, or that there is none (rather than "None").
    # A missing reader is also recorded in the report, as the state of every log that was not read. Not "not
    # installed": the reader can be installed and still not load (review of 3.5).
    return evtx_backend() or NO_READER



def installed_version(name):
    # The version pip records for a package, or None when it is not recorded as installed. A package can
    # be recorded as installed and still not load: its files can have been removed or damaged since.
    try:
        return metadata.version(name)
    except Exception:
        return None



def reader_state(name, errors=True):
    # One reader in words: loaded, installed but not loadable (with the error of the import, unless 'errors' is
    # False), or not installed. 'name' is the package as pip knows it: 'evtx' or 'python-evtx'. The findings of a
    # run take it without the error, which names folders of the computer that made the run (review of 3.5).
    loaded = (RustEvtxParser if name == 'evtx' else evtxlib) is not None
    version = installed_version(name)
    if loaded:
        return f"{name} {version or ''}".rstrip() + ' is loaded'
    if version:
        why = f" ({IMPORT_PROBLEMS.get(name) or 'no error recorded'})" if errors else ''
        return f'{name} {version} is installed but cannot be loaded{why}'
    return f'{name} is not installed'



def reader_problem(windows=None):
    # Why no event log can be read, as one sentence with its repair, or None when a reader is loaded (3.5).
    # Printed at the start of a run, shown by the front end and stated in every report of such a run.
    if evtx_backend() is not None:
        return None
    windows = sys.platform in CASE_FOLDING if windows is None else windows
    states = [reader_state('evtx'), reader_state('python-evtx')]
    cause = ''
    if installed_version('evtx') and windows:
        cause = (' On Windows and macOS this happens when python-evtx is installed or removed after evtx: the two keep their code '
                 'in one folder there, and "pip install -r requirements.txt" does not repair it.')
    return f'{NO_READER}: {"; ".join(states)}.{cause} Repair: {EVTX_REPAIR}.'



def unread_detail():
    # The state detail of a log left unread for want of a reader: which reader is missing or broken.
    # The repair is not repeated for every log; the report states it once (core.limitations). It is part of the
    # findings, so it holds no error text: the same evidence, options and installation give the same findings
    # wherever Python is installed (review of 3.5). The error is printed, shown and kept in the audit section.
    return f"{NO_READER} ({'; '.join([reader_state('evtx', errors=False), reader_state('python-evtx', errors=False)])})"



def evtx_integrity(path):
    # Structural check of an EVTX file that does not depend on the parser library: file signature,
    # whether the file ends inside a chunk (truncation), and each chunk's signature and checksums.
    # Neither parser reports a truncated log, and python-evtx reads past damaged chunks without
    # complaint, so without this check a damaged log would look like a complete one.
    result = {'chunks_present': 0, 'chunks_in_header': None, 'chunks_bad_signature': 0, 'chunks_bad_checksum': 0,
              'chunks_unused': 0, 'trailing_bytes': 0, 'dirty': None, 'problem': None}
    size = os.path.getsize(path)
    with open(path, 'rb') as handle:
        head = handle.read(FILE_HEADER_SIZE)
        if size == 0:
            result['problem'] = 'the file is empty'
            return result
        if len(head) < 128 or head[:8] != b'ElfFile\0':
            result['problem'] = 'not an EVTX file (file signature missing)'
            return result
        result['chunks_in_header'] = struct.unpack_from('<H', head, 0x2A)[0]
        result['dirty'] = bool(struct.unpack_from('<I', head, 0x78)[0] & 1)
        whole, result['trailing_bytes'] = divmod(max(0, size - FILE_HEADER_SIZE), CHUNK_SIZE)
        for _ in range(whole):
            chunk = handle.read(CHUNK_SIZE)
            if chunk[:8] != b'ElfChnk\0':
                result['chunks_unused' if not chunk.strip(b'\0') else 'chunks_bad_signature'] += 1
                continue
            result['chunks_present'] += 1
            free = struct.unpack_from('<I', chunk, 0x30)[0]
            header_ok = zlib.crc32(chunk[:0x78] + chunk[0x80:0x200]) & 0xFFFFFFFF == struct.unpack_from('<I', chunk, 0x7C)[0]
            data_ok = 0x200 <= free <= CHUNK_SIZE and \
                zlib.crc32(chunk[0x200:free]) & 0xFFFFFFFF == struct.unpack_from('<I', chunk, 0x34)[0]
            if not (header_ok and data_ok):
                result['chunks_bad_checksum'] += 1
    found = result['chunks_present'] + result['chunks_bad_signature']
    if result['trailing_bytes'] or (result['chunks_in_header'] or 0) > found + result['chunks_unused']:
        result['problem'] = (f"truncated: the header lists {result['chunks_in_header']} chunk(s), the file holds {found} "
                             f"and ends {result['trailing_bytes']} byte(s) into the next")
    return result



def integrity_summary(integrity):
    # Turn the structural check into (state or None, sentence). None means structurally sound.
    # Damage outranks truncation because records inside a damaged chunk may be wrong, not just missing.
    if integrity.get('problem') and integrity['chunks_in_header'] is None:
        return 'damaged', integrity['problem']
    bad = integrity['chunks_bad_signature'] + integrity['chunks_bad_checksum']
    if bad:
        return 'damaged', (f"{integrity['chunks_bad_signature']} chunk(s) with a damaged signature and "
                           f"{integrity['chunks_bad_checksum']} chunk(s) failing their checksum, of "
                           f"{integrity['chunks_present'] + integrity['chunks_bad_signature']}; records in them may be "
                           'missing or wrong' + ('; the log was not closed cleanly' if integrity.get('dirty') else ''))
    if integrity.get('problem'):
        return 'incomplete', integrity['problem']
    return None, None



def iter_events(path, stats=None):
    # Yield parsed events from an EVTX file using the fastest installed backend.
    # A record that cannot be rendered or parsed is counted in stats['unreadable'] and skipped; the
    # scan continues, so one damaged record does not hide the rest of the log.
    stats = stats if stats is not None else {}
    stats.setdefault('records', 0)
    stats.setdefault('unreadable', 0)
    if RustEvtxParser is not None:
        records = iter(RustEvtxParser(str(path)).records())
        while stats['unreadable'] < MAX_UNREADABLE:
            try:
                record = next(records)
            except StopIteration:
                return
            except Exception:
                stats['unreadable'] += 1
                continue
            event = event_xml(record.get('data') or '')
            stats['records' if event is not None else 'unreadable'] += 1
            if event is not None:
                note_record_time(stats, event)
                yield event
        return
    with evtxlib.Evtx(str(path)) as log:
        for record in log.records():
            try:
                xml_text = record.xml()
            except Exception:
                stats['unreadable'] += 1
                continue
            event = event_xml(xml_text)
            stats['records' if event is not None else 'unreadable'] += 1
            if event is not None:
                note_record_time(stats, event)
                yield event



def note_record_time(stats, event):
    # Remember the earliest and latest event time seen in a log, over ALL its records (not only the
    # event IDs that are kept). A log that begins after the time of interest cannot speak about it.
    when = event.get('_TimeCreated')
    if when:
        if not stats.get('first_time') or when < stats['first_time']:
            stats['first_time'] = when
        if not stats.get('last_time') or when > stats['last_time']:
            stats['last_time'] = when



def log_artifact(label):
    # Name under which a log appears in the artifact-status list of the report.
    # One fixed name per log so that reports from different runs can be compared line by line.
    return {'Sysmon': 'Sysmon Operational log', 'Security': 'Security event log', 'Office Alerts': 'Office Alerts event log',
            'Exported log': 'Exported event log'}.get(label, f'{label} event log')



def collect_from_path(path, event_ids=DEFAULT_EVENT_IDS, max_events=500000, state=None, label='Sysmon', source=None, item=None):
    # Read one EVTX file and keep only the wanted event IDs.
    # The status (backend, counts, errors) is stored on the volume under this log's own label,
    # so reading the Security or Office Alerts log never overwrites the Sysmon status. The outcome is
    # also recorded as an artifact state: read, read with nothing relevant, damaged, truncated, or
    # not readable at all. 'source' names where the log came from (an image path or a file name);
    # the temporary copy's own path is never reported, so two runs give the same findings.
    # Every event kept is tagged with where its log lies: '_volume_offset' for a log read from a volume
    # of the image ('state' is that volume), '_evidence_item' for a file supplied on the command line
    # ('item', or the 'file:' source). Event record IDs restart in every log; the tag keeps them apart.
    shown = source or f'file:{Path(str(path)).name}'
    if item is None and not shown.startswith('image:'):
        item = shown
    status = {'source': shown, 'backend': evtx_backend(), 'events_kept': 0, 'status': 'unavailable'}
    if state is not None:
        if label == 'Sysmon':
            state['sysmon_status'] = status
        else:
            state.setdefault('log_status', {})[label] = status
    artifact = log_artifact(label)
    if status['backend'] is None:
        if state is not None:
            warn(state, f'No EVTX reader could be loaded; {label} events not read. Repair: {EVTX_REPAIR}.')
            record_status(state, artifact, 'unsupported', unread_detail(), source=shown)
        return []
    events, counts, capped, failure = [], {'records': 0, 'unreadable': 0}, False, None
    try:
        integrity = evtx_integrity(path)
    except OSError as exc:
        # A file that cannot be opened (a supplied log that was moved, or is not readable): access failed, said without
        # the path or the system's own message - both differ from computer to computer, and this text is part of the
        # findings (second review of 3.5; the log was called 'damaged' with its full path until then).
        integrity = {'problem': f'could not be read ({type(exc).__name__})', 'chunks_in_header': None, 'access_failed': True}
    status['integrity'] = integrity
    readable = integrity.get('chunks_in_header') is not None
    if readable and status['backend'] == 'python-evtx' and os.path.getsize(path) > SLOW_PARSER_NOTE_BYTES:
        progress(f"  NOTE: the {label} log ({os.path.getsize(path) / 1e6:,.0f} MB) is read with python-evtx, which is about a hundred "
                 "times slower than the 'evtx' package (README, 'Event logs on Windows'). A large log can take hours.", step=False)
    due, began = ticker(), time.monotonic()
    try:
        # A file that is not an event log at all is not handed to the parser library.
        for event in (iter_events(path, counts) if readable else ()):
            if due():
                progress(f"  {label} log: {rate_text(counts['records'], time.monotonic() - began)} with {status['backend']}", step=False)
            if int(event.get('EventID', 0)) in event_ids:
                events.append(event)
                if len(events) >= max_events:
                    capped = True
                    if state is not None:
                        warn(state, f'{label} event cap ({max_events}) reached; later events ignored.')
                    break
    except Exception as exc:
        failure = str(exc)
        status.update(status='partial' if events else 'error', error=failure)
        if state is not None:
            warn(state, f'{label} log could not be fully parsed: {exc}')
    else:
        status['status'] = 'parsed' if readable else 'error'
    for event in events:
        if item is not None:
            event['_evidence_item'] = item
        elif state is not None and state.get('offset') is not None:
            event['_volume_offset'] = state['offset']
    status.update(events_kept=len(events), records_read=counts['records'], records_unreadable=counts['unreadable'],
                  first_record_utc=counts.get('first_time'), last_record_utc=counts.get('last_time'))
    if state is not None:
        damaged, why = integrity_summary(integrity)
        detail = (f"{counts['records']} record(s) read with {status['backend']}, {len(events)} kept "
                  f"(event IDs {', '.join(str(i) for i in event_ids)})")
        if counts['unreadable']:
            detail += f"; {counts['unreadable']} record(s) could not be read"
            warn(state, f"{label} log: {counts['unreadable']} record(s) could not be read and were skipped.")
        if why:
            detail += f'; {why}'
            warn(state, f'{label} log is {damaged}: {why}.')
        if failure:
            detail += f'; parser error: {failure}'
        if capped:
            detail += f'; stopped at the limit of {max_events} kept events'
        if integrity.get('access_failed'):
            outcome = 'access_failed'
        elif damaged == 'damaged' or (counts['unreadable'] and not failure):
            outcome = 'damaged'
        elif failure and not events:
            outcome = 'parse_failed'
        elif failure or capped or damaged == 'incomplete':
            outcome = 'incomplete'
        else:
            outcome = 'analysed' if events else 'analysed_no_results'
        record_status(state, artifact, outcome, detail, source=shown)
    return events



def find_log(volume, log_path):
    # Locate an allocated event log in the MFT path index (paths are stored case-folded).
    # Returns None when the log is absent, which is not evidence that nothing happened.
    for inode in volume['path_index'].get(log_path, []):
        if volume['records'][inode]['allocated']:
            return inode
    return None



def find_sysmon_evtx(volume):
    # Locate the allocated Sysmon Operational log through the MFT path index.
    # A deleted or missing log returns None; the caller records that as a limitation.
    return find_log(volume, SYSMON_LOG)



def collect_log(volume, log_path, event_ids, label, max_events=500000):
    # Copy one non-Sysmon event log (Security, Office Alerts) out of the image, then parse it.
    # Failures become report warnings and artifact states; they never stop the rest of the investigation.
    artifact, shown = log_artifact(label), 'image:' + log_path
    inode = find_log(volume, log_path)
    if inode is None:
        record_status(volume, artifact, 'absent', 'the log file is not present on this volume', source=shown)
        return []
    if evtx_backend() is None:
        # Only a log that is there is left unread (review of 3.5: without a reader every volume's Office Alerts and
        # Security logs were recorded as present and unread, and counted as such, whether they were there or not).
        warn(volume, f'No EVTX reader could be loaded; {label} log not read. Repair: {EVTX_REPAIR}.')
        record_status(volume, artifact, 'unsupported', unread_detail(), source=shown)
        return []
    progress(f'Reading {label} EVTX on volume at byte {volume.get("offset")} (EID {"/".join(str(i) for i in event_ids)}, '
             f'{evtx_backend()}) ...')
    with tempfile.TemporaryDirectory(prefix='origintrace_evtx_') as workdir:
        out = Path(workdir) / 'log.evtx'
        try:
            copy_out(volume, inode, out)
        except Exception as exc:
            warn(volume, f'{label} log unreadable: {exc}')
            record_status(volume, artifact, 'access_failed', f'could not be copied out of the image: {exc}', source=shown)
            return []
        return collect_from_path(out, event_ids, max_events, state=volume, label=label, source=shown)



# The note a volume without a Sysmon log gets. In an image with several volumes the note is withdrawn
# for a volume when the log of another volume is read for the case (main.settle_states).
NO_SYSMON_LOG = 'Sysmon Operational log not found on this volume; process/file-create evidence unavailable.'


def collect_sysmon(volume, event_ids=DEFAULT_EVENT_IDS, max_events=500000):
    # Copy the Sysmon log out of the image into a private temp folder, then parse it.
    # Every failure is written to the report; an empty list never silently means "no events".
    shown = 'image:' + SYSMON_LOG
    inode = find_sysmon_evtx(volume)
    if inode is None:
        volume['sysmon_status'] = {'status': 'not found', 'events_kept': 0}
        warn(volume, NO_SYSMON_LOG)
        record_status(volume, log_artifact('Sysmon'), 'absent',
                      'the log file is not present on this volume (Sysmon not installed, or the log was removed)', source=shown)
        return []
    progress(f'Reading Sysmon Operational EVTX on volume at byte {volume.get("offset")} ({reader_text()}) ...')
    with tempfile.TemporaryDirectory(prefix='origintrace_evtx_') as workdir:
        out = Path(workdir) / 'sysmon.evtx'
        try:
            copied = copy_out(volume, inode, out)
        except Exception as exc:
            volume['sysmon_status'] = {'status': 'error', 'events_kept': 0, 'error': str(exc)}
            warn(volume, f'Sysmon log could not be copied from the image: {exc}')
            record_status(volume, log_artifact('Sysmon'), 'access_failed', f'could not be copied out of the image: {exc}',
                          source=shown)
            return []
        events = collect_from_path(out, event_ids, max_events, state=volume, source=shown)
        volume['sysmon_status'].update(inode=inode, sha256=copied['sha256'], size=copied['size'], source=shown)
        return events



def unique_events(events):
    # The same record read from two copies of one log - the log in the image and an exported copy of it
    # supplied with --extra-evtx - is one record: the first copy (the image's, which comes first) is kept,
    # the others are dropped. A record is identified by its channel, event ID, EventRecordID and time;
    # two different logs agree on all four only when one is a copy of the other.
    # Returns (the events kept, how many were dropped).
    kept, seen = [], set()
    for event in events:
        number, when = event.get('EventRecordID'), event.get('_TimeCreated') or event.get('UtcTime')
        key = (event.get('_Channel'), str(event.get('EventID')), str(number), when)
        if number is not None and when is not None and key in seen:
            continue
        seen.add(key)
        kept.append(event)
    return kept, len(events) - len(kept)



def security_events(volume, read=True):
    # Every Security-log record the tool uses (process start 4688, process end 4689, audit-policy
    # change 4719, log cleared 1102, system time changed 4616), read from the image once and shared by
    # the collectors that need them. With read=False the log is recorded as skipped at the analyst's request.
    cached = volume.get('_security_events')
    if cached is not None:
        return cached
    if not read:
        record_status(volume, log_artifact('Security'), 'skipped', '--skip-security-evtx', source='image:' + SECURITY_LOG)
        events = []
    else:
        events = collect_log(volume, SECURITY_LOG, SECURITY_IDS, 'Security')
    volume['_security_events'] = events
    return events



def exported_events(volume, paths):
    # Records from event logs the analyst exported and supplied (--extra-evtx): Office Alerts 300 and
    # the Security events above. Each file is read once; a file that cannot be read is recorded.
    cache = volume.setdefault('_exported_events', {})
    events = []
    for path in paths:
        key = str(path)
        # The file is named by its tag (evidence.external), never by where it lies on the examiner's machine.
        tag = (volume.get('_evidence_items') or {}).get(key) or f'file:{Path(key).name}'
        if key not in cache:
            progress(f'Reading supplied event log {tag} ({reader_text()}) ...')
            try:
                cache[key] = [dict(e, _source=tag) for e in
                              collect_from_path(path, (300,) + SECURITY_IDS, state=volume, label='Exported log', source=tag, item=tag)]
            except Exception as exc:
                cache[key] = []
                warn(volume, f'Supplied event log unreadable: {Path(key).name}: {exc}')
                record_status(volume, log_artifact('Exported log'), 'parse_failed', str(exc), source=tag)
        events += cache[key]
    return events
