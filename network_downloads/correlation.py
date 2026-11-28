"""Combine Sysmon, browser DB, Zone.Identifier and USN evidence into one labelled link.

Sysmon events are plain dicts using Sysmon's own field names
(EventID, EventRecordID, UtcTime, ProcessGuid, Image, TargetFilename, Hashes, Contents).
Adapt sysmon_field() if your EVTX parser uses different keys.
"""
from __future__ import annotations

from core.sources import event_origin

from datetime import timedelta
import hashlib
import re
from core.constants import PARTIAL_SUFFIXES
from core.utils import normalize_path, parse_time
from network_downloads.zone_identifier import parse_zone_identifier, classify_motw

BROWSER_DISPLAY = {'msedge.exe': 'Microsoft Edge', 'chrome.exe': 'Google Chrome', 'firefox.exe': 'Mozilla Firefox',
                   'brave.exe': 'Brave', 'opera.exe': 'Opera', 'vivaldi.exe': 'Vivaldi', 'iexplore.exe': 'Internet Explorer'}
BROWSER_IMAGES = tuple(BROWSER_DISPLAY)
UNCONFIRMED = re.compile(r'^unconfirmed \d+\.crdownload$', re.I)
CREATE_TOLERANCE = timedelta(seconds=2)
MARK_SLACK = timedelta(seconds=5)
# The SHA-256 of no bytes: what Sysmon records for a file that was still empty when the event fired.
EMPTY_SHA256 = hashlib.sha256(b'').hexdigest()
# Journal reasons that are a write of a file's content: DATA_OVERWRITE, DATA_EXTEND, DATA_TRUNCATION.
CONTENT_WRITE = 0x7
# USN_REASON_FILE_CREATE. The journal repeats the reasons of an open in each of its records until the close, so a record that
# carries it belongs to the open that created the file.
FILE_CREATE = 0x100


def sysmon_field(event, name):
    # Read a Sysmon field regardless of key capitalisation used by the EVTX parser.
    # Missing fields return None so a partial event never crashes correlation.
    if name in event:
        return event[name]
    lowered = {k.casefold(): v for k, v in event.items()}
    return lowered.get(name.casefold())



def hash_algorithms(hashes):
    # The names of the algorithms a Sysmon Hash(es) field records ('SHA1=..,MD5=..,SHA256=..,IMPHASH=..'), upper case, in their
    # order (3.6.1, review of the change: a field without SHA256 was said to record no hash at all).
    return [key.strip().upper() for key, sep, _ in (part.partition('=') for part in (hashes or '').split(',')) if sep and key.strip()]



def sysmon_hash(hashes, algorithm='SHA256'):
    # Sysmon writes hashes as 'SHA256=...,MD5=...'; pick the requested algorithm.
    # Comparison is case-insensitive because tools differ in hex case.
    for part in (hashes or '').split(','):
        key, _, value = part.partition('=')
        if key.strip().upper() == algorithm:
            return value.strip().lower()
    return None



def image_name(image):
    # Executable file name of a process image path, lower-case.
    # Only the name is compared; the full path is kept in the evidence for the analyst.
    return (image or '').replace('/', '\\').rsplit('\\', 1)[-1].casefold()



def is_browser_image(image):
    # True when the process is a web browser (the process that writes downloads to disk).
    # Explorer and archivers also write Zone.Identifier streams, so they are deliberately excluded.
    return image_name(image) in BROWSER_IMAGES



def split_stream(path):
    # Separate 'C:\dir\file.zip:Zone.Identifier' into the file path and the stream name.
    # The drive-letter colon is skipped so 'C:' is never mistaken for a stream separator.
    path = path or ''
    if len(path) > 2 and ':' in path[2:]:
        head, stream = path[2:].rsplit(':', 1)
        return path[:2] + head, stream
    return path, None



def in_spans(path, when, spans):
    # True when 'path' belonged to this record at time 'when' (from journal name intervals).
    # A reused path (a placeholder later replaced by the real download) cannot borrow events:
    # an event after a name was renamed away or deleted never belongs to the old record.
    if spans is None:
        return True
    for span_path, start, end in spans:
        if span_path != path:
            continue
        if when is None:
            return True
        if (start is None or when >= start - CREATE_TOLERANCE) and (end is None or when <= end):
            return True
    return False



def split_rows_by_time(hits, spans, born):
    # A browser history row names a path, and a path can be reused: the same file name downloaded
    # again after the first copy was moved or deleted. A row is taken away from this record only when
    # the timing positively rules it out: the journal shows the record had already left that path
    # before the download began, or the record came into existence after the download had finished
    # (a download's file exists before the download ends). Returns (rows for this record, other rows
    # with the reason); rows are never dropped silently.
    mine, others = [], []
    for hit in hits:
        row = hit['row']
        start, end = parse_time(row.get('start_time_utc')), parse_time(row.get('end_time_utc'))
        if hit.get('match') != 'exact path' or spans is None or (start is None and end is None):
            mine.append(hit)
            continue
        recorded = {normalize_path(row[k]).casefold() for k in ('target_path', 'current_path') if row.get(k)}
        intervals = [(s, e) for path, s, e in spans if path in recorded]
        first, last = start or end, end
        reason = None
        if intervals and all(e is not None and e < first - CREATE_TOLERANCE for _, e in intervals):
            left = max(e for _, e in intervals)
            reason = (f'this record stopped using that path at {left.isoformat()}, before the download '
                      f'began ({first.isoformat()})')
        elif last is not None and born is not None and born > last + CREATE_TOLERANCE:
            reason = (f'this record was created at {born.isoformat()}, after that download had finished '
                      f'({last.isoformat()})')
        if reason is None:
            mine.append(hit)
        else:
            others.append(dict(hit, match='same path at another time', not_this_record=reason))
    return mine, others



# The beginning of the anomaly of a mark rewritten after the download (provenance.found_anomaly tells it by this).
MARK_REWRITTEN = 'The Mark-of-the-Web now on the file'
# The ending of a mark whose lines end in CR LF and whose text ends in one NUL byte instead of a final CR LF: the form of
# every Zone.Identifier hash on the team's Windows 11 system (3.7; computed for the records 149794, 149800 and 149829).
NUL_ENDED = "its lines ended by CR LF and the text by one NUL byte"


def contents_forms(contents):
    # The SHA-256 of the text an event 15 shows in its Contents, in the byte forms the stream may have held it, each with a
    # description: as shown; with the line breaks Sysmon may print as two spaces given back as CR LF (a Zone.Identifier ends
    # each line with CR LF), with or without a final line end; and - 3.7 - each ended by one NUL byte instead of a final
    # line end, the form of the marks on the team's system. Used to tell whether the hash in an event on a named stream is
    # that of the stream itself when the stream is gone. Returns {sha256: description}.
    if not contents or contents == '-':
        return {}
    shown = contents.replace('\r\n', '\n')
    flat = re.sub(r'  (?=\[|[A-Za-z][A-Za-z0-9]*=)', '\r\n', contents.strip())
    crlf = shown.replace('\n', '\r\n')
    forms = [(contents, 'as the event shows it'), (shown, 'as the event shows it'), (crlf, 'its lines ended by CR LF'),
             (flat, 'its lines ended by CR LF'), (flat + '\r\n', 'its lines ended by CR LF'), (crlf + '\r\n', 'its lines ended by CR LF'),
             (shown + '\n', 'its lines ended by LF')]
    forms += [(text.rstrip('\r\n') + '\0', NUL_ENDED if '\r\n' in text or text is flat else 'ended by one NUL byte')
              for text, _ in list(forms)]
    found = {}
    for text, description in forms:
        found.setdefault(hashlib.sha256(text.encode('utf-8')).hexdigest(), description)
    return found


def contents_digests(contents):
    # The SHA-256 of every byte form of an event's Contents (contents_forms), as a set.
    # Kept for the callers that only ask whether a hash is among them.
    return set(contents_forms(contents))


def stream_forms(data):
    # The SHA-256 of the bytes of a named stream as they are now, in the forms Sysmon may have hashed them, each with a
    # description: as stored, and - 3.7 - with its final line end given as one NUL byte, with one NUL byte added, or with
    # a final NUL byte taken away (the marks on the team's system ended in one NUL byte). Returns {sha256: description}.
    forms = [(data, 'as it is now')]
    body = data.rstrip(b'\r\n')
    if body != data:
        forms.append((body + b'\0', 'as it is now, its final line end as one NUL byte'))
    if data.endswith(b'\0'):
        forms.append((data[:-1], 'as it is now, without its final NUL byte'))
    else:
        forms.append((data + b'\0', 'as it is now, with one NUL byte added'))
    found = {}
    for form, description in forms:
        found.setdefault(hashlib.sha256(form).hexdigest(), description)
    return found


def stream_now(stream_digest, stream):
    # What is known of a named stream of the file now, from the function provenance.stream_digests gives: {'state':
    # 'present', 'sha256', 'forms'}, {'state': 'absent'}, {'state': 'unreadable', 'error'} or {'state': 'not read'} (no
    # function, or no stream named). A function of an earlier shape that gives a SHA-256 or None is read as present or
    # absent.
    if not stream or stream_digest is None:
        return {'state': 'not read'}
    now = stream_digest(stream)
    if isinstance(now, dict):
        return now
    if now is None:
        return {'state': 'absent'}
    return {'state': 'present', 'sha256': now, 'forms': {now: 'as it is now'}}



def event15_hash_check(recorded, stream, target_sha256, contents=None, stream_digest=None):
    # What the SHA-256 in one Sysmon event 15 says about the file (3.6.1, the team's run of 3.6.0 on their Windows 11 image).
    # Sysmon writes two events when a named stream is created: one on the file itself, whose hash is that of the file's
    # content ("the unnamed stream"), and one on 'file:stream', which carries the stream's contents - and whose hash, on the
    # team's image, was never the file's: every event on a ':Zone.Identifier' or ':SmartScreen' stream differed from it,
    # though the event on the file 1-2 ms before did not, and some were written after the download had been renamed into
    # place. So only an event on the file itself is a record of the file's content:
    #   'match'     the hash is the file's content now (either kind of event);
    #   'mismatch'  an event on the file itself with another content; 'empty' the same with the hash of no bytes;
    #   'stream'    an event on a named stream whose hash is that stream's content (as it is now, or as the event shows it,
    #               in one of the byte forms of stream_forms and contents_forms - 3.7: also ended by one NUL byte);
    #   'other'     an event on a named stream whose hash is neither: what it is the hash of is not established, and it is
    #               counted neither for nor against a step (judge_stream_hash);
    #   'unchecked' a hash that nothing could be compared with: the file's content could not be read (an event on the file),
    #               or neither the file's content nor the stream (an event on a stream);
    #   None        no SHA-256 recorded.
    if not recorded:
        return None
    if target_sha256 and recorded == target_sha256:
        return 'match'
    if not stream:
        if not target_sha256:
            return 'unchecked'
        return 'empty' if recorded == EMPTY_SHA256 else 'mismatch'
    now = stream_now(stream_digest, stream)
    if recorded in (now.get('forms') or {}) or recorded in contents_forms(contents):
        return 'stream'
    if not target_sha256 and now['state'] != 'present':
        return 'unchecked'
    return 'other'



def stream_fields(recorded, stream, contents, stream_digest, check):
    # What an event 15 on a named stream keeps besides its hash check (3.7): what is known of the stream now, whether the
    # event shows the stream's Contents, and - for a hash of the stream - which form of it the hash is. The wording of such
    # an event depends on whether the stream is still on the file. Nothing for an event on the file itself.
    if not stream:
        return {}
    fields = {'stream_now': stream_now(stream_digest, stream)['state'], 'contents_shown': bool(contents and contents != '-')}
    if check == 'stream':
        fields['hash_form'] = event15_hash_form(recorded, stream, contents, stream_digest)
    return fields



def event15_hash_form(recorded, stream, contents=None, stream_digest=None):
    # Which form of the stream an event on a named stream hashed ('stream' of event15_hash_check), in words: the stream as it
    # is now (in which byte form), or the mark the event shows in Contents when the stream is gone or differs. None when the
    # hash is no form of either.
    now = stream_now(stream_digest, stream)
    if recorded in (now.get('forms') or {}):
        return f"the stream {now['forms'][recorded]}"
    shown = contents_forms(contents)
    if recorded in shown:
        return f'the mark the event shows, {shown[recorded]}'
    return None



def sysmon_evidence(events, target_paths, target_sha256, spans=None, stream_digest=None):
    # Find EID 11 (file created) and EID 15 (stream such as Zone.Identifier created) for this file.
    # Paths include earlier names (a browser creates 'name.crdownload' first); with journal name
    # intervals ('spans') each event must also fall inside the time its path belonged to this record.
    # 'stream_digest(name)' gives the SHA-256 of the record's named stream as it is now (or None): an event 15 on a named
    # stream is checked against that, never against the file's content (event15_hash_check).
    wanted = {normalize_path(p).casefold() for p in target_paths if p}
    found = []
    for event in events:
        event_id = int(sysmon_field(event, 'EventID') or 0)
        if event_id not in (11, 15):
            continue
        path, stream = split_stream(sysmon_field(event, 'TargetFilename'))
        norm = normalize_path(path).casefold()
        if norm not in wanted:
            continue
        when = parse_time(sysmon_field(event, 'UtcTime'))
        if not in_spans(norm, when, spans):
            continue
        image = sysmon_field(event, 'Image')
        item = {'event_id': event_id, 'image': image, 'browser_process': is_browser_image(image),
                'utc_time': sysmon_field(event, 'UtcTime'), 'target': sysmon_field(event, 'TargetFilename'),
                'process_guid': sysmon_field(event, 'ProcessGuid'),
                'locator': dict({'artifact': 'Sysmon', 'EventID': event_id, 'EventRecordID': sysmon_field(event, 'EventRecordID'),
                                 'ProcessGuid': sysmon_field(event, 'ProcessGuid'), 'UtcTime': sysmon_field(event, 'UtcTime')},
                                **event_origin(event))}
        # The named stream the event concerns, or None for the file's content: an event 11 can name a stream as well
        # (a mark, SmartScreen's or a sync client's data), which is no write of the content (final check of the 3.6 fixes).
        item['stream'] = stream
        if event_id == 15:
            field = sysmon_field(event, 'Hash') or sysmon_field(event, 'Hashes')
            recorded = sysmon_hash(field)
            contents = sysmon_field(event, 'Contents')
            # The recorded hash is kept, so that the examiner can compare it (3.6.1), with the algorithms the field holds.
            item['recorded_sha256'] = recorded
            item['hash_algorithms'] = hash_algorithms(field)
            item['hash_check'] = event15_hash_check(recorded, stream, target_sha256, contents, stream_digest)
            item.update(stream_fields(recorded, stream, contents, stream_digest, item['hash_check']))
            item['zone'] = parse_zone_identifier(contents) if contents and contents != '-' else None
            item['motw'] = classify_motw(item['zone'], target_paths) if item['zone'] else {'kind': 'none'}
        found.append(item)
    return found



def browser_wrote_file(item):
    # A browser process created the file (EID 11) or attached a stream to it (EID 15).
    # An EID 15 whose Contents parse to the Local-machine zone (0) is not download evidence.
    if not item['browser_process']:
        return False
    if item['event_id'] == 11:
        return True
    zone_id = (item.get('zone') or {}).get('zone_id')
    return zone_id is None or zone_id >= 1



def marks_the_download(item):
    # True when a browser's Sysmon event records it writing the file's mark - an event 15 or an event 11 on the file's
    # Zone.Identifier stream - which records the download itself, where its event 11 on the file records only a write. An
    # event on another stream (SmartScreen's) is not the mark (review of the 3.6 round: every event 15 counted).
    return (item.get('stream') or '').casefold() == 'zone.identifier'



def is_partial_name(name):
    # Browser in-progress names: 'x.crdownload', 'Unconfirmed 123.crdownload', 'x.part', ...
    # Used to recognise the temp-name -> final-name rename that ends a browser download.
    name = (name or '').casefold()
    return name.endswith(PARTIAL_SUFFIXES) or bool(UNCONFIRMED.match(name))



def usn_partial_rename(history, target_paths):
    # Browsers write to a temporary name and rename it when the download completes.
    # This pattern supports a download but cannot prove one, so it is only 'inferred'.
    basenames = {normalize_path(p).rsplit('/', 1)[-1].casefold() for p in target_paths}
    return [r for r in history.get('renames', [])
            if r['new_name'].casefold() in basenames and is_partial_name(r['old_name'])]



def content_changed_after(history, when):
    # The first journal record of a change to a file's content (overwrite, extend, truncate) after
    # the moment 'when', or None. 'history' is the file's own journal history ({'events': [...]}).
    if when is None:
        return None
    for event in (history or {}).get('events') or []:
        moment = parse_time(event.get('timestamp_utc'))
        if event.get('reason', 0) & 0x7 and not event.get('reason', 0) & 0x100 and moment and moment > when + CREATE_TOLERANCE:
            return event
    return None



def content_writes_after(history, when):
    # Every journal record later than the moment 'when' whose reasons include a write of the file's content, oldest first - the
    # writes of the open that created the file included: a browser writes a download in the open that created it, and the
    # journal repeats an open's reasons in each later record of it, so a record that repeats a write made before 'when' counts
    # too (the content may have been written after the moment). All of them, not the first (review of the 3.6.1 change: the
    # close of the creating open, recorded after the event, hid an overwrite an hour later).
    if when is None:
        return []
    return [event for event in sorted((history or {}).get('events') or [], key=lambda e: (e.get('usn') or 0))
            if event.get('reason', 0) & CONTENT_WRITE and (parse_time(event.get('timestamp_utc')) or when) > when]



def journal_covers(history, when):
    # Whether the journal holds a record of this file from the moment 'when' or before: one whose first record of the file is
    # later - it began after the moment, or its older records were overwritten - cannot show what was written after it (review
    # of the 3.6.1 change: a journal that began after an event turned a hash it could not weigh into a conflict).
    times = [t for t in (parse_time(e.get('timestamp_utc')) for e in (history or {}).get('events') or []) if t]
    return bool(times) and when is not None and min(times) <= when



def rewritten_after(history, when, completed):
    # The first write of the file's content, recorded later than the moment 'when' (and than 'completed', when known), by an open
    # that did not create the file: a change of the content after it was written. None when there is none.
    return next((event for event in content_writes_after(history, when) if not event.get('reason', 0) & FILE_CREATE
                 and (completed is None or (parse_time(event.get('timestamp_utc')) or completed) > completed)), None)



def download_completed(db_hits, renames):
    # When the download was complete, as the records say: the browser's own end time, else the journal's rename of the file
    # from its in-progress name; None when neither is known.
    ends = [t for t in (parse_time(h['row'].get('end_time_utc')) for h in db_hits) if t]
    if ends:
        return max(ends)
    moved = [t for t in (parse_time(r.get('timestamp_utc')) for r in renames) if t]
    return max(moved) if moved else None



def judge_content_hash(item, history, completed, target_sha256, matched_later=None, saved=False):
    # A Sysmon event 15 on the file itself recorded another content than the file holds now (3.6.1: a hash is compared with
    # the content the file could have had at the event's own time, not with the final file alone). Every write of the content
    # the journal records after the event is weighed (review of the 3.6.1 change: only the first was). Returns (kind, text):
    #   'anomaly'     the journal records a write of the content after the file was complete, by an open that did not create
    #                 it: the download (or the save) stands, and the change is told;
    #   'historical'  the event was recorded before the file was complete, and the journal records content written after it -
    #                 in the creating open, or by another before completion - or a later event 15 on the file records the
    #                 content it holds now: the hash is that of an earlier state;
    #   'conflict'    nothing recorded explains the difference: the file now holds other content than Sysmon saw.
    # An event recorded before the file was complete that the journal cannot weigh (no record of the file from that moment or
    # before) is told only. 'completed' is when the file was complete (None when unknown: the save of a mail client), and
    # 'matched_later' the time of a later event 15 on the file that records its content now; 'saved' words the texts for a
    # file a program saved rather than downloaded (review of the 3.6.1 change).
    record, recorded = item['locator']['EventRecordID'], item.get('recorded_sha256')
    when = parse_time(item.get('utc_time'))
    what, noun = ('saved', 'save') if saved else ('downloaded', 'download')
    seen = (f"Sysmon event 15 ({record}) recorded the SHA-256 {recorded} for the file at {item.get('utc_time')}"
            + (' (the hash of no bytes: the file was still empty)' if item.get('hash_check') == 'empty' else '')
            + f"; the file now has {target_sha256}")
    changed = rewritten_after(history, when, completed)
    if changed is not None:
        return 'anomaly', (f"The file's content is no longer what was {what}: {seen}, and the journal records a write of its "
                           f"content at {changed.get('timestamp_utc')} (USN {changed.get('usn')}) by an open that did not create "
                           'the file.')
    early = when is not None and (completed is None or when < completed)
    written = content_writes_after(history, when)
    if early and written:
        return 'historical', (f"{seen}. The journal records content written after it, while the {noun} was being written "
                              f"({written[0].get('timestamp_utc')}, USN {written[0].get('usn')}): it is the hash of an earlier "
                              'state of the file, not a conflict.')
    if early and matched_later is not None and (completed is None or matched_later <= completed + CREATE_TOLERANCE):
        return 'historical', (f"{seen}. A later Sysmon event 15 on the file, at {matched_later.isoformat()}, records the content "
                              f'it holds now: the {noun} was still being written, and this is the hash of an earlier state of it, '
                              'not a conflict.')
    if early and completed is not None and not journal_covers(history, when):
        return 'historical', (f"{seen}. It was recorded before the {noun} was complete ({completed.isoformat()}), and the journal "
                              'holds no record of the file from that moment or before to show what was written after it: it is '
                              'not counted as a conflict.')
    return 'conflict', (f"Sysmon event 15 ({record}) recorded another content than the file holds now ({recorded} at "
                        f"{item.get('utc_time')}; now {target_sha256}), and no later write of its content is recorded")



def mark_gone_notes(zone_hits, events):
    # A note for a mark Sysmon recorded being written onto the file when the file carries none now (3.7, audit of the team's
    # 3.6.1 reports, AU6: the download step of dropper.exe never said that its recorded mark was gone). Said only when the
    # stream is known to be absent - not when it could not be read. [] otherwise.
    if not any(z.get('status') == 'absent' for z in zone_hits) or any(z.get('status') == 'present' for z in zone_hits):
        return []
    written = [e for e in events if e['event_id'] == 15 and (e.get('stream') or '').casefold().startswith('zone.identifier')]
    if not written:
        return []
    first = written[0]
    return [f"Sysmon recorded {image_name(first.get('image') or '') or 'a process'} writing a Mark-of-the-Web onto this file (event "
            f"15, record {first['locator'].get('EventRecordID')}, {first.get('utc_time')}); the file carries none now: it was "
            'removed later.']



def unresolved_stream_text(item, target_sha256):
    # What an event 15 on a named stream whose hash is no form of the file's content or of the stream ('other') was compared
    # with, worded by what is known of the stream now (3.7, review of the team's 3.6.1 reports: the reports said "nor the
    # stream's as it is now" of a stream that was no longer on the file).
    record, recorded = item['locator']['EventRecordID'], item.get('recorded_sha256')
    stream = split_stream(item.get('target') or '')[1] or 'named'
    state = item.get('stream_now')
    content = ("It is not the SHA-256 of the file's content now" if target_sha256 else
               "The file's content could not be read, so the hash was not compared with it")
    shown = item.get('contents_shown')
    if state == 'present':
        stream_part = (f"nor of its {stream} stream as it is now, nor of the mark the event shows (in the forms compared)" if shown
                       else f'nor of its {stream} stream as it is now (the event shows no Contents)')
    elif state == 'unreadable':
        stream_part = (f'its {stream} stream could not be read, so the hash could not be compared with it'
                       + ('; nor is it the SHA-256 of the mark the event shows (in the forms compared)' if shown else ''))
    elif state != 'absent':
        stream_part = (f'its {stream} stream was not read, so the hash was not compared with it'
                       + ('; nor is it the SHA-256 of the mark the event shows (in the forms compared)' if shown else ''))
    else:
        stream_part = (f'the file no longer has a {stream} stream, so the hash could not be compared with its bytes'
                       + ('; nor is it the SHA-256 of the mark the event shows (in the forms compared)' if shown
                          else ', and the event shows no Contents'))
    joined = f'{content}, {stream_part}' if state == 'present' else f'{content}; {stream_part}'
    return (f"Sysmon event 15 ({record}) on the stream {item.get('target')} recorded the SHA-256 {recorded}. {joined}. What it is "
            'the hash of is not established; it is counted neither for nor against this step')



def judge_stream_hash(item, history, completed, target_sha256, saved=False):
    # An event 15 on a named stream whose hash is no form of the file's content now or of the stream ('other'). On the team's
    # Windows 11 system such a hash was the mark's own text (3.7), never the file's content, so it is never a conflict; but a
    # write of the file's content that the journal records after it, by an open that did not create the file, is a change of
    # the content after the file was written, as it would have been for 3.6.0 (review of the 3.6.1 change: such an overwrite
    # was not reported at all). The journal is said to cover the event, or not (3.7: without it a later change of the
    # content could not have been looked for). Returns (kind, text): 'anomaly' or 'not established'.
    when = parse_time(item.get('utc_time'))
    said = unresolved_stream_text(item, target_sha256)
    changed = rewritten_after(history, when, completed)
    if changed is not None:
        return 'anomaly', (f"{said}; the journal records a write of the file's content at {changed.get('timestamp_utc')} (USN "
                           f"{changed.get('usn')}) by an open that did not create the file, so the content may no longer be what "
                           f"was {'saved' if saved else 'downloaded'}.")
    return 'not established', f'{said}; {journal_clause(history, when)}.'



def journal_clause(history, when):
    # Whether the journal could show a later change of the file's content after an event (judge_stream_hash), in words.
    # Without its records from that moment, the absence of a later write says nothing.
    return ('the journal, which holds records of this file from before the event, records no later write of its content by '
            'another open' if journal_covers(history, when) else
            'the journal holds no record of this file from the time of the event or before, so a later change of its '
            'content could not be looked for')



def unresolved_entry(item, statement):
    # One event 15 whose hash is not established, as a step lists it (3.7, review of the team's 3.6.1 reports: such a hash
    # was a note among others, or - written by a program other than a browser or mail client - in the timeline alone).
    return {'record': item['locator'].get('EventRecordID'), 'locator': item['locator'], 'writer': item.get('image'),
            'recorded_sha256': item.get('recorded_sha256'), 'stream_now': item.get('stream_now'), 'statement': statement}



def unresolved_by_others(sysmon, judged, history, target_sha256):
    # The events 15 on a stream of the file whose hash is not established ('other') that no test judged: those of programs
    # other than the browser or mail client of a step (Explorer writing an extracted file's mark, 7-Zip, a copier). Listed
    # with the step all the same; a later write of the content is not weighed for them (they record no download or save).
    found = []
    for item in sysmon:
        if item.get('hash_check') == 'other' and id(item) not in judged:
            when = parse_time(item.get('utc_time'))
            found.append(unresolved_entry(item, f'{unresolved_stream_text(item, target_sha256)}; {journal_clause(history, when)}.'))
    return found



def mark_changed_after(history, when):
    # The first journal record of a change to a named stream of the file (such as its Zone.Identifier)
    # later than the moment 'when', or None. A browser writes the mark as the download ends, so a
    # change clearly after that (more than five seconds) is not part of the download.
    if when is None:
        return None
    for event in (history or {}).get('events') or []:
        moment = parse_time(event.get('timestamp_utc'))
        if event.get('reason', 0) & 0x200070 and moment and moment > when + MARK_SLACK:
            return event
    return None



def assess_download_origin(target_paths, target_sha256, zone_hits, browser, sysmon_events, history, spans=None, volume_offset=None,
                           stream_digest=None):
    # Decide one label for 'this file was acquired by browser download' from all families.
    # Two agreeing independent families -> corroborated; one -> directly recorded; pattern-only, or the
    # browser's own Sysmon event 11 alone -> inferred; nothing or a conflict -> indeterminate.
    # A mark copied from an archive (Explorer/7-Zip extraction) is NOT download evidence for
    # this file; it is returned in 'motw_propagation' for the archive-extraction decision.
    families, conflicts, support, notes, unresolved, judged = set(), [], [], [], [], set()
    db_hits = [h for h in browser.get('hits', []) if h['match'] == 'exact path']
    chain_urls = {u for h in db_hits for u in (h['row'].get('url_chain') or []) if u}
    db_urls = {h['row']['source_url'] for h in db_hits if h['row'].get('source_url')}
    if db_hits:
        families.add('browser_db')
        support += [{'family': 'browser_db', 'locator': h['locator']} for h in db_hits]
        conflicts += [f"Browser DB size mismatch ({h['locator'].get('browser')} row {h['locator']['row_id']})"
                      for h in db_hits if h['size_check'] == 'mismatch']
    present = [z for z in zone_hits if z.get('status') == 'present']
    # A mark naming a page a file is saved from by the page itself (new Outlook's, 3.6.1) is that page's mark - a save, not a
    # download - when no history row records a download of this file. With such a row it is the download's mark, judged like
    # any other: a browser records a download in its history, and a page's save in none (review of the 3.6.1 change: a calendar
    # file downloaded from an Outlook address became a save from a page of a message, and its history row's address was lost).
    web = [z for z in present if (z.get('motw') or classify_motw(z)).get('kind') == 'web_download'
           or ((z.get('motw') or classify_motw(z)).get('kind') == 'webmail_page' and db_hits)]
    propagated = [z for z in present if (z.get('motw') or {}).get('kind', '').startswith('propagated_')]
    sysmon = sysmon_evidence(sysmon_events, target_paths, target_sha256, spans, stream_digest)
    # The same for a browser's event 15 that records such a page's mark: without a history row it records a save from the
    # page (the e-mail module's), not a download (review of the 3.6.1 change: it made 'Browser download, directly recorded').
    # Its pair - the event 15 on the file itself, by the same process - belongs to the same save.
    page_writers = {e.get('process_guid') for e in sysmon if e['event_id'] == 15 and (e.get('motw') or {}).get('kind') == 'webmail_page'
                    and not db_hits}
    browser_events = [e for e in sysmon if browser_wrote_file(e)
                      and not ((e.get('motw') or {}).get('kind') == 'webmail_page' and not db_hits)
                      and not (e['event_id'] == 15 and not e.get('stream') and e.get('process_guid') in page_writers)]
    anomalies, altered = [], []
    for z in web:
        if not (chain_urls and z.get('host_url') not in chain_urls and z.get('host_url') != 'about:internet'):
            continue
        # The mark on the file names a URL the browser's own record does not. That is a conflict - unless
        # the records show that the mark was rewritten after the download: Sysmon recorded the mark as it
        # was written at download time, or the journal records a later change of the file's named stream.
        # A mark that was changed afterwards is no longer a record of the download; the rewrite is reported.
        finished = [t for t in (parse_time(h['row'].get('end_time_utc')) for h in db_hits) if t]
        original = sorted({(e.get('zone') or {}).get('host_url') for e in browser_events
                           if e['event_id'] == 15 and (e.get('zone') or {}).get('host_url') in chain_urls})
        change = mark_changed_after(history, max(finished) if finished else None)
        if original or change:
            altered.append(z)
            anomalies.append(f"{MARK_REWRITTEN} names {z['host_url']}, which the browser's record of the "
                             'download does not'
                             + (f"; Sysmon event 15 recorded the mark with {original[0]} when the download was written" if original else '')
                             + (f"; the journal records a change of the file's named stream at {change['timestamp_utc']} "
                                f"(USN {change['usn']}), after the download had finished" if change else '')
                             + '. The mark was rewritten after the download: it is not counted as a record of it, and its URL '
                               'is not given as a source.')
        else:
            conflicts.append(f"Zone.Identifier HostUrl {z['host_url']} not in browser URL chain")
    web = [z for z in web if z not in altered]
    if web:
        families.add('zone_identifier')
        support += [{'family': 'zone_identifier', 'locator': z['locator']} for z in web]
    if browser_events:
        families.add('sysmon')
        support += [{'family': 'sysmon', 'locator': e['locator']} for e in browser_events]
    renames = usn_partial_rename(history, target_paths)
    completed = download_completed(db_hits, renames)
    for item in browser_events if families else []:
        if item.get('hash_check') == 'other':
            # An event on a named stream whose hash is neither the file's content nor the stream's: not compared with the
            # content, but a later rewrite of the content is still told (3.6.1; review of the change). 3.7: listed as not
            # established, apart from the notes.
            kind, text = judge_stream_hash(item, history, completed, target_sha256)
            if kind == 'anomaly':
                anomalies.append(text)
            else:
                unresolved.append(unresolved_entry(item, text))
            judged.add(id(item))
        if item.get('hash_check') == 'unchecked' and not item.get('stream'):
            notes.append(f"Sysmon event 15 ({item['locator']['EventRecordID']}) recorded the SHA-256 {item.get('recorded_sha256')} for "
                         "the file; it was not compared: the file's content could not be read.")
        if item.get('hash_check') not in ('mismatch', 'empty'):
            continue
        # A hash of the file's content that is not the content now: weighed against what the file could hold at that moment -
        # with the time of a later event 15 on the file that records the content it holds now, if there is one.
        when = parse_time(item.get('utc_time'))
        later = sorted(t for t in (parse_time(e.get('utc_time')) for e in sysmon
                                   if e['event_id'] == 15 and not e.get('stream') and e.get('hash_check') == 'match') if t and when and t > when)
        kind, text = judge_content_hash(item, history, completed, target_sha256, later[0] if later else None)
        if kind == 'conflict':
            conflicts.append(text)
        elif kind == 'anomaly':
            anomalies.append(text)
        else:
            notes.append(text)
    if propagated and not families:
        notes.append('Zone.Identifier was copied from an archive by the extracting program; '
                     'it is evidence of extraction, not of a direct download of this file.')
    notes += mark_gone_notes(zone_hits, browser_events)
    support += [{'family': 'usn_pattern', 'locator': {'artifact': '$UsnJrnl:$J', 'old_usn': r['old_usn'],
                 'new_usn': r['new_usn'], 'reference': r['reference'], 'volume_offset': volume_offset,
                 'old_name': r['old_name'], 'new_name': r['new_name']}} for r in renames]
    # A browser's own Sysmon event 11 records the browser writing this file record - which a browser does for a page it saves
    # or prints as well - not a download. Beside a history row or a mark that records the download it shows that the record
    # they describe is the one the browser wrote, and counts (EVIDENCE_MODEL.md, section 4); alone it is cited, not counted,
    # and the download is inferred. An event 15 records the browser writing the mark: the download itself (verification of
    # the 3.6 fixes, LCG-4: a download whose only record was the browser's event 11 was 'directly recorded').
    uncounted = {'sysmon'} if families == {'sysmon'} and not any(marks_the_download(e) for e in browser_events) else set()
    counted = families - uncounted
    if conflicts:
        label = 'indeterminate'
    elif len(counted) >= 2:
        label = 'corroborated'
    elif counted:
        label = 'directly recorded'
    elif renames or uncounted or any(h['match'] != 'exact path' for h in browser.get('hits', [])):
        label = 'inferred'
    else:
        label = 'indeterminate'
    # A webmail page a file was saved from is not the address its bytes came from (3.6.1): its marks are left out above.
    urls = sorted(db_urls | {z['host_url'] for z in web if z.get('host_url')} |
                  {(e.get('zone') or {}).get('host_url') for e in browser_events if (e.get('zone') or {}).get('host_url')})
    notes += [f"The file's current Mark-of-the-Web ({z['host_url']}) was written after the download and is reported as an anomaly."
              for z in altered]
    return {'relationship': 'acquired via browser download', 'label': label,
            'families': sorted(families), 'uncounted': sorted(uncounted), 'source_urls': urls, 'conflicts': conflicts,
            'support': support, 'sysmon': sysmon, 'usn_renames': renames, 'browser_rows': db_hits, 'notes': notes,
            'anomalies': anomalies, 'motw_propagation': [z['motw'] for z in propagated],
            'not_established': unresolved + unresolved_by_others(sysmon, judged, history, target_sha256)}
