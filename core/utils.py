"""Small shared helpers; no origin-specific assumptions."""
from __future__ import annotations

import codecs
from datetime import datetime, timedelta, timezone
from email.utils import parsedate_to_datetime
import re
import sys
import time

from core.effects import HANDLERS, note

EPOCH_1601 = datetime(1601, 1, 1, tzinfo=timezone.utc)
# When the run began and the steps it announced with progress(). The time since the start is printed in front of
# every progress line, and the steps are summed up at the end of a run (3.4.1: a run of several hours on a large
# image said nothing about where its time went).
TIMING = {'started': time.monotonic(), 'steps': []}
# A character UTF-8 cannot hold: a surrogate, which a str holds only unpaired (readable).
UNPAIRED = re.compile('[\ud800-\udfff]')


def readable(text):
    # A text made one that UTF-8 can hold: a byte that is no UTF-8 ('caf\udce9_kim.txt', as tarfile decodes a name's latin-1 byte
    # 0xE9, or Python an argument or a file name of such a system) is written as '\xe9' ('caf\\xe9_kim.txt'), any other
    # unpaired surrogate as its escape ('\\ud800'), character by character; any other text is returned as it is. 3.7 (fourth
    # check of the archive search breakdown, V7, in archive_extractions.archive): such a name reached the findings, and no
    # report of the run was written. Fifth check (X3): here for every text a report holds (readable_value); a byte beside
    # another unpaired surrogate kept its one form only here (it was written '\\udce9' there).
    if not isinstance(text, str) or not UNPAIRED.search(text):
        return text
    return UNPAIRED.sub(lambda found: (f'\\x{ord(found.group()) - 0xDC00:02x}' if 0xDC80 <= ord(found.group()) <= 0xDCFF
                                       else f'\\u{ord(found.group()):04x}'), text)


def readable_value(value):
    # A report, or any part of one, whose every text - its keys and the values JSON writes as text (a path) too - is one
    # UTF-8 can hold (readable): what the reports are written from and the findings digest is taken over, and what the
    # tool's own readers of a report work on (3.7, fifth check of the archive search breakdown, X3: the writers wrote an
    # unpaired surrogate as '\\udce9', which JSON reads back as that character, and the redacted copy and the front end
    # failed on the report). Nothing is copied where nothing changes: the same object comes back.
    if isinstance(value, str):
        return readable(value)
    if isinstance(value, dict):
        pairs = [(readable_value(key), readable_value(item)) for key, item in value.items()]
        if all(new_key is key and new_item is item for (new_key, new_item), (key, item) in zip(pairs, value.items())):
            return value
        return dict(pairs)
    if isinstance(value, (list, tuple)):
        items = [readable_value(item) for item in value]
        if all(new is old for new, old in zip(items, value)):
            return value
        return items if isinstance(value, list) else tuple(items)
    if value is None or isinstance(value, (bool, int, float)):
        return value
    text = str(value)
    return readable(text) if UNPAIRED.search(text) else value


def console_escape(error):
    # The error handler 'origintrace-readable' of the console (main): a character the console cannot show is written as
    # its escape, as 'backslashreplace' writes it, except a byte that is no UTF-8, which is written as the reports write it
    # ('\\xe9', readable) - so that a line on the console and the same line in a report agree (3.7, fifth check, X3).
    if not isinstance(error, UnicodeEncodeError):
        raise error
    pieces = []
    for character in error.object[error.start:error.end]:
        code = ord(character)
        if 0xDC80 <= code <= 0xDCFF:
            pieces.append(f'\\x{code - 0xDC00:02x}')
        elif code <= 0xFF:
            pieces.append(f'\\x{code:02x}')
        elif code <= 0xFFFF:
            pieces.append(f'\\u{code:04x}')
        else:
            pieces.append(f'\\U{code:08x}')
    return ''.join(pieces), error.end


codecs.register_error('origintrace-readable', console_escape)


def filetime(value):
    """Convert Windows 100 ns ticks since 1601 to an ISO UTC timestamp."""
    # Windows stores time differently from a normal clock. Convert it to readable UTC.
    # Missing or broken timestamps stay empty so we do not invent a date.
    # Integer arithmetic keeps microseconds exact; float division drifted by 1 us,
    # which can reorder USN records written microseconds apart.
    if not value:
        return None
    if isinstance(value, datetime):
        if value.tzinfo is None:
            value = value.replace(tzinfo=timezone.utc)
        return value.astimezone(timezone.utc).isoformat()
    try:
        return (EPOCH_1601 + timedelta(microseconds=int(value) // 10)).isoformat()
    except (ValueError, TypeError, OSError, OverflowError):
        return None



def parse_time(value):
    """Return an aware UTC datetime from ISO-8601 or Sysmon 'YYYY-MM-DD HH:MM:SS.fff' text."""
    # Each artifact writes time in its own format; normalise them so events can be ordered.
    # Text that cannot be parsed stays None rather than being guessed.
    if not value:
        return None
    if isinstance(value, datetime):
        return value if value.tzinfo else value.replace(tzinfo=timezone.utc)
    raw = str(value).strip()
    text = raw.replace('Z', '+00:00')
    if 'T' not in text and ' ' in text:
        text = text.replace(' ', 'T', 1)
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        # Email headers use RFC 2822 dates ('Wed, 28 Oct 2026 16:58:02 +0800'); convert those to UTC too.
        try:
            parsed = parsedate_to_datetime(raw)
        except (TypeError, ValueError, IndexError):
            return None
        if parsed is None:
            return None
    return parsed.astimezone(timezone.utc) if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)



def process_identity(run):
    # Which process a recorded run was, in words: its process id and, where Sysmon recorded one, its
    # ProcessGuid. Two instances of one program differ in nothing else that a report shows, so a
    # report that names a program says which instance it means. Empty when no source recorded either.
    parts = []
    if run.get('process_id') not in (None, ''):
        parts.append(f"process id {run['process_id']}")
    if run.get('process_guid'):
        parts.append(f"ProcessGuid {run['process_guid']}")
    return ', '.join(parts)



def member_place(index):
    # Which entry of an archive a member is, in words, for the places where a report names a member:
    # its position in the archive's directory, counted from 0 with folders included. One archive can
    # hold a name twice, so the name alone does not say. Empty when the position is not known.
    return '' if index is None else f" (entry {index} in the archive's directory, counted from 0)"



def short_time(value):
    # Render a timestamp compactly for the console (millisecond precision, UTC).
    # The JSON report keeps the full-precision ISO value.
    parsed = parse_time(value)
    return parsed.strftime('%Y-%m-%d %H:%M:%S.%f')[:-3] if parsed else '(no time)'



def normalize_path(value):
    # Make Windows paths and image paths comparable.
    # Dropping C: is only for searching; it does not tell us which drive a file came from.
    value = value.strip().replace('\\', '/')
    value = re.sub(r'^[A-Za-z]:', '', value)
    return '/' + '/'.join(p for p in value.split('/') if p)



def warn(state, message):
    # Keep useful caveats in the report without repeating the same one.
    # These messages explain gaps in the evidence, not just program failures. A result being made keeps the note, to
    # leave it again in a later trace of a batch (core.effects, 3.7) - also when the caveat is there already.
    note('warn', state, message)
    if message not in state['warnings']:
        state['warnings'].append(message)


HANDLERS['warn'] = warn



def start_timing():
    # Begin the clock of a run: the time in front of every progress line counts from here, and the list of
    # steps starts empty. main() calls it first, so that a process that runs main() twice keeps two clocks.
    TIMING.update(started=time.monotonic(), steps=[])



def clock_text(seconds):
    # A duration as the console shows it: 'm:ss', or 'h:mm:ss' from one hour on.
    # Whole seconds are enough for steps that matter when they take minutes.
    seconds = int(max(seconds or 0, 0))
    hours, rest = divmod(seconds, 3600)
    minutes, seconds = divmod(rest, 60)
    return f'{hours}:{minutes:02d}:{seconds:02d}' if hours else f'{minutes}:{seconds:02d}'



def progress(message, step=True):
    # Show that a long scan is still doing work, with the time since the run began in front of it.
    # Use the error/output side channel so progress stays separate from report data.
    # step=True begins a step of the run, whose time runs until the next step begins; step=False reports,
    # from inside a step, how far it has come.
    now = time.monotonic()
    if step:
        TIMING['steps'].append((message.strip().rstrip('. ').strip(), now))
    print(f"[{clock_text(now - TIMING['started'])}] {message}", file=sys.stderr, flush=True)



def step_timings(now=None):
    # The steps of this run in order, each with the seconds it took: [{'step', 'seconds'}]. The last step
    # runs until 'now'. A step announced once per volume is listed once per volume.
    now = time.monotonic() if now is None else now
    steps = TIMING['steps']
    return [{'step': label, 'seconds': round((steps[index + 1][1] if index + 1 < len(steps) else now) - began, 1)}
            for index, (label, began) in enumerate(steps)]



def run_seconds(now=None):
    # Seconds since the run began (start_timing), to one decimal.
    # Wall-clock time of this process, which is what the examiner waits for.
    return round((time.monotonic() if now is None else now) - TIMING['started'], 1)



def ticker(interval=10.0):
    # A clock for reports from inside a long step: the function it returns answers True when at least
    # 'interval' seconds have passed since it last answered True (or since it was made), and False otherwise.
    last = [time.monotonic()]

    def due():
        # True at most once per interval; the caller then says how far it has come.
        # Cheap enough to be asked once per record of a log.
        now = time.monotonic()
        if now - last[0] >= interval:
            last[0] = now
            return True
        return False
    return due



def rate_text(done, seconds, total=None, unit='records'):
    # How far a long step has come, in words: '120,000 records (4,000 per second)', with the share and
    # the time left when the total is known. Used by the progress reports from inside a step.
    rate = done / seconds if seconds > 0 else 0
    if unit == 'bytes':
        text = f'{done / 1e9:,.1f} GB' + (f' of {total / 1e9:,.1f} GB ({100 * done / total:.0f} %)' if total else '') + f', {rate / 1e6:,.0f} MB/s'
    else:
        text = f'{done:,} {unit}' + (f' of {total:,} ({100 * done / total:.0f} %)' if total else '') + f' ({rate:,.0f} per second)'
    if total and rate > 0 and done < total:
        text += f', about {clock_text((total - done) / rate)} left'
    return text
