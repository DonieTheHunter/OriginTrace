"""The event timeline of a report as a table (CSV) or as one JSON object per line (JSONL).

A report holds, for every candidate that was analysed, the events of its provenance chain with the record
each was read from. These functions write exactly those events - nothing is added, interpreted or left
out - in two forms that other programs read: a spreadsheet or a timeline viewer (CSV), a script or a log
pipeline (JSONL). Every row names the record by its source id and carries the findings hash of the
report, so that a row can be checked against the report and the report against the evidence.

The sources write time in their own forms (an event log, a journal, a browser database, an e-mail header),
and the report keeps each as it was read. A table is sorted by its first column, so every row has two:
'time_utc' is the time in one form - UTC, ISO 8601, microseconds, 'Z' - and 'time_as_recorded' is the text
of the report. A time finer than a microsecond (NTFS and event logs count in 100 ns) is complete only in
the second. A time that could not be read is empty in the first and unchanged in the second.

Two things differ between the forms, both on purpose:

  * In the CSV a text that begins with =, +, - or @ is written with a leading apostrophe. File names and
    command lines come from the evidence, and a spreadsheet would run such a text as a formula. The JSONL
    file holds every text exactly as the report does.
  * The CSV starts with a byte-order mark, without which Excel does not read it as UTF-8.

The verdict and its label are repeated on every row as context. A row is an observation - a record with
its time; the verdict is the tool's inference from all of them and is not a property of the single record.
"""
import csv
import json

from core.utils import parse_time

COLUMNS = ('time_utc', 'time_as_recorded', 'event', 'source', 'flag', 'step', 'step_kind', 'step_file', 'source_id',
           'source_artifact', 'source_lies_in', 'volume_offset', 'candidate_mft_reference', 'candidate_singled_out', 'verdict',
           'label', 'target', 'findings_sha256')
FORMULA_START = ('=', '+', '-', '@', '\t', '\r')


def one_form(value):
    # A time of the report in the one form of the export's first column: UTC, ISO 8601 with microseconds
    # and 'Z'. None when the report has no time for the event or its text is not a time.
    parsed = parse_time(value)
    return parsed.strftime('%Y-%m-%dT%H:%M:%S.%fZ') if parsed else None


def lies_in(ref):
    # Where the record of one event lies, in words: a volume of the image by its byte offset, or a supplied
    # evidence file by its tag in the report's manifest. Empty when the event has no single record.
    if ref.get('volume_offset') is not None:
        return f"volume at byte {ref['volume_offset']}"
    return str(ref.get('evidence_item') or '')



def timeline_rows(report):
    # One dictionary per event of every analysed candidate, in the order of the report: volumes as they
    # are listed, candidates as they are listed, events in order of time. The keys are COLUMNS.
    rows = []
    for section in report.get('volumes') or []:
        for origin in section.get('origin') or []:
            chain = origin.get('chain') or []
            for line in origin.get('timeline') or []:
                step = line.get('hop')
                hop = chain[step] if isinstance(step, int) and 0 <= step < len(chain) else {}
                ref = line.get('source_ref') or {}
                rows.append({'time_utc': one_form(line.get('time_utc')), 'time_as_recorded': line.get('time_utc'),
                             'event': line.get('event'), 'source': line.get('source'),
                             'flag': line.get('flag'), 'step': step, 'step_kind': hop.get('kind'),
                             'step_file': (hop.get('node') or [None])[0], 'source_id': ref.get('id'),
                             'source_artifact': ref.get('artifact'), 'source_lies_in': lies_in(ref) or None,
                             'volume_offset': section.get('offset'),
                             'candidate_mft_reference': origin.get('candidate_mft_reference'),
                             'candidate_singled_out': bool(origin.get('primary')), 'verdict': origin.get('verdict'),
                             'label': origin.get('label'), 'target': report.get('target'),
                             'findings_sha256': report.get('findings_sha256')})
    return rows



def csv_cell(value):
    # One value as a spreadsheet may safely show it: nothing for "not known", yes/no for a flag, and a
    # text that a spreadsheet would run as a formula made harmless with a leading apostrophe.
    if value is None:
        return ''
    if isinstance(value, bool):
        return 'yes' if value else 'no'
    text = str(value)
    return "'" + text if text.startswith(FORMULA_START) else text



def write_timeline_csv(report, path):
    # Write the timeline to a NEW file as CSV (UTF-8 with a byte-order mark, one header row).
    # An existing file is never overwritten. Returns the number of events written.
    # The timeline of a redacted copy (core.redact) says so on every row, in a column of its own, with the findings digest of
    # the report it was made from (3.7, check of the export, G14: a saved copy carried only its file name).
    rows = timeline_rows(report)
    redaction = report.get('redaction') or {}
    columns = COLUMNS + (('redacted_copy_of',) if redaction.get('redacted') else ())
    mark = f"REDACTED COPY, NOT THE EVIDENCE RECORD; made from the report with findings SHA-256 {redaction.get('original_findings_sha256')}"
    # A character UTF-8 cannot hold is written as its escape (3.7, fourth check of the archive search breakdown, V7).
    with open(path, 'x', encoding='utf-8-sig', newline='', errors='backslashreplace') as out:
        writer = csv.writer(out)
        writer.writerow(columns)
        for row in rows:
            writer.writerow([csv_cell(row[column]) if column != 'redacted_copy_of' else mark for column in columns])
    return len(rows)



def write_timeline_jsonl(report, path):
    # Write the timeline to a NEW file with one JSON object per line (UTF-8), every text exactly as the
    # report holds it. An existing file is never overwritten. Returns the number of events written.
    rows = timeline_rows(report)
    with open(path, 'x', encoding='utf-8', newline='\n', errors='backslashreplace') as out:
        for row in rows:
            out.write(json.dumps(row, ensure_ascii=False, default=str) + '\n')
    return len(rows)



def write_batch_timeline_csv(reports, path):
    # The timelines of every file of a batch (main --batch) in one NEW CSV file, file after file, in the columns of
    # write_timeline_csv: each row names its file ('target') and the findings digest of its report. Returns the number
    # of events written.
    count = 0
    # A character UTF-8 cannot hold is written as its escape (3.7, fourth check of the archive search breakdown, V7).
    with open(path, 'x', encoding='utf-8-sig', newline='', errors='backslashreplace') as out:
        writer = csv.writer(out)
        writer.writerow(COLUMNS)
        for report in reports:
            for row in timeline_rows(report):
                writer.writerow([csv_cell(row[column]) for column in COLUMNS])
                count += 1
    return count
