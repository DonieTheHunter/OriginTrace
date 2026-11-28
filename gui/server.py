"""The local web server of the graphical front end and its interface to the page.

Who may talk to it
  The server listens on 127.0.0.1 only. A page can still be asked by ANY web site open in the same
  browser to fetch from 127.0.0.1, so three things are checked on every request to the interface:
    * the Host header names this server (127.0.0.1 or localhost with its port) - a foreign name that
      merely resolves to 127.0.0.1 is refused;
    * the request carries the secret of this session, as the cookie the first page load sets (or the
      X-OT-Token header). The secret is made new at every start and is known only to the examiner's own
      browser window, which was opened with it;
    * a request that changes something (POST) must be JSON and, where the browser states an Origin, come
      from this server's own page.

What it serves
  /                      the page (HTML), /static/* its style sheet and script - no outside resource
  /api/state             the tool, the open case, its volumes and runs
  /api/places, /api/host folders of the examiner's machine, for the dialogs (names only)
  /api/case/open|close   open an evidence image with a case folder (a case folder of another image is
                         refused: the case keeps the identity of its image); close it
  /api/case/options      change the options of the case
  /api/fs/list|entry|content|find   look at the image: folders, one file's metadata, bytes, names - a file
                         is named by its MFT record and the sequence number of the file, never by its record alone
  /api/trace             start a run of the command-line tool for a file
  /api/run/<id>          a run: state, console lines, summary; /result its JSON report;
                         /file/<name> one of its files; /cancel
  /api/limitations       the statements every report prints (core.limitations)
  /api/quit              end the front end

Every answer is JSON or a file. Values taken from the evidence are passed on as data; the page shows
them as text and never as markup. An HTML report is served with a policy that forbids scripts.
"""
from __future__ import annotations

import hmac
import json
import re
import secrets
import threading
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from core import limitations
from core.install import installation_report
from core.audit import code_identity
from core.integrity import EXIT_MEANING
from core.utils import readable_value
from core.version import LIMITATIONS_VERSION, SCHEMA_VERSION, TOOL_NAME, VERSION
from gui import GUI_VERSION, browse, jobs, local

STATIC = Path(__file__).resolve().parent / 'static'
STATIC_FILES = {'app.js': 'text/javascript; charset=utf-8', 'app.css': 'text/css; charset=utf-8'}
RUN_FILES = {'report.json': ('json', 'application/json; charset=utf-8'), 'report.html': ('html', 'text/html; charset=utf-8'),
             'timeline.csv': ('csv', 'text/csv; charset=utf-8'), 'timeline.jsonl': ('jsonl', 'application/x-ndjson; charset=utf-8'),
             'outputs.json': ('manifest', 'application/json; charset=utf-8'), 'console.txt': ('console', 'text/plain; charset=utf-8'),
             'command.json': ('command', 'application/json; charset=utf-8'),
             # 3.7: the redacted copy for a demonstration (core.redact), written on request into the run's folder.
             'redacted_report.json': ('redacted-json', 'application/json; charset=utf-8'),
             'redacted_report.html': ('redacted-html', 'text/html; charset=utf-8'),
             'redacted_timeline.csv': ('redacted-csv', 'text/csv; charset=utf-8'),
             # 3.7: the files of a batch run as a whole - the list it traced, every file's result, all their timelines.
             'targets.txt': ('batch-list', 'text/plain; charset=utf-8'), 'batch.json': ('batch', 'application/json; charset=utf-8'),
             'timeline_all.csv': ('batch-csv', 'text/csv; charset=utf-8')}
# Where in the folder of a run a file of RUN_FILES lies when not at its top (the reports of a batch, jobs.BATCH_FOLDER).
RUN_FILE_PLACES = {'batch.json': (jobs.BATCH_FOLDER, 'batch.json'), 'timeline_all.csv': (jobs.BATCH_FOLDER, 'timeline_all.csv')}
PAGE_POLICY = ("default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; "
               "frame-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'self'")
REPORT_POLICY = "sandbox; default-src 'none'; style-src 'unsafe-inline'; img-src data:; base-uri 'none'; form-action 'none'"
MAX_BODY = 1024 * 1024
# One lock per folder whose redacted copy is being written (redaction_lock), and the lock that guards the table of them.
REDACTION_LOCKS = {}
REDACTION_GUARD = threading.Lock()
# A problem the examiner can do something about: shown in the page as a message, not as a failure.
Refused = type('Refused', (Exception,), {'__doc__': 'The request cannot be carried out; the text says why.'})


def make_app(root):
    # The state of one front end: the folder of the tool, the secret of the session, the open case (none
    # at first) with its open image, and the locks - one for the state and the list of runs, one for the
    # image (pytsk3 objects must not be used from two threads at once).
    # What the installation can load is checked once, at the start (3.5, core.install): the page shows every
    # problem on every screen, because a run with a reader that does not load leaves evidence unread.
    root = Path(root).resolve()
    return {'root': root, 'token': secrets.token_urlsafe(32), 'port': None, 'case': None, 'evidence': None,
            'installation': installation_report(),
            'lock': threading.RLock(), 'fs_lock': threading.Lock(), 'wake': threading.Event(), 'stopping': threading.Event(),
            'quit': threading.Event(),
            'tool': dict(code_identity(root), name=TOOL_NAME, version=VERSION, schema_version=SCHEMA_VERSION,
                         limitations_version=LIMITATIONS_VERSION, gui_version=GUI_VERSION)}



def send(handler, status, body, content_type, extra=()):
    # Send one answer with the headers every answer gets: nothing is to be cached, the type is not to be
    # guessed, and the page may not be put into a frame of another site.
    handler.send_response(status)
    handler.send_header('Content-Type', content_type)
    handler.send_header('Content-Length', str(len(body)))
    handler.send_header('Cache-Control', 'no-store')
    handler.send_header('X-Content-Type-Options', 'nosniff')
    handler.send_header('Referrer-Policy', 'no-referrer')
    for name, value in extra:
        handler.send_header(name, value)
    handler.end_headers()
    if handler.command != 'HEAD':
        handler.wfile.write(body)



def send_json(handler, value, status=200):
    # Send a value as JSON. Everything the page receives from the interface comes through here;
    # values that JSON does not know (paths, times) are written as text. A text UTF-8 cannot hold - a file name of the
    # examiner's machine that is not UTF-8, a report of an earlier build - is sent as the reports write it ('\\xe9',
    # core.utils.readable_value; 3.7, fifth check of the archive search breakdown, X3: the answer was 500).
    send(handler, status, json.dumps(readable_value(value), ensure_ascii=False, default=str).encode('utf-8'),
         'application/json; charset=utf-8')



def own_host(app, handler):
    # Is the request addressed to this server by its own name? A page of another site can make the browser
    # send a request to 127.0.0.1 under a name of its own (DNS rebinding); the Host header then gives it away.
    host = (handler.headers.get('Host') or '').strip().casefold()
    return host in (f"127.0.0.1:{app['port']}", f"localhost:{app['port']}")



def has_token(app, handler, query=None):
    # Does the request carry the secret of the session - in the cookie, in the X-OT-Token header or, for
    # the first load of the page, in the address? Compared in constant time.
    offered = [handler.headers.get('X-OT-Token') or '', (query or {}).get('token', [''])[0]]
    for part in (handler.headers.get('Cookie') or '').split(';'):
        name, _, value = part.strip().partition('=')
        if name == 'ot_token':
            offered.append(value)
    return any(hmac.compare_digest(value.encode('utf-8'), app['token'].encode('utf-8')) for value in offered if value)



def read_body(handler):
    # The JSON body of a POST request as a dictionary. A body that is too long, is not JSON or is not an
    # object is refused - the page sends nothing else.
    length = int(handler.headers.get('Content-Length') or 0)
    if length > MAX_BODY:
        raise Refused('the request is too large')
    if 'application/json' not in (handler.headers.get('Content-Type') or ''):
        raise Refused('the request must be JSON')
    try:
        value = json.loads(handler.rfile.read(length).decode('utf-8') or '{}')
    except ValueError:
        raise Refused('the request is not valid JSON') from None
    if not isinstance(value, dict):
        raise Refused('the request must be a JSON object')
    return value



def volume_at(app, offset):
    # The open volume of the evidence image at a byte offset. Refused when no image is open or the
    # image has no file system there.
    evidence = app.get('evidence')
    if evidence is None:
        raise Refused('no evidence image is open')
    try:
        return evidence['by_offset'][int(offset)]
    except (KeyError, TypeError, ValueError):
        raise Refused(f'the image has no readable file system at byte offset {offset}') from None



def close_volumes(volumes):
    # Close an image that was opened, through its volumes: the file systems first, then the image. Also used for
    # an image that was opened and then refused, before it became the open image of the front end.
    for volume in volumes or []:
        volume['fs'] = None
    close = getattr(volumes[0]['img'], 'close', None) if volumes else None
    if close:
        try:
            close()
        except Exception:
            pass



def close_evidence(app):
    # Close the open image (its file systems first). Called when a case is closed and when the front
    # end ends; an image that is already closed is left alone.
    with app['fs_lock']:
        evidence, app['evidence'] = app.get('evidence'), None
        close_volumes((evidence or {}).get('volumes') or [])



def letters_of(case):
    # The drive letter of each volume, by byte offset, as the description of the case gives them (the
    # registry of the image decides; a volume whose letter is not established has none).
    described = ((case or {}).get('overview') or {}).get('case') or {}
    return {int(volume['offset']): volume.get('drive_letter') for volume in described.get('volumes') or []}



def state_of(app):
    # Everything the page needs to draw itself: the tool, and - when a case is open - the image, the
    # volumes with the drive letters known so far, the options and the runs.
    with app['lock']:
        case, evidence = app.get('case'), app.get('evidence')
        if case is None:
            return {'tool': app['tool'], 'installation': app['installation'], 'case': None,
                    'exit_meanings': {str(code): text for code, text in EXIT_MEANING.items()}}
        letters = letters_of(case)
        volumes = [dict(summary, drive_letter=letters.get(summary['offset'])) for summary in (evidence or {}).get('summaries') or []]
        return {'tool': app['tool'], 'installation': app['installation'],
                'exit_meanings': {str(code): text for code, text in EXIT_MEANING.items()},
                'case': {'image_path': case['image_path'], 'image_name': Path(case['image_path']).name, 'folder': case['folder'],
                         'image_paths': case.get('image_paths'), 'image_identity': case.get('image_identity'),
                         'options': case['options'], 'opened': case['opened'], 'volumes': volumes,
                         'image_info': (evidence or {}).get('info'), 'overview': case.get('overview'),
                         'runs': [jobs.public_run(run) for run in case['runs']]}}



def open_case(app, body):
    # Open an evidence image with a case folder: check both, open the image read-only, start (or read
    # again) the case, and queue the job that describes it. A case folder that already holds a case is
    # opened again with its earlier runs only with the image that case was made for, as the identity of the
    # image shows (gui.browse.image_identity) - wherever the image lies now: the paths it was opened from are
    # kept. Another image is refused, whatever its file name (gui.jobs.image_problem).
    image_path, folder = str(body.get('image_path') or '').strip(), str(body.get('case_folder') or '').strip()
    if not image_path or not Path(image_path).expanduser().is_file():
        raise Refused('the evidence image was not found: ' + (image_path or '(no path given)'))
    image_path = str(Path(image_path).expanduser().resolve())
    folder = folder or local.suggested_case_folder(image_path)
    with app['lock']:
        if app.get('case') is not None:
            raise Refused('a case is open; close it first')
        problem = local.case_folder_problem(folder, image_path)
        if problem:
            raise Refused(problem)
        earlier = jobs.load_case(folder)
        try:
            volumes = browse.open_evidence(image_path)
        except Exception as exc:
            raise Refused(f'the image could not be opened: {exc}') from None
        try:
            summaries = [browse.volume_summary(volume) for volume in volumes]
            identity = browse.image_identity(volumes, summaries)
        except Exception as exc:
            close_volumes(volumes)
            raise Refused(f'the image could not be read: {type(exc).__name__}: {exc}') from None
        problem = jobs.image_problem(earlier, image_path, identity)
        if problem:
            close_volumes(volumes)
            raise Refused(problem)
        try:
            if earlier is not None:
                case = jobs.reopen_case(earlier, image_path, identity)
                if body.get('options') is not None:
                    # Reopening keeps the options the case was given; what the dialog states replaces them, except an
                    # empty text field (3.5: until then every option the dialog does not show - the examiner, the case
                    # number, the expected hashes, what is skipped, the association window - went back to its default).
                    given = {name: value for name, value in body['options'].items() if value not in ('', None, [])}
                    case['options'] = jobs.clean_options(dict(case['options'], **given))
            else:
                case = jobs.new_case(image_path, folder, body.get('options'), identity)
        except Exception:
            close_volumes(volumes)
            raise
        info = dict(volumes[0].get('image_info') or {})
        app['evidence'] = {'volumes': volumes, 'by_offset': {int(volume['offset']): volume for volume in volumes}, 'summaries': summaries,
                           'info': {key: info.get(key) for key in ('format', 'format_detail', 'media_size', 'partition_table',
                                                                   'partitions_not_readable', 'sector_size')}}
        app['case'] = case
        if case.get('overview') is None and any(volume['ntfs'] for volume in volumes):
            jobs.new_run(case, 'overview', {'label': 'Case overview'})
            app['wake'].set()
        jobs.save_case(case)
    return state_of(app)



def close_case(app):
    # Close the case: runs that are queued or under way are cancelled, the image is closed. The case
    # folder keeps everything that was written; it can be opened again.
    with app['lock']:
        case = app.get('case')
        for run in (case or {}).get('runs') or []:
            if run['state'] in ('queued', 'running'):
                jobs.cancel(run)
        app['case'] = None
    close_evidence(app)
    return state_of(app)



def start_trace(app, body):
    # Queue a run of the tool for a file. A file picked in the browser comes with its volume, its MFT
    # record AND the sequence number of the file and its path; "trace by name" comes with a name or path only and
    # is looked for on every volume. A record number without a sequence number is refused: for the tool it means
    # "whatever file that record holds now" (--record R), which for a deleted name can be another file.
    # A request with 'targets' is a batch (3.7): the files it lists are traced by one run in the case opened once.
    with app['lock']:
        case = app.get('case')
        if case is None:
            raise Refused('no case is open')
        if body.get('targets') is not None:
            targets = batch_targets(body)
            names = [target.replace('\\', '/').rstrip('/').rsplit('/', 1)[-1] for target in targets]
            label = f"Batch of {len(targets)} file{'s' if len(targets) > 1 else ''}: " + ', '.join(names[:3]) + (', ...' if len(names) > 3 else '')
            run = jobs.new_run(case, 'batch', {'targets': targets, 'label': label})
            app['wake'].set()
            return jobs.public_run(run)
        target = str(body.get('target') or '').strip()
        if not target:
            raise Refused('no file was named')
        request = {'target': target, 'label': str(body.get('label') or target)}
        if body.get('volume') is not None:
            volume = volume_at(app, body['volume'])
            if not volume['ntfs']:
                raise Refused('only files on NTFS volumes can be traced')
            request['volume'] = int(volume['offset'])
            record, sequence = body.get('record'), body.get('sequence')
            if record is not None:
                if sequence is None:
                    raise Refused('a file picked in the browser is traced by its MFT record and the sequence number of the file; '
                                  'this one has no sequence number (its record may hold another file now) - use "Trace by name"')
                request['record'] = f'{int(record)}-{int(sequence)}'
        run = jobs.new_run(case, 'trace', request)
        run.update(volume=request.get('volume'), record=request.get('record'))
        jobs.save_case(case)
        app['wake'].set()
        return jobs.public_run(run)



def batch_targets(body):
    # The files a batch of the front end traces (3.7): one file name or full path per line - given as a list or as one text -
    # read as main --batch reads its file: empty lines and lines that begin with '#' left out, a name listed twice traced
    # once. Refused when no file is listed, when more than jobs.BATCH_LIMIT are, or when a name could not be written as one
    # line of that file (it holds a line break of any kind) or is longer than any path.
    given = body.get('targets')
    if isinstance(given, str):
        lines = given.splitlines()
    elif isinstance(given, list) and all(isinstance(item, str) for item in given):
        lines = given
    else:
        raise Refused('the files of a batch are given as a list of names or paths, one per line')
    targets = []
    for line in lines:
        name = line.strip()
        if not name or name.startswith('#') or name in targets:
            continue
        if len(name) > 2048 or len(name.splitlines()) != 1 or '\x00' in name:
            raise Refused('a name of the list is longer than a path or holds a line break; trace that file with "Trace by name"')
        targets.append(name)
    if not targets:
        raise Refused('no file was named')
    if len(targets) > jobs.BATCH_LIMIT:
        raise Refused(f'a batch traces at most {jobs.BATCH_LIMIT} files; {len(targets)} were listed')
    return targets



def batch_place(folder, text):
    # The folder of the reports of one file of a batch run, by its place in the batch (the number in the request, never a
    # path); refused when the batch lists no such file.
    if not re.fullmatch(r'[0-9]{1,4}', str(text)):
        raise Refused('a file of a batch is named by its place in the batch')
    place = jobs.batch_file_folder(folder, int(text))
    if place is None:
        raise Refused('this batch lists no such file')
    return place



def find_run(app, identifier):
    # The run of the open case with the given id. Refused when there is none - a request cannot name a
    # folder, only a run of the list.
    case = app.get('case')
    run = next((item for item in (case or {}).get('runs') or [] if item['id'] == identifier), None)
    if run is None:
        raise Refused('no such run in this case')
    return case, run



def redaction_lock(folder):
    # The lock of one folder's redacted copy, made on first use: one copy at a time per run or file of a batch (3.7, fourth
    # check of the export, R4: two requests for one run ran in two threads and could interleave their files).
    with REDACTION_GUARD:
        return REDACTION_LOCKS.setdefault(str(Path(folder).resolve()), threading.Lock())



def redacted_copy(folder, also=()):
    # Write the redacted copy of a run's report for a demonstration (core.redact.write_copy, 3.7; review of the team's 3.6.1
    # reports, point 6) into the run's folder, beside the record it is made from - in place of an earlier copy, which stays
    # whole when the new one is refused. Refused when the run wrote no report, or when the copy would leave a found value
    # where it replaces it or change an evidence value. 'also' are values the examiner asks to replace wherever they stand
    # - a name that is also a common word or short, which the copy otherwise replaces only where it was found (3.7, check of
    # the SK1 change, V1: the page had no way to ask for it; third check, F6: a second copy, with such a name under 'also
    # replace' as the page advised, was refused while the first one was there).
    from core import redact
    report = jobs.read_report(folder)
    if report is None:
        raise Refused('this run wrote no report')
    with redaction_lock(folder):
        block, why = redact.write_copy(report, folder, also=also, prefix='redacted_', replace=True)
    if why:
        raise Refused('no redacted copy was written: ' + why)
    return {'redaction': block, 'files': ['redacted_report.html', 'redacted_report.json', 'redacted_timeline.csv']}



def serve_run(app, handler, parts, query, method, body=None):
    # Everything about one run: its state and new console lines, its JSON report, one of its files, or
    # the request to cancel it. 'body' is the JSON of a POST request (the redacted copy's choice).
    with app['lock']:
        case, run = find_run(app, parts[0])
        folder = jobs.run_folder(case, run)
        if len(parts) == 1:
            # A run of an earlier session: its console output is in its folder, not in memory.
            jobs.restore_console(run, folder)
            return send_json(handler, jobs.public_run(run, query.get('console_from', ['0'])[0]))
        if parts[1] == 'cancel' and method == 'POST':
            jobs.cancel(run)
            return send_json(handler, jobs.public_run(run))
    if parts[1] == 'result':
        report = jobs.read_report(folder)
        if report is None:
            raise Refused('this run wrote no report')
        return send_json(handler, report)
    if parts[1] == 'redact' and method == 'POST' and len(parts) in (2, 3):
        # A run's report, or (3.7) the report of one file of a batch, by its place in the batch.
        also = (body or {}).get('also') or []
        if not isinstance(also, list) or len(also) > 20 or not all(
                isinstance(value, str) and value.strip() and len(value) <= 200 and not set(value) & {'\0', '\n', '\r'}
                for value in also):
            raise Refused('the values to replace wherever they stand are a list of at most 20 texts of one line each')
        return send_json(handler, redacted_copy(folder if len(parts) == 2 else batch_place(folder, parts[2]),
                                                [value.strip() for value in also]))
    if parts[1] == 'batch' and len(parts) == 2:
        batch = jobs.read_batch(folder)
        if batch is None:
            raise Refused('this run wrote no list of the files it traced (batch.json)')
        return send_json(handler, batch)
    if parts[1] == 'batchfile' and len(parts) == 4 and parts[3] in jobs.BATCH_FILE_NAMES:
        place = batch_place(folder, parts[2])
        path = place / parts[3]
        if not path.is_file():
            raise Refused(f'this file of the batch has no {parts[3]}')
        headers = [('Content-Security-Policy', REPORT_POLICY)]
        if query.get('download'):
            headers.append(('Content-Disposition', f'attachment; filename="{run["folder_name"]}_{int(parts[2]):03d}_{parts[3]}"'))
        return send(handler, 200, path.read_bytes(), RUN_FILES[parts[3]][1], headers)
    if parts[1] == 'file' and len(parts) == 3 and parts[2] in RUN_FILES:
        path = folder.joinpath(*RUN_FILE_PLACES.get(parts[2], (parts[2],)))
        if not path.is_file():
            raise Refused(f'this run has no {parts[2]}')
        extra = [('Content-Security-Policy', REPORT_POLICY)]
        if query.get('download'):
            extra.append(('Content-Disposition', f'attachment; filename="{run["folder_name"]}_{parts[2]}"'))
        return send(handler, 200, path.read_bytes(), RUN_FILES[parts[2]][1], extra)
    raise Refused('unknown request')



def serve_fs(app, handler, what, query):
    # Looking at the image: the entries of a folder, one entry's metadata, bytes of its content, or the
    # names that contain a text. One request at a time touches the image. A file is asked about by its record
    # AND the sequence number its row gave it; metadata and content are never handed out for a record number
    # alone, and a record that holds another file now is refused (gui.browse.same_file). A folder is listed by
    # its record and - but for the root folder - its sequence number as well.
    volume = volume_at(app, query.get('volume', [None])[0])
    record = query.get('record', [None])[0]
    sequence = query.get('sequence', [None])[0]
    sequence = None if sequence in (None, '') else sequence
    if what in ('entry', 'content') and sequence is None:
        raise Refused('a file is asked about by its MFT record and the sequence number of the file; no sequence number was given')
    with app['fs_lock']:
        try:
            if what == 'list':
                result = browse.list_directory(volume, None if record in (None, '') else int(record), None if sequence is None else int(sequence))
            elif what == 'entry':
                result = browse.describe_entry(volume, int(record), int(sequence))
            elif what == 'content':
                stream = query.get('stream', [None])[0]
                piece = browse.read_content(volume, int(record), int(sequence), int(query.get('offset', ['0'])[0]),
                                            int(query.get('length', ['4096'])[0]), None if stream in (None, '') else int(stream))
                result = dict(piece, data=piece['data'].hex())
            elif what == 'find':
                text = query.get('q', [''])[0].strip()
                if len(text) < 2:
                    raise Refused('give at least two characters to look for')
                result = browse.find_by_name(volume, text)
            else:
                raise Refused('unknown request')
        except Refused:
            raise
        except browse.RecordChanged as exc:
            raise Refused(str(exc)) from None
        except Exception as exc:
            raise Refused(f'the image could not be read there: {type(exc).__name__}: {exc}') from None
    return send_json(handler, result)



def serve_api(app, handler, path, query, method):
    # The interface of the page. Every branch answers with JSON (or a file of a run); a request that
    # cannot be carried out raises Refused and is answered with its reason.
    parts = [urllib.parse.unquote(part) for part in path.split('/') if part][1:]
    body = read_body(handler) if method == 'POST' else {}
    if parts == ['state']:
        return send_json(handler, state_of(app))
    if parts == ['places']:
        return send_json(handler, {'places': local.places()})
    if parts == ['host']:
        return send_json(handler, local.list_folder(query.get('path', [''])[0]))
    if parts == ['suggest']:
        return send_json(handler, {'case_folder': local.suggested_case_folder(query.get('image', ['evidence'])[0])})
    if parts == ['limitations']:
        return send_json(handler, {'version': LIMITATIONS_VERSION, 'statements': limitations.general_statements(),
                                   'labels': [list(pair) for pair in limitations.LABEL_MEANINGS]})
    if parts == ['case', 'open'] and method == 'POST':
        return send_json(handler, open_case(app, body))
    if parts == ['case', 'close'] and method == 'POST':
        return send_json(handler, close_case(app))
    if parts == ['case', 'options'] and method == 'POST':
        with app['lock']:
            if app.get('case') is None:
                raise Refused('no case is open')
            app['case']['options'] = jobs.clean_options(body.get('options'))
            jobs.save_case(app['case'])
        return send_json(handler, state_of(app))
    if parts == ['trace'] and method == 'POST':
        return send_json(handler, start_trace(app, body))
    if parts == ['quit'] and method == 'POST':
        # The answer first, then the signal: the program ends as soon as it sees the signal, and an answer
        # that was still on its way would be cut off - the page would report an error instead of the end.
        send_json(handler, {'quitting': True})
        handler.wfile.flush()
        app['quit'].set()
        return None
    if len(parts) >= 2 and parts[0] == 'run':
        return serve_run(app, handler, parts[1:], query, method, body)
    if len(parts) == 2 and parts[0] == 'fs' and method == 'GET':
        return serve_fs(app, handler, parts[1], query)
    raise Refused('unknown request')



def handle(app, handler, method):
    # One request from start to end: the page and its static files, or the interface. The checks of the
    # module text come first; whatever goes wrong inside is answered as JSON and never as a trace-back.
    parsed = urllib.parse.urlsplit(handler.path)
    path, query = parsed.path, urllib.parse.parse_qs(parsed.query)
    try:
        if not own_host(app, handler):
            return send_json(handler, {'error': 'this server answers only under its own address'}, 403)
        if path.startswith('/static/') and method == 'GET' and path[8:] in STATIC_FILES:
            return send(handler, 200, (STATIC / path[8:]).read_bytes(), STATIC_FILES[path[8:]])
        if not has_token(app, handler, query):
            if path.startswith('/api/'):
                return send_json(handler, {'error': 'the secret of this session is missing'}, 403)
            return send(handler, 403, b'OriginTrace: open the address that the program printed when it started '
                                      b'(it carries the secret of this session).', 'text/plain; charset=utf-8')
        if path == '/' and method == 'GET':
            cookie = f"ot_token={app['token']}; Path=/; HttpOnly; SameSite=Strict"
            return send(handler, 200, (STATIC / 'index.html').read_bytes(), 'text/html; charset=utf-8',
                        [('Set-Cookie', cookie), ('Content-Security-Policy', PAGE_POLICY)])
        if path.startswith('/api/'):
            origin = handler.headers.get('Origin')
            if method == 'POST' and origin and origin.casefold() not in (f"http://127.0.0.1:{app['port']}", f"http://localhost:{app['port']}"):
                return send_json(handler, {'error': 'requests from another site are refused'}, 403)
            return serve_api(app, handler, path, query, method)
        return send_json(handler, {'error': 'not found'}, 404)
    except Refused as exc:
        return send_json(handler, {'error': str(exc)}, 400)
    except (BrokenPipeError, ConnectionResetError):
        return None
    except Exception as exc:
        return send_json(handler, {'error': f'{type(exc).__name__}: {exc}'}, 500)



def make_server(app, port=0):
    # The HTTP server of a front end, bound to 127.0.0.1 (never to another address) on the given port or
    # on a free one. The request handler is made here because it must know the app.
    def do_get(handler):
        # GET: the page, a static file, or a reading request of the interface.
        # Nothing is changed by a GET request.
        handle(app, handler, 'GET')

    def do_post(handler):
        # POST: a request of the interface that changes something (open or close a case, start or
        # cancel a run, change options, quit).
        handle(app, handler, 'POST')

    def quiet(handler, *arguments):
        # The server writes no access log: addresses of requests can hold names from the evidence,
        # and the console of the front end is not a place for them.
        return None

    handler_type = type('OriginTraceHandler', (BaseHTTPRequestHandler,),
                        {'do_GET': do_get, 'do_POST': do_post, 'log_message': quiet, 'server_version': 'OriginTrace'})
    server = ThreadingHTTPServer(('127.0.0.1', int(port)), handler_type)
    server.daemon_threads = True
    app['port'] = server.server_address[1]
    return server



def address(app):
    # The address the examiner's browser is opened with: it carries the secret of the session once; the
    # page then keeps it in a cookie and removes it from the address bar.
    return f"http://127.0.0.1:{app['port']}/?token={app['token']}"



def shut_down(app, server):
    # End the front end in an orderly way: stop the worker, cancel what is under way, close the image,
    # stop the server. Reports already written stay in the case folder. The worker is waited for (a bounded time):
    # it records how the run it was in ended - cancelled - in case.json, and until 3.5 it could still be writing
    # there when the front end had ended (the case then said "running", and "interrupted" when opened again).
    app['stopping'].set()
    app['wake'].set()
    close_case(app)
    worker = app.get('worker')
    if worker is not None and worker is not threading.current_thread():
        worker.join(timeout=30)
    server.shutdown()
    server.server_close()
