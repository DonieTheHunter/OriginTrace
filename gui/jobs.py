"""The case folder and the runs of the command-line tool that the graphical front end starts.

The front end never works out where a file came from. For every "Trace origin" it starts the command-line
tool - main.py of this very folder, as a process of its own - with the options the examiner chose, and
then shows the JSON report that the tool wrote. What this module does:

  * builds the command line of a run (trace_command) - the same options a user of the command line would
    type, so that a run made here can be repeated there, and the report records them (analysis_options);
  * keeps a case folder: one sub-folder per run with the JSON report, the HTML report, the timeline (CSV
    and JSONL), the output manifest, the console output and the command line; and case.json, the list of
    the runs, so that a case can be opened again later - with the image it was made for only, which the
    identity of the image it keeps tells apart from another image (image_problem);
  * runs one job at a time, in the order they were asked for, and lets the page follow its console output.

Nothing here reads the evidence. The describe-the-case job (gui.overview) and every trace run in their
own processes; a run that crashes or is cancelled cannot take the front end with it.
"""
from __future__ import annotations

import json
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import threading
import time
from collections import deque
from datetime import datetime, timezone
from pathlib import Path

from core.integrity import EXIT_MEANING
from core.utils import readable_value

# The options of a case as the page edits them, with their defaults. Each one is an option of the command
# line (see OPTION_FLAGS and trace_command); nothing can be set here that the command line cannot do.
OPTION_DEFAULTS = {
    'hash_image': True, 'hash_every_run': False, 'expected_sha256': '', 'expected_sha1': '', 'expected_md5': '', 'allow_integrity_failure': False,
    'examiner': '', 'case_id': '', 'evidence_id': '', 'association_window': 120,
    'skip_sysmon': False, 'skip_security_evtx': False, 'skip_prefetch': False, 'skip_registry_execution': False,
    'skip_shell_items': False, 'skip_execution': False, 'skip_email': False, 'skip_mailbox_scan': False, 'skip_zip_scan': False,
    'archive_reader_in_process': False, 'sysmon_evtx': '', 'extra_evtx': [], 'mailbox': [], 'work_dir': '',
}
OPTION_FLAGS = (('skip_sysmon', '--skip-sysmon'), ('skip_security_evtx', '--skip-security-evtx'), ('skip_prefetch', '--skip-prefetch'),
                ('skip_registry_execution', '--skip-registry-execution'), ('skip_shell_items', '--skip-shell-items'),
                ('skip_execution', '--skip-execution'), ('skip_email', '--skip-email'), ('skip_mailbox_scan', '--skip-mailbox-scan'),
                ('skip_zip_scan', '--skip-zip-scan'), ('archive_reader_in_process', '--archive-reader-in-process'),
                ('allow_integrity_failure', '--allow-integrity-failure'))
OUTPUT_FILES = {'json': 'report.json', 'html': 'report.html', 'csv': 'timeline.csv', 'jsonl': 'timeline.jsonl',
                'manifest': 'outputs.json', 'console': 'console.txt', 'command': 'command.json'}
CONSOLE_LINES = 2000
# The console lines of a run are written by the worker and read by the server at the same time; the lines held
# and the count of all lines must be read as they belong together.
CONSOLE_LOCK = threading.Lock()
CASE_FILE = 'case.json'
# The hashes of the image, kept in the case folder by the first run that hashes it (main.py --image-hash-record) and
# used again by every later run while the image's files are unchanged: a 68 GB image is then read in full once per
# case, not once per trace (3.4.1).
HASH_RECORD_FILE = 'image_hashes.json'
# What case.json keeps of a run, and what the page is told about one.
RUN_FIELDS = ('id', 'kind', 'number', 'target', 'volume', 'record', 'label', 'folder_name', 'state', 'exit_status', 'meaning', 'queued',
              'started', 'finished', 'summary', 'command', 'identity_warning', 'image_unverified', 'files')
# A batch of the front end (3.7; review of the team's 3.6.1 reports, point 6): the files the examiner listed are written into
# the run's folder (BATCH_LIST) and traced by one run of the tool in the case opened once (main --batch), which writes a
# folder of reports per file and batch.json into the run's folder BATCH_FOLDER. BATCH_LIMIT is the most files one batch lists.
BATCH_LIST = 'targets.txt'
BATCH_FOLDER = 'files'
BATCH_LIMIT = 500
# The files of one file of a batch that the page may ask for (main.BATCH_FILES and its output manifest), and the redacted
# copy of its report (core.redact) once one is made.
BATCH_FILE_NAMES = ('report.json', 'report.html', 'timeline.csv', 'timeline.jsonl', 'outputs.json',
                    'redacted_report.json', 'redacted_report.html', 'redacted_timeline.csv')
# The run states of a report from the worst to the best (core.integrity.run_status): a batch is shown by its worst file.
RUN_STATE_ORDER = ('stopped', 'incomplete', 'partial', 'complete_reduced_coverage', 'complete')
# The parts of the identity of an image (gui.browse.image_identity) that are compared when a case is opened again,
# with the words that name a difference. The path is none of them: a moved image is still the image of its case.
IDENTITY_PARTS = (('format', 'image format'), ('media_size', 'media size'), ('segments', 'E01 segment files (number and sizes)'),
                  ('stored_hashes', 'acquisition hashes stored in the E01'), ('acquisition', 'case and evidence number of the acquisition'),
                  ('volumes', 'volumes (byte offset, size, NTFS serial number)'), ('sampled_sha256', 'content at the sampled places'))


def now():
    # The current time as text (UTC), for the list of runs. Never part of a finding: reports carry
    # their own times, written by the tool.
    return datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M:%S UTC')



def clean_options(given):
    # The options of a case in their fixed shape: unknown names are dropped, every known name is there,
    # and each value has the type of its default (a page can send anything).
    options = {}
    for name, default in OPTION_DEFAULTS.items():
        value = (given or {}).get(name, default)
        if isinstance(default, bool):
            options[name] = bool(value)
        elif isinstance(default, int):
            try:
                options[name] = max(int(value), 1)
            except (TypeError, ValueError):
                options[name] = default
        elif isinstance(default, list):
            options[name] = [str(item).strip() for item in (value if isinstance(value, list) else [value]) if str(item).strip()]
        else:
            options[name] = str(value or '').strip()
    return options



def safe_name(text, limit=60):
    # A file name of the evidence made safe as part of a folder name on the examiner's machine: letters,
    # digits and a few signs are kept, everything else becomes '_'. The report keeps the real name.
    cleaned = re.sub(r'[^A-Za-z0-9._-]+', '_', str(text or '').replace('\\', '/').rstrip('/').rsplit('/', 1)[-1]).strip('._')
    return (cleaned or 'file')[:limit]



def trace_command(root, case, request, folder):
    # The command line of one run of the tool, as a list of arguments. 'request' names the target (a path
    # or a file name) and, for a file picked in the browser, the volume it lies on and its MFT record.
    # Every volume of the image is still read as evidence (--on-volume narrows the candidates, not the case).
    folder = Path(folder)
    command = [sys.executable, str(Path(root) / 'main.py'), case['image_path'], request['target']]
    if request.get('volume') is not None:
        command += ['--on-volume', str(int(request['volume']))]
    if request.get('record'):
        command += ['--record', str(request['record'])]
    command += option_arguments(case)
    command += ['--json', str(folder / OUTPUT_FILES['json']), '--html', str(folder / OUTPUT_FILES['html']),
                '--timeline-csv', str(folder / OUTPUT_FILES['csv']), '--timeline-jsonl', str(folder / OUTPUT_FILES['jsonl']),
                '--output-manifest', str(folder / OUTPUT_FILES['manifest'])]
    return command



def batch_command(root, case, folder):
    # The command line of a batch run (3.7): the files listed in the run's folder (BATCH_LIST, written by new_run) are
    # traced in the case opened once, with the options of the case, and their reports go into the run's folder BATCH_FOLDER,
    # which the tool makes (main --batch-out takes a folder that does not exist yet).
    folder = Path(folder)
    return ([sys.executable, str(Path(root) / 'main.py'), case['image_path'], '--batch', str(folder / BATCH_LIST),
             '--batch-out', str(folder / BATCH_FOLDER)] + option_arguments(case))



def option_arguments(case):
    # The options of the case as arguments of the command line, the same for a trace and a batch: the hashing of the image,
    # the sources left out, the association window, the supplied evidence files, the work folder and the case details.
    options = case['options']
    command = []
    if not options['hash_image']:
        command.append('--skip-image-hash')
    else:
        for name in ('sha256', 'sha1', 'md5'):
            if options[f'expected_{name}']:
                command += [f'--expected-{name}', options[f'expected_{name}']]
        if not options['hash_every_run']:
            command += ['--image-hash-record', str(Path(case['folder']) / HASH_RECORD_FILE)]
    command += [flag for name, flag in OPTION_FLAGS if options[name]]
    if options['association_window'] != OPTION_DEFAULTS['association_window']:
        command += ['--association-window', str(options['association_window'])]
    if options['sysmon_evtx']:
        command += ['--sysmon-evtx', options['sysmon_evtx']]
    for path in options['extra_evtx']:
        command += ['--extra-evtx', path]
    for path in options['mailbox']:
        command += ['--mailbox', path]
    if options['work_dir']:
        command += ['--work-dir', options['work_dir']]
    for name in ('examiner', 'case_id', 'evidence_id'):
        if options[name]:
            command += ['--' + name.replace('_', '-'), options[name]]
    return command



def overview_command(root, case, folder):
    # The command line of the job that describes the case: which volumes the image holds, which drive
    # letter each had, and the state of every evidence source (gui.overview). It reads what a trace reads.
    options = case['options']
    command = [sys.executable, '-m', 'gui.overview', case['image_path'], str(Path(folder) / OUTPUT_FILES['json'])]
    return command + [flag for name, flag in OPTION_FLAGS if options[name] and name.startswith('skip_')]



def summarise(report):
    # The few facts of a report that the list of runs shows: the verdict and label of the singled-out
    # record - or how many records match when none is singled out - and the outcome of the run.
    origins = [origin for volume in report.get('volumes') or [] for origin in volume.get('origin') or []]
    primary = next((origin for origin in origins if origin.get('primary')), None)
    status = report.get('run_status') or {}
    summary = {'candidates': len(origins), 'singled_out': primary is not None, 'verdict': None, 'label': None,
               'run_state': status.get('state'), 'exit_status': status.get('exit_status'), 'target_found': status.get('target_found'),
               'coverage': status.get('evidence_coverage'), 'not_read_in_full': status.get('sources_not_read_in_full'),
               'integrity': ((report.get('evidence') or {}).get('integrity') or {}).get('state'),
               'findings_sha256': report.get('findings_sha256'), 'tool_version': (report.get('tool') or {}).get('version')}
    if primary is not None:
        summary.update(verdict=primary.get('verdict'), label=primary.get('label'))
    elif origins:
        summary.update(verdict=f'{len(origins)} records match; none is singled out', label=None)
    elif status.get('state') == 'stopped':
        summary['verdict'] = 'Not analysed: the evidence failed integrity verification'
    else:
        summary['verdict'] = 'No record of the selected file was found'
    return summary



def summarise_batch(batch):
    # The few facts of a batch (its batch.json) that the list of runs shows: how many files it traced and what became of
    # them - a record singled out (with its label), several records and none singled out, no record found, or a failure -
    # and the worst run state among its files (RUN_STATE_ORDER), so that one incomplete file is not hidden by the others.
    files = [item for item in batch.get('files') or [] if isinstance(item, dict)]
    labels, singled, several, missing, failed = {}, 0, 0, 0, 0
    for item in files:
        if item.get('error'):
            failed += 1
        elif item.get('label'):
            singled += 1
            labels[item['label']] = labels.get(item['label'], 0) + 1
        elif item.get('records_analysed'):
            several += 1
        else:
            missing += 1
    states = [item.get('run_status') or 'incomplete' for item in files]
    worst = min(states, key=lambda state: RUN_STATE_ORDER.index(state) if state in RUN_STATE_ORDER else 0) if states else None
    parts = [f'a record singled out for {singled}' + (' (' + ', '.join(f'{count} {label}' for label, count in sorted(labels.items())) + ')'
                                                      if labels else '')]
    parts += [text for count, text in ((several, f'several records and none singled out for {several}'),
                                       (missing, f'no record found for {missing}'), (failed, f'{failed} not traced (an error)')) if count]
    return {'files': len(files), 'singled_out': singled, 'labels': labels, 'several': several, 'not_found': missing, 'failed': failed,
            'run_state': worst, 'exit_status': batch.get('exit_status'), 'verdict': f"{len(files)} file(s) traced: " + '; '.join(parts),
            'label': None, 'findings_sha256': None, 'tool_version': (batch.get('tool') or {}).get('version')}



def new_case(image_path, case_folder, options, identity=None):
    # A case as the front end keeps it: the evidence image (the path it is opened from, every path it was
    # opened from, and its identity - gui.browse.image_identity), the folder for its reports, the options, and
    # the runs made so far. The folder gets a 'runs' sub-folder; case.json is written at once.
    path, opened = str(Path(image_path).resolve()), now()
    case = {'image_path': path, 'image_paths': [{'path': path, 'first_opened': opened}], 'image_identity': identity,
            'folder': str(Path(case_folder).expanduser().resolve()),
            'options': clean_options(options), 'opened': opened, 'runs': [], 'overview': None, 'next_number': 1}
    (Path(case['folder']) / 'runs').mkdir(parents=True, exist_ok=True)
    save_case(case)
    return case



def save_case(case):
    # Write case.json: what is needed to show the case again (image, its identity and the paths it was opened
    # from, options, the list of runs with their outcome). Written to a temporary name first and renamed, so that
    # a crash leaves the old file whole. Version 2 (3.5) added the identity of the image and its paths.
    listed = [{key: run.get(key) for key in RUN_FIELDS} for run in case['runs']]
    content = {'format': 'OriginTrace GUI case, version 2', 'image_path': case['image_path'], 'image_paths': case.get('image_paths'),
               'image_identity': case.get('image_identity'), 'options': case['options'],
               'opened': case['opened'], 'next_number': case['next_number'], 'runs': listed}
    target = Path(case['folder']) / CASE_FILE
    partial = target.with_name(CASE_FILE + '.partial')
    with open(partial, 'w', encoding='utf-8') as out:
        json.dump(content, out, indent=2, ensure_ascii=False)
    os.replace(partial, target)



def load_case(case_folder):
    # Read the case.json of an existing case folder, or None when the folder holds none. Runs that were
    # under way when the front end was closed are marked as interrupted; their files stay as they are.
    # A case.json of version 1 (before 3.5) kept no identity of its image: 'image_identity' is then None.
    path = Path(case_folder).expanduser() / CASE_FILE
    if not path.is_file():
        return None
    with open(path, encoding='utf-8') as handle:
        stored = json.load(handle)
    identity = stored.get('image_identity')
    case = {'image_path': stored.get('image_path'), 'folder': str(Path(case_folder).expanduser().resolve()),
            'image_paths': stored.get('image_paths') or [{'path': stored.get('image_path'), 'first_opened': stored.get('opened')}],
            'image_identity': identity if isinstance(identity, dict) else None,
            'options': clean_options(stored.get('options')), 'opened': stored.get('opened'), 'runs': [], 'overview': None,
            'next_number': int(stored.get('next_number') or 1)}
    for run in stored.get('runs') or []:
        if run.get('state') in ('queued', 'running'):
            run = dict(run, state='interrupted', meaning='the front end was closed before this run ended')
        case['runs'].append(dict(run, console=deque(maxlen=CONSOLE_LINES), console_total=0, process=None))
    return case



def identity_difference(kept, found):
    # What differs between the identity of the image a case keeps and that of the image opened now, in words (None
    # when nothing differs). A part one of them does not record (a raw image stores no acquisition hash) is not
    # compared, nor is the sample when it was taken in another way. The path is never compared: a moved image is
    # still the image of its case.
    kept, found = kept or {}, found or {}
    differ = [words for key, words in IDENTITY_PARTS if kept.get(key) is not None and found.get(key) is not None and kept[key] != found[key]
              and (key != 'sampled_sha256' or kept.get('sample') == found.get('sample'))]
    return ', '.join(differ) or None



def image_problem(earlier, image_path, identity):
    # Why the case of a case folder ('earlier', from load_case) cannot be opened with this image, or None when it
    # can: the folder holds no case yet, or its case keeps the identity of this image (from wherever it is opened
    # now). A case written before 3.5 kept only the path of its image: it is opened again from that path only.
    if earlier is None:
        return None
    kept_path = earlier.get('image_path') or '(no path recorded)'
    if earlier.get('image_identity') is None:
        if earlier.get('image_path') == image_path:
            return None
        return (f'this case folder holds a case made by an earlier version of OriginTrace, which kept only the path of its image '
                f'({kept_path}); it can be opened again only with the image at that path. Choose another case folder for this image')
    differ = identity_difference(earlier['image_identity'], identity)
    if differ:
        return (f'this case folder belongs to another evidence image: the case was made for {Path(kept_path).name} ({kept_path}), and '
                f'the image opened now differs from it in: {differ}. A file name says nothing about the content. Choose another case '
                f'folder for this image')
    return None



def reopen_case(earlier, image_path, identity):
    # The case of a case folder, opened again with its image (image_problem found none): the path the image is
    # opened from now joins the paths it was opened from, the identity is the one just found with the SHA-256 that
    # runs stated for it, and the last description of the case is used again. A case made before 3.5 kept no
    # identity: its image is described afresh, and its earlier runs are marked - nothing shows which image they
    # examined (each report names it), and the page does not take them for results of the files of this image.
    known = earlier.get('image_identity')
    case = dict(earlier, image_path=image_path, image_identity=dict(identity, sha256=(known or {}).get('sha256'),
                                                                   sha256_from=(known or {}).get('sha256_from')))
    if image_path not in [entry.get('path') for entry in case['image_paths']]:
        case['image_paths'] = case['image_paths'] + [{'path': image_path, 'first_opened': now()}]
    if known is None:
        for run in case['runs']:
            run['image_unverified'] = True
        case['overview'] = None
    else:
        described = next((run for run in reversed(case['runs']) if run['kind'] == 'overview' and run['state'] == 'finished'), None)
        case['overview'] = read_report(run_folder(case, described)) if described else None
    return case



def note_full_hash(case, run, report):
    # The SHA-256 of the whole image that a run states (it hashed the image, or took the hashes from the record of
    # the case) becomes part of the identity of the case's image. A later run that states another SHA-256 examined
    # another image than the one the case was made for: the run says so ('identity_warning'), and the page shows it.
    # (The sampled identity cannot exclude that; the full hash can.)
    sha256 = ((report or {}).get('evidence') or {}).get('sha256')
    identity = case.get('image_identity')
    if not sha256 or identity is None:
        return
    if identity.get('sha256') in (None, sha256):
        identity.update(sha256=sha256, sha256_from=identity.get('sha256_from') or f"run #{run['number']} ({run.get('finished')})")
    else:
        run['identity_warning'] = (f"this run examined an image whose SHA-256 is {sha256}; the case was made for an image whose SHA-256 is "
                                   f"{identity['sha256']} ({identity.get('sha256_from')}). The results of this case are not all of one image")



def new_run(case, kind, request):
    # Register a run of a case (a trace, or the description of the case) and make its folder. The run
    # is 'queued' until the worker takes it. Returns the run.
    number = case['next_number']
    case['next_number'] = number + 1
    label = request.get('label') or request.get('target') or 'Case overview'
    targets = list(request.get('targets') or []) if kind == 'batch' else None
    special = {'overview': 'overview', 'batch': f'batch_{len(targets or [])}_files'}
    name = f"{number:04d}_{special.get(kind) or safe_name(label)}"
    folder = Path(case['folder']) / 'runs' / name
    folder.mkdir(parents=True, exist_ok=False)
    if targets is not None:
        # The list a batch traces stays in its folder, as the record of what was asked (main --batch reads it).
        with open(folder / BATCH_LIST, 'x', encoding='utf-8') as out:
            out.write(''.join(target + '\n' for target in targets))
    run = {'id': f'run{number:04d}', 'kind': kind, 'number': number, 'target': request.get('target'), 'volume': request.get('volume'),
           'record': request.get('record'), 'label': label, 'folder_name': name, 'state': 'queued', 'exit_status': None,
           'meaning': None, 'queued': now(), 'started': None, 'finished': None, 'summary': None, 'command': None,
           'files': len(targets) if targets is not None else None,
           'console': deque(maxlen=CONSOLE_LINES), 'console_total': 0, 'process': None, 'cancelled': False}
    case['runs'].append(run)
    save_case(case)
    return run



def run_folder(case, run):
    # The folder of a run inside the case folder. The name is taken from the list of runs, never from a
    # request, so that no request can point outside the case folder.
    return Path(case['folder']) / 'runs' / run['folder_name']



def run_scratch(case, folder):
    # A temporary folder of its own for one run (3.5): every copy the tool makes of evidence - archives, event logs,
    # hives, browser databases, supplied files - goes there, and the front end removes it when the run has ended,
    # also when it was cancelled, which ends the tool before it can remove its copies itself. It lies in the case's
    # work folder when one is set, otherwise in the system's temporary folder - and never in the folder that holds the
    # image: a work folder there is refused by the tool (main.use_work_dir), and the run's folder inside it would have
    # passed that check and put copies of evidence beside the evidence (found in 3.5, before release). execute then
    # leaves --work-dir as the examiner gave it, and the tool refuses the run as it did before 3.5.
    base = case['options'].get('work_dir') or None
    if base and Path(base).resolve() == Path(case['image_path']).resolve().parent:
        base = None
    if base:
        Path(base).mkdir(parents=True, exist_ok=True)
    return tempfile.mkdtemp(prefix=f'origintrace_run_{Path(folder).name}_', dir=base)



def remove_scratch(path, seconds=10.0):
    # Remove a run's temporary folder. Copies of supplied evidence are made read-only by the tool and are made
    # writable first; a reader process that is still ending can hold a file for a moment (Windows), so removal is
    # tried again for a few seconds. Returns None, or a sentence saying what is left.
    deadline = time.monotonic() + seconds
    while True:
        for folder, _, names in os.walk(path):
            for name in names:
                try:
                    os.chmod(os.path.join(folder, name), stat.S_IREAD | stat.S_IWRITE)
                except OSError:
                    pass
        try:
            shutil.rmtree(path)
        except OSError as exc:
            problem = exc
        else:
            return None
        if not os.path.exists(path):
            return None
        if time.monotonic() > deadline:
            return f'its temporary folder could not be removed ({path}: {problem})'
        time.sleep(0.25)



def execute(root, case, run, lock):
    # Run one job to its end: start the process, pass its output on line by line (to the page and to
    # console.txt), then read the report it wrote. The state of the run is changed under 'lock', which
    # also guards the list of runs. The run has a temporary folder of its own (run_scratch), removed at the end.
    folder = run_folder(case, run)
    if run['kind'] == 'overview':
        command = overview_command(root, case, folder)
    elif run['kind'] == 'batch':
        command = batch_command(root, case, folder)
    else:
        command = trace_command(root, case, run, folder)
    with lock:
        if run['cancelled']:
            run.update(state='cancelled', finished=now(), meaning='cancelled before it started')
            save_case(case)
            return
    try:
        scratch = run_scratch(case, folder)
    except OSError as exc:
        with lock:
            run.update(state='failed', finished=now(), meaning=f'the run was not started: {exc}')
            save_case(case)
        return
    if '--work-dir' in command and Path(scratch).resolve().parent == Path(command[command.index('--work-dir') + 1]).resolve():
        command[command.index('--work-dir') + 1] = scratch
    environment = dict(os.environ, PYTHONIOENCODING='utf-8', PYTHONUTF8='1', PYTHONUNBUFFERED='1', TMPDIR=scratch, TEMP=scratch, TMP=scratch)
    try:
        run_process(root, case, run, lock, folder, command, environment)
    finally:
        left = remove_scratch(scratch)
        if left:
            with lock:
                run['meaning'] = (run.get('meaning') or '') + ('; ' if run.get('meaning') else '') + left
                save_case(case)



def run_process(root, case, run, lock, folder, command, environment):
    # Start the tool for one run and follow it to its end (execute): its output line by line to the page and to
    # console.txt, then its report; the state of the run is changed under 'lock'.
    with lock:
        if run['cancelled']:
            run.update(state='cancelled', finished=now(), meaning='cancelled before it started')
            save_case(case)
            return
        run.update(state='running', started=now(), command=command)
        save_case(case)
    with open(folder / OUTPUT_FILES['command'], 'w', encoding='utf-8') as out:
        json.dump({'command': command, 'started': run['started'], 'working_directory': str(root)}, out, indent=2, ensure_ascii=False)
    try:
        process = subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL, cwd=str(root),
                                   env=environment, creationflags=getattr(subprocess, 'CREATE_NO_WINDOW', 0))
    except OSError as exc:
        with lock:
            run.update(state='failed', finished=now(), meaning=f'the tool could not be started: {exc}')
            save_case(case)
        return
    run['process'] = process
    with open(folder / OUTPUT_FILES['console'], 'w', encoding='utf-8', errors='replace') as console:
        for raw in process.stdout:
            line = raw.decode('utf-8', 'replace').rstrip('\r\n')
            console.write(line + '\n')
            add_console_line(run, line)
    status = process.wait()
    process.stdout.close()
    run['process'] = None
    report = read_batch(folder) if run['kind'] == 'batch' else read_report(folder)
    with lock:
        run.update(exit_status=status, finished=now())
        if run['cancelled']:
            run.update(state='cancelled', meaning='cancelled by the examiner; what the run had written is in its folder')
        elif run['kind'] == 'overview':
            run.update(state='finished' if status == 0 and report else 'failed',
                       meaning='the case was described' if status == 0 and report else 'the case could not be described (see the run log)')
            if status == 0 and report:
                case['overview'] = report
        elif run['kind'] == 'batch':
            # A batch has ended when its batch.json is written (main.run_batch writes it after the last file); the SHA-256
            # of the image it states is that of the image every file was traced in.
            run.update(state='finished' if report else 'failed', summary=summarise_batch(report) if report else None,
                       meaning=batch_meaning(report, status))
            note_full_hash(case, run, report)
        else:
            run.update(state='finished' if report else 'failed', summary=summarise(report) if report else None,
                       meaning=EXIT_MEANING.get(status, f'the tool ended with exit status {status}'))
            note_full_hash(case, run, report)
        save_case(case)



def read_report(folder):
    # The JSON report of a run, or None when the run wrote none (or wrote something that is not JSON).
    # The report is read from the file the tool published - never from a staging file.
    # Its texts as the reports hold them (core.utils.readable_value): a report whose JSON holds an unpaired surrogate (an
    # escape such as '\\udce9', written by a build before 3.7's fifth check) is read as the reports of this build hold it.
    path = Path(folder) / OUTPUT_FILES['json']
    try:
        with open(path, encoding='utf-8') as handle:
            return readable_value(json.load(handle))
    except (OSError, ValueError):
        return None



def batch_meaning(batch, status):
    # What the exit status of a batch says: that of its files when they all ended alike, else the worst outcome among them
    # (main.run_batch) - which then holds for at least one file and not for every file. Without batch.json, what the exit
    # status of a run says.
    meaning = EXIT_MEANING.get(status, f'the tool ended with exit status {status}')
    if not batch:
        return meaning
    statuses = {item.get('exit_status') for item in batch.get('files') or [] if isinstance(item, dict)}
    return ('for every file: ' if statuses == {status} else 'for at least one file (the worst outcome among the files): ') + meaning



def read_batch(folder):
    # The batch.json of a batch run (main.run_batch), or None when the run wrote none - or wrote something that is not a
    # JSON object listing its files.
    try:
        with open(Path(folder) / BATCH_FOLDER / 'batch.json', encoding='utf-8') as handle:
            batch = json.load(handle)
    except (OSError, ValueError):
        return None
    return batch if isinstance(batch, dict) and isinstance(batch.get('files'), list) else None



def batch_file_folder(folder, position):
    # The folder of the reports of one file of a batch, found by its place in batch.json - never taken from a request - or
    # None. A folder name that is not a plain name inside the batch's folder is refused (batch.json is a file on disk).
    batch = read_batch(folder)
    item = next((entry for entry in (batch or {}).get('files') or [] if isinstance(entry, dict) and entry.get('position') == position), None)
    name = str((item or {}).get('folder') or '')
    base = Path(folder) / BATCH_FOLDER
    if not name or name in ('.', '..') or Path(name).name != name or '\\' in name or '/' in name:
        return None
    path = base / name
    if path.resolve().parent != base.resolve() or not path.is_dir():
        return None
    return path



def add_console_line(run, line):
    # One more line of the console output of a run. Only the last CONSOLE_LINES are held in memory (the whole
    # output is in console.txt of the run); 'console_total' counts every line, so that a position in the
    # output means the same line however many were dropped.
    with CONSOLE_LOCK:
        run['console'].append(line)
        run['console_total'] = int(run.get('console_total') or 0) + 1



def console_lines(folder):
    # The console output a run left in its folder, line by line (the last CONSOLE_LINES of them), for a
    # run that is no longer in memory. An empty list when the file is not there.
    return read_console(folder)[0]



def read_console(folder):
    # The last CONSOLE_LINES lines of the console output in a run's folder, and how many lines the file
    # holds in all: (lines, count). ([], 0) when the file is not there.
    try:
        with open(Path(folder) / OUTPUT_FILES['console'], encoding='utf-8', errors='replace') as handle:
            everything = handle.readlines()
    except OSError:
        return [], 0
    return [line.rstrip('\r\n') for line in everything[-CONSOLE_LINES:]], len(everything)



def restore_console(run, folder):
    # Give a run of an earlier session its console output back from its folder (nothing is held in memory
    # for it). Does nothing for a run that is under way or already has its lines.
    if run['console'] or run['state'] in ('queued', 'running'):
        return
    lines, count = read_console(folder)
    with CONSOLE_LOCK:
        run['console'].extend(lines)
        run['console_total'] = count



def cancel(run):
    # Ask a run to stop: a queued run is never started, a running one has its process ended. The files
    # it wrote so far stay in its folder; staging files (*.partial) are never taken for reports.
    run['cancelled'] = True
    process = run.get('process')
    if process is not None:
        try:
            process.terminate()
        except OSError:
            pass



def worker(app):
    # The loop of the one worker thread: take the next queued run of the case and execute it. One run at
    # a time - each reads the whole image, and two would only make each other slower.
    while not app['stopping'].is_set():
        run, case = None, None
        with app['lock']:
            case = app.get('case')
            if case is not None:
                run = next((item for item in case['runs'] if item['state'] == 'queued'), None)
        if run is None:
            app['wake'].wait(timeout=0.5)
            app['wake'].clear()
            continue
        try:
            execute(app['root'], case, run, app['lock'])
        except Exception as exc:
            # Whatever went wrong, the worker goes on with the next run. The case file is written if it
            # still can be (the case folder itself may be what is gone).
            with app['lock']:
                if run['state'] in ('queued', 'running'):
                    run.update(state='failed', finished=now(), meaning=f'{type(exc).__name__}: {exc}')
                try:
                    save_case(case)
                except OSError:
                    pass



def start_worker(app):
    # Start the worker thread of the front end (once). It ends when the front end is shut down (gui.server.shut_down
    # waits for it), or with the process: a run that is under way then is marked as interrupted when the case is
    # opened again.
    thread = threading.Thread(target=worker, args=(app,), name='origintrace-runs', daemon=True)
    thread.start()
    app['worker'] = thread
    return thread



def public_run(run, console_from=None):
    # A run as the page sees it: its outcome and summary, and - when asked - the console lines from a
    # given position on, so that the page can follow a run without fetching everything again.
    shown = {key: run.get(key) for key in RUN_FIELDS}
    if console_from is not None:
        # The state above was read BEFORE the lines: when it says the run has ended, the lines below are the
        # last there will be ('console_complete'). The page asks again until it is told so - until 3.4.0 was
        # released it stopped as soon as the run was no longer running, and missed what the tool had printed
        # since its last question: the end of the run log, with the report and the run status.
        with CONSOLE_LOCK:
            lines, total = list(run['console']), int(run.get('console_total') or 0)
        total = max(total, len(lines))
        first = total - len(lines)                # the position of the oldest line that is still held
        try:
            asked = max(int(console_from), 0)
        except (TypeError, ValueError):
            asked = 0
        start = min(max(asked, first), total)
        shown['console'] = lines[start - first:]
        shown['console_from'] = start             # the position of the first line returned
        shown['console_next'] = total             # where the next question should begin
        shown['console_dropped'] = start - asked if start > asked else 0      # asked for, no longer held in memory
        shown['console_complete'] = shown['state'] not in ('queued', 'running')
    return shown



def wait_for(run, seconds=600.0):
    # Wait until a run has ended (used by the tests and by nothing else). Returns its final state,
    # or the state it is in when the given time is up.
    limit = time.monotonic() + seconds
    while run['state'] in ('queued', 'running') and time.monotonic() < limit:
        time.sleep(0.05)
    return run['state']
