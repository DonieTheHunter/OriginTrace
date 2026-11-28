"""Writing the outputs of a run so that each of them states the final outcome (review of 3.3.0, finding G).

Until 3.4 the HTML report was written first, then the timeline files, then the JSON report. A timeline or
JSON file that could not be written made the run incomplete - after the HTML report had already been
written with the status 'complete'. Two reports of one run could then state two different outcomes.

Now nothing gets its final name before everything is known:

  1. every output is written to a staging file next to its final place (<name>.<process id>.partial);
  2. when one cannot be written, the staging files are removed, the failure becomes part of the run status,
     and the remaining outputs are written again - with that status in them;
  3. only when all of them are written does each get its final name. A final name is never taken from an
     existing file. Should that last step fail for one output, the outputs already named are taken back
     and the round starts again without it.

Every published file therefore carries the same run status and the same list of outputs, and that list
says for each requested output whether it exists. The optional output manifest (--output-manifest) names
each published file with its size and SHA-256, so that a report can later be shown to be the one the run
wrote.
"""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
from core.utils import readable_value, run_seconds


def staging_name(path):
    # Where an output is written before it is published: next to its final place, so that giving it the
    # final name is a rename inside one folder (no copy, and no half-written file under the final name).
    return f'{path}.{os.getpid()}.partial'



def move_new(staged, final):
    # Give a staged file its final name without ever replacing an existing file. Windows refuses a rename
    # onto an existing name by itself. Elsewhere a hard link is made first (that fails when the name is
    # taken) and the staging name is then removed; a file system without hard links gets a check and a rename.
    if os.name == 'nt':
        os.rename(staged, final)
        return
    try:
        os.link(staged, final)
    except FileExistsError:
        raise
    except OSError:
        if os.path.lexists(final):
            raise FileExistsError(f'{final} already exists') from None
        os.rename(staged, final)
        return
    os.unlink(staged)



def remove_quietly(path):
    # Remove a staging file, or an output of this run that is taken back. A file that is already gone or
    # cannot be removed is left: nothing of the result depends on it.
    try:
        os.unlink(path)
    except OSError:
        pass



def file_digest(path, chunk=1024 * 1024):
    # Size and SHA-256 of a written output, read back from the disk - what the manifest states is what
    # lies there, not what the program meant to write.
    digest, size = hashlib.sha256(), 0
    with open(path, 'rb') as handle:
        while True:
            piece = handle.read(chunk)
            if not piece:
                break
            digest.update(piece)
            size += len(piece)
    return size, digest.hexdigest()



def outputs_list(requested, failed):
    # The outputs of the run as every report lists them: what was asked for, under which file name, and
    # whether it was written. File names only - where the files lie on the examiner's machine is not
    # part of a report.
    errors = {path: error for _, path, error in failed}
    return [{'kind': kind, 'file_name': Path(path).name, 'state': 'not written' if path in errors else 'written',
             'error': errors.get(path)} for kind, path, _ in requested]



def manifest_content(report, staged):
    # The output manifest: the identity of the run (tool, findings digest, run status) and every published
    # output with its size and SHA-256. It cannot list itself; its own hash is printed on the console.
    files = []
    for kind, path, staging, _ in staged:
        size, digest = file_digest(staging)
        files.append({'kind': kind, 'file_name': Path(path).name, 'size': size, 'sha256': digest})
    status = report.get('run_status') or {}
    # The time of the run up to this manifest - the reports it lists included (3.5); a report cannot hold the
    # time it takes to write itself. A file of a batch gives its own time as well (main.batch_timing, 3.7).
    content = {'tool': report.get('tool'), 'schema_version': report.get('schema_version'), 'target': report.get('target'),
               'findings_sha256': report.get('findings_sha256'), 'generated_utc': report.get('generated_utc'),
               'run_status': {key: status.get(key) for key in ('state', 'exit_status', 'meaning', 'execution', 'evidence_coverage')},
               'outputs': files, 'outputs_requested': report.get('outputs'), 'run_seconds_with_outputs': run_seconds()}
    batch = (report.get('audit') or {}).get('batch')
    if batch:
        content['batch'] = {'position': batch.get('position'), 'files': batch.get('files'),
                            'file_seconds_with_outputs': round(run_seconds() - (batch.get('began_after_seconds') or 0), 1)}
    return content



def write_manifest(report, staged, staging):
    # Write the output manifest to its staging file (a NEW file). It is the last output of a round: the
    # files it lists are staged already, and a rename does not change their content.
    # Its texts as the reports hold them: a target or a file name that is not UTF-8 is written as its escape (3.7, fifth
    # check of the archive search breakdown, X3).
    with open(staging, 'x', encoding='utf-8') as out:
        json.dump(readable_value(manifest_content(report, staged)), out, indent=2, ensure_ascii=False, default=str)



def publish_outputs(report, requested, status_for, manifest_path=None):
    # Write the requested outputs so that each states the final outcome (see the module text).
    #   requested      [(kind, final path, write)], write(report, path) writes a NEW file and may return a detail;
    #   status_for     function(list of write errors) -> the run status with those failures in it;
    #   manifest_path  where the output manifest goes, or None.
    # Sets report['run_status'] and report['outputs'] to their final values and returns
    # (published, failed): [(kind, path, detail, size, sha256)] and [(kind, path, error text)].
    requested = list(requested) + ([('Output manifest', manifest_path, None)] if manifest_path else [])
    failed = []
    while True:
        gone = {path for _, path, _ in failed}
        report['run_status'] = status_for([f'{path}: {error}' for _, path, error in failed])
        report['outputs'] = outputs_list(requested, failed)
        # Every output is written from the report with every text one UTF-8 can hold (core.utils.readable_value), the
        # findings as their digest was taken: a text that is not UTF-8 - an argument, a file name, a member of an archive of
        # another system - is its escape in each, and the tool's own readers of a report can read it (3.7, fifth check of
        # the archive search breakdown, X3: the JSON report held it as '\\udce9', and the redacted copy and the front end
        # failed on it). The same object when nothing needs it.
        written = readable_value(report)
        staged, problem = [], None
        for kind, path, write in requested:
            if path in gone:
                continue
            staging = staging_name(path)
            try:
                detail = write_manifest(written, staged, staging) if write is None else write(written, staging)
                staged.append((kind, path, staging, detail))
            except Exception as exc:
                remove_quietly(staging)
                problem = (kind, path, str(exc) or type(exc).__name__)
                break
        published = []
        if problem is None:
            for kind, path, staging, detail in staged:
                try:
                    size, digest = file_digest(staging)
                    move_new(staging, path)
                    published.append((kind, path, detail, size, digest))
                except Exception as exc:
                    problem = (kind, path, str(exc) or type(exc).__name__)
                    break
        if problem is None:
            return published, failed
        # One output failed: nothing of this round stays. The outputs that already had their final name
        # were created by this run a moment ago and state an outcome that is no longer true.
        for _, path, _, _, _ in published:
            remove_quietly(path)
        for _, _, staging, _ in staged:
            remove_quietly(staging)
        failed.append(problem)
