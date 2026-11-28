"""Audit record and reproducibility helpers.

A report has two parts. The FINDINGS are a function of the evidence and the analysis options only:
the same image and the same options give byte-identical findings. The AUDIT record describes this
particular run (who, when, where, with which build) and necessarily differs between runs.
"""
from __future__ import annotations

from datetime import datetime, timezone
import getpass
import hashlib
from importlib import metadata
import json
from pathlib import Path
import platform
import socket
import sys
from core.utils import readable_value
from core.version import LIMITATIONS_VERSION, SCHEMA_VERSION, TOOL_NAME, VERSION

# Top-level report keys that make up the reproducible findings (everything else is run metadata).
FINDINGS_KEYS = ('schema_version', 'tool', 'target', 'evidence', 'analysis_options', 'volumes', 'case', 'evidence_coverage', 'limitations')
DEPENDENCIES = ('pytsk3', 'python-evtx', 'evtx', 'regipy', 'LnkParse3', 'libewf-python', 'libscca-python',
                'py7zr', 'libpff-python')


def now_utc():
    # Current time as an ISO UTC string; used only in the audit record, never in findings.
    # Kept in one function so tests can check that findings contain no clock readings.
    return datetime.now(timezone.utc).isoformat()



def canonical_json(value):
    # Serialise with sorted keys and fixed separators so equal findings give equal bytes.
    # Non-JSON values (paths, datetimes) are rendered with str(), as in the report file.
    return json.dumps(value, sort_keys=True, separators=(',', ':'), ensure_ascii=False, default=str)



def findings_digest(report):
    # SHA-256 over the canonical form of the findings part of a report.
    # Two runs over the same evidence with the same options must print the same digest. It is taken over the findings as the
    # reports hold them (core.utils.readable_value): a text UTF-8 cannot hold (an unpaired surrogate) as its escape, every
    # other text as it is - the digest a reader computes from the JSON report is this one, and every report that holds no
    # such text has the digest it had (3.7, fourth check of the archive search breakdown, V7: such a text stopped the run
    # before any report was written; fifth check, X3: the digest was of the surrogate, the reports of its escape).
    subset = readable_value({key: report.get(key) for key in FINDINGS_KEYS})
    return hashlib.sha256(canonical_json(subset).encode('utf-8')).hexdigest()



# The tool's own code: its top-level modules and its packages. The code digest of a report covers exactly
# these files, wherever the tool lies - an unpacked release folder, or site-packages after 'pip install .'
# (where hashing every .py file next to main.py would take in every other installed package). pyproject.toml
# names the same modules and packages; tests/test_packaging.py keeps the two lists equal.
TOOL_MODULES = ('main', 'provenance', 'timeline', 'findings', 'reporting', 'html_report', 'origintrace_gui')
TOOL_PACKAGES = ('core', 'execution', 'network_downloads', 'archive_extractions', 'email_attachments', 'usb', 'gui')


# The page of the graphical front end is not Python and is part of the tool all the same: what the examiner
# sees is written by these files (3.4; they lie in gui/static).
PAGE_ENDINGS = ('.html', '.css', '.js')


def application_files(root):
    # The source files that make up the tool (TOOL_MODULES; in TOOL_PACKAGES the .py files and the files of
    # the front end's page), in a fixed order, caches excluded. This is the set whose hash identifies the
    # build that produced a report.
    root = Path(root)
    files = [root / f'{name}.py' for name in TOOL_MODULES if (root / f'{name}.py').is_file()]
    for package in TOOL_PACKAGES:
        files += [p for p in (root / package).rglob('*')
                  if p.is_file() and p.suffix in ('.py',) + PAGE_ENDINGS and '__pycache__' not in p.parts]
    return sorted(files, key=lambda p: p.relative_to(root).as_posix())



def git_commit(root):
    # Read the checked-out commit from .git without running git (the tool starts no processes).
    # Returns None when the tool is not running from a git checkout, e.g. from an unpacked release.
    git = Path(root) / '.git'
    try:
        head = (git / 'HEAD').read_text(encoding='utf-8').strip()
        if not head.startswith('ref:'):
            return head or None
        name = head.split(None, 1)[1]
        ref_file = git / name
        if ref_file.is_file():
            return ref_file.read_text(encoding='utf-8').strip() or None
        for line in (git / 'packed-refs').read_text(encoding='utf-8').splitlines():
            if line.endswith(' ' + name):
                return line.split(' ', 1)[0]
    except OSError:
        return None
    return None



def code_identity(root):
    # Identify the exact code that ran: a hash over every application source file, plus the git
    # commit when available. A changed line anywhere in the tool changes this hash.
    digest, count = hashlib.sha256(), 0
    root = Path(root)
    for path in application_files(root):
        file_hash = hashlib.sha256(path.read_bytes()).hexdigest()
        digest.update(f'{path.relative_to(root).as_posix()}\0{file_hash}\n'.encode('utf-8'))
        count += 1
    return {'code_sha256': digest.hexdigest(), 'source_files_hashed': count, 'git_commit': git_commit(root)}



def dependency_versions():
    # Installed versions of the parsing libraries; None means not installed.
    # Recorded because a different parser version can read a damaged artifact differently.
    versions = {}
    for name in DEPENDENCIES:
        try:
            versions[name] = metadata.version(name)
        except metadata.PackageNotFoundError:
            versions[name] = None
    return versions



def installation_summary():
    # What this installation could load when the run was made (3.5; core.install): the Python, every package
    # with its version, whether it loaded and why not, and the problems that were printed at the start.
    from core.install import installation_report
    report = installation_report()
    return {'python': report['python'], 'python_version': report['python_version'], 'bits': report['bits'],
            'packages': [{key: state[key] for key in ('package', 'version', 'loaded', 'error')} for state in report['packages']],
            'problems': report['problems'], 'warnings': report['warnings']}



def host_details():
    # Where the analysis ran. The account name is the operating-system login, not the examiner field.
    # Lookups that can fail on locked-down hosts fall back to None instead of stopping the run.
    try:
        account = getpass.getuser()
    except Exception:
        account = None
    try:
        hostname = socket.gethostname()
    except OSError:
        hostname = None
    return {'hostname': hostname, 'os_account': account, 'platform': platform.platform(),
            'python': sys.version.split()[0], 'python_implementation': platform.python_implementation()}



def tool_identity():
    # The fixed part of the build identity that belongs in the reproducible findings.
    # The code hash is in the audit record instead, because a comment edit must not change findings.
    return {'name': TOOL_NAME, 'version': VERSION, 'schema_version': SCHEMA_VERSION,
            'limitations_version': LIMITATIONS_VERSION}



def build_audit(root, argv, started_utc, image_path, case, modules, report):
    # Assemble the run-specific audit record once the analysis has finished.
    # Parse failures are copied here from the per-volume artifact states so they are visible in one place.
    failures = []
    for volume in report.get('volumes', []):
        if volume.get('error'):
            failures.append({'volume_offset': volume.get('offset'), 'artifact': 'volume analysis',
                             'state': 'parse_failed', 'detail': volume['error']})
        for entry in volume.get('artifact_status', []) or []:
            if entry.get('state') in ('damaged', 'incomplete', 'parse_failed', 'access_failed', 'unsupported'):
                failures.append(dict(entry, volume_offset=volume.get('offset')))
    evidence = report.get('evidence') or {}
    return {'tool': dict(tool_identity(), **code_identity(root)),
            'command': {'argv': list(argv), 'executable': sys.executable, 'working_directory': str(Path.cwd())},
            'host': host_details(), 'dependencies': dependency_versions(), 'installation': installation_summary(),
            'case': {'examiner': case.get('examiner'), 'case_id': case.get('case_id'),
                     'evidence_id': case.get('evidence_id')},
            'run': {'started_utc': started_utc, 'finished_utc': now_utc()},
            'evidence': {'image_path': str(Path(image_path).resolve()), 'image_type': evidence.get('format'),
                         'hash_method': evidence.get('hash_method'), 'sha256': evidence.get('sha256'),
                         'stored_hashes': evidence.get('stored_hashes'), 'verification': evidence.get('verification')},
            'enabled_modules': modules, 'configuration': report.get('analysis_options'),
            'parse_failures': failures, 'findings_sha256': findings_digest(report)}
