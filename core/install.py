"""What this installation of OriginTrace can read: every package the tool uses, loaded or not, and why not.

    python main.py --check-install          (or: python -m core.install)

Added in 3.5. The team's first run of 3.4.1 on Windows read none of the event logs of a 68 GB image: the
package that reads them could not be loaded, the report said "no EVTX parser is installed" among other
sources that were not read in full, and nothing said where it would be seen that the installation was at
fault (core.evtx keeps the reason now). The same check runs at the start of every run (main.py) and of the
front end (origintrace_gui.py, gui.server), and it names the Python it ran with: "py -3" and "python" can
be two different installations on one Windows computer, and packages installed with one are not seen by the
other.
"""
from __future__ import annotations

import importlib
import platform
import sys

from core.evtx import CASE_FOLDING

# Every package the tool uses: the module that is imported (and the name in it that must exist - an 'evtx'
# folder whose __init__.py was removed still imports, as an empty namespace), the name pip knows it under,
# what the tool reads with it, and whether a run needs it ('required') or runs without it and says what it
# skipped ('optional'). python-evtx is optional: requirements.txt installs it beside evtx except on Windows, and
# it reads the logs only when evtx cannot be loaded (review of 3.5: it was 'required, not on Windows', and its
# absence beside a working evtx was a problem while a broken evtx beside it was none).
PACKAGES = (
    ('pytsk3', None, 'pytsk3', 'the file systems of the image (NTFS)', 'required'),
    ('pyewf', None, 'libewf-python', 'E01 images (raw/dd images are read without it)', 'required'),
    ('regipy', None, 'regipy', 'registry hives', 'required'),
    ('LnkParse3', None, 'LnkParse3', 'shortcut files', 'required'),
    ('evtx', 'PyEvtxParser', 'evtx', 'event logs: Sysmon, Security, Office Alerts', 'required'),
    ('Evtx.Evtx', None, 'python-evtx', 'event logs, second reader (about a hundred times slower; not on Windows)', 'optional'),
    ('pyscca', None, 'libscca-python', 'Prefetch, second reader', 'optional'),
    ('pypff', None, 'libpff-python', 'PST/OST mail stores', 'optional'),
    ('py7zr', None, 'py7zr', '7z archives', 'optional'),
)
# What is lost when a required package cannot be loaded, said once in the list of problems, and whether a run then
# leaves evidence unread (an E01 is refused outright, which is seen at once; a raw image is read in full).
LOST = {
    'pytsk3': ('no image can be read at all', True),
    'libewf-python': ('E01 images are refused (raw/dd images are read)', False),
    'regipy': ('no registry hive is read: drive letters, USB history, BAM, Shimcache and Amcache are missing', True),
    'LnkParse3': ('no shortcut is read', True),
}
REPAIR = 'python -m pip install -r requirements.txt - with the Python that runs OriginTrace'
# What is lost while the event logs are left unread, and what is not (review of 3.5: "no program can be named as the
# one that wrote a file" was said while the same report named the browser that downloaded it). Said by the problem
# above and by the sentence of every report of such a run (core.limitations.reader_sentences).
UNREAD_LOGS = ('the program that created a file cannot be named from the event that records it (Sysmon event 11); downloads, '
               'mail attachments and files extracted from archives are still traced from their own records')



def package_state(module, attribute, name):
    # Import one package and say how it went: {'package', 'module', 'version', 'loaded', 'error'}. The
    # version is what pip records; a package recorded as installed can still fail to load.
    from core.evtx import installed_version
    state = {'package': name, 'module': module, 'version': installed_version(name), 'loaded': False, 'error': None}
    try:
        loaded = importlib.import_module(module)
        if attribute is not None:
            getattr(loaded, attribute)
    except Exception as exc:
        state['error'] = f'{type(exc).__name__}: {exc}'
        return state
    state['loaded'] = True
    return state



def installation_report(windows=None):
    # The Python that runs the tool and the state of every package in PACKAGES, with the problems that
    # change what a run can read. Nothing here reads evidence; the report is the same for every case.
    windows = sys.platform in CASE_FOLDING if windows is None else windows
    packages = []
    for module, attribute, name, purpose, need in PACKAGES:
        state = package_state(module, attribute, name)
        state.update(purpose=purpose, need=need, needed_here=need == 'required')
        packages.append(state)
    found = problem_list(packages, windows)
    return {'python': sys.executable, 'python_version': platform.python_version(), 'bits': 64 if sys.maxsize > 2 ** 32 else 32,
            'platform': sys.platform, 'packages': packages, 'problems': [sentence for sentence, _ in found],
            'unread': any(unread for _, unread in found), 'warnings': warnings(packages, windows)}



def problems(packages, windows=None):
    # The sentences an examiner must see before trusting a run (problem_list without the flags).
    # A run prints them first and last; --check-install ends with 1 when there is one.
    return [sentence for sentence, _ in problem_list(packages, windows)]



def problem_list(packages, windows=None):
    # The problems of this installation as (sentence, whether a run leaves evidence unread because of it): a required
    # package that does not load, the event-log reader in particular (core.evtx.reader_problem), and evtx failing while
    # python-evtx reads the logs - every log is then read, about a hundred times slower. Every required package that
    # does not load is a problem, so "no problem" means that every one loads (review of 3.5: a broken evtx beside a
    # working python-evtx gave "No problem found" and exit status 0).
    from core.evtx import EVTX_REPAIR, evtx_backend, reader_problem, reader_state
    windows = sys.platform in CASE_FOLDING if windows is None else windows
    out, said = [], set()
    for state in packages:
        if state['package'] in LOST and not state['loaded']:
            lost, unread = LOST[state['package']]
            out.append((f"{state['package']} is {how_not_loaded(state)}: {lost}. Repair: {REPAIR}.", unread))
            said.add(state['package'])
    reader = reader_problem(windows)
    if reader:
        out.append((reader[0].upper() + reader[1:] + ' Until then the event logs of every image are left unread: ' + UNREAD_LOGS
                    + '.', True))
        said.add('evtx')
    elif evtx_backend() == 'python-evtx':
        out.append((reader_state('evtx', errors=True) + ': every event log is read with python-evtx, about a hundred times '
                    f'slower (a large log can take hours). Repair: {EVTX_REPAIR}.', False))
        said.add('evtx')
    for state in packages:
        if state['needed_here'] and not state['loaded'] and state['package'] not in said:
            out.append((f"{state['package']} is {how_not_loaded(state)}: {state['purpose']} cannot be read. Repair: {REPAIR}.", True))
    return out



def how_not_loaded(state):
    # A package that did not load, in words: installed (with pip's version) but not loadable, with the error of the
    # import, or not installed at all.
    # Used in the problems only: the findings of a run never hold the error, whose text names folders of this computer.
    if state['version']:
        return f"installed ({state['version']}) but cannot be loaded ({state['error']})"
    return 'not installed'



def warnings(packages, windows=None):
    # What does not change what a run reads but will, when the installation is changed: python-evtx on Windows shares
    # its folder with evtx there and breaks it when either is installed or removed after the other. Said with the
    # problems, but neither a problem of the run nor a reason for --check-install to end with 1 (review of 3.5).
    windows = sys.platform in CASE_FOLDING if windows is None else windows
    by_name = {state['package']: state for state in packages}
    if windows and (by_name.get('python-evtx') or {}).get('version'):
        return ['python-evtx is installed. On Windows and macOS it shares a folder with evtx (Evtx and evtx are one name '
                'there): installing or removing either one damages the other. Remove it with python -m pip uninstall -y '
                'python-evtx, then python -m pip install --force-reinstall --no-deps evtx==0.15.0.']
    return []



def check_text(report):
    # The installation report as lines for a console: the Python, one line per package, the problems.
    # Printed by --check-install, and the problems alone at the start of a run and of the front end.
    lines = [f"Python: {report['python']} ({report['python_version']}, {report['bits']}-bit, {report['platform']})"]
    for state in report['packages']:
        if state['loaded']:
            word = 'loaded'
        elif state['version']:
            word = 'NOT LOADED'
        else:
            word = 'not installed' if not state['needed_here'] else 'MISSING'
        shown = f"{state['package']} {state['version'] or ''}".rstrip()
        lines.append(f"  {shown:<28} {word:<14} {state['need']:<10} {state['purpose']}")
        if state['error'] and (state['version'] or state['needed_here']):
            lines.append(f"  {'':<28} {state['error']}")
    if report['problems']:
        lines.append('Problems:')
        lines += [f'  - {problem}' for problem in report['problems']]
    if report.get('warnings'):
        lines.append('To know:')
        lines += [f'  - {warning}' for warning in report['warnings']]
    if not report['problems']:
        lines.append('No problem found: every required package loads.')
    return lines



def main(argv=None):
    # Print the installation report and end with 0 when every required package loads, 1 otherwise.
    # 'python -m core.install' from the tool's folder; main.py offers the same as --check-install.
    from core.version import VERSION
    report = installation_report()
    print(f'OriginTrace {VERSION} - installation check')
    for line in check_text(report):
        print(line)
    return 1 if report['problems'] else 0



if __name__ == '__main__':
    sys.exit(main())
