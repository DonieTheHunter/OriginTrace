"""Start the graphical front end of OriginTrace.

    python origintrace_gui.py            (Windows: double-click OriginTrace_GUI.bat)

A window opens with a forensic browser for one evidence image: volumes and folders, the files of a
folder, a file's metadata and content, and - with "Trace origin" - where the file came from. The front
end makes no finding of its own: it runs the command-line tool (main.py) and shows its report; see the
text of the gui package.

The front end is a local web server that only this machine can reach (127.0.0.1), shown in a browser
window. With Microsoft Edge or Google Chrome installed, the window has no address bar and looks like any
other program; otherwise the default browser is used. Nothing is sent to the internet.

options:  --port N        listen on this port (default: a free one)
          --no-window     do not open a window; print the address instead
          --browser       open the default browser instead of an Edge/Chrome program window
          --image PATH --case-folder PATH    open this evidence image at once

This is a research prototype. It has not been validated on real Windows evidence, and its reports are
not statements of fitness for use in court (KNOWN_LIMITATIONS.md).
"""
from __future__ import annotations

import argparse
import os
import shutil
import subprocess
import sys
import threading
import webbrowser
from pathlib import Path

ROOT = Path(__file__).resolve().parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from gui import jobs, server  # noqa: E402

# Where Edge and Chrome are usually installed; the first one found shows the page as a program window.
WINDOWS_BROWSERS = ('Microsoft\\Edge\\Application\\msedge.exe', 'Google\\Chrome\\Application\\chrome.exe')
OTHER_BROWSERS = ('microsoft-edge', 'microsoft-edge-stable', 'google-chrome', 'google-chrome-stable', 'chromium', 'chromium-browser',
                  '/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge',
                  '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome')


def program_window_browser(windows=None):
    # The path of a browser that can show a page as a window of its own (Edge or Chrome, '--app='), or
    # None when neither is found. On Windows the usual installation folders are looked through.
    # 'windows' is for tests (the Windows branch on another system); None asks the system.
    if (os.name == 'nt') if windows is None else windows:
        for base in (os.environ.get('ProgramFiles(x86)'), os.environ.get('ProgramFiles'), os.environ.get('LocalAppData')):
            for name in WINDOWS_BROWSERS:
                if base and os.path.isfile(os.path.join(base, name)):
                    return os.path.join(base, name)
        return None
    for name in OTHER_BROWSERS:
        found = shutil.which(name) or (name if os.path.isfile(name) else None)
        if found:
            return found
    return None



def open_window(url, plain_browser=False):
    # Show the page: as a program window of Edge or Chrome when one is installed, otherwise in the default
    # browser. Returns a sentence that says what was done (or that nothing could be opened).
    program = None if plain_browser else program_window_browser()
    if program:
        try:
            subprocess.Popen([program, f'--app={url}', '--new-window'], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                             stderr=subprocess.DEVNULL)
            return f'opened in a window of {Path(program).name}'
        except OSError:
            pass
    try:
        if webbrowser.open(url):
            return 'opened in the default browser'
    except Exception:
        pass
    return 'no browser could be started: open the address above yourself'



def main(argv=None):
    # Start the server and the worker, show the page, and wait until the examiner quits (the Quit button
    # of the page, or Ctrl+C here). Returns the exit status of the program.
    parser = argparse.ArgumentParser(description='Graphical front end of OriginTrace (a local page; nothing leaves this machine).')
    parser.add_argument('--port', type=int, default=0, help='port on 127.0.0.1 (default: a free one)')
    parser.add_argument('--no-window', action='store_true', help='do not open a window; print the address')
    parser.add_argument('--browser', action='store_true', help='use the default browser instead of an Edge/Chrome program window')
    parser.add_argument('--image', help='evidence image to open at once')
    parser.add_argument('--case-folder', help='case folder for --image (default: a folder under "OriginTrace cases")')
    args = parser.parse_args(argv)
    # The lines of the start are read by people and by programs (a script that opens the page, a test): each is
    # written at once. Python holds output back when it does not go to a console, and the address would then
    # appear only when the front end ends.
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, 'reconfigure'):
            stream.reconfigure(line_buffering=True)
    app = server.make_app(ROOT)
    try:
        http = server.make_server(app, args.port)
    except OSError as exc:
        print(f'ERROR: the front end could not listen on 127.0.0.1:{args.port}: {exc}', file=sys.stderr)
        return 4
    jobs.start_worker(app)
    threading.Thread(target=http.serve_forever, name='origintrace-http', daemon=True).start()
    url = server.address(app)
    print(f"OriginTrace {app['tool']['version']} - graphical front end")
    print('Research prototype: not validated on real Windows evidence; reports are not statements of fitness for use in court.')
    # The Python that runs the front end - and every run it starts - and what it cannot load (3.5, core.install).
    print(f"Python: {app['installation']['python']}")
    for problem in app['installation']['problems']:
        print(f'WARNING (installation): {problem}')
    for warning in app['installation']['warnings']:
        print(f'NOTE (installation): {warning}')
    print(f'Address (this machine only): {url}')
    if args.image:
        try:
            server.open_case(app, {'image_path': args.image, 'case_folder': args.case_folder or ''})
            print(f"Evidence opened: {args.image}")
        except server.Refused as exc:
            print(f'The evidence could not be opened: {exc}', file=sys.stderr)
    if not args.no_window:
        print('Window: ' + open_window(url, args.browser))
    print('Leave this window open while you work. To end: the Quit button of the page, or Ctrl+C here.')
    try:
        while not app['quit'].wait(timeout=0.5):
            pass
    except KeyboardInterrupt:
        pass
    server.shut_down(app, http)
    print('Front end closed. The reports of the case are in its case folder.')
    return 0


if __name__ == '__main__':
    sys.exit(main())
