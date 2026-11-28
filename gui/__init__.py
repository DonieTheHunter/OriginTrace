"""The graphical front end of OriginTrace.

A forensic browser for one evidence image: its volumes and folders on the left, the files of a folder in
the middle, and for a selected file its metadata, its content and - after "Trace origin" - where the file
came from, with the chain of steps, the finding, the timeline and every source record.

How it is built, and why:

  * It runs on the examiner's own machine as a small local web server (Python's standard library, nothing
    else) and is used in a browser window. The server listens on 127.0.0.1 only and answers only requests
    that carry the secret of the session; nothing is sent anywhere else, and the page loads no outside
    resource.
  * It makes no finding of its own. "Trace origin" starts the command-line tool - the same main.py, with
    the options shown in the run log - and displays the JSON report it writes. A result is therefore the
    same with and without the front end, and every report, timeline and console log of a run lies in the
    case folder as a file.
  * Looking at the evidence (folders, metadata, bytes) is done with the tool's own read-only image reader.
  * Every value taken from the evidence is shown as text. A file name, a URL or a command line can
    contain anything; nothing of it is ever interpreted as markup or followed as a link.

Start it with `python origintrace_gui.py` (Windows: double-click OriginTrace_GUI.bat).

The modules:  gui.browse  read-only browsing of the image
              gui.local   folders of the examiner's machine, for the "open evidence" dialog
              gui.jobs    the runs of the command-line tool and the case folder
              gui.server  the local web server and its interface to the page
              gui/static  the page itself (HTML, style sheet, script)
"""

GUI_VERSION = '1.0'
