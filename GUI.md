# OriginTrace — the graphical front end

A forensic browser for one evidence image, in the manner of the file views of Autopsy or FTK Imager:
the volumes and folders on the left, the files of a folder in the middle, and for a selected file its
metadata, its content and — after **Trace origin** — where the file came from.

**What it is not.** The front end makes no finding of its own. Every trace is a run of the command-line
tool (`main.py`) with the options the examiner chose; the page shows the report that the tool wrote, and
the run log shows the exact command line. A result is therefore the same with and without the front end
(a unit test compares the findings digest of a run made through the front end with the same command typed
by hand).

**Status.** Research prototype, like the tool itself: not validated on real Windows evidence, and its
reports are not statements of fitness for use in court. The front end was driven by a script in Chromium on
Linux against the project's synthetic test image (`tests/validation/gui_check.js`; 73 steps when it is given the
E01 of the test image as well). **It has not been run on Windows in the project's validation**; on Windows it
rests on your own runs. If something does
not work there, the command line (`python main.py ...`) is unaffected.

## Start

```powershell
python -m pip install -r requirements.txt
python main.py --check-install
python origintrace_gui.py
```

`--check-install` lists what this Python can load; fix any problem it names first (README, "Install" - on Windows
in particular the event-log reader `evtx`, which `python-evtx` damages when the two are installed or removed one
after the other). The front end runs the same check when it starts: the console prints the Python it runs with,
and every problem is shown as a **bar on every screen** until it is repaired. Its title says "evidence will be left
unread" when a problem does that; a problem that only slows the runs (the event logs read with python-evtx) is an
"Installation problem", and what changes nothing yet (python-evtx installed on Windows) an "Installation note". A
front end that cannot load the event-log reader leaves every event log of the image unread: the program that created
a file can then not be named from the event that records it (downloads, mail attachments and files extracted from
archives are still traced from their own records). That is the most likely reason why a trace on the team's Windows
11 image said "Origin not established" for a file whose dropper the team had seen at work (3.4.1); whether the
image's Sysmon log records the dropper writing it will be known when it is read.

On Windows you can also double-click `OriginTrace_GUI.bat`. It uses the first of `py -3` and `python` that can load
the packages and says which one ("Python used: ..."); install the packages with that same Python. (It starts each with
CALL, so a `python` that is itself a batch file, such as a pyenv-win shim, works too. The batch file has not been run
on Windows in the project's validation.) A console window
opens and prints an address; leave it open while you work. With Microsoft Edge or Google Chrome installed, the front
end appears in a window of its own (no address bar); otherwise your default browser shows it.

| Option | Effect |
|---|---|
| `--port N` | Listen on this port of 127.0.0.1 (default: a free one). |
| `--no-window` | Do not open a window; open the printed address yourself. |
| `--browser` | Use the default browser instead of an Edge/Chrome program window. |
| `--image PATH`, `--case-folder PATH` | Open this evidence image at once. |

To end: **Quit** in the page, or Ctrl+C in the console window. Reports already written stay in the case
folder.

## Open evidence

**Open evidence…** asks for:

* the **evidence image** — a raw/dd file, or the first segment of an E01 (`Browse…` lists the folders of
  your computer; image files are shown in bold). The image is opened read-only and is never changed;
* a **case folder** — where the reports of this case go. It is created if needed and must not be the
  folder that holds the image: nothing is written beside the evidence. A folder that already holds a case
  is opened again with its earlier results **only with the image that case was made for** (since 3.5). The
  case keeps an identity of its image in `case.json` - format and media size, the volumes (start, size, NTFS
  serial number), for an E01 the size of every segment file, the acquisition hashes it stores and its case and
  evidence number, and the SHA-256 of about 4 MiB sampled over the image and of the start of each `$MFT` - and
  compares it whenever the folder is opened. The file name and the path are not compared: an image that was
  moved, or renamed, opens its case again, and the paths it was opened from are listed in the Evidence overview;
  another image is refused with what differs, whatever its name. Once a run has hashed the image, the case also
  keeps its SHA-256; a later run that states another SHA-256 is marked "other image". A case folder made before
  3.5 kept only the path of its image: it opens again only with the image at that path, its case is described
  afresh, and its earlier results are marked "image not recorded" and not taken for results of the files you
  select;
* examiner, case number and evidence item — recorded in the audit section of every report;
* **Hash the image** (on by default) and, optionally, the SHA-256 from the acquisition record. Since 3.4.1 the
  image is hashed **once per case**: the first trace reads the whole image and keeps its MD5, SHA-1 and SHA-256
  in `image_hashes.json` in the case folder; later traces take them from there while the image's files have the
  path, size and modification time they had then (`--image-hash-record`), and their reports say so. Until
  3.4.1 every trace read the whole image again - on a 68 GB image a long wait each time. "Hash it again in
  every run" in **Options…** restores that. With hashing switched off, every report says "EVIDENCE NOT
  VERIFIED".

As soon as the image is open you can look at it. In the background the tool **describes the case** (result
"Case overview"): it reads the registry, the event logs and the execution artifacts of every volume — what
it reads for every trace — and the **Evidence overview** tab then shows each volume with its drive letter
and how the letter is known, the state of every evidence source, what is known of the system clock, and
the evidence coverage of the sources read when the case is opened. A trace adds the case-wide archive member search and
the sources of the file it traces, so its coverage can differ - on a real Windows image the archive search usually leaves
it reduced (3.7, check of the wording, F2).

## The window

| Part | What it shows |
|---|---|
| **Evidence** (left, top) | The image, its volumes (drive letter once the case is described, file system) and their folders. A volume that is not NTFS can be looked at but not traced. Deleted folders are struck through. |
| **Results** (left, bottom) | Every run of this case, newest first: the verdict, its label, and how the run ended (complete / complete, reduced coverage / incomplete / cancelled). Click one to see it. |
| **File list** (right, top) | The entries of the folder: state (deleted), size, the four `$STANDARD_INFORMATION` times in UTC, the MFT record and sequence number. Click a column to sort; type in the filter to narrow; double-click a folder to open it; right-click a file for the menu. A file is named by its record **and** sequence number (as in the reports, `record-sequence`); a deleted file whose record is free still shows its last values and the reference the tool prints for it (NTFS raises the sequence number of a record when it frees it). |
| **Evidence overview** | See above. |
| **File metadata** | The record of the selected file: times, size, data streams, all attributes, and the **Mark-of-the-Web** (`Zone.Identifier`) as text. Metadata and content are read only for the record-sequence of the selected row; a record that holds another file now is refused. |
| **Hex**, **Text** | The content of the file or of one of its named streams, 4 KiB or 64 KiB at a time. Nothing of it is run or interpreted. |
| **Origin** | The result of a trace - of the file selected in the list (its run, matched by volume and record-sequence, or none: a file without a result shows no result), or of the run picked under **Results**: the verdict and its label - under it, since 3.6.1, the step that decides the label with its reason and every step with its own label, as the reports give them (steps are numbered from 0, the selected file's step first, in the front end as in the reports) - the provenance chain step by step (how it arrived, the archive it came from, the program that wrote it, the file it was copied from - since 3.6, with what each claim of the step rests on - the programs that ran when it appeared), the finding in eight parts (observations apart from inference), and the evidence sources that could not be used. |
| **Timeline** | Every event of the result with its time and the id of the record it was read from. |
| **Sources** | Every source record the result cites. |
| **Report** | The self-contained HTML report of the run, and links to save its files. |
| **Run log** | The command line of the run and the console output of the tool, while it runs and afterwards. |

## Trace a file

* **Select a file and choose "Trace origin of selected file"** (or right-click → Trace origin). The tool is
  told the volume the file lies on (`--on-volume`) and its MFT record with the sequence number of the file
  (`--record 150-2`) - also for a deleted file - so neither a file of the same name on another volume nor a
  later file in the same record is taken for it. (Until 3.5 a deleted file was traced as `--record 150`:
  whatever file that record held then.) A deleted name whose record has been given to another file since is
  not traced by its record; **Trace by name…** lists every record that still bears the name. Every volume of
  the image is still read as evidence: a file on `D:` is traced with the logs on `C:`.
* **Trace by name…** hands the tool a file name or a full path. It reads the `$MFT` of every NTFS volume and
  lists **every** matching record — also deleted files and earlier names. One is singled out only when it
  is the only match or the only one that still exists; otherwise each candidate has its own result and
  none is "the" answer.
* **Find file…** looks through the folders of the selected volume for part of a name and takes you to the
  match. (A deleted file whose folder entry is gone is not found this way; "Trace by name" finds it.) A folder it
  could not list - also one whose MFT record cannot be read - a folder of more than 20,000 entries (only the first
  20,000 are searched) and entries it could not read are counted in its note, with examples: such a search is not
  complete.
  The file list does the same for a folder: entries that could not be read are counted above the list, never left out
  without a word (until 3.5 a folder whose entries all failed looked empty).

* **Trace several files… (3.7)** takes a list - one file name or full path per line; lines that begin with `#` are left
  out, a name listed twice is traced once, at most 500 - and traces every file of it in one run, in the case opened once
  (`main.py IMAGE --batch targets.txt --batch-out files`, with the options of the case). Each file gets the report a run
  of its own gives - the same findings digest - in a folder of its own. The result of a batch is the list of its files
  with the verdict, label, run status and exit status of each; **Show** opens a file's result in the Origin, Timeline,
  Sources and Report tabs as for a run of its own, with buttons for the previous and next file and the way back to the
  list. The list of results shows a batch by what became of its files ("a record singled out for 2 (…); no record found
  for 1") and by the worst run status among them; its exit status is that of its files when they all ended alike, else
  the worst among them, and the run says which ("for every file" or "for at least one file"). A file is asked for by its
  place in the batch; the front end finds its folder in the batch's `batch.json` and serves nothing outside it. A line
  names a file as **Trace by name** does: a deleted file whose path a live file holds now is listed in that file's
  report beside it - as a superseded record when the live file took its path at its deletion, otherwise with a verdict
  of its own - the live file is singled out, and the batch's list gives its result; to trace the deleted file alone,
  trace it from its row in the file list (by its record).

**Reading a result (3.7).** The Origin tab draws the chain as a graph above the step cards: the selected file at the top,
each file it came from below it and where the chain ends at the bottom (a web address, a mail page, a program, an earlier
file or "origin not established"). Each arrow is a step, in the colour of its label, pointing from where the file came from
to the file, with what weighs on that step (conflicts, anomalies, records not established, other explanations). Selecting
a file or a step - with the mouse, or Tab and Enter - opens the card of that step. Each card lists the source records the
step cites as buttons (S1, S2 ... numbered as in the reports); a button opens the record's locator in the **Sources** tab -
the fields another tool needs to find the record again ("all fields of its locator"); what the step read from the record
(a file name, a program) is on its card. The graph is drawn by the page itself; nothing is loaded.

**A redacted copy for a demonstration (3.7).** In the **Report** tab, "Make a redacted copy for a demonstration" writes
`redacted_report.html`, `redacted_report.json` and `redacted_timeline.csv` into the run's folder (for a file of a batch,
into that file's folder), beside the record: account, computer and case names, e-mail addresses, SIDs, Outlook ids and the
values of web-address parameters are replaced by placeholders of their kind, in the forms the tool recognises - as written
and percent-encoded, and a name stored in another code page as the tool writes it (README, "A redacted copy", lists them); hashes, record numbers and times are kept, and the copy says
at its top and in its timeline that it is not the evidence record. Nothing is written while a value of a kind the tool
finds is still in the copy where the tool replaces it, as written, percent-decoded or with its byte escapes undone, or when the copy would change a
hash, a record number or a time. A name that is also a common word (`User`, `admin`, a word of the tool's sentences or of
Windows' own names) or shorter than three characters is replaced only where it was found, after its computer and, an
account, in the fields of a mail and wherever the tool repeats their texts; the copy then says how many such names still
stand in it as a word, and names typed in the field **also replace** beside the button are replaced wherever they stand.
The button stays: a copy made again - with names under **also replace**, for one - replaces the earlier one, which stays
whole when the new one is refused or cannot be put in place (a file of it open in another program). It is the command `python -m core.redact`; read the copy before you show it: a name
inside a file name or a subject is replaced only where it stands as a whole word, and data of the case the finding does
not rest on stays.

One run at a time; further runs wait. A run can be cancelled from its run log. Cancelling ends the tool and the
archive reader it started, and removes the run's temporary folder with the copies of evidence it had made (each run
has a temporary folder of its own - inside the work folder when one is set - removed however the run ends; until 3.5
a cancelled run left both behind). What the run had written to its folder in the case stays there. How a run ended is
shown as a chip and in words:

| Shown as | Meaning (exit status of the tool) |
|---|---|
| complete | every evidence source that was found was read in full (0; 1 when no record matches) |
| complete, reduced coverage | the run did all it was asked, but a source that is present could not be read in full (7). The Origin tab names the sources. On a real Windows image this is the usual outcome — Windows ships archives in formats the tool does not read — and it is no failure of the run |
| partial | only a page of the matching records was analysed (6) |
| incomplete | part of what was asked could not be done (4) |
| stopped | the image's hash differs from the acquisition hash; nothing was analysed (3) |

## The case folder

```
<case folder>/
  case.json                          the image (its identity, the paths it was opened from), the options and the list of runs
  runs/0001_overview/                the description of the case
  runs/0002_<file name>/
      report.json   report.html      the reports of the run
      timeline.csv  timeline.jsonl   the timeline, one event per row
      outputs.json                   each output with its size and SHA-256
      console.txt   command.json     what the tool printed; the command line
  runs/0003_batch_<n>_files/         a batch (3.7)
      targets.txt                    the files asked for, one per line
      files/batch.json               every file with its verdict, label, run status, exit status and findings digest
      files/timeline_all.csv         the timelines of all its files
      files/001_<file name>/ ...     the reports of each file, as a run of its own writes them
      console.txt   command.json
```

Everything is an ordinary file; nothing is kept anywhere else. The front end can be closed at any time and
the case opened again later.

## Options

**Options…** sets the options of the runs started from then on. Each is an option of the command line
(`README.md` explains them); every report records the options it was made with.

| In the dialog | Command-line option |
|---|---|
| Hash the image (off) | `--skip-image-hash` |
| Hash it again in every run (off: once per case) | without / with `--image-hash-record <case folder>/image_hashes.json` |
| Acquisition SHA-256 / SHA-1 / MD5 | `--expected-sha256`, `--expected-sha1`, `--expected-md5` |
| Examine the image although its hash differs | `--allow-integrity-failure` |
| Examiner, case number, evidence item | `--examiner`, `--case-id`, `--evidence-id` |
| Leave out … (nine evidence sources) | `--skip-sysmon`, `--skip-security-evtx`, `--skip-prefetch`, `--skip-registry-execution`, `--skip-shell-items`, `--skip-execution`, `--skip-email`, `--skip-mailbox-scan`, `--skip-zip-scan` |
| Association window | `--association-window` |
| Sysmon log, exported event logs, mail stores | `--sysmon-evtx`, `--extra-evtx`, `--mailbox` |
| Work folder | `--work-dir` (since 3.5 each run gets a temporary folder of its own inside it, removed when the run ends; the folder that holds the image is refused) |
| Read archives inside the main process … | `--archive-reader-in-process` (not for untrusted evidence) |

## How it is built, and what that means for safety

* The front end is a small web server on your own machine (Python's standard library; no extra package)
  and a page. It listens on **127.0.0.1 only**. Each start makes a new secret; the window is opened with
  it, and every request must carry it, be addressed to the server by its own name and — if it changes
  anything — come from the page itself. Another program or web page on your machine that does not know the
  secret gets no answer.
* The page loads **nothing from outside**: no fonts, no scripts, no images. Nothing is sent to the internet.
* **Every value from the evidence is shown as text.** File names, URLs, command lines and report texts are
  never interpreted as markup, and a URL from the evidence is never a link. The HTML report is shown in a
  frame that cannot run scripts.
* Looking at the image uses the tool's own read-only reader. Requests can only name a volume and a record
  of the open image, or a run of the open case; they cannot name a path on your machine to read.
* The folder dialogs list the names, sizes and dates of the folders of your machine — nothing is opened
  until you choose.
* This is protection against accidents and against other pages in your browser. It is **not** a hardened
  product: examine untrusted evidence on an isolated machine, as `KNOWN_LIMITATIONS.md` advises for the
  tool itself.

## Limits

* One image per case; one run at a time; every trace reads the whole case again (as the command line does), except the
  files of one batch (**Trace several files…**), which share one reading.
  On a large image the first trace also hashes the whole image (later ones use the kept hashes), and every
  trace reads the event logs, the registry and the MFT of every volume again: expect minutes per trace, not
  seconds. The run log shows the time since the run began in front of every step, how far a long step has come,
  and at its end the steps that took longest.
* On Windows, install the fast event-log reader (`README.md`, "Install"): with `python-evtx` a large Security
  or Sysmon log takes tens of minutes to hours, and every trace reads it again (the files of one batch read it once).
* The file list shows the first 3,000 entries of a folder (use the filter) and reads at most 20,000. A folder of more
  entries says so above the list (since 3.5); the filter and "Find file" see only the entries read, "Trace by name"
  reads every record of the volume.
* The run log follows the console output of a run to its last line. Of a very long output (a file name
  that hundreds of records match) it holds the last 2,000 lines and says how many earlier ones it passed
  over; the whole output is always in `console.txt` of the run.
* The times in the file list are `$STANDARD_INFORMATION` times as stored; a program can set them. The
  report of a trace says which times a conclusion rests on.
* A deleted name whose MFT record has been given to another file since is marked "record reused" and shows
  no size, times, metadata or content - they would be the other file's - and it is not traced by its record.
  (Until 3.5 the marker could not appear, and the metadata and content of the other file were shown.) The
  Sleuth Kit that pytsk3 20260715 brings (4.15) lists such names only from the slack of a folder's index, and
  only when their `$FILE_NAME` times lie before 2020: on many images none appears.
* The identity a case keeps of its image is a sample: two images that agree in size, layout, serial numbers
  and the sampled places (two acquisitions of one disk can) are told apart only by the SHA-256 of the whole
  image, which the case keeps from its first hashed run - a later hashed run that states another one is
  marked "other image". With hashing switched off there is nothing to compare.
* Not tested: Windows, macOS, Firefox and Safari, images of real systems, very large folders, two front
  ends on one case folder at once (do not do that).

## If something does not work

| What happens | What to do |
|---|---|
| No window opens | Copy the address the console printed into Edge or Chrome on the same machine, or start with `--browser`. |
| "open the address that the program printed" | The page was opened without the secret (for example from the browser history). Use the address of the current start. |
| The image cannot be opened | The message says why (format, encryption, no file system). `python main.py IMAGE --list-partitions` gives the same answer on the command line. |
| A run ends as "incomplete" or "failed" | Read its run log; the last lines say what could not be done. |
| The page says the front end does not answer | The console window was closed. Start the front end again and open the case folder again. |

Screenshots of the front end on the synthetic test image are in `docs/gui/`.
