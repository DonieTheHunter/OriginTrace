# OriginTrace 3.7.0 — User Manual

**OriginTrace** works out *where a file on a Windows disk image came from*: give it a disk image and a file,
and it reconstructs the chain of steps that brought the file there.

> [!IMPORTANT]
> OriginTrace is a **research prototype**. It has been tested, but it is not yet ready for commercial use.

The examples and screenshots in this manual come from the project's small, synthetic test disk image
(`OT_TEST.dd`), whose user account is called `Sam`. The commands call it `C:\Evidence\FORENSIC.dd`; the
screenshots were made on Linux, so their paths begin with `/`. The test image is not shipped with the tool: use
your own image, and your file names, paths and results will differ.

In a command, text in angle brackets, such as `<repository URL>`, is a placeholder: replace it, brackets
included, with your own value; in samples of the tool's output, it stands for a value the tool fills in. New to
the terms? [Section 11](#11-glossary) explains them.

*[Appendix A](#appendix-a--project-overview) holds the project overview and [Appendix B](#appendix-b--the-graphical-front-end) the full description of the graphical front end.*

---

## 1. About OriginTrace

### 1.1 What it does

On Windows, the answer to "where did this file come from?" is rarely recorded in one place: browsers, the file
system, Sysmon, mail clients and Windows itself each hold part of the story ([section 2.3](#23-evidence-the-tool-reads)),
and each record can mislead when it is read alone. OriginTrace joins these records and walks back from your file
step by step ([section 1.3](#13-how-a-trace-works)). For each file in the chain it decides how that file arrived:
[section 7.3](#73-what-each-kind-of-step-means) lists the kinds of step, each with an example verdict.

Every result comes with a **confidence label** on every step ([section 7.2](#72-the-four-confidence-labels)),
a **finding in eight parts** ([section 7.4](#74-the-eight-part-finding)), a **timeline** of the records it rests
on ([section 7.7](#77-sources-and-the-timeline)), the **evidence sources that could not be read**
([section 7.6](#76-evidence-sources-and-gaps)) and a **run status** ([section 5.9](#59-exit-statuses)).

All NTFS volumes of an image are examined as **one case**: a record on the system volume about `D:\Work\a.csv`
is used for the file on the volume that was `D:`, never for a file with the same path on another volume.

### 1.2 What it does not do

* It does **not** change the evidence. The image is opened read-only and is never written.
* It does **not** guess: when the records do not support a conclusion, it says so
  ([section 7.3](#73-what-each-kind-of-step-means)).
* It does **not** replace a forensic suite. It answers one question — the origin of a file — and the examiner
  remains responsible for checking the records each result cites.
* It does **not** read every Windows artifact (see [section 10](#10-limitations)).

### 1.3 How a trace works

```text
 disk image (raw/dd or E01) + the file to trace
        │
        ▼
 open the image, hash it, find every NTFS volume
        │
        ▼
 read the evidence of every volume
        │
        ▼
 find every file record that matches the name or path you gave
        │
        ▼
 for each match: decide how it arrived  ──►  does that step have a source on the image
        ▲                                     (an archive, a program, an earlier file)?
        └──────────── yes: continue with the source ◄─────┘
                      no: stop (origin outside the host, or no more evidence)
        │
        ▼
 report
```

---

## 2. Before you start

### 2.1 System requirements

| | Requirement |
|---|---|
| **Operating system** | Windows 10 or 11, or Linux; 64-bit. macOS is not tested. |
| **Python** | 3.10 or later, 64-bit; on Windows, 3.12 or 3.13 |
| **Browser** (front end only) | Edge (part of Windows), Chrome or Chromium; otherwise your default browser |
| **Disk space** | Room for your reports and for temporary copies of artifacts: event logs, browser databases, archives ([section 5.7](#57-archives-work-folder-and-limits)) |
| **Memory** | A few GB free for large images. |
| **Network** | Only for the installation. The tool itself sends nothing to the internet. |

**How long a trace takes varies**: from seconds on a small test image to minutes on a full disk image (a trace of
a 64 GiB Windows 11 image, hashed in an earlier run, took about two and a half to three minutes). It depends on
the size of the image, how many event logs and archives it holds, and the computer's memory (RAM).

### 2.2 Supported evidence

| Evidence | Supported? |
|---|---|
| Raw / dd image (`.dd`, `.raw`, `.img`, single file) | Yes |
| E01 (Expert Witness Format), single or split (`.E01`, `.E02` …) — give the `.E01` file | Yes (needs `libewf-python`) |
| GUID (GPT) and MBR partition tables, 512- and 4096-byte sectors | Yes |
| NTFS volumes | Yes |
| FAT, exFAT, ReFS volumes | Listed, not analysed |
| BitLocker or other encrypted volumes | Not opened: decrypt the volume first, or image it unlocked |
| VMDK, VHD/VHDX, QCOW2, L01/Lx01 | Refused ([section 9](#9-troubleshooting)) |
| AFF4, AD1 | Not recognised |

OriginTrace was written for **Windows 10 and 11**. Older Windows versions are read where the parsers know their
formats, but the rules were not checked against them.

### 2.3 Evidence the tool reads

| Area | Artifacts |
|---|---|
| File system | `$MFT` (with extension records), `$UsnJrnl:$J` change journal, Recycle Bin `$I` records, `Zone.Identifier` streams (Mark-of-the-Web) |
| Browsers | Download histories of Chrome, Edge, Brave, Vivaldi, Opera (Chromium) and Firefox |
| Event logs | Sysmon Operational (events 1, 2, 11, 15, 23, 26), Security (4688, 4689, 4719, 1102, 4616), Office Alerts |
| Execution | Prefetch, Amcache, Shimcache, BAM |
| Interaction | Shortcuts (`.lnk`), Jump Lists, Office registry records (TrustRecords, File MRU) |
| E-mail | Outlook attachment caches (classic and new Outlook), mail stores (`.eml`, `.msg`; PST/OST with an optional package, [section 3](#3-installation)) |
| Archives | ZIP, TAR, gz/bz2/xz; 7z with an optional package ([section 3](#3-installation)) — matched by the content (SHA-256) of their members |
| Context | USB registry keys, drive letters (`MountedDevices`), the time zone |

> [!TIP]
> **Sysmon makes the biggest difference.** Only Sysmon event 11 records *which program wrote a file*. Without
> Sysmon, OriginTrace can still trace downloads, e-mail attachments, archive extractions and copies from their
> own records, but it can name a program only as a *lead* ([section 7.3](#73-what-each-kind-of-step-means)).

---

## 3. Installation

You need **Python** (version: [section 2.1](#21-system-requirements)) and **Git**. On Windows, install Python from
[python.org](https://www.python.org/downloads/windows/) and tick **"Add python.exe to PATH"** in its installer;
install Git from [git-scm.com](https://git-scm.com/). On Debian, Ubuntu or Kali, run
`sudo apt install git python3-venv`.

Then, in PowerShell or a terminal, clone the repository (`<repository URL>` is the address of the project's
GitHub page) and install the packages; on Linux, run `python3 -m venv .venv` and `. .venv/bin/activate` after
`cd OriginTrace`:

```powershell
git clone <repository URL> OriginTrace
cd OriginTrace
python -m pip install -r requirements.txt
python main.py --check-install
```

The check ends with **"No problem found: every required package loads."** In every new window, `cd` into this
folder first (on Linux, then run `. .venv/bin/activate`). Three optional packages add features: `libpff-python`
(PST/OST mail stores), `py7zr` (7z archives) and `libscca-python` (a second Prefetch reader); install them the
same way, for example `python -m pip install py7zr`.

> [!WARNING]
> On Windows, do not install `python-evtx`: it breaks the event-log reader `evtx`
> ([section 9](#9-troubleshooting) has the repair).

---

## 4. Using the graphical front end

The front end is a forensic browser for one evidence image. It makes **no finding of its own**: every trace is a
run of the command-line tool with the options you chose, and gives the same result with and without the front end.

### 4.1 Starting and stopping

On Windows, double-click `OriginTrace_GUI.bat` in the tool's folder; on any system, run `python origintrace_gui.py`.
A console window opens, and the front end, a local web page, appears in a window of Edge or Chrome without an
address bar. **Leave the console window open** while you work: it is the program the window talks to. To stop,
click **Quit** (or press Ctrl+C in the console window). Every value from the evidence (file names, URLs, command
lines) is shown as text, never run.

![The front end before any evidence is open](docs/images/gui-01-start.png)

*The front end at start; an installation problem would also be shown in the bar under the buttons.*

### 4.2 Opening evidence

Click **Open evidence…** and fill in:

| Field | What to enter |
|---|---|
| **Evidence image** | The disk image ([section 2.2](#22-supported-evidence)). **Browse…** lists the folders of your computer; image files are shown in bold. |
| **Case folder** | Created if needed; it **must not be the folder that holds the image**. |
| **Examiner**, **Case number**, **Evidence item** | Go into the audit record ([section 5.8](#58-audit-record)). |
| **Hash the image** | On by default ([section 5.4](#54-evidence-integrity-and-hashing)). |
| **Acquisition hash** | Optional but recommended: the SHA-256 from the acquisition record ([section 5.4](#54-evidence-integrity-and-hashing)). |

![The Open evidence dialog](docs/images/gui-02-open-evidence.png)

*Opening an image (on Windows, for example `C:\Evidence\OT_TEST.dd` with the case folder `C:\Cases\OT_TEST`).*

**Reopening a case.** A case folder that already holds a case opens again — with its earlier results — **only
with the image that case was made for**. The case keeps an identity of its image (size, volumes, serial
numbers, samples of its content) and compares it whenever the folder is opened. An image that was moved or
renamed opens its case again; a different image is refused with what differs.

As soon as the image is open you can browse it. In the background the tool **describes the case** (the result
"Case overview"): it reads the registry, event logs and execution artifacts of every volume. The **Evidence
overview** then shows each volume with its drive letter and how the letter is known, the state of every
evidence source, what is known about the system clock, and the evidence coverage.

![The Evidence overview tab](docs/images/gui-03-evidence-overview.png)

*The Evidence overview tab.*

### 4.3 The window

| Part | What it shows |
|---|---|
| **Buttons** (top) | Open evidence, Trace origin of selected file, Trace by name, Trace several files, Find file, Evidence overview, Options, Limitations, Close case, Quit. |
| **Evidence** (left, top) | The image, its volumes (with drive letters once the case is described) and their folders. Deleted folders are struck through. A volume that is not NTFS can be browsed. |
| **Results** (left, bottom) | Every run of this case, newest first: the verdict, its label and how the run ended. Click one to see it again. |
| **File list** (right, top) | The entries of the folder: state (deleted), size, the four `$STANDARD_INFORMATION` times in UTC, and the MFT record and sequence number. Click a column to sort, type in **Filter this folder…** to narrow the list, double-click a folder to open it, right-click a file for its menu. |
| **Tabs** (right, bottom) | *Case:* Evidence overview. *Selected file:* File metadata, Hex, Text. *Result:* Origin, Timeline, Sources, Report, Run log. |

### 4.4 Looking at a file

Click a file in the file list:

* **File metadata** — its times, size, data streams and all attributes, and its **Mark-of-the-Web**
  (`Zone.Identifier`) as text.
* **Hex** and **Text** — its content (or that of one of its named streams), 4 KiB or 64 KiB at a time.

![File metadata of a downloaded file](docs/images/gui-04-file-metadata.png)

*The metadata of a downloaded PDF with its Mark-of-the-Web: zone 3 (Internet), the page that linked to it
(`ReferrerUrl`) and the address it came from (`HostUrl`).*

### 4.5 Tracing a file

There are three ways to choose what to trace:

* **Trace origin of selected file** (or right-click → *Trace origin*) traces the file selected in the list: the
  tool is told the volume and the exact MFT record and sequence number of the file, also for a deleted file.
* **Trace by name…** hands the tool a file name or a full path ([section 5.2](#52-choosing-the-file-to-trace)).
* **Find file…** looks through the folders of the selected volume for part of a name and takes you to the
  match. (A deleted file whose folder entry is gone is not found this way; *Trace by name* finds it.)

While the tool runs, the **Run log** shows its console output; **Command line of this run** unfolds its exact
command line. One run at a time; further runs wait in line. A run can be **cancelled** from its run log, which
also removes its temporary copies of evidence.

![The Run log while a trace runs](docs/images/gui-05-run-log.png)

*The Run log during a trace.*

### 4.6 Reading a result in the front end

When the run ends, the **Origin** tab opens. It shows the result as a report does
([section 7](#7-reading-a-report)), and draws **the chain as a graph**: the selected file at the top, each file it
came from below it, and where the chain ends at the bottom (a web address, a mail page, a program, an earlier file,
or *origin not established*). Each arrow is one step, in the colour of its label, with what weighs on it
(conflicts, anomalies, other explanations). Click an arrow or a file to open the card of its step; the card's
buttons `S1`, `S2` … open the cited records in the Sources tab.

![The Origin tab after a trace](docs/images/gui-06-origin.png)

*The Origin tab for `document.exe`.*

![The chain as a graph](docs/images/gui-07-chain-graph.png)

*The chain of the worked example ([section 7.8](#78-worked-example)) as a graph.*

![A step card](docs/images/gui-08-step-card.png)

*The card of step 0.*

The other result tabs:

| Tab | Shows |
|---|---|
| **Timeline** | Every event of the result in time order (UTC): the event, what recorded it, a note, and the id of the record it was read from. Type in **Filter the events…** to narrow the list. The step of each event is in the timeline CSV (column `step`, [section 6.4](#64-timelines)). |
| **Sources** | Every source record the result cites, with its locator ([section 7.7](#77-sources-and-the-timeline)). |
| **Report** | The self-contained HTML report, links to save every output file, and the redacted-copy button. |

![The Timeline tab](docs/images/gui-09-timeline.png)

*The Timeline tab.*

![The Sources tab](docs/images/gui-10-sources.png)

*The Sources tab.*

![The Report tab](docs/images/gui-11-report.png)

*The Report tab.*

How a run ended is shown as a chip in the Results list. A finished trace shows its run status
([section 5.9](#59-exit-statuses)); the other chips are:

| Chip | Meaning |
|---|---|
| **cancelled** | You cancelled the run. |
| **waiting**, **running** | The run is queued or under way. |
| **described** | The case overview is ready. |
| **failed** | The run could not be started, or the tool ended without a report; read the run log. |
| **interrupted** | The front end was closed before the run ended. |

### 4.7 Tracing several files at once

**Trace several files…** traces a list of files in one run, as a batch does on the command line
([section 5.5](#55-tracing-several-files-in-one-run-batch)):

1. Click **Trace several files…**.
2. Enter one file name or full path per line (at most 500 files).
3. Click **Trace all**.

![The Trace several files dialog](docs/images/gui-12-batch-dialog.png)

*The Trace several files dialog.*

The result lists the files with the verdict and label of each. **Show** opens a file's result in the Origin,
Timeline, Sources and Report tabs, with buttons for the previous and next file and the way back to the list.

![The results of a batch](docs/images/gui-13-batch-results.png)

*The result of a batch.*

### 4.8 Making a redacted copy for a demonstration

To show a result to others without the personal values of the system it describes, open the run's **Report**
tab and click **Make a redacted copy for a demonstration**. The front end writes `redacted_report.html`,
`redacted_report.json` and `redacted_timeline.csv` into the run's folder (for a file of a batch, into that
file's folder). Account and computer names, e-mail addresses, SIDs, Outlook ids and case fields are replaced by
placeholders such as `<user-1>`, `<host-1>`, `<email-1>`, and so are the values of web-address parameters and
fragments of eight or more characters and every value of a token parameter (`code`, `token`, `sig` …). Hashes,
record numbers and times are kept. The copy says at its top that it is not the evidence record.

> [!CAUTION]
> **Read a redacted copy before you show it.** An account, computer or case name that is also a common word
> (`User`, `admin` …) or shorter than three characters is replaced only where it was found — its profile folder,
> its own fields, the fields of a mail — and stays everywhere else; the copy says how many such names remain.
> Type them into the **also replace** field (separated by commas), where every name is replaced wherever it
> stands, and make the copy again. A name inside a file name or a subject is replaced only where it stands as a
> whole word, and case data that the finding does not rest on (for example the Office lists of recent files)
> stays in the copy.

### 4.9 Options

**Options…** sets the options of the runs started from then on. Each one is a command-line option
([section 5](#5-using-the-command-line)).

![The Options dialog](docs/images/gui-14-options.png)

*The Options dialog.*

| In the dialog | Command-line option |
|---|---|
| Hash the image (off) | `--skip-image-hash` |
| Hash it again in every run | Off (the default): `--image-hash-record <case folder>/image_hashes.json`. On: no hash record. |
| Acquisition SHA-256 / SHA-1 / MD5 | `--expected-sha256`, `--expected-sha1`, `--expected-md5` (only while *Hash the image* is on) |
| Examine the image although its hash differs | `--allow-integrity-failure` |
| Examiner, case number, evidence item | `--examiner`, `--case-id`, `--evidence-id` |
| Leave out … (nine evidence sources) | The nine `--skip-…` options ([section 5.6](#56-choosing-the-evidence-sources)) |
| Association window | `--association-window` |
| Sysmon log, exported event logs, mail stores | `--sysmon-evtx`, `--extra-evtx`, `--mailbox` |
| Work folder | `--work-dir` |
| Read archives inside the main process … | `--archive-reader-in-process` |

### 4.10 The case folder

Everything the front end keeps is an ordinary file in the case folder:

```text
<case folder>/
  case.json                        the image (identity, paths it was opened from), the options, the runs
  image_hashes.json                the hashes of the image, kept for later runs
  runs/0001_overview/              the description of the case
  runs/0002_<file name>/
      report.json  report.html     the reports of the run
      timeline.csv timeline.jsonl  the timeline, one event per row
      outputs.json                 each output with its size and SHA-256
      console.txt  command.json    what the tool printed; the command line
  runs/0003_batch_<n>_files/       a batch
      targets.txt                  the files asked for, one per line
      files/                       the reports of the batch, as on the command line
      console.txt  command.json
```

---

## 5. Using the command line

### 5.1 Syntax

```text
python main.py IMAGE TARGET [options]
python main.py IMAGE --batch FILE --batch-out FOLDER [options]
python main.py IMAGE --list-partitions
python main.py --check-install
```

* `IMAGE` — the disk image ([section 2.2](#22-supported-evidence)).
* `TARGET` — the file to trace ([section 5.2](#52-choosing-the-file-to-trace)).
* `python main.py --help` lists every option.

### 5.2 Choosing the file to trace

**Full path or name.** Give the full path with its drive letter whenever you know it: the file is then looked
for on that volume only, and the file that exists at that path is "the" selected file. A bare name is searched
on every volume, deleted files and earlier names included: a record is singled out when it is the only match or
the only one that still exists; otherwise each match gets its own result and none is preferred.

```powershell
python main.py "C:\Evidence\FORENSIC.dd" "C:\Users\Sam\Downloads\Quarterly_Report_Q3.pdf" --html "C:\Cases\out\q3_by_path.html"
python main.py "C:\Evidence\FORENSIC.dd" "Quarterly_Report_Q3.pdf" --html "C:\Cases\out\q3_by_name.html"
```

The console says how many records matched and which one was singled out, and why:

```text
Candidates: 1 matching record(s); 1 analysed
  Singled out: MFT 281474976710797 - it is the only record that matches
```

**Narrowing the matches.**

| Option | Use it to … |
|---|---|
| `--record REFERENCE` | Analyse only this MFT record among the matches: give it with a hyphen (`141-1`), as one number (`281474976710797`) or as a record number; the form `141:1` is refused. Use it to trace one deleted file. |
| `--sha256 HEX` | Analyse only the matching records whose content has this SHA-256. |
| `--on-volume BYTES` | Analyse only the matches on the NTFS volume at this byte offset; every volume is still read as evidence. |
| `--offset BYTES` | Examine **only** the file system at this byte offset; records on other volumes are then not available. |
| `--candidate-limit N`, `--candidate-offset M` | Page through a very large set of matches (by default all are analysed): skip the first M, then analyse at most N (`--candidate-limit 1 --candidate-offset 1` analyses the second match). When the page leaves matches out, the run ends as *partial* (exit status 6); a page that holds every match ends as it would without these options. |

If `--record`, `--sha256` or `--on-volume` leaves none of the matches, nothing is analysed, yet the run ends with
exit status 0: `run_status.state` in the JSON report reads `complete`, `run_status.target_found` reads `true`,
and the console says "the selected file was found". The console also reads
`Candidates: N matching record(s); 0 analysed` and lists each match as `NOT ANALYSED: … not selected by the
analyst (…)`. A script should add up `candidate_selection.analysed` over the entries of `volumes` in the JSON
report and treat 0 as nothing traced.

**Listing the volumes.** `--list-partitions` prints every volume the tool can open, with its byte offset,
whether it is NTFS, and its label; use the offsets with `--on-volume` or `--offset`. A partition the tool cannot
open (an empty Microsoft reserved partition, a BitLocker volume) is not in this list; a trace names it near the
top of its output as `Partition at byte … NOT ANALYSED: <reason>`.

```text
Readable volume: offset=1048576 bytes | non-NTFS | EFI system partition
Readable volume: offset=84934656 bytes | NTFS | Basic data partition
Readable volume: offset=554696704 bytes | NTFS | Recovery
Readable volume: offset=621805568 bytes | NTFS | Basic data partition
```

### 5.3 Writing reports

The console always shows the full result. To keep it, add any of these outputs. Each must be a **new** file in a
folder that exists: OriginTrace refuses to overwrite a file (exit status 2) or to write over the image, and a report
that cannot be written ends the run as *incomplete* (exit status 4). Give every report a full path: a name without
a folder is written into the current folder, which after the installation is the tool's own folder.

| Option | Writes |
|---|---|
| `--html FILE` | A self-contained HTML report: no scripts and no external resources, so it is safe to open and to archive. |
| `--json FILE` | The complete report as JSON — everything the tool found, for scripts and archiving. |
| `--timeline-csv FILE` | The timeline of every analysed match, one row per event, for a spreadsheet or timeline viewer. |
| `--timeline-jsonl FILE` | The same timeline, one JSON object per line, for scripts. |
| `--output-manifest FILE` | A list of every output of the run with its size and SHA-256, the run status and the findings digest. |

```powershell
python main.py "C:\Evidence\FORENSIC.dd" "C:\Users\Sam\Downloads\project_files\docs\budget_2026.xlsx" `
  --html "C:\Cases\out\budget_full.html" --json "C:\Cases\out\budget_full.json" `
  --timeline-csv "C:\Cases\out\budget_full.csv" --output-manifest "C:\Cases\out\budget_full_outputs.json" `
  --examiner "Examiner A" --case-id "CASE-001" --evidence-id "EV-01"
```

(The backtick `` ` `` continues a PowerShell command on the next line; in bash use `\`.)

### 5.4 Evidence integrity and hashing

By default every run reads the whole image, hashes it and prints the hashes it computed: for a raw/dd image
its SHA-256 (plus its MD5 when you give `--expected-md5` and its SHA-1 when you give `--expected-sha1`; with
`--image-hash-record` all three are computed and kept), for an E01 the MD5, SHA-1 and SHA-256 of its media data.
What the reports say about integrity depends on what the hashes are compared with:

| Situation | Every report says | Options |
|---|---|---|
| You give the acquisition hash, and it matches | **verified** | `--expected-sha256 HEX` (or `--expected-sha1`, `--expected-md5`) |
| The hash was taken from a hash record of an earlier run | **verified with a hash from an earlier run** | `--image-hash-record FILE` with an expected hash |
| No acquisition hash to compare with (a raw image stores none) | **EVIDENCE NOT VERIFIED** | — |
| You skipped hashing (faster) | **EVIDENCE NOT VERIFIED** | `--skip-image-hash` |
| The hash differs | **FAILED** (exit status 3) | — |
| The hash differs, and you examine it anyway | every report is marked (exit status 5) | `--allow-integrity-failure` |

For an E01, the MD5 and SHA-1 stored in it at acquisition count as acquisition hashes too: they are compared
with values recomputed from its media data. When they match, every report says **verified** without any
`--expected-…` option; when one differs, the run stops with exit status 3, as with a given hash that differs.
The stored, given and computed values are each reported apart.

**Repeated runs on a large image.** Hashing a large image dominates a run. With `--image-hash-record FILE`, the
first run hashes the image and keeps the hashes in `FILE`; later runs reuse them while the image's files have
the same path, size and modification time, and every report says when the hashes were computed (an example is in
[section 8.2](#82-work-faster-on-a-large-image)).

Keep the hash record with the case: anyone who can change it can change what later reports say about the hashes.

### 5.5 Tracing several files in one run (batch)

Write the files to trace into a text file — one full path or file name per line; empty lines and lines beginning
with `#` are left out, and a line that repeats an earlier one is traced once. Save the list as UTF-8, which is
Notepad's default. For example `C:\Cases\files.txt`:

```text
# Files to trace on the case image (one per line)
C:\Users\Sam\Downloads\project_files\docs\budget_2026.xlsx
C:\Users\Sam\Downloads\Quarterly_Report_Q3.pdf
C:\Users\Sam\AppData\Local\Temp\TS4F2A.tmp\helper_core.dll

C:\Users\Sam\Downloads\project_plan.docx
C:\Users\Sam\Documents\document.exe
```

Then give it with `--batch` and a **new** folder for the reports:

```powershell
python main.py "C:\Evidence\FORENSIC.dd" --batch "C:\Cases\files.txt" --batch-out "C:\Cases\reports" --image-hash-record "C:\Cases\FORENSIC_hashes.json"
```

The image is opened and its evidence read **once**, and each file gets the same report — the same findings
digest — that a run of its own would give. The console ends with a summary:

```text
Batch: 5 file(s) traced; reports in C:\Cases\reports (batch.json, timeline_all.csv with 100 event(s)); ...
    1. C:\Users\Sam\Downloads\project_files\docs\budget_2026.xlsx: Extracted from an archive that was downloaded by a browser [directly recorded] (exit status 0)
    2. C:\Users\Sam\Downloads\Quarterly_Report_Q3.pdf: Browser download [corroborated] (exit status 0)
    3. C:\Users\Sam\AppData\Local\Temp\TS4F2A.tmp\helper_core.dll: Created by ToolSetup.exe, which was itself downloaded [directly recorded] (exit status 0)
    4. C:\Users\Sam\Downloads\project_plan.docx: Email attachment: saved in Outlook (classic) [corroborated] (exit status 0)
    5. C:\Users\Sam\Documents\document.exe: Written by explorer.exe as a copy of nothing.exe (...) [inferred] (exit status 0)
```

A name that matches several records with none singled out has no single verdict: its line reads
`<name>: no record analysed (exit status 0)` although every match was analysed — open its `report.html`, or
read `records_analysed` in `batch.json`. A name that matches nothing reads `no record analysed (exit status 1)`.

The reports folder holds:

```text
C:\Cases\reports\
  batch.json                 each file: verdict, label, run status, exit status, records analysed, digest
  timeline_all.csv           the timelines of all files in one table
  001_budget_2026.xlsx\      report.json, report.html, timeline.csv, timeline.jsonl, outputs.json
  002_Quarterly_Report_Q3.pdf\
  ...
```

* `--batch` cannot be combined with a target on the command line, `--record`, `--sha256` or the single-run
  output options (`--json`, `--html`, …).
* The exit status of a batch is that of its files when they all agree; otherwise the first of 4, 7, 6 and 1
  that one of them has.

### 5.6 Choosing the evidence sources

**Leaving sources out.** A source you leave out is listed as a gap in every report
([section 7.6](#76-evidence-sources-and-gaps)).

| Option | Leaves out |
|---|---|
| `--skip-sysmon` | The Sysmon log (disk artifacts only) |
| `--skip-security-evtx` | The Security log (process starts, clock changes); it can be large |
| `--skip-prefetch` | Prefetch files |
| `--skip-registry-execution` | BAM, Shimcache and Amcache |
| `--skip-shell-items` | Shortcuts and Jump Lists |
| `--skip-execution` | All execution evidence (no program is associated with a file in time) |
| `--skip-email` | All e-mail-attachment evidence |
| `--skip-mailbox-scan` | The search of PST/OST/`.msg`/`.eml` files in the image |
| `--skip-zip-scan` | The archive search: faster, but archives are then found only through marks, command lines or browser rows |

**Adding evidence from outside the image.** Each file you give is hashed (SHA-256) before the analysis, read
from a private copy, and listed in every report:

| Option | Adds |
|---|---|
| `--sysmon-evtx FILE` | A Sysmon log exported from the machine, used **instead of** the one in the image |
| `--extra-evtx FILE` | An exported Security or Office Alerts log (repeatable) |
| `--mailbox FILE` | An exported PST/OST/`.msg`/`.eml` mail store (repeatable) |

**Association window.** `--association-window SECONDS` (default 120) sets how long before a file's creation a
program start still counts as close in time.

### 5.7 Archives, work folder and limits

| Option | Effect |
|---|---|
| `--work-dir DIR` | Folder for the temporary copies of artifacts (default: the system temporary folder). It is created if needed. The tool makes its temporary folders (`origintrace_…`) in it and removes them when it is done with them (the folder itself stays); the front end gives each run a folder of its own there. It must not be the folder that holds the image. |
| `--archive-budget-mb N` | Total size of non-ZIP archives copied out and hashed (default 2048 MiB); ZIP archives are read through their directory and have no limit. Archives left out are listed. |
| `--archive-decompress-budget-mb N` | How much hashing archive members may decompress per volume (default 4096 MiB). |
| `--archive-batch N` | Archives (other than ZIP) that one reader process reads one after the other (default 64). The results do not depend on it. |
| `--archive-reader-in-process` | Read archives inside the main process when the separate reader process cannot be started. **Not for untrusted evidence**; every report says so. |
| `--usn-max-mb N` | Read only the newest N MiB of the change journal (default 0: all). Flagged as a limitation. |

### 5.8 Audit record

`--examiner NAME`, `--case-id ID` and `--evidence-id ID` are written into the audit section of every report,
together with the tool's version and code hash, the start and end times and the time taken; the JSON report also
keeps the command line, the host, the library versions and the time of every step.

### 5.9 Exit statuses

Scripts can rely on the exit status:

| Exit status | Run status | Meaning |
|---|---|---|
| **0** | complete | The analysis is complete and the selected file was found (also when `--record`, `--sha256` or `--on-volume` left no match to analyse: [section 5.2](#52-choosing-the-file-to-trace)). |
| **1** | complete | The analysis is complete; no file record matches. When a source could not be read in full, such a run ends with 7 instead, and `run_status.target_found` in the JSON report is `false`. |
| **2** | — | The command line was not valid (also: an output file that already exists). |
| **3** | stopped | The image failed verification; **nothing was analysed** ([section 5.4](#54-evidence-integrity-and-hashing)). |
| **4** | incomplete (no report when no volume can be opened) | Part of what was asked could not be done: the image could not be opened or read in full, a volume could not be analysed, a BitLocker volume was left out, a supplied evidence file could not be read, or a report could not be written. |
| **5** | the one it reached | The image failed verification and was examined at your request ([section 5.4](#54-evidence-integrity-and-hashing)). |
| **6** | partial | Only a page of the matching records was analysed (`--candidate-limit` / `--candidate-offset`). |
| **7** | complete with reduced evidence coverage | The run went to its end, but an evidence source that is present could not be read in full; the report names the sources. |

> [!NOTE]
> **On a real Windows image, expect exit status 7**: such images hold archives in formats the tool does not read
> ([section 10](#10-limitations)). This is not a failure of the run.

```powershell
python main.py "C:\Evidence\FORENSIC.dd" "a.pdf" --json "C:\Cases\out\a_status.json"
echo "exit status: $LASTEXITCODE"
```

### 5.10 A redacted copy from the command line

```powershell
python -m core.redact "C:\Cases\reports\005_document.exe\report.json" "C:\Cases\demo"
```

writes `report.json`, `report.html` and `timeline.csv` into the new folder `C:\Cases\demo`, with the values of
the system replaced by placeholders ([section 4.8](#48-making-a-redacted-copy-for-a-demonstration)):

```text
Redacted copy written to C:\Cases\demo (replaced: 1 user, 1 sid, 1 host). It is not the evidence record.
```

| Option | Effect |
|---|---|
| `--also VALUE` | Also replace this value wherever it stands (repeatable); the **also replace** field of the front end. |
| `--addresses` | Also replace IP addresses. |
| `--strict` | Also replace volume serial numbers, GUIDs and device instance ids. |

Always make the copy from the original report; a copy is never redacted again.

---

## 6. Output files

### 6.1 The console

The console shows the progress of every step (with the time since the run began), then per volume the state of
every evidence source, the matching records, and for each result the verdict, the chain, the finding, the
chain of events and the numbered sources. It ends with the hashes of the outputs, the time taken and the run
status. A trimmed example:

```text
ORIGIN (SELECTED FILE): MFT 281474976710802 [allocated]
  Verdict: Extracted from an archive that was downloaded by a browser  [DIRECTLY RECORDED]
  The label is decided by step 0 (budget_2026.xlsx: extracted from archive): directly recorded: one record of
           the extraction (zone_identifier); the member hash records the other part of the statement ...
  Steps: 0 budget_2026.xlsx: extracted from archive [directly recorded]; 1 project_files.zip: acquired via
           browser download [corroborated]

  Chain (selected file -> origin):
  [0] C: /Users/Sam/Downloads/project_files/docs/budget_2026.xlsx
        extracted from archive  [directly recorded: member_hash, sysmon_extractor, zone_identifier]
        archive: /Users/Sam/Downloads/project_files.zip
        extractor: Windows Explorer (C:\Windows\explorer.exe)
        evidence: S21, S14, S2, S23, S20
  [1] C: /Users/Sam/Downloads/project_files.zip
        acquired via browser download  [corroborated: browser_db, sysmon, zone_identifier]
        browser: Google Chrome
        source URL: https://drive-usercontent.example.org/download/project_files.zip
        earlier names: project_files.zip.crdownload
        evidence: S5, S11, S10, S12, S24, S22, S4, S8

  Chain of events (UTC) - the S-number points to the source list below:
    2026-10-28 09:31:05.300  [1] Google Chrome history  Google Chrome download started: https://... -> C:\Users\Sam\Downloads\project_files.zip  {S4}
    2026-10-28 09:31:05.328  [1] Sysmon EID 11          chrome.exe created or overwrote C:\Users\Sam\Downloads\project_files.zip.crdownload  {S5}
    2026-10-28 09:31:09.775  [1] USN journal            Renamed 'project_files.zip.crdownload' -> 'project_files.zip'  {S8}
    ...
Run status: complete - the analysis is complete and the selected file was found (exit status 0)
Evidence coverage: full
```

### 6.2 The HTML report

The HTML report holds the same content as the console in one file, with the audit record and the limitations;
[section 7](#7-reading-a-report) explains each part.

![An HTML report](docs/images/report-html.png)

*The top of an HTML report.*

### 6.3 The JSON report

The main sections of the JSON report:

| Section | Holds |
|---|---|
| `tool`, `schema_version` | The tool version and the report format version |
| `evidence`, `image_sha256` | The image, its hashes and the integrity state (`evidence.integrity`) |
| `analysis_options` | The options of the run |
| `volumes` | Per volume: the matching records, the evidence read, and per match the `origin` (verdict, chain, timeline, sources, finding) |
| `case` | The image as a whole: each volume's identity and drive letter, the evidence index, clock changes, time zones |
| `evidence_coverage`, `run_status` | Which sources were read in full, and the outcome of the run with its exit status |
| `limitations` | The limitations that apply to this run, as a list of statements: first those about this run itself (for example the integrity notice when the image is not verified, or the sources not read in full), then those of every report. Their version is in `tool.limitations_version`. |
| `findings_sha256` | A digest of the findings: the same evidence and options give the same digest |
| `audit` | The audit record ([section 5.8](#58-audit-record)) |

### 6.4 Timelines

The columns of the timeline CSV are:

`time_utc`, `time_as_recorded`, `event`, `source`, `flag`, `step`, `step_kind`, `step_file`, `source_id`,
`source_artifact`, `source_lies_in`, `volume_offset`, `candidate_mft_reference`, `candidate_singled_out`,
`verdict`, `label`, `target`, `findings_sha256`.

In the CSV, a text that begins with `=`, `+`, `-` or `@` gets a leading apostrophe so that a spreadsheet does
not run it as a formula; the JSONL file holds every text exactly.

---

## 7. Reading a report

### 7.1 The verdict and the chain

The **verdict** is one sentence that says how the file arrived and, walking back, how its source arrived — for
example *Extracted from an archive that was downloaded by a browser*. Under it, the report names **the step that
decides the label** and lists **every step with its own label**.

The **chain** lists the steps from the selected file (step 0) to the origin. For each step it gives what it
states, the evidence families it rests on, the records (`S` numbers), notes, and *why this label*. A step can
carry **claims**, each with its own label and basis — for a copy, for example, that a program wrote the file,
that its content is that of the earlier file, and that it was copied from it.

### 7.2 The four confidence labels

| Label | Meaning |
|---|---|
| **corroborated** | Two or more independent kinds of evidence, each able to show the relationship, agree. |
| **directly recorded** | Exactly one kind of evidence records the relationship. |
| **inferred** | No record states it; a pattern of records supports it, or a record ties a program to the file (a *lead*, [section 7.3](#73-what-each-kind-of-step-means)). |
| **indeterminate** | No evidence, conflicting evidence, several explanations equally supported, or nothing but closeness in time. |

**A chain carries the weakest label of its steps.** A copy is at most *inferred*, because nothing on a disk
records that a file was copied; a step that names the program that created a file is at most *directly
recorded*.

### 7.3 What each kind of step means

| Step | Established by | Example verdict |
|---|---|---|
| **Browser download** | A browser's history row for the path, a Mark-of-the-Web with the file's address, and Sysmon events of the browser writing it. | *Browser download* |
| **E-mail attachment** | Identical content in a mail store or attachment cache, a webmail attachment address, a mail client recorded writing the file, Office registry records, or a save by new Outlook from an Outlook on the web page. | *Email attachment: saved in Outlook (classic)* |
| **Archive extraction** | A member of identical content in an archive, **plus** a record of the extraction: a Mark-of-the-Web that names the archive, or the recorded write (Sysmon event 11) of a dedicated extractor such as 7zG, tar, WinRAR or Expand-Archive. Explorer's write is cited but not counted, because Explorer also copies and moves files (nor is that of 7-Zip's file manager, unless its command line names the archive). A chain that ends at an archive whose own arrival is not established is at most *inferred*. | *Extracted from an archive that was downloaded by a browser* |
| **Created by a program** | Sysmon event 11 naming the process, with the change journal's record of the creation. The program's own file is checked and traced in turn. | *Created by ToolSetup.exe, which was itself downloaded* |
| **Copy of an earlier file** | An earlier file with the same SHA-256 and last-write time that existed when the copy was made. | *Written by explorer.exe as a copy of nothing.exe …* |
| **Lead** | A program tied to the file by a record (its command line, its Prefetch trace or a Jump List names the file) that ran when the file appeared. | *Created shortly after P ran (not established that P created the file)* |
| **Coincidence in time** | Nothing but the time connects a program with the file. The verdict names no program; it is listed as *potentially related activity*. | *Origin not established; one program ran close to that time …* |
| **Origin not established** | The evidence does not support a conclusion; the report lists what was missing. | *Origin not established* |

### 7.4 The eight-part finding

Every result is also laid out as a **finding** in eight parts, so that what was observed is never mixed with what
was concluded:

1. **Observations** — how many dated and undated records were observed (listed in the chain of events).
2. **Inference** — the conclusion, step by step.
3. **Supporting evidence** — per step, the evidence families and their source numbers.
4. **Contradicting evidence** — records that disagree with a step.
5. **Anomalies** — something unexpected beside a step, with what it bears on (for example a creation time
   earlier than the journal's record of the creation, or a change of the system clock).
6. **Alternative explanations** — what the records leave open.
7. **Limitations** — the sources that were not available, and what the sources used cannot show.
8. **Confidence** — the label and the step that decides it.

### 7.5 The integrity statement

The top of every report states the integrity of the evidence ([section 5.4](#54-evidence-integrity-and-hashing)).
*EVIDENCE NOT VERIFIED* does not mean that something is wrong with the image — only that the tool could not
check that it is the evidence as acquired.

### 7.6 Evidence sources and gaps

Every evidence source ends in one of nine states: **analysed**, **analysed, no results**, **absent**,
**unsupported**, **damaged**, **incomplete**, **parse failed**, **access failed** and **skipped**. Only the first
two say anything about the system; the other seven are **gaps**. Gaps are listed in the report and attached to
each finding they bear on, and **nothing is concluded from the lack of records in a gap**: a missing or silent
Sysmon log is never read as "no program ran", and "none found" in a finding means *not found in the sources that
were read*, never *excluded*.

### 7.7 Sources and the timeline

Every line of the chain of events points to a numbered source (`S1`, `S2` …). The source list gives each
record's **locator** — the MFT record and sequence number, the journal USN, the event record id, the database
row, the registry key or the archive member — so that you can find the record again with another tool. Source
ids say where a record lies: `vol@<byte offset>/<record>` for a record of the image, `file:<name>/<record>` for
a record of a file you gave on the command line.

All times are in **UTC**, except the times of members inside archives: these are shown as stored, in the local
time of the computer that made the archive. The report also gives the time zone of each Windows installation and
any recorded changes of the system clock.

### 7.8 Worked example

Tracing `C:\Users\Sam\Documents\document.exe` on the test image gives:

> *Written by explorer.exe as a copy of nothing.exe (the copy and its source are inferred: identical content
> and last-write time); origin of nothing.exe: Created by notworm.exe, which was extracted from a
> browser-downloaded archive* — **inferred**

| Step | What it states | Label | Why |
|---|---|---|---|
| 0 | `document.exe`: copied from `Downloads\bundle\nothing.exe` | inferred | No record states a copy; the content and last-write time are those of `nothing.exe`, which existed earlier. |
| 1 | `nothing.exe`: created by `notworm.exe` | directly recorded | Sysmon event 11 names the process; the journal records the creation. |
| 2 | `notworm.exe`: extracted from `bundle.zip` | directly recorded | A Mark-of-the-Web naming the archive (one record of the extraction); identical member content. |
| 3 | `bundle.zip`: downloaded with a browser | corroborated | The browser history, Sysmon and the Mark-of-the-Web agree. |

---

## 8. Common tasks

### 8.1 Verify the image against the acquisition hash

```powershell
python main.py "C:\Evidence\FORENSIC.E01" "a.pdf" --expected-sha256 <acquisition SHA-256> --html "C:\Cases\out\a_verified.html"
```

The reports then say whether the image matches ([section 5.4](#54-evidence-integrity-and-hashing)).

### 8.2 Work faster on a large image

```powershell
python main.py "C:\Evidence\FORENSIC.dd" "a.pdf" --image-hash-record "C:\Cases\FORENSIC_hashes.json" --work-dir "D:\ot_work" --html "C:\Cases\out\a_fast.html"
```

`D:\ot_work` stands for a folder on a large, fast drive; `--image-hash-record` is explained in
[section 5.4](#54-evidence-integrity-and-hashing). To trace many files, use a batch
([section 5.5](#55-tracing-several-files-in-one-run-batch)).

### 8.3 Use logs exported from the live system

If the Sysmon or Security log was exported from the computer (for example when it is no longer in the image):

```powershell
python main.py "C:\Evidence\FORENSIC.dd" "a.pdf" --sysmon-evtx "C:\Cases\exports\Sysmon.evtx" --extra-evtx "C:\Cases\exports\Security.evtx" --html "C:\Cases\out\a_exported_logs.html"
```

---

## 9. Troubleshooting

| Problem | Cause and solution |
|---|---|
| `--check-install` shows `evtx` as **not loadable**, or every event log is listed as not read (Windows) | `python-evtx` damaged the event-log reader. Repair it with the Python that runs the tool: `python -m pip uninstall -y python-evtx`, then `python -m pip install --force-reinstall --no-deps evtx==0.15.0`, then `python main.py --check-install`. |
| Packages are installed but the tool cannot load them | Two Pythons: the packages went into another one. Run `python main.py --check-install` — it prints the Python it uses — and install with exactly that command. |
| `main.py: error: Report already exists. Choose a new report filename.` (exit 2) | Choose another name ([section 5.3](#53-writing-reports)). |
| `--batch needs --batch-out`, or `--batch-out must name a folder that does not exist yet.` (exit 2) | Give `--batch-out` a new folder ([section 5.5](#55-tracing-several-files-in-one-run-batch)). |
| `--batch: 'utf-8' codec can't decode byte 0xff …` (exit 2) | The list of files was saved as UTF-16 (Windows PowerShell's `>` or `Out-File` write it). Save it again as UTF-8 in Notepad, or write it with `Set-Content -Encoding UTF8`. |
| `--work-dir: … cannot be used: …` (exit 2) | The work folder cannot be made or written: its drive does not exist, or you may not write there. Choose a folder on an existing drive, or leave `--work-dir` out. |
| Exit status 3, "EVIDENCE INTEGRITY FAILURE" | Check that you gave the right acquisition hash and the right image ([section 5.4](#54-evidence-integrity-and-hashing)). |
| Exit status 1, "no file record matches the target" (or 7: [section 5.9](#59-exit-statuses)) | Check the spelling, try the bare file name, or browse the image in the front end. |
| Exit status 4 and "Unable to open image … No such file or directory" | The path to the image is wrong. Check it, for example with `Test-Path "C:\Evidence\FORENSIC.dd"` in PowerShell. |
| Exit status 4 and "No readable filesystem found" | The file is not a disk image (for example a renamed or unconverted file), its volumes are encrypted, or `--offset` names no file system. The `Details:` part of the message names each partition and why it could not be opened (for example `BitLocker-encrypted volume`). |
| Exit status 4 and "… images are not supported" | Convert it to a raw (dd) image first, for example `qemu-img convert -f vmdk -O raw disk.vmdk disk.dd` (`-f vpc` for VHD, `-f vhdx`, `-f qcow2`); changing its extension is not a conversion. An L01/Lx01 file holds files, not a disk, and cannot be converted. |
| Front end: no window opens | Copy the address the console printed into a browser on the same computer, or start the front end with `python origintrace_gui.py --browser` (your default browser). |
| Front end: "open the address that the program printed" | The page was not opened with the whole address the console printed this time (for example from the browser history). Open that address. |
| Front end: the page says the front end does not answer | The console window was closed. Start the front end again and open the case folder again. |
| Front end: the case folder is refused | Choose a new folder ([section 4.2](#42-opening-evidence)). |
| A run takes very long | See [section 8.2](#82-work-faster-on-a-large-image). |

The run log of the front end and `console.txt` in each run folder hold the complete console output; its last
lines say what could not be done.

---

## 10. Limitations

The most important limitations:

* **Validation.** The tool's results were measured on synthetic disk images built by the project, against a
  recorded ground truth. It has not been validated on a real Windows system: the team's own traces on the image
  of a Windows 11 virtual machine have no recorded ground truth. Nobody outside the project has examined the tool.
* **Records can be altered.** Timestamps can be set by programs and logs can be edited; a consistent forgery
  across several records is not detected.
* **Identical content** is not proof of origin: several archives or files can hold the same content. When
  nothing recorded tells them apart, all are listed and none is chosen.
* **Not read:** registry transaction logs (a hive marked dirty is reported as read in part), the Amcache
  inventory databases, `$LogFile`, Volume Shadow Copies, RecentDocs,
  UserAssist, ShellBags, SRUM, Security events 4663/5140/5145, BITS jobs, PowerShell logs and history,
  cloud-sync and chat clients, Thunderbird mail stores, RAR/CAB/ISO/VHD contents, browser caches and session
  files, the entry records of the new-Outlook (WebView2) cache, Windows Search and thumbnail caches, memory and
  the page file.
* **Front end:** tested by a script in Chromium on Linux against the synthetic test image; not validated on
  Windows or in Edge, Firefox or Safari. If it does not work for you, use the command line.

---

## 11. Glossary

| Term | Meaning |
|---|---|
| **NTFS** | The file system of Windows disks. |
| **Volume / partition** | A part of a disk with a file system of its own. Windows gives most data volumes a drive letter (`C:`, `D:`); system partitions such as the EFI and Recovery partitions have none. |
| **`$MFT`** (Master File Table) | The NTFS table with one record per file: its names, times, size and data. |
| **MFT record and sequence number** | The number of a file's entry in the `$MFT`, and a counter that NTFS raises each time the entry is freed for reuse. Together (`141-1`) they name one file, so that a later file in the same entry is not taken for it. The tool also prints them as `141:1`, or as one number, the MFT reference (`MFT 281474976710797` is record 141, sequence 1). |
| **`$UsnJrnl:$J`** (change journal) | The NTFS journal of changes to files: creations, renames, writes, deletions. |
| **Mark-of-the-Web** (`Zone.Identifier`) | A small stream that browsers, mail clients and extractors attach to files from the internet, naming the zone and often the source address. |
| **Sysmon** (System Monitor) | A Microsoft Sysinternals service that logs process starts (event 1), file creations (event 11), stream writes (event 15) and more. |
| **Prefetch, Amcache, Shimcache, BAM** | Windows records that show that a program ran or was present — not what it wrote. |
| **Shortcut (`.lnk`), Jump List** | Records that a file was opened through the shell or an application — not where it came from. |
| **Raw / dd image** | A sector-by-sector copy of a disk in one file. |
| **E01** (Expert Witness Format) | A compressed forensic image format that stores acquisition hashes and case data. |
| **Hash (MD5, SHA-1, SHA-256)** | A fingerprint of a file's content: the same content always gives the same hash. |
| **Acquisition hash** | The hash of the evidence recorded when it was acquired; comparing it proves the image is unchanged. |
| **Step / hop** | One link of the chain: how one file arrived from its source. |
| **Evidence coverage** | Whether every evidence source that is present was read in full. |
| **Exit status** | The number a program returns when it ends ([section 5.9](#59-exit-statuses)). |
| **UTC** | Coordinated Universal Time. |
| **PATH** | The list of folders Windows searches for a command such as `python`. |

---

## 12. Getting help

Run `python main.py --check-install` and read [Troubleshooting](#9-troubleshooting); the appendices go deeper.

When you report a problem, include the output of `--check-install`, the command line, and the console output or
`report.json`.

---

## Appendix A — Project overview

**OriginTrace — file origin tracing for Windows NTFS images**

OriginTrace takes a raw/dd or E01 disk image and a file (full path or just the name), finds every
matching MFT record, and works out **how that file arrived on the system**:

* **Browser download** — the file was written by Edge/Chrome/Brave/Vivaldi/Opera/Firefox;
* **Email attachment** — opened or saved from a mail client (classic/new Outlook, Windows Mail, Thunderbird),
  or downloaded from a webmail attachment URL (Outlook on the web, Gmail, Yahoo, Proton); when the message
  itself is on disk (PST/OST/`.msg`/`.eml`) the sender, subject and delivery time are reported;
* **Extracted from an archive** — and, walking back, how that archive arrived
  (typically: *extracted from a ZIP that was downloaded by a browser*, or *…that arrived as an email attachment*);
* **Created by a program** — e.g. a DLL dropped by an installer, and where that installer came from
  (needs a record that ties the process to the file write: Sysmon event 11);
* **Copied from an earlier file** (3.6) — a copy is a new file record that keeps its source's content and
  last-write time, and nothing on the disk records where it came from. The source is found the other way
  round - the earlier file that holds the same content with the same last-write time - and its own origin is
  traced in turn (*Copied by explorer.exe from nothing.exe (the copy is inferred …); origin of nothing.exe:
  Created by notworm.exe, which was extracted from a browser-downloaded archive*);
* **Created shortly after a program ran** — when no such record exists but one *ties a program to the
  file* (its command line names the file or its folder, its Prefetch trace lists the file, a Jump List of
  the program lists it) and the program ran when the file appeared, the program is named as a **lead**. The
  tool says in so many words that this does not establish that the program created the file;
* **origin not established; one program ran close to that time** — when nothing but the time connects a
  program with the file. The verdict then names no program; the program is listed beside it as *potentially
  related activity*, with the number of other processes that were running, and its own origin is still
  looked up. A coincidence in time is never the headline of a finding (since 3.3);
* or **origin not established** when the evidence does not support a conclusion.

It links the MFT record, `$UsnJrnl:$J`, the `Zone.Identifier` stream, browser history, the
Sysmon Operational log, the email artifacts (attachment caches, Office registry, mail stores,
Security 4688, Office Alerts) and the execution artifacts (Prefetch, BAM, Shimcache, Amcache, shortcuts,
Jump Lists) into a chain of hops, prints a **verdict**, and lists every supporting artifact in one
**chain of events** ordered by UTC time. Each result is also laid out as a **finding** in eight parts —
observations, inference, supporting evidence, contradicting evidence, anomalies, alternative explanations,
limitations, confidence — so that what was observed is never mixed with what was concluded.
The image is never written.

**Status: research prototype (version 3.7.0).** The tool has been checked against a synthetic test image
that the project wrote itself, and its parsers agree with independent parsers on that image. It has **not**
been validated on a real Windows system, it has not been examined by forensic practitioners independent of the
project, and it makes no claim that its output is fit for use in court. Read the limitations
([section 10](#10-limitations)) before relying on a result.

All NTFS volumes of an image are examined as **one case**: a browser, Sysmon or execution record on the
system volume about `D:\Work\a.csv` is used for the file on the volume that was `D:` — and never for a
file with the same path on another volume. The report lists every volume with its drive letter and how the
letter is known.

### Graphical front end

```powershell
python -m pip install -r requirements.txt
python main.py --check-install     # what this Python can load; fix any problem it names first
python origintrace_gui.py          # or double-click OriginTrace_GUI.bat
```

A window opens with a forensic browser for one evidence image: its volumes and folders, the files of a
folder (deleted entries included) with their times, and for a file its metadata, its Mark-of-the-Web, a hex
and a text view. **Trace origin of selected file** then shows the verdict, the provenance chain (since 3.7 also as a
graph whose steps open their cards, and with source references that open their records), the finding, the timeline, the
source records and the HTML report; **Trace several files…** (3.7) traces a list of files in one run, the case read once,
and shows the result of each. The front end makes no finding of its own:
every trace is a run of the command line described below, with the command shown in the run log, and every
report is a file in the case folder. It runs on your machine only (127.0.0.1) and loads nothing from the
internet. `GUI.md` is its guide; **it has not been run on Windows in the project's validation.**

### Install

```powershell
python -m pip install -r requirements.txt
python main.py --check-install
```

`--check-install` lists every package the tool uses with the Python that runs it: loaded, installed but **not
loadable** (with the error), or not installed - and what a missing one costs. It ends with exit status 0 when it
lists no problem (every required package loads) and 1 otherwise; what does not change a run but will break it when
packages are changed - python-evtx installed on Windows - is listed under "To know" and does not change the exit
status. The same check runs at the start of every run (a warning before anything is read) and in the graphical front
end (a bar on every screen), and every report of a run with a problem states it with the repair.

**Event logs on Windows (and macOS).** The requirements install the fast event-log reader `evtx` everywhere and
`python-evtx`, which reads about a hundred times slower, on Linux only (until 3.5 also on macOS). The two keep their
code in folders (`evtx`, `Evtx`) whose names differ only in letter case, which on NTFS - and on APFS as macOS formats
it - is **one folder**: installing `evtx` while `python-evtx` is there, and removing `python-evtx` afterwards, deletes
a file `evtx` needs. pip then still lists `evtx` as
installed, `pip install -r requirements.txt` changes nothing, and no event log can be read - **no Sysmon log, so
the program that created a file cannot be named from the event that records it** (downloads, mail attachments and
files extracted from archives are still traced from their own records). This is the most likely reason why the team's
run of 3.4.1 read no event log; its report said "no EVTX parser is installed", which 3.4.1 printed for a missing
reader and for a broken one alike, and `python main.py --check-install` on that computer settles it. If `evtx` is
broken while `python-evtx` loads (possible off Windows), every log is still read, about a hundred times slower, and the
check says so. The repair, with the Python that runs OriginTrace:

```powershell
python -m pip uninstall -y python-evtx
python -m pip install --force-reinstall --no-deps evtx==0.15.0
python main.py --check-install
```

Every report names the reader it used (`evtx (pyevtx-rs)` or `python-evtx`) in the state of each log, and a run
that reads a large log with `python-evtx` says so on the console.

**Which Python.** On Windows, `py -3` and `python` can be two different installations, and packages installed
with one are not seen by the other. Install with the same command you run the tool with. `OriginTrace_GUI.bat`
uses the first of the two that can load the packages and prints which one it uses; the front end shows the
Python it runs with.

**Large images.** The console prints the time since the run began in front of every step, reports how far a long
step has come (hashing, event logs, archives) and ends with the steps that took longest; the JSON report keeps the
time of every step (`audit.steps`). Hashing a large image dominates a run: `--image-hash-record FILE` keeps its hashes
and uses them again in later runs while the image's files are unchanged (the graphical front end does this by
default), and `--skip-image-hash` leaves hashing out. Archives that are not ZIPs are read by reader processes in
batches of 64 since 3.5 (`--archive-batch`); until then each had a process of its own. A trace of the team's Windows
11 image read 7,318 such archives that way; how much of its 11.5 minutes that took is not known (the HTML report has
no step times; that run's `report.json` has them in `audit.steps`). On generated archives (synthetic, Linux) batches
were many times faster. Since 3.7 the audit section of every report says what the
archive search's time is made of: the ZIP directories, the other archives by kind with their bytes and members, the
seconds of copying them out of the image, removing the copies and reading them, the reader processes in all (and the
starts that failed), the seconds of reading in the main process apart, and the archives stopped over time or read by a
reader of their own (`audit.archive_searches` in the JSON report).

### Run (command line)

```powershell
python main.py "C:\Cases\FORENSIC.dd" "C:\Users\Sam\Downloads\project_files\docs\budget_2026.xlsx" --json budget_report.json
python main.py "C:\Cases\FORENSIC.dd" "budget_2026.xlsx" --json budget_by_name.json --html budget_by_name.html
python main.py "C:\Cases\FORENSIC.E01" "D:\Work\readings.csv" --expected-sha256 <hash from the acquisition record>
python main.py "C:\Cases\FORENSIC.dd" --list-partitions
```

Give the **full path with its drive letter** whenever you know it: the file is then looked for on that
volume only, and the one file that exists at that path is "the" selected file. A bare name is searched by
name on every volume; if several files have it - on one volume or on several - each gets its own result
and none is preferred.

**Several files in one run (3.7).** Put the files in a text file, one full path or name per line, and give it with
`--batch` and a new folder for the reports:

```powershell
python main.py "C:\Cases\FORENSIC.dd" --batch files.txt --batch-out C:\Cases\reports --image-hash-record C:\Cases\hashes.json
```

The image is opened and its evidence read once - on a real system the archive search alone takes a minute or more -
and each file is traced from the case as it was opened: every file gets the findings it gets in a run of its own, with
the same findings digest, run status and exit status; its audit
section describes the batch: its start and the file's own, the steps done once for all files, and the case-wide archive
searches it used, with the file that made each (that time is in the file that made it). Each file has a folder of its own (`001_name`, `002_name` ...) with `report.json`, `report.html`, the two
timelines and `outputs.json`; `batch.json` lists every file with its verdict, label, findings digest and exit status,
and `timeline_all.csv` holds the timelines of all files in one table. The exit status of the batch is that of its
files when they agree; otherwise the first of 4, 7, 6 and 1 that one of them has. A line names a file as a trace by name
does: a deleted file whose path a live file holds now is listed in that file's report beside it - as a superseded record
when the live file took its path at its deletion, otherwise with a verdict of its own - the live file is singled out, and
`batch.json` gives its result; to trace the deleted file alone, name its record (`--record` in a run of its own, or its
row in the front end's file list).

**A redacted copy for a demonstration (3.7).** To show a result to others, write a copy of a report without the
values of the system it describes:

```powershell
python -m core.redact C:\Cases\reports\001_document.exe\report.json C:\Cases\demo
```

The new folder gets `report.json`, `report.html` and `timeline.csv`, in which these values are replaced by placeholders
of their kind - `<user-1>`, `<host-1>`, `<email-1>`, `<outlook-id-1>`, `<token-1>` - in the forms the tool recognises (as
written and percent-encoded; a name that a system stored in a code page other than UTF-8 also as the tool writes it - its
bytes that are no UTF-8 as escapes, `Ren\xe9_CV.txt` in a tar of latin-1 names, or read as cp437 in a ZIP without the
UTF-8 flag or as cp1252 in an Outlook message): account folders in paths (after `\Users\`, `/Users/`, `/home/`) and the accounts of profile
and account fields; computer names in computer fields, UNC paths and MountPoints2 keys; e-mail addresses (also a OneDrive
personal site); SIDs of local, domain and Entra ID accounts; Outlook (Exchange) ids; the values of web-address parameters
of eight or more characters and of token parameters; the case fields, the E01 header's examiner, case and evidence
numbers. Each value found so is replaced wherever else it stands as a whole word, the same value by the same
placeholder; the folders of the examiner's own machine are cut to file names, and the free text of an E01 header is left
out. Hashes, record numbers, offsets and times stay as they are - in their fields and inside texts and identifiers - and
the copy is not written if one of them would change, or if a value of a kind the tool finds is still in it where the tool
replaces it, as written, percent-decoded or with its byte escapes undone (a percent-encoded name is matched decoded, with
the bounds of the decoded name). The copy says at its top, and in a column of its timeline, that it is not the evidence record; it
gives no findings digest of its own, and names the original report by its digest. `--also VALUE` replaces a further
value, `--addresses` IP addresses too, `--strict` also volume serial numbers, GUIDs and device instance ids. A name of
digits alone is replaced only where it was found, and a name inside a file name, a subject or a sentence only where it
stands as a whole word - in any script (`Иван` as `Zoë`), whole against the letters of its own script only (`Kenjiの写真.jpg`
holds Kenji, `Ивановы` does not hold Иван: Latin, Greek, Cyrillic, Armenian, Georgian, Hebrew, Arabic, the Indic
scripts, Ethiopic and fullwidth Latin each bound their own words, any other script's by any letter or digit), and in a
script written without spaces (`张小明的简历.docx`, Thai, Khmer) wherever it stands. A combining mark belongs to the
letter before it (`Rene` is no word of a decomposed `Renée`, `राम` none of `रामेश`); a name is found composed and
decomposed (as macOS names files) and in fullwidth letters (`Ｋｅｎｊｉ`); a preposition written onto a name (Arabic
`لمحمد`, Hebrew `לדוד`) makes it part of a longer word, where it is not replaced. A name - of an account, a computer or the case - that is
also a common word (a word of the tool's sentences such as `user` or `mark`, an account Windows or a computer maker
creates such as `admin` or `Dell`, a word of Windows' own folder, program and component names such as `Defender` of
`Windows Defender`, or of the event providers the report names), and a name shorter than three characters (`Al`, `HP`),
is replaced where it was found (profile folders - also in a command line -, its fields, the computer of a share), after
its computer (`<host-1>\name`) and, an account, in the fields of a mail (to, from, sender, subject, attachments) and
wherever the tool repeats their texts (a subject in a statement, an attachment's name in a path); elsewhere it stays, so
that the tool's sentences, system paths and command-line options are not changed, and the copy says how many such names
still stand in it as a word. `--also NAME` replaces one wherever it stands, however short, under its own placeholder. A
copy is never redacted again: make it from the
original report; data of the case that the finding does not rest on (every MountPoints2 key, the Office lists of
recent files) stays in the copy: read the copy before you show it. The front end makes the same copy from its Report tab.

| Option | Effect |
|---|---|
| `--offset BYTES` | Examine only the filesystem at this byte offset (see `--list-partitions`). Records on other volumes are then not available. |
| `--record REFERENCE` | Among the matching records, analyse only this one: the MFT file reference as reports print it, `RECORD-SEQUENCE` (`249-1`) or a record number. |
| `--sha256 HEX` | Analyse only the matching records whose content has this SHA-256. |
| `--check-install` | List what this installation can load (every package, with the Python that runs the tool) and end; no image is read. Exit status 0 when no problem is listed (every required package loads), otherwise 1. |
| `--archive-batch N` | How many archives other than ZIPs one reader process reads one after the other (default 64). `1` gives every archive a process of its own, as before 3.5: slower, and no archive can affect what the reader reports about another. Every limit is per archive either way, and an archive whose batch reader fails or runs out of memory is read again by a process of its own; the results are the same either way (tested on synthetic archives). |
| `--image-hash-record FILE` | Keep the image's MD5, SHA-1 and SHA-256 in `FILE` and use them again in later runs: the whole image is read only when `FILE` does not exist yet or no longer fits the image (its files have another path, size or modification time). Every report says when the hashes were computed and that the run did not read the image in full again. Anyone who can change `FILE` can change what later reports say about the hashes: keep it with the case. |
| `--on-volume BYTES` | Analyse only the matching records on the NTFS volume at this byte offset. Unlike `--offset`, every volume of the image is still read as evidence (a file on `D:` is traced with the logs on `C:`). The graphical front end uses it for a file picked in its browser. |
| `--candidate-limit N`, `--candidate-offset N` | Page through a very large set of matching records (default: all are analysed). Records left for another run are listed with the reason. |
| `--expected-sha256 HEX`, `--expected-sha1 HEX`, `--expected-md5 HEX` | The image's hash from the acquisition record. The image is hashed and compared; a difference stops the run. For an E01 the hash is that of the media data. |
| `--allow-integrity-failure` | Examine the image although its hash differs from the acquisition hash. Every report of the run is marked. |
| `--work-dir DIR` | Folder for the temporary copies of artifacts (browser databases, logs, hives, archives) instead of the system temporary folder. Must not be the evidence folder. |
| `--json FILE` | Write the full report to a **new** file (existing files and the image are refused). |
| `--html FILE` | Write a self-contained HTML report to a **new** file: no scripts, no external resources, every source linked. |
| `--timeline-csv FILE`, `--timeline-jsonl FILE` | Write the event timeline of every analysed candidate to a **new** file: one row per event with its time in one form (UTC, ISO 8601) and as recorded, the step it belongs to, the id of the record it was read from and the findings hash of the report. CSV for a spreadsheet or a timeline viewer, JSON lines for a script. In the CSV a text that begins with `=`, `+`, `-` or `@` gets a leading apostrophe so that a spreadsheet does not run it as a formula; the JSONL file holds every text exactly. |
| `--output-manifest FILE` | Write a **new** JSON file that lists every output of the run with its size and SHA-256, the run status and the findings digest. The console prints the same hashes. |
| `--skip-image-hash` | Skip the whole-image hash (faster). The evidence is then reported as **not verified** in every report. |
| `--sysmon-evtx FILE` | Use an externally extracted Sysmon `.evtx` instead of the one in the image. Like every file given with `--sysmon-evtx`, `--extra-evtx` or `--mailbox`, it is hashed (SHA-256) before the analysis and listed in `evidence.external`; reports name it `file:<name>`. Since 3.3 the tool reads a private copy that it writes while hashing the file (in the work folder, removed afterwards), so the bytes analysed are the bytes hashed; if no copy can be written, the file is hashed again after the analysis and a change makes the run incomplete. |
| `--skip-sysmon` | Disk artifacts only (MFT, USN, Zone.Identifier, browser DBs, archives). |
| `--skip-zip-scan` | Do not hash archive members; archives are then found only via MOTW, command lines or browser rows. |
| `--usn-max-mb N` | Read only the newest N MiB of the journal (flagged as a limitation). |
| `--skip-email` | Do not collect email-attachment evidence at all. |
| `--skip-mailbox-scan` | Do not index attachments inside PST/OST/`.msg`/`.eml` files in the image. |
| `--skip-security-evtx` | Do not read `Security.evtx` (process starts 4688, clock changes 4616) — it can be large. Changes of the clock are then not examined. |
| `--mailbox PATH` | Also index an exported PST/OST/`.msg`/`.eml` (repeatable). |
| `--extra-evtx PATH` | Also read an exported Security/OAlerts `.evtx` (repeatable). It is read once for the whole case; a record that is also in the image's own log counts once. |
| `--skip-prefetch` | Do not read Prefetch files. |
| `--skip-registry-execution` | Do not read BAM, Shimcache and Amcache. |
| `--skip-shell-items` | Do not read shortcuts and Jump Lists. |
| `--skip-execution` | Collect no execution evidence at all: no program is then associated with a file in time. |
| `--association-window SECONDS` | How long before a file's creation a program start still counts as associated (default 120). Recorded in the report. |
| `--archive-budget-mb N` | Total size of non-ZIP archives copied out and hashed (ZIP archives are read through their directory and have no limit). Archives left out are listed in the report. |
| `--archive-decompress-budget-mb N` | How much may be decompressed on one volume to hash archive members (default 4096). With 120 s per archive and a refusal of deflated ZIP members that claim more than 1100 times their compressed size, it bounds what a hostile archive can cost. A member left out is listed as not examined. |
| `--archive-reader-in-process` | Archives other than stored or deflated ZIP are read by a separate, limited reader process. When that process cannot be started, such archives are listed as **not examined**. This option reads them inside the main process instead - without the memory limit and the outside time limit. Not for untrusted evidence; every report of such a run says so. |
| `--examiner`, `--case-id`, `--evidence-id` | Recorded in the audit section of the report. |

**Image formats.** Raw/dd images and Expert Witness Format (E01, including multi-segment sets: give the
`.E01` file) are read directly; E01 needs `libewf-python`. The MD5/SHA-1 stored inside an E01 at acquisition
are compared with values recomputed from the media data and reported separately from the tool's own SHA-256.
A set with a missing segment is refused before analysis starts. VMDK, VHD, VHDX, QCOW2 and logical evidence
files (L01) are refused with advice: convert them to raw or E01 first. A BitLocker-encrypted partition is
named as such; it must be decrypted before it can be analysed.

**Evidence integrity and exit status.** Every report states whether the image was *verified* (its hash
equals an acquisition hash), *verified with a hash from an earlier run* (since 3.5: the hash compared was taken
from `--image-hash-record`, so this run did not hash the image again and checked only the path, size and modification
time of its files - run without the record to verify the image again), *not verified* (not hashed, or nothing to compare with — a
raw image carries no stored hash, so give `--expected-sha256`), or *failed*. The exit status tells a script
what happened:

| Exit status | Meaning |
|---|---|
| 0 | the analysis is complete and the selected file was found |
| 1 | the analysis is complete; no file record matches |
| 2 | the command line was not valid |
| 3 | the image's hash differs from the acquisition hash; **nothing was analysed** |
| 4 | the analysis failed or is incomplete: the image could not be opened or could not be read in full while it was hashed, a volume could not be analysed, a BitLocker volume was left out, an evidence file given on the command line could not be read, a report could not be written, or the run ended on an error it does not handle (the error is printed; until 3.7 such a run ended with 1) |
| 5 | the image failed verification and was examined because `--allow-integrity-failure` was given; every report says so |
| 6 | only a page of the matching records was analysed (`--candidate-limit` / `--candidate-offset`); the others were not |
| 7 | the analysis ran to its end, but an evidence source that is present could not be read in full: **complete with reduced evidence coverage** (since 3.4; before, such a run ended with 0 or 1) |

Unverified evidence is examined (status 0 or 1) with a warning at the top and bottom of the console output,
at the top of the HTML report and with every result.

**Evidence coverage.** "Complete" (0 or 1) is stated only when every evidence source that was found was
read in full. A source that is present but unsupported, damaged, read in part or unreadable makes the run
"complete with reduced evidence coverage" (7); the console, the JSON report (`evidence_coverage`,
`run_status`) and the HTML report name the sources. A source the image does not hold, or one you left out
with a `--skip-...` option, is listed as a gap and does not change the status. **On a real Windows image
expect 7**: Windows ships archives in formats the tool does not read (CAB), and a run that leaves them
unexamined says so. All outputs of a run are written together, so that each states the final outcome -
also when one of them could not be written.

**Installing as a command (optional).** `python -m pip install .` in the tool's folder, preferably in a
virtual environment of its own, installs an `origintrace` command with the same options. The tool's modules
keep their top-level names (`main`, `provenance`, ...), which is why a separate environment is advised.
Running `python main.py` from the unpacked folder stays the supported way.

### Output

For every record that matches (existing files first, then files in the Recycle Bin, then deleted records;
no limit). The record is headed `SELECTED FILE` only when it was singled out for a stated reason — it is
the only match in the whole image, the only match that still exists, or you named it; otherwise
`candidate, not singled out` (a name that lies once on each of two volumes is two candidates):

```
Candidates: 1 matching record(s); 1 analysed
  Singled out: MFT 281474976710795 - it is the only record that matches

ORIGIN (SELECTED FILE): MFT 281474976710795 [allocated]
  Verdict: Extracted from an archive that was downloaded by a browser  [CORROBORATED]
  The label is decided by step 0 (budget_2026.xlsx: extracted from archive): corroborated: 2 kind(s) of evidence
           record it (member_hash, zone_identifier); sysmon_extractor is cited but not counted - ...
  The label is decided by step 1 (project_files.zip: acquired via browser download): corroborated: 3 independent
           kinds of evidence agree (browser_db, sysmon, zone_identifier)
  Steps: 0 budget_2026.xlsx: extracted from archive [corroborated]; 1 project_files.zip: acquired via browser
           download [corroborated]
  Summary: 'budget_2026.xlsx' was extracted from /Users/Sam/Downloads/project_files.zip (member
           'docs/budget_2026.xlsx', identical SHA-256) by Windows Explorer at ...; 'project_files.zip'
           was downloaded with Google Chrome from https://... at ...
  Chain (selected file -> origin):
  [0] .../budget_2026.xlsx       extracted from archive  [corroborated: member_hash, sysmon_extractor, zone_identifier]
  [1] .../project_files.zip      acquired via browser download  [corroborated: browser_db, sysmon, zone_identifier]
  Chain of events (UTC):
    09:31:05.300 [1] Google Chrome history  download started: https://... -> C:\Users\Sam\Downloads\project_files.zip
    09:31:05.328 [1] Sysmon EID 11          chrome.exe created ...\project_files.zip.crdownload
    09:31:09.775 [1] USN journal            Renamed 'project_files.zip.crdownload' -> 'project_files.zip'
    09:40:12.120 [0] Sysmon EID 11          explorer.exe created ...\docs\budget_2026.xlsx
    ...
```

The console report also prints, per volume, the **state of every evidence source** (read, read with
nothing relevant, absent, unsupported, damaged, read in part, parse failed, access failed, skipped) followed by
the list of **evidence gaps**; and per finding the dated **path history** of each file, the **archives holding
identical content** with the recorded fact that selected or excluded each, any **unresolved alternatives**,
and a numbered **source list** (`S1`, `S2`, ...) that every line of the chain of events points to: MFT record
and sequence number, journal USN and offset, event record ID, database row, registry key, archive member.

After the chain, each result prints its **finding**: (1) how many records were observed, (2) the inference step
by step, (3) the supporting evidence per step with its source numbers, (4) contradicting evidence — conflicts
and anomalies, each marked as such, (5) alternative explanations the records leave open, (6) limitations: the
sources that were not available and what the sources used cannot show, (7) the confidence label and the step
that decides it. The step that decides the label, and every step's own label, are also printed under the verdict
(3.6.1); a step that does not count for the chain's label - a lead after the established part, a step that
establishes nothing - is marked so there. "None found" is worded as *not found in the sources that were read*, never as *excluded*.

For a program beside a file that nothing ties to a writer the chain shows one of two fixed statements. With
a recorded tie: *"X was created shortly after P executed; the available evidence does not establish whether P
created X"*. With nothing but the time: *"P started N s before the file was created; it is the only program
recorded as started in the 120 s before that. K other processes are recorded as running or possibly running
then. Nothing but the time connects P with X: this is a coincidence in time, and what created X is not
established."* Below it: the creation time and its basis, the programs that started in the window with the
source of each record and the process id (with Sysmon also the ProcessGuid) of each - two instances of one
program differ in nothing else -, which process is meant, and why it was singled out or listed — or that
none was. An archive step names the member and the position of its entry in the archive, because one
archive can hold a name twice.

The **HTML report** (`--html`) holds the same content in one file: summary, selected file, provenance chain,
event timeline, supporting and contradicting evidence, alternatives, confidence, source references, the state
of every evidence source, audit information, time-stamp conventions and the limitations with their version.

A text that UTF-8 cannot hold - a byte of a name, an argument or a file name of a system that does not use UTF-8 - is
written in every report and timeline, and on the console, as its escape (`caf\xe9.txt`): every report is UTF-8 that any
reader can read, and the findings digest is taken over the texts as the reports hold them (3.7).

The JSON report keeps everything: `origin` (verdict, narrative, `lead`, chain, timeline, `sources`, `finding`,
`path_history_notes` per candidate; each hop with `contradictions`, `alternatives`, `missing_evidence`,
`capabilities`, `artifact_limits`, `label_basis`, `interaction`), `execution_evidence`, `artifact_status`,
`evidence_gaps`, plus the earlier sections (`lineage`, `download_links`,
`zone_identifier`, `browser_hits`, `history`, USB, shortcuts, `sysmon_status`, `warnings`, `limitations`).
`candidate_selection` (per volume) lists every matching record, which were analysed and why one was singled
out. `case` describes the image as a whole: each volume's identity (byte offset, NTFS serial, partition GUID
or disk signature), its drive letter with the basis, the state of every evidence source across the volumes,
the **evidence index** (which artifact was read from which volume, where, covering which time span), the
**changes of the system clock** recorded in the Security log (`clock`) and the **time zone** of each Windows
installation (`time_zones`). Every source in a report has an id that says where it lies:
`vol@<byte offset>/<record>` for a record of the image, `file:<name>/<record>` for a record of a file given on
the command line - so two records with the same number on two volumes are never one source. An archive member
is named by its position in the archive and its name (`ARCHIVE:<record>:<sequence>#<position>:<name>`), an
e-mail attachment by its position in the message and its name: one archive can hold a name twice, and one
message two attachments of one name (since 3.3). `audit.archive_reader` says whether archives were read by
the separate reader process and which limits the operating system applied to it.
On an image with several volumes the evidence sources are of two kinds. Event logs, execution artifacts,
browser history, shortcuts and the USB registry keys describe the system as a whole: they are read once
and used for the files of every volume, so a volume that does not hold them lists them under
`sources_on_other_volumes` (console: "Read from the volume at byte offset ...") and not as gaps. The change
journal and a file's own content are used only for the volume they lie on: when a volume lacks a journal,
that is a gap for the files of that volume, whatever the other volumes hold, and a finding about such a file
says so. Mail stores, attachment caches and Office registry records serve every volume (since 3.2): a record
that names a path is used for the volume its drive letter means.
`evidence.integrity` and `run_status` hold the verification state and the outcome of the run.
At the top level, `schema_version`, `tool`, `evidence`, `analysis_options`, `volumes`, `case`, `evidence_coverage`
and `limitations` are the **findings**: the same evidence and options give the same bytes, and `findings_sha256` is their digest.
`audit` describes the run (tool build and code hash, command line, host, examiner/case/evidence ids, start and
end times, library versions, parse failures) and differs between runs.

#### Labels

* **corroborated** — two or more independent evidence families, each of which can show the stated relationship, agree
  (a step that names the program that created a file rests on Sysmon event 11 alone - the journal shows the
  creation but cannot show a process - and is at most *directly recorded*; since 3.6 a creator or copy step
  lists its claims with their own labels);
* **directly recorded** — one family records it;
* **inferred** — no record states it, but a pattern or a recorded tie supports it (e.g. a `.crdownload`
  rename, an extractor with no identified archive, a program whose command line names the file and that ran
  when the file appeared);
* **indeterminate** — no evidence, evidence that conflicts, several explanations equally supported, or
  nothing but the time connecting a program with the file.

A chain is only as strong as its weakest hop, so the verdict carries the weakest decisive label. The exact
words every report prints for the four labels are in one place, `core/limitations.py` (`LABEL_MEANINGS`).

### How each hop is decided

For every file in the chain (`provenance.py`):

1. **Browser download** if a browser history row records this exact path, or Sysmon EID 11 shows
   a browser process creating the file under its first name (`x.crdownload`, `Unconfirmed 123.crdownload`,
   `x.part`). Supporting families: Zone.Identifier with a web `HostUrl`, browser EID 15, and the
   temp-name → final-name rename in the USN journal. The browser's own EID 11 counts beside a history row or a
   mark; alone it is cited, and the download is *inferred* (since 3.6: a browser also writes the pages it saves
   and prints). Browsers are known by their program file (msedge, chrome, firefox, brave, opera, vivaldi,
   iexplore).
2. **Archive extraction** otherwise, from three independent families:
   * **member hash** — the file's SHA-256 equals a member of a ZIP/TAR (7z with `py7zr`) on the volume,
     including *deleted* archives whose content still survives;
   * **copied Mark-of-the-Web** — Explorer writes `ReferrerUrl=<archive path>`; 7-Zip copies the
     archive's mark verbatim, so `HostUrl` names a `.zip` while the file is not that zip;
   * **extractor process** — Sysmon EID 11 by 7-Zip, WinRAR, tar, PowerShell `Expand-Archive`, …
     (Explorer is cited only when another family agrees, and since 3.6 it is not counted towards the label,
     because it also copies files).
   The archive becomes the next hop: a live record, a deleted record, or — if no record survives —
   the path named by the evidence (a browser row resolves a `.zip` URL to its saved path).
3. **Email attachment** otherwise. Independent families (any two agreeing → corroborated):
   * **mailbox** — the file's SHA-256 equals an attachment inside a PST/OST (needs `pypff`), `.msg` or
     `.eml` on the image or supplied with `--mailbox`; the message's sender, subject and delivery time are kept;
   * **sysmon** — a mail client wrote the file or its Zone.Identifier (EID 11/15), launched a program on
     it (EID 1), or deleted a byte-identical copy from its attachment cache (EID 23/26);
   * **secure_temp** — the file is, or was (USN history of the same MFT record), in an attachment cache
     (`…\INetCache\Content.Outlook\…`, the registry's `OutlookSecureTempFolder`, new-Outlook and Windows
     Mail folders), or a byte-identical copy is there;
   * **registry** — Office TrustRecords / File MRU record opening the file from the attachment cache;
   * **process_audit** — Security 4688 shows a mail client launching a program on the file;
   * **zone_identifier** — an internet-zone Mark-of-the-Web with no source URL. It only corroborates: on
     its own it cannot tell email from a private-browsing download, so a mark-only file is reported as
     *browser download or email attachment*. A mark copied from an archive (Explorer/7-Zip) never counts.

   A browser download whose URL is a webmail attachment endpoint is an email attachment (webmail);
   a browser and a mail client both recorded writing the same file is reported as a conflict. Email is a
   terminal origin; the mail client's own executable is not traced.
4. **Created by a program** if Sysmon EID 11 names another process; the walk continues with that
   program's own file unless it is an OS component (a program in \Windows\System32 and the like - not one in
   \Windows\Temp or another folder any program can write to). **Copied** (3.6) instead when the file's content
   is older than its record (or than the later write that brought it in) and an earlier file - on any volume, live
   or deleted - holds the same content with
   the same last-write time, held it when the copy was made, already carried that time, was not in a Recycle
   Bin then by any record and carries the same Mark-of-the-Web, and was either written as itself (every other such file being a
   later copy of it) or is a copy whose own source is found the same way (a file under 64 bytes must also have
   had the same name, or the name Explorer gives a copy: "- Copy" in the system's language, or "(2)"); the walk
   then continues with that file. The step is *inferred*: no record states a
   copy. Otherwise the source is unresolved, or - for a single earlier copy of something no longer on the
   image - not followed. The same applies, without the program, when Sysmon recorded no writer - the programs
   that ran then are named as a lead to who made the copy - when the only download evidence is a
   Mark-of-the-Web, which Explorer copies with a file, and when identical content in an archive is all that
   ties the file to it. The program named for a copy is the one whose write brought in the content (a copy made
   over an existing file is not its creation). The program's file is found by its path **and the time
   it ran** (a path can be reused), and checked: if the SHA-256 Sysmon logged at process start differs from
   the file today, the journal decides — a recorded later change of the content is reported as an anomaly
   and the trace continues; an unexplained difference is a conflict and the chain stops there.
5. **A program that ran when the file appeared** if nothing above applies and execution evidence shows a
   program start within the association window before the file's creation.
   *Exactly one* candidate with a recorded tie to the file (its command line names exactly the file or its
   folder, its Prefetch trace lists the file, or a Jump List of that application lists it at that time) is a
   **lead**: the verdict is *Created shortly after P ran (not established that P created the file)*,
   labelled **inferred**.
   With no ties and *exactly one* candidate, nothing but the time connects the two: the verdict is *Origin
   not established; one program ran close to that time (a coincidence in time, not an attribution)*,
   labelled **indeterminate**, and the program is listed as potentially related.
   In both cases the program's own origin is traced and reported beside the verdict. With several
   candidates - or several instances of one program - none is named and the verdict stays *Origin not
   established*. A program whose end is recorded before the file appeared is not a candidate; programs
   that were merely running are listed as context; records of two instances of one program are kept apart
   by their process ids. None of this is ever worded "created by".
6. **Origin not established** otherwise — with the reasons listed: which sources were absent, damaged or
   skipped, and for the Security log whether process auditing was on, off, unknown, or the log does not
   cover the time. A silent log is never read as "no program ran".

Sysmon events are attributed by path **and time**: the USN journal gives the interval during which
each name belonged to the record, so a reused name (Firefox's empty placeholder that the finished
download replaces) cannot borrow another record's events. Deleted twins that were replaced like
this are labelled *Superseded record*.

The walk chains these hops, so it handles the composite cases: a **dropped file traced to its
dropper and then to the dropper's own download, archive or email attachment** (creator → … →
download/email), and a file whose creating program was **itself extracted from a downloaded
archive** (creator → archive → download), or an **archive that arrived as an email attachment**
(member → archive → email). A file that was **dropped under a temporary name and renamed** is matched by its journal
name history, so selecting the final name still finds the `EID 11` that created it under the
original name; the earlier name is shown in the hop. A pattern-only "partial download" rename does
not override a concrete creating process, and a generic `.tmp → final` rename (common to installers
and droppers) is not treated as a browser download.

### Folder layout

```text
main.py                     # command line; opens the image as one case, then traces the selected file per volume
provenance.py               # hop decisions, the reverse walk, association rule, per-hop reasoning
timeline.py                 # chain of events, verdict and narrative
findings.py                 # the eight-part finding (observations apart from inference)
reporting.py                # console report
html_report.py              # self-contained HTML report
origintrace_gui.py          # starts the graphical front end (OriginTrace_GUI.bat on Windows)
gui/       server.py        # the local server of the front end (127.0.0.1, session secret) and its interface
           browse.py        # read-only browsing of the image: folders, metadata, bytes, names
           jobs.py          # the case folder and the runs of the command-line tool that the front end starts
           overview.py      # describes a case (volumes, drive letters, evidence sources) without tracing a file
           local.py         # folders of the examiner's machine, for the dialogs
           static/          # the page: index.html, app.css, app.js (no outside resource)
core/      image_reader.py  # read-only image access (raw, E01), partition discovery, evidence hashing
           case.py          # the volumes of an image: identity, sector size, drive letters, which volume a recorded path means
           integrity.py     # evidence integrity states, private copies of supplied files, outcome of a run, exit status
           mft.py           # MFT records, extension records, attribute lists, names
           paths.py         # historical paths: which path belonged to which record, and when
           usn.py           # $UsnJrnl:$J parsing, rename pairs, per-record index (incl. deleted records)
           evtx.py          # event-log copy-out, integrity check and parsing (python-evtx or `evtx`)
           registry.py      # registry hive access shared by all hive readers
           capability.py    # what each artifact can and cannot show; which claims it supports
           status.py        # the nine states an evidence source can end in; the evidence coverage of a run
           limitations.py   # the ONE source of the limits and label meanings a report prints
           outputs.py       # outputs are staged and published together, so that each states the final outcome
           sources.py       # one shape for every evidence reference; ids that say where a record lies
           clock.py         # changes of the system clock (Security 4616) and the comparisons they disturb
           audit.py         # audit record, findings digest
           export.py        # the event timeline as CSV or JSON lines
           extract.py       # stream reading, hashing, copy-out
           cfb.py           # OLE compound-file reader (Outlook .msg, Jump Lists)
execution/ prefetch.py      # Prefetch (SCCA 17-31, MAM); built-in reader and libscca
           amcache.py       # Amcache.hve file inventory (presence, SHA-1)
           shimcache.py     # Application Compatibility Cache (presence)
           bam.py           # Background Activity Moderator (last activity per program and user)
           process_audit.py # Security 4688/4689/4719/1102/4616 and the five audit situations
           shell_items.py   # shortcuts and Jump Lists (interaction; NTFS file references)
           evidence.py      # all of the above combined; candidates for an association in time
network_downloads/
           zone_identifier.py  # MOTW parsing (incl. Sysmon's flattened Contents) and classification
           browser_history.py  # Chromium-family History (+WAL) and Firefox places.sqlite downloads
           correlation.py      # browser-download scoring
email_attachments/          # email-attachment evidence (merged from the teammate's build)
           clients.py       # mail-client images, attachment-cache folders, webmail URL patterns
           secure_temp.py   # attachment caches: files, deleted copies (USN), identical copies
           office_registry.py  # NTUSER.DAT: TrustRecords, File MRU, OutlookSecureTempFolder
           mailbox.py       # PST/OST (pypff), .msg (core/cfb.py), .eml attachment index and matching
           event_logs.py    # Security 4688 and Office Alerts (OAlerts 300)
           correlation.py   # email scoring and browser-vs-email reconciliation
           reporting.py     # email evidence console output
archive_extractions/
           archive.py       # extractor detection, member-hash index, archive lookup
           worker.py        # the archive reader as a process of its own (time and memory limits enforced from outside)
usb/                        # USB-origin evidence (registry, shortcuts) - context only
tests/     test_*.py        # unit tests (see "Tests")
docs/images/                # the screenshots shown in this README
GUI.md                      # guide to the graphical front end
VALIDATION.md               # validation of the refactored code (its unit tests and one end-to-end run)
pyproject.toml              # packaging metadata (optional install as the 'origintrace' command); no licence chosen
```

### Tests

```powershell
python -m unittest discover -s tests -v
```

### Evidence limits

* MFT names are current/surviving metadata. Extension records are joined to their base record when the stored
  base reference (record and sequence number) fits, and checked against the `$ATTRIBUTE_LIST`.
* Historical paths are rebuilt from the journal, the MFT and Recycle Bin `$I` records. For times before the
  journal's first record, renames and moves cannot be reconstructed: the report says so and does not guess.
* A path can name different files at different times. Events, history rows and programs are tied to a file
  only for the time the file held that path; where the journal cannot show this, the link is marked as assumed.
* Several archives can hold identical content. The source is chosen from timing and location evidence, never
  from the hash; when nothing recorded tells the copies apart, all are listed and none is chosen.
* A Zone.Identifier copied by an extractor is extraction evidence, not proof of a direct download.
* Archive matching is by content; empty files never match and files under 64 bytes must also
  match by member name. Renamed archives (wrong extension) are not indexed.
* Deleted archives are matched only while their clusters are not overwritten.
* Without Sysmon event 11 the creating process of a file is not recorded. Prefetch, Security 4688 and BAM
  can still show which program started just before the file appeared. Such a program is named as a lead
  only when a record ties it to the file; when nothing but the time connects the two it is listed as a
  coincidence in time and the verdict names no program. Never is it called the creator.
* Records of one process from several sources are taken for one run only when nothing recorded speaks
  against it (process ids, ProcessGuids, the Windows installation); a source without a process id
  (Prefetch, BAM) is attached by program and time, and the report says so.
* An entry of a Prefetch file or a Jump List ties a program to a file only when its volume is verified to
  be the file's volume.
* Amcache and Shimcache show that a program file was present, not that it ran. Shortcuts and Jump Lists show
  that a file was opened through the shell, not where it came from.
* Browser history can be cleared; private/incognito downloads leave no history row.
* An email attachment saved outside the attachment cache is recognised by the Sysmon mail-client
  writer or by a matching attachment in a stored message; with neither, its URL-less mark is reported as
  *browser download or email attachment*, not guessed.
* Outlook deletes most Content.Outlook copies when the message closes; a missing cache copy is not
  evidence against email. A mailbox match shows identical content was attached to a stored message,
  not who sent it (headers can be forged).
* PST/OST matching needs `libpff-python` (pypff); `.msg`/`.eml` need nothing extra. Office registry
  hives are read without replaying transaction logs, so very recent entries may be missing.
* Webmail is recognised from attachment-URL patterns (the report shows the URL that matched); a link
  inside a message that leads to a normal website download is not an attachment.
* USB device presence and registry timestamps do not prove that a particular file was copied.

---

## Appendix B — The graphical front end

**OriginTrace — the graphical front end**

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
Linux against the project's synthetic test image. **It has not been run on Windows in the project's validation**; on Windows it
rests on your own runs. If something does
not work there, the command line (`python main.py ...`) is unaffected.

### Start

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

### Open evidence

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

### The window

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

### Trace a file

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

### The case folder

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

### Options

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

### How it is built, and what that means for safety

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
  product: examine untrusted evidence on an isolated machine, as with the tool itself.

### Limits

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

### If something does not work

| What happens | What to do |
|---|---|
| No window opens | Copy the address the console printed into Edge or Chrome on the same machine, or start with `--browser`. |
| "open the address that the program printed" | The page was opened without the secret (for example from the browser history). Use the address of the current start. |
| The image cannot be opened | The message says why (format, encryption, no file system). `python main.py IMAGE --list-partitions` gives the same answer on the command line. |
| A run ends as "incomplete" or "failed" | Read its run log; the last lines say what could not be done. |
| The page says the front end does not answer | The console window was closed. Start the front end again and open the case folder again. |
