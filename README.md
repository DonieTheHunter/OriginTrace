# OriginTrace — file origin tracing for Windows NTFS images

> **User manual:** [`docs/USER_MANUAL.md`](docs/USER_MANUAL.md) — installation, the graphical front end and
> the command line step by step, how to read a report, troubleshooting
> (printable copy: [`docs/USER_MANUAL.pdf`](docs/USER_MANUAL.pdf)).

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
that the project wrote itself, and its parsers agree with independent parsers on that image
(`VALIDATION.md`). It has **not** been validated on a real Windows system, it has not been examined by
forensic practitioners independent of the project, and it makes no claim that its output is fit for use in
court. Read `KNOWN_LIMITATIONS.md` before relying on a result; `RESEARCH_PLAN.md` says what still has to be
measured.

All NTFS volumes of an image are examined as **one case**: a browser, Sysmon or execution record on the
system volume about `D:\Work\a.csv` is used for the file on the volume that was `D:` — and never for a
file with the same path on another volume. The report lists every volume with its drive letter and how the
letter is known.

## Graphical front end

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

## Install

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
were many times faster - the figures are in `VALIDATION.md`. Since 3.7 the audit section of every report says what the
archive search's time is made of: the ZIP directories, the other archives by kind with their bytes and members, the
seconds of copying them out of the image, removing the copies and reading them, the reader processes in all (and the
starts that failed), the seconds of reading in the main process apart, and the archives stopped over time or read by a
reader of their own (`audit.archive_searches` in the JSON report).

## Run (command line)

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
the same findings digest, run status and exit status (`tests/validation/batch_check.py` checks this, and the record of the
archive reader processes, for every scenario of the test image, in two orders and with budgets that bind); its audit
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

## Output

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

### Labels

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
The decision criteria are written down in `EVIDENCE_MODEL.md` (section 4), together with what each kind of
evidence can and cannot show; a test keeps that document and the code in step.

## How each hop is decided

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

## Folder layout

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
           limitations.py   # the ONE source of the limits and label meanings a report prints (see KNOWN_LIMITATIONS.md, section 8)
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
           validation/      # synthetic image builder, regression, instance-level metrics and their self-test,
                            # parser agreement checks, malformed-input test, mutation check, window sweep,
                            # performance (see its README)
sample_reports/             # console, JSON and HTML reports of 25 typical runs on SYNTHETIC evidence
docs/gui/                   # screenshots of the graphical front end on the synthetic image
GUI.md                      # guide to the graphical front end
EVIDENCE_MODEL.md           # what each artifact shows, claims, association rule, label criteria
KNOWN_LIMITATIONS.md        # versioned limitations; every report quotes its version
VALIDATION.md               # what was tested, with results; what was not
RESEARCH_PLAN.md            # what is measured, the experiments still to run, what may and may not be concluded
ROADMAP.md                  # priorities after the review; Phases 4 and 5 (not implemented)
IMPLEMENTATION_CHECKLIST.md # every requirement (Phases 1-3, versions 3.1 to 3.4) with its status and test
CHANGELOG.md                # what changed in each version, and why
pyproject.toml              # packaging metadata (optional install as the 'origintrace' command); no licence chosen
```

## Sample reports

`sample_reports/` holds what the tool prints and writes for twenty-five runs on synthetic evidence: a
download on a second volume, the same path on C: written by another program, a program on D: writing to
C:, a name that two files have, a program close in time without Sysmon, the unrelated program beside a
file copied from a USB stick, a rewritten Mark-of-the-Web, an integrity failure with and without the
override, an E01, a name that lies on two volumes, a volume whose drive letter cannot be established, a
clock set back between a program's start and a file's creation, a member of a 7z archive, an attachment
saved to D: whose message is stored on C:, an exported Security log given with `--extra-evtx`, a run over
one page of the matches, and (new in 3.3) a lead that rests on a command line, two instances of one
program, a zip with two entries of one name, a run with the timeline exported as CSV and JSON lines, and
(new in 3.4) a Prefetch entry on a volume that cannot be verified, a process whose id was given to a later
process, and a run with reduced evidence coverage (exit status 7).
Open an `.html` file to see a report as an examiner would. They are illustrations on built evidence, not
results on real cases.

## Tests

```powershell
python -m unittest discover -s tests -v
```

This runs everywhere (Windows included). Tests that need the synthetic image, real sample files or an
E01 are **skipped, not passed**, unless `OT_TEST_IMAGE` + `OT_TEST_TRUTH`, `OT_SAMPLES` or `OT_TEST_E01`
point to them. The tests of the graphical front end start its server on a free port of 127.0.0.1; with the
image they also open a case and trace files through it.

The full validation workflow — unit tests, building the synthetic image (two NTFS volumes), the regression
under seven configurations, the scenario metrics judged on the source instance, the self-test of the oracle
behind them and the agreement checks against independent parsers — is one command on Linux (it needs root,
ntfs-3g and libfaketime to build the image):

```bash
sudo bash tests/validation/run_validation.sh /tmp/ot full
python tests/validation/fuzz_parsers.py            # damaged input to the project's own parsers
python tests/validation/coverage_check.py /tmp/ot_coverage      # run status and outputs, on two small volumes
node tests/validation/gui_check.js . /tmp/ot/OT_TEST.dd /tmp/ot/ground_truth.json /tmp/ot_gui   # the front end in Chromium (needs Playwright)
```

See `tests/validation/README.md` for the parts and `VALIDATION.md` for the recorded results.

## Evidence limits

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

The complete, versioned list is `KNOWN_LIMITATIONS.md`; it also names the conditions under which the tool
can state something false.
