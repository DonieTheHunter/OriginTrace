# Email attachments (Outlook, new Outlook, webmail) — implemented

Merged into OriginTrace from the teammate's `file_origin_tool` build. Changes made while merging:
archive-propagated marks never count as email evidence; empty files never hash-match a cache file or
mail attachment (under 64 bytes the name must also agree); mark-only detection uses the email side;
earlier USN names widen process/registry/audit matching. See `VALIDATION.md`.

This module answers: **did the selected file (or the archive it came out of) arrive as an
email attachment, and which email?** It plugs into the same reverse lineage as the browser
and archive modules, so chains such as these are reported end to end:

```
payload.exe  <- extracted from invoice.zip (ZIP member SHA-256 match)
invoice.zip  <- acquired as email attachment: saved by OUTLOOK.EXE,
                From: Mallory <mallory@evil.test> | Subject: Invoice Q3 | Delivered 2026-11-02 09:00 UTC
```

## How an attachment reaches the disk, and what each route leaves behind

| User action | Process that writes the file | Mark-of-the-Web | Traces the tool reads |
|---|---|---|---|
| **Save As / Save All Attachments** (classic Outlook) | `OUTLOOK.EXE` | `ZoneId=3`, **no URL** | Sysmon 11 + 15 by OUTLOOK.EXE; MOTW; attachment hash in OST/PST |
| **Double-click / open / preview** | `OUTLOOK.EXE` → `...\INetCache\Content.Outlook\<8 chars>\name` | yes | file in cache; USN create/delete in cache; Sysmon 11 (cache), 1 (viewer launched by OUTLOOK.EXE with cache path), 26 (cache copy deleted, with hash); Security 4688; Office **TrustRecords** / **File MRU** with the cache path |
| **Drag-and-drop** to a folder | `explorer.exe` (drop target) | often **none** | attachment hash in a mail store is usually the only link |
| **ZIP attachment, then extract** | extractor (Explorer, 7-Zip, PowerShell) | inherited or none | archive hop (member SHA-256), then the ZIP is judged by the rows above |
| **Webmail** (Outlook on the web, Gmail…) in a browser | browser | `HostUrl` = webmail attachment URL | browser `History` URL chain / MOTW `HostUrl` matching an attachment endpoint |
| **New Outlook** (`olk.exe`, WebView2) | `olk.exe` or `msedgewebview2.exe` hosted by olk | `HostUrl` = the web page the file was saved from, of a conversation or a message by the id in it (`https://outlook.office.com/mail/...`; seen on the team's Windows 11 image, 3.6.1, the page of a conversation); a save through Chromium's file-save API goes by `<name>.crswap` | `%LOCALAPPDATA%\Microsoft\Olk\Attachments`, `Olk\EBWebView\<profile>\History`, the web cache `Olk\EBWebView\<profile>\Cache\Cache_Data` (its entry records, which normally hold the address each entry came from, are not read) |
| Windows Mail (retired) | `HxTsr.exe` / `HxOutlook.exe` | — | `...\microsoft.windowscommunicationsapps_8wekyb3d8bbwe\LocalState\Files\S0\<n>\Attachments` |

Two of these are why the email module reconciles with the browser verdict. **Outlook's
Mark-of-the-Web has no URL.** In the original build the browser module counted any `ZoneId=3`
(and any Sysmon EID 15) as browser-download evidence, so on its own it labelled an Outlook-saved
file "browser download, corroborated". In the merged build the browser module only counts a mark
with a web `HostUrl` and EID 15 by a browser process, so that misreading is gone at the source; the
reconciliation step (`correlation.reconcile_acquisition`) still decides which process actually wrote
the file:

* email client recorded as writer, no browser writer → **email**, with the MOTW credited to Outlook;
* browser wrote it and the URL is a webmail attachment endpoint → **email via webmail**;
* both a browser download row and the email client recorded writing the same path → **conflict / indeterminate**
  (a conflict is two records that cannot both be true of this file; a recorded hash of the content that differs from
  the content now is one only when no later write of the content is recorded, and a Sysmon event 15 on a named stream
  is never a mismatch: one whose hash is the content is reported as matching - 3.6.1);
* a mark whose `HostUrl` is a page of Outlook on the web under `/mail` (3.6.1) is a **save from that page**, never a
  download from that address, unless a browser's history records a download of the file: new Outlook recorded writing
  the file → **email** ("saved by Outlook (new) from the Outlook on the web page of a conversation", or "of a message",
  by the id in the address); a browser recorded writing it → **email via webmail** (saved from the page by that
  browser); no writer recorded → **inferred** (directly recorded beside another record of the e-mail, and then another
  program Sysmon records writing the file is named, not taken for the one that saved it). Whether the file was an
  attachment of a message or a file linked in it is not established without a mail store;
* only a URL-less MOTW and nothing else → **ambiguous, inferred** (private-browsing downloads write the same thing);
  a mark copied from an archive by Explorer/7-Zip is not counted at all — it describes the archive;
* otherwise the browser verdict stands; any email content match is attached as a note.

## Evidence families and labels

| Family | What counts as an exact (non-name) link |
|---|---|
| `mailbox` | SHA-256 of an attachment in an OST/PST/.msg/.eml equals the file. Brings sender, subject, delivery time, Message-ID |
| `sysmon` | email client wrote the file (EID 11) or its Zone.Identifier (EID 15, hash checked); launched a program on it (EID 1, `ParentImage` = client); deleted a byte-identical cache copy (EID 23/26 `Hashes`) |
| `secure_temp` | the file is in a client cache; the **same MFT reference** appears in the cache's USN history (moved out); or a byte-identical copy (live or deleted record) is in the cache |
| `registry` | TrustRecords / File MRU entry for the file's current **or historical** cache path |
| `process_audit` | Security 4688: email client parent, file path on the command line |
| `zone_identifier` | URL-less internet-zone MOTW; counts only alongside another family |

Same rule as the rest of the tool: 2+ families **corroborated**, 1 **directly recorded**,
name-only candidates **inferred**, nothing or a conflict **indeterminate**. Name-only hits
(same-name file in the cache, same-name attachment with different bytes, Office Alerts text)
are listed separately and **never** override a creator process that Sysmon recorded.

## Files

| File | Purpose |
|---|---|
| `clients.py` | Mail client process names, cache-folder patterns, webmail attachment URL patterns, duplicate-name rules |
| `secure_temp.py` | Finds cache folders and their files (live and deleted MFT records); folder-scoped USN scan |
| `office_registry.py` | NTUSER.DAT: `OutlookSecureTempFolder`, TrustRecords, File MRU (incl. `User MRU\*`) |
| `mailbox.py` | `.msg` (via `core/cfb.py`), `.eml`, PST/OST via **libpff-python** (size-catalogued, hashed on demand) |
| `event_logs.py` | OAlerts.evtx (EID 300, context only) and Security.evtx (EID 4688) |
| `correlation.py` | Scores the families and reconciles with the browser verdict |
| `reporting.py` | Console output; the JSON keeps everything |
| `sysmon-email-test.xml` | Sysmon config for the test VM |

## Running

```powershell
python main.py IMAGE.dd "/Users/Sam/Desktop/invoice/payload.exe" --json r1.json
# extra sources exported from the VM / mail server:
python main.py IMAGE.dd "invoice.zip" --json r2.json --mailbox "C:\case\Sam-export.pst" --mailbox "C:\case\Invoice.msg" --extra-evtx "C:\case\OAlerts.evtx"
# faster runs:
python main.py IMAGE.dd "invoice.zip" --json r3.json --skip-security-evtx --skip-mailbox-scan
python main.py IMAGE.dd "invoice.zip" --json r4.json --skip-email
```

JSON keys per volume: `email_links` (raw email verdict per candidate), `acquisition_links`
(reconciled verdict), `email_context` (cache folders/files/USN events, Office registry, mail
stores and their status) and `lineage` nodes with `chosen`, `email` and `email_inference`.

---

# Testing guide: which logs to enable and how to check the results

## 1. Prepare the test VM

* Windows 10/11 VM, **classic Outlook** (Microsoft 365) in **Cached Exchange Mode** so an OST exists, and two test mailboxes (sender A, recipient B on the VM).
* Optional extras: Edge and Chrome for webmail tests; new Outlook for the exploratory test.
* Turn on the logs **before** the test actions:

| Log | How to enable | Gives |
|---|---|---|
| **Sysmon** | `sysmon64 -accepteula -i sysmon-email-test.xml`; `wevtutil sl Microsoft-Windows-Sysmon/Operational /ms:268435456` | EID 1, 11, 15, 26 (the strongest process→file links) |
| **Security 4688** | `auditpol /set /subcategory:"Process Creation" /success:enable` and `reg add HKLM\Software\Microsoft\Windows\CurrentVersion\Policies\System\Audit /v ProcessCreationIncludeCmdLine_Enabled /t REG_DWORD /d 1 /f` | Viewer launched by OUTLOOK.EXE, with command line |
| **OAlerts** | On by default with Office (`C:\Windows\System32\winevt\Logs\OAlerts.evtx`) | Office prompt text (context only; check whether your build logs the "Opening Mail Attachment" prompt) |
| **USN journal** | On by default; for long tests `fsutil usn createjournal m=0x10000000 a=0x800000 C:` | Cache create/delete history after Outlook cleans up |
| Registry / MFT | Always present | TrustRecords, File MRU, OutlookSecureTempFolder; file records |

Server side (off-host, optional corroboration, not in the DD image): Exchange/M365 message
trace for the Message-ID, and the Purview audit log (`MailItemsAccessed`).

## 2. Run each scenario and note the ground truth

Use a fresh, uniquely named file for each scenario so results never mix. Record: time,
action, SHA-256 (`Get-FileHash`), final path.

| # | Action on the VM | Expected verdict from the tool |
|---|---|---|
| S1 | Send `s1_invoice.zip`; **Save As** to Downloads | `acquired as email attachment`, **corroborated** (`sysmon` + `zone_identifier`, + `mailbox` if the OST is read). The browser line says "Superseded" |
| S2 | Send `s2_report.docx`; **double-click** it, click *Enable Editing*; **leave it open and exit Outlook** (the copy stays in Content.Outlook). Target = the cached copy | **corroborated**: `secure_temp` (in cache) + `sysmon` (cache write, WINWORD launched by OUTLOOK) + `registry` (TrustRecords/MRU) |
| S3 | Send `s3_notes.pdf`; double-click, close it, close the message (Outlook deletes the copy), then **Save As** to Desktop | **corroborated**: `sysmon` (Save As + EID 26 deletion of the identical cache copy) + `zone_identifier`; USN cache entries listed |
| S4 | Send `s4_pic.png`; **drag** it to the Desktop | Writer is `explorer.exe`; expect **directly recorded** (`mailbox`) only if the OST/PST is read, otherwise indeterminate. Also check: did MOTW appear? |
| S5 | Send `s5_bundle.zip` (contains `tool.exe`); Save As, then *Extract All* | lineage: `tool.exe` ← archive (member hash) ← `s5_bundle.zip` ← email (as S1) |
| S6 | Send `s6_kit.zip`; **double-click** it (opens from Content.Outlook in Explorer) and drag `kit.exe` out to Desktop | lineage: `kit.exe` ← archive (cache ZIP) ← email (`secure_temp` + `sysmon`) — works only while the cache ZIP still exists |
| S7 | Open the mail in **Outlook on the web** (Edge) and download `s7_sheet.xlsx`; repeat in Gmail | `acquired as email attachment (webmail, downloaded by browser)`, corroborated (`browser_db` + `zone_identifier` + `sysmon`) |
| S8 | **New Outlook**: open and download `s8_doc.pdf` | Exploratory: note the Sysmon writer image, whether files land in `Olk\Attachments`, and whether `Olk\EBWebView\Default\History` has a downloads row |
| N1 | Download `s1_invoice.zip` from a website instead | browser download; email `indeterminate` |
| N2 | Create a file locally with Notepad | indeterminate for both routes |
| N3 | Put a different file with the same name as an S2/S3 attachment in Documents | at most `inferred` (name-only); never overrides the Sysmon creator |

Before shutting down, confirm the ground truth live:

```powershell
Get-Item  C:\Users\Sam\Downloads\s1_invoice.zip -Stream *
Get-Content C:\Users\Sam\Downloads\s1_invoice.zip -Stream Zone.Identifier
Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-Sysmon/Operational'; Id=1,11,15,26} |
  Where-Object Message -match 'OUTLOOK.EXE|Content.Outlook|olk' | Format-List TimeCreated, Id, Message
Get-ItemProperty 'HKCU:\Software\Microsoft\Office\16.0\Outlook\Security' | Select OutlookSecureTempFolder
Get-Item 'HKCU:\Software\Microsoft\Office\16.0\Word\Security\Trusted Documents\TrustRecords'
Get-WinEvent -LogName OAlerts -MaxEvents 20 | Format-List TimeCreated, Message
```

## 3. Acquire and run

1. **Close Outlook** (flushes the OST) and **shut Windows down cleanly**. The tool does not
   replay registry transaction logs, so a hard power-off can hide recent registry changes.
2. Convert the VM disk to raw: `qemu-img convert -O raw disk.vmdk FORENSIC_EMAIL.dd`.
3. `python -m pip install -r requirements.txt` (includes `libpff-python` for OST/PST).
4. Run one report per scenario target; compare label, families and email fields against your ground-truth table.
5. If libpff cannot read the OST (the store shows `error` in *Mail stores*), export the
   mailbox from Outlook (*File → Open & Export → Import/Export → Export to a file → .pst*)
   or save the message as `.msg`, and pass it with `--mailbox`.

## Limits

* A hash match proves identical **content**, not the sender: `From` headers can be forged; check the server trace.
* Outlook 2016+ deletes most cache copies; without Sysmon 26 and with an overwritten USN journal, an open-only attachment can leave no trace.
* Drag-and-drop leaves the weakest evidence (explorer.exe writer, often no MOTW).
* Cache, MOTW and webmail rules are behavioural patterns of current Outlook/Windows builds; re-check them with S1–S8 when the client version changes.
* New Outlook support (olk.exe / WebView2 / `Olk\Attachments` / EBWebView History) is pattern-based and has not been checked against a real image yet; S8 is how to confirm it.
* `LastVisitedPidlMRU` (Save As dialog folder per application) and Jump Lists are not parsed yet.
