"""The limits a report states - one source for them (review of 3.3.0, finding A).

Until 3.4 the list of limitations printed in every report was written by hand in main.py, next to
KNOWN_LIMITATIONS.md and apart from the code it describes. It fell behind: reports of 3.2 and 3.3 still
said that clock changes are not detected and that mail stores are read per volume, although both had
changed. This module is now the only place such a statement is written:

  STATEMENTS      what holds for every run of this version, each with a fixed identifier;
  qualifications  what must be added for one particular run (the image was not hashed, the Security log
                  could not be read, a source was left out, ...), worked out from the report itself;
  RETIRED         sentences earlier versions printed that are no longer true - no report, sample report
                  or current document may make them;
  CAPABILITIES    what the tool does, each with the wording that would deny it.

KNOWN_LIMITATIONS.md carries the statements in a section that is generated from this module
(document_section); tests/test_limitations.py fails when the two differ, when a statement quotes a number
the code no longer uses, or when a report says something that is listed here as retired.

Run `python -m core.limitations KNOWN_LIMITATIONS.md` to rewrite that section after a change here.
"""
from __future__ import annotations

import re
import sys
from pathlib import Path

from core.version import LIMITATIONS_VERSION, VERSION

# What the four labels of a step mean. Every legend a report prints is built from these lines (the
# statement 'labels' below, the legend of the HTML report, the rule quoted in each finding), so that a
# change of the rule cannot leave one of them behind - as happened to all three in 3.3.
LABEL_MEANINGS = (
    # 3.6: with the qualifier of EVIDENCE_MODEL.md section 4 that decides the label (the legend left it out until then).
    ('corroborated', 'two or more independent kinds of evidence, each of which can show the stated relationship, agree'),
    ('directly recorded', 'one kind of evidence records it'),
    ('inferred', 'no record states it; a pattern of records supports it, or a record ties a program to the file '
                 '(a lead, never "created by")'),
    ('indeterminate', 'no evidence, a conflict, several explanations equally supported, or nothing but closeness in time'),
)
WEAKEST_LABEL = 'A chain carries the weakest label of its steps.'


def label_legend(pattern='{name}: {meaning}', joiner='; '):
    # The meanings of the four labels as one sentence, in the form a caller needs (plain text, or with
    # the names marked up for the HTML report). The words are those of LABEL_MEANINGS in every form.
    return joiner.join(pattern.format(name=name, meaning=meaning) for name, meaning in LABEL_MEANINGS)



# Identifier and text of every statement, in the order reports print them. An identifier is never reused
# for another meaning; a statement that stops being true is moved to RETIRED, not edited into its opposite.
STATEMENTS = (
    ('prototype',
     'This tool is a research prototype. It has not been validated on real Windows evidence and has not been examined by '
     'forensic practitioners independent of the project; its reports are not statements of fitness for use in court.'),
    ('mft-names', 'MFT names are current/surviving metadata, not a complete filename history.'),
    ('name-candidates', 'Basename matches, including historical names, are candidates; they may be unrelated files.'),
    ('file-references', 'Full file references include sequence numbers to avoid merging reused MFT slots.'),
    ('extension-records',
     'Extension MFT records are joined to their base record only when the stored base reference (record and '
     'sequence number) fits. The $ATTRIBUTE_LIST (resident or not) is read to check that every listed extension '
     'record was joined; a file whose list cannot be read is reported as unverified. Only files in use are held to '
     'their list: NTFS frees a deleted file\'s extension records with it, and they may hold other files since. Such '
     'leftovers are counted apart and do not reduce the coverage of a run; the names a partly reused list gives a '
     'deleted file are not trusted.'),
    ('journal', 'USN V2/V3 are parsed; expired, deleted, or overwritten history cannot be inferred.'),
    ('historical-paths',
     'Historical paths are rebuilt from surviving $UsnJrnl records, the MFT and Recycle Bin $I records. For times '
     'before the journal begins, folder names are assumptions and are reported as such.'),
    ('renames', 'Rename pairing is conservative and may miss legitimate renames; raw events are retained.'),
    ('usb', 'USB device presence and registry key timestamps do not prove that a particular file was copied. '
            'Shortcut and registry associations are evidence candidates; no numerical USB-origin score is assigned.'),
    ('content-changes', 'Content-change events describe writes, not previous file contents or an exact content diff.'),
    ('mark-from-archive',
     'A Zone.Identifier copied from an archive by an extractor (Explorer ReferrerUrl = archive path, or a 7-Zip '
     'verbatim copy whose HostUrl names the archive) is extraction evidence, not proof of a direct download.'),
    ('archive-members',
     'Archive members are hash-matched for ZIP, TAR and single-stream .gz/.bz2/.xz (7z only if py7zr is installed; RAR '
     'and CAB are not readable); empty files never match and files under 64 bytes must also match by member name.'),
    ('archive-identical-content',
     'A matching member hash shows identical content, not which archive was the source, nor that the file was extracted: '
     'without a record of the extraction the step is at most inferred. That record is a Mark-of-the-Web naming that archive, '
     "or Sysmon's record of a program that extracts archives writing the file or the content it holds now; for this, "
     'extractors are known by the name of their program file. Explorer (even started on the archive), and a file manager '
     '(7-Zip File Manager, NanaZip or PeaZip) not started on the archive, copy files as well: their write is cited but not '
     'counted; a program started on another archive than the one the content selects records an extraction from that one, '
     'not from this (an archive name whose folder cannot be resolved - through "..", or a short 8.3 name - is not called '
     'another archive, and drive letters are not compared). PowerShell counts only with Expand-Archive on its command line, '
     'and a renamed extractor, or one this tool does not know, reads as any other program. When the program Sysmon records '
     'creating the file does not extract archives, and identical content is all that ties the file to the archive (no mark '
     'naming an archive, no extractor or file manager started on one), that program is listed as an alternative (as one '
     'that wrote the file, when the journal shows that write was not the creation) - and for a file under 64 bytes, where '
     'identical content says little, its record decides the '
     "step and the archive is the alternative, provided the journal (or, without its record of the creation, the file's own "
     'creation time) agrees that the write created the file and no program that extracts archives wrote the content it '
     'holds now. Whether a recorded '
     'program extracts archives is judged here by the name of its program file or the name in its version resource '
     '(OriginalFileName); dllhost.exe counts as Explorer. When several archives hold the same content the source is chosen '
     'from timing and location evidence, or reported as unresolved.'),
    ('archive-by-extension',
     'Archives are found by file extension; an archive renamed to another extension is only found when other '
     'evidence (Mark-of-the-Web, command line) names its path.'),
    ('archive-deleted', 'Deleted archives are matched only while their content is still recoverable; overwritten clusters cannot be.'),
    ('archive-reader',
     'Archive members are decompressed within limits (an output budget per volume; 120 s per archive, after which a reader '
     'process is stopped within 15 s more). Archives other than '
     'stored or deflated ZIP are read by separate reader processes that are limited in time, in memory and in the size of '
     'what they may report back; one process reads up to 64 archives one after the other (--archive-batch), each within its '
     'own time limit, and an archive whose batch reader fails is read again by a process of its own. An archive whose reader '
     'cannot be started, breaks a limit or ends without a result is listed as not examined - it can be the true source of a '
     'file. Such archives are read inside the main process only when the analyst asks for it (--archive-reader-in-process), '
     'and every report of such a run says so. A reader process that a damaged archive could take over (through a fault in a '
     'decompressor) could misreport the archives after it in its batch; --archive-batch 1 rules that out at the cost of '
     'time. On Windows the memory limit of a reader is a Job Object: the audit section of a report says whether every reader '
     'applied it; that a reader is stopped at the limit was tested on Linux, not on Windows.'),
    ('sysmon-by-path', 'Sysmon events are attributed to a file by path and by the time that path belonged to it (USN name intervals).'),
    ('sysmon-15-hash',
     'Sysmon event 15: Windows 11 Sysmon writes two events when a named stream is created - one on the file and one on '
     '"file:stream" (Zone.Identifier, SmartScreen). Only the event on the file can record a content that differs from the '
     'file\'s. On the one Windows 11 system examined the hash of the event on a stream was that of the stream\'s own bytes: '
     'where the mark is still on the file, its bytes as they are now; where it is gone, the mark the event shows, its lines '
     'ended by CR LF and the text by one NUL byte (computed for three records of that system). Such a hash is reported as the '
     'stream\'s content and never compared with the file\'s; one that is no form of either is listed with its step as not '
     'established and counted neither for nor against it - except that a later write of the file\'s content by another open '
     'is still told. Microsoft\'s documentation does not say which of the two events carries which hash; the rule rests on the records '
     'of one Windows 11 system, whose raw events were not examined (tests/validation/event15_experiment.ps1 settles it on a '
     'system). A hash on the file that differs from its content now is weighed against every later write the journal '
     'records: a write by another open after the file was complete is an anomaly; content written after the event while the '
     'file was being written, or a later event recording the content now, makes it an earlier state; nothing to explain it, '
     'a conflict; an event before completion that the journal cannot weigh is told and not counted. The end of a save by a '
     'mail client is not recorded, so any later write by another open counts as a change after it.'),
    ('browsers',
     'Browsers are recognised by the name of their program file: msedge.exe, chrome.exe, firefox.exe, brave.exe, opera.exe, '
     'vivaldi.exe and iexplore.exe. Another browser - one not in this list, or a renamed one - is a program this tool does '
     'not know as a browser: its writes are not download evidence, and a download recorded for its file by a Mark-of-the-Web '
     'alone is at most inferred.'),
    ('copies',
     'A file whose content is older than its record ($STANDARD_INFORMATION last-write time earlier than the journal\'s record '
     'of its creation, or than its creation time), or older than the later write that brought it in, is traced to the file '
     'it was copied from when one is left: a record on any '
     'NTFS volume of the image that was read with identical content and the same last-write time that held that content when the copy was made '
     '(for a copy made over an existing file, at the write that brought the content in), carried that time then, was not in '
     'a Recycle Bin then by any record and carries the same Mark-of-the-Web, and that either was written as itself, every '
     'other such file being a later copy of it, or is a copy whose own source is found the same way (files under 64 bytes '
     'must also have had the same name, or the name Explorer gives a copy). The search hashes in full every record of the '
     'same size and last-write time (compared to the microsecond) on every NTFS volume of the image that was read; the step names the one file '
     'it can take by these rules, not the only file of that content - files of that content and time that the rules set '
     'aside are counted and listed as other explanations. Nothing on a disk records a copy, so such a step '
     'is at most inferred. With two or more possible sources the source is unresolved - also when a Mark-of-the-Web or a '
     'content could not be read, or when Sysmon records writes at the last path of a deleted one after its last-write time '
     'while nothing dates its leaving that path and the source taken would differ as they were its own or a later file\'s '
     '(more than 256 readings of them leave it open) - and a single earlier copy of a file that is no longer on the image '
     'is not followed. A deleted file is taken as gone once another file is known to have taken the path it last had. A '
     'later write by a program at the creator\'s path counts as the creator\'s own only when it is the same run, or the '
     'same file record with no change of its content recorded between the runs; a program file replaced in place that '
     'neither the journal nor differing Sysmon hashes record passes as the same program. A write that Sysmon does not record (it logs an open that creates or '
     'overwrites a file, not one that writes into it) leaves unknown which program brought the present content in: the chain '
     'then stops at the program that created the file. A '
     'copy made within 2 s of its source\'s last write is not '
     'recognised as one; without a Mark-of-the-Web, a copy of an extraction cannot be told from a copy of an unrelated file '
     'written as itself with the same content and time, which is then taken; a copy made from removable media or over the '
     'network leaves no source to find. When a file came into being and whether its last-write time was set are read from '
     'the journal, from Sysmon event 11 under a path it had, and from its own times: a copy none of them records, whose '
     'times were all carried over (robocopy keeps the creation time, and a later move rewrites the $FILE_NAME times from '
     'it), passes as a file written as itself, and so does a file whose last-write time was set when neither the journal '
     'nor its change time records it. A copy of a downloaded file made by a program not known to copy files that keeps the '
     'creation time as well reads as the download, at most inferred. The list of identical earlier files beside a step '
     'compares at most 200 files of the size that its times do not rule out (those of the same name first) and stops '
     'hashing after 2 GiB (one file is always compared in full); the files left over, and those that could not be read, are '
     'counted. A file under 64 bytes is compared only with files that had one of its names: the earlier files of its size '
     'under another name are counted, not compared.'),
    ('email-cache', 'Email: Outlook deletes most Content.Outlook copies; absence of a cache copy is not evidence against email.'),
    ('email-mark',
     'Email: a URL-less internet-zone Mark-of-the-Web alone is reported as browser-or-email (private browsing '
     'writes the same mark); a mark copied from an archive is never counted as email evidence.'),
    ('email-new-outlook',
     'Email: new Outlook (olk.exe) is Outlook on the web in WebView2. A file saved from an e-mail carries a Mark-of-the-Web '
     'naming the web page it was saved from, of a conversation or of a message by the id in its address (an address under '
     '/mail on outlook.office.com, outlook.office365.com, outlook.live.com or outlook.cloud.microsoft; the last not seen on a '
     'real system). Only Exchange\'s conversation and message ids (AAQk..., AAMk...) are told apart; a page whose id is of '
     'another kind is named as a message\'s or a conversation\'s. Unless a browser\'s history records a '
     'download of the file, such a mark is read as a save from that page - by new Outlook when Sysmon records its process '
     '(WebView2 hosted by olk.exe) writing the file or the mark, by a browser Sysmon records, or by a program that is not '
     'recorded or not identified (another program Sysmon records writing the file is named as such, not as the one that '
     'saved it: a copy keeps the mark) - never as a download from that address. The step is at most directly recorded (the '
     'program and the page are '
     'recorded once each), corroborated only beside a stored message, a copy in an attachment folder or another record of '
     'the e-mail. Without the start event of new Outlook\'s WebView2 process its host is not known, and the save reads as '
     'created by msedgewebview2.exe, with the page named - or, beside another record of the e-mail, as a save from the page '
     'by a program that is not identified, msedgewebview2.exe named as the program Sysmon records writing the file. Whether '
     'the file was an attachment of a message or a file linked '
     'in it is not established without a stored message or such a copy; the entry records of the WebView2 cache (the data_N '
     'block files of Cache_Data, reached through its index file), which normally hold the address the bytes came from, are '
     'not read. Pages of other '
     'webmail services are not read as pages a file was saved from.'),
    ('email-mailbox',
     'Email: a mailbox match shows identical content was attached to a stored message, not who sent it; '
     'PST/OST need pypff (libpff-python); Office registry hives are read without replaying transaction logs.'),
    ('e01',
     'E01 images: the stored MD5/SHA-1 are compared with values recomputed from the media data; chunk-level '
     'checksum errors that leave the data intact are not reported by the library used (run ewfverify for those).'),
    ('gaps',
     'An evidence source listed as absent, unsupported, damaged, incomplete, parse failed, access failed or skipped is a '
     'gap in the evidence. Nothing is concluded from the lack of records in such a source.'),
    ('run-status',
     'Run status: "complete" is stated only when every evidence source that was found was read in full. A source that is '
     'present but was not read in full (unsupported, damaged, incomplete, parse failed, access failed) makes the run '
     '"complete with reduced evidence coverage" (exit status 7) and is listed. A source that is absent from the image, or '
     'that the analyst left out, is listed as a gap and does not change the status. The status says how much of the '
     'evidence was read, not whether the conclusions are right. Every trace of one image that analyses a record of the file '
     'lists the same case-wide sources (3.7), an empty file\'s too: the case-wide archive member search is made for every '
     'such trace unless it is left out (--skip-zip-scan). What belongs to the traced file - its content, its Zone.Identifier '
     'stream, its change-journal history, an archive or a mail attachment the evidence names for it - is listed with the '
     'state it had for that file, so the coverage, and with it the run status, can differ from one traced file to another. '
     'A trace that finds no record of the file lists no archive member search.'),
    ('labels', 'Labels: ' + label_legend('{name} = {meaning}') + '. ' + WEAKEST_LABEL),
    ('execution',
     'Execution evidence (Sysmon event 1, Security 4688, Prefetch, BAM) shows that a program ran, not what it wrote. Only '
     'a record that ties the process to the file write (Sysmon event 11) supports "created by" or "content written by". '
     'Without one, a program that a record ties to the file (its command line names the file or its folder, its Prefetch '
     'trace lists the file on a volume whose identity was verified, a Jump List of the program lists it) is reported as a '
     'lead, never as the creator; a program that only ran close to that time is listed as a coincidence in time and the '
     'verdict names no program.'),
    ('time-only',
     'A program listed as having run close to the time a file appeared can be unrelated to the file: it only started '
     'shortly before. The report says how many other processes were recorded as running then.'),
    ('process-identity',
     'Records of a process from several sources are treated as one run only when nothing recorded speaks against it: '
     'process ids, where both records carry one, must be equal; ProcessGuids, where both carry one, must be equal; the '
     'start times must lie within 3 s; and both records must come from the same Windows installation. A source without a '
     'process id (Prefetch, BAM) is attached to a run by program and time only: the report calls that an association, not '
     'a confirmed identity, and such a source cannot say which of several instances of a program it means. Process ids '
     'are reused by Windows.'),
    ('prefetch-volume',
     'A Prefetch trace counts as a recorded tie between a program and a file only when the volume it names is verified '
     'to be the file\'s volume (equal volume serial numbers). A trace entry of the same path or the same file record '
     'number on a volume that could not be verified is reported as unverified and singles no program out.'),
    ('amcache-shimcache',
     'Amcache and Shimcache show that a program file was present (and, for Amcache, its SHA-1); on Windows 10/11 '
     'neither shows that it ran. BAM gives the last recorded activity of a program per user, not each run.'),
    ('process-auditing',
     'Security event 4688 exists only while process-creation auditing is on. When it is off, unknown, or the log does '
     'not cover the time, the report says so; a missing 4688 record is never read as "no process ran".'),
    ('prefetch',
     'Prefetch keeps at most the last eight run times per program and is not written on every system (it can be '
     'disabled, and is off by default on Windows Server); the file list in a Prefetch file covers about the first ten '
     'seconds of a run, and one Prefetch file stands for every run of the program.'),
    ('shell-items',
     'Shortcuts and Jump Lists show that a user opened or selected a file through the shell. They do not show how '
     'the file was created or where it came from.'),
    ('association-window',
     'The association window (default 120 s before the creation of the file) is a search limit chosen by the analyst, '
     'not a property of the evidence; it is recorded in the report.'),
    ('clock',
     'Changes of the system clock are known only from Security event 4616. A change of 2 s or more is listed, no program '
     'is associated in time across one, and a step whose compared times lie across one says so. Not detected: a change '
     'that left no such record (the Security log is absent, unreadable, cleared or does not reach back, or the audit '
     'setting was off), a clock that was simply wrong, and a change of the time zone.'),
    ('several-volumes',
     'Several volumes: a record that names a file by a path with a drive letter is used for the volume that letter was '
     '(from the registry, or inferred from recorded paths; see the case section of the report). Where a letter could not be '
     'established, records are used only for the volume their own artifact lies on. Event logs, execution artifacts, '
     'browser history, shortcuts and e-mail evidence are read once for the whole case; the change journal and the streams '
     'of a file are bound to their own volume.'),
    ('candidates',
     'Every record that matches the selected name or path is listed. One is singled out only when it is the only match, the only '
     'match that still exists, or the analyst names it; otherwise each candidate has its own result and none is "the" answer.'),
    ('integrity',
     'Evidence integrity: an image whose hash differs from the acquisition hash is not examined unless the investigator overrides '
     'that, and every report then says so. An image for which no acquisition hash was compared is reported as not verified. '
     'With --image-hash-record the hashes of an earlier run are used while the image\'s files have the path, size and modification '
     'time they had then; that check is not a hash, and the record is trusted as it is written. A comparison of the '
     'acquisition hash with a hash kept that way is reported as "verified with a hash from an earlier run", never as one '
     'with a hash computed in this run.'),
)

# Numbers the statements quote, with the code constant each must equal: (statement, the words as quoted,
# module, name of the constant, how the constant is turned into the quoted number). tests/test_limitations.py
# reads the constants and fails when a statement and the code part ways.
QUOTED_NUMBERS = (
    ('archive-reader', '120 s per archive', 'archive_extractions.archive', 'ARCHIVE_TIME_LIMIT', 'seconds'),
    ('archive-reader', 'up to 64 archives', 'archive_extractions.archive', 'BATCH_ARCHIVES', 'number'),
    ('association-window', 'default 120 s', 'execution.evidence', 'DEFAULT_WINDOW', 'timedelta'),
    ('process-identity', 'within 3 s', 'execution.evidence', 'SAME_RUN', 'timedelta'),
    ('clock', '2 s or more', 'core.clock', 'CLOCK_STEP_LISTED', 'timedelta'),
    ('archive-members', 'under 64 bytes', 'archive_extractions.archive', 'MIN_UNNAMED_MATCH_SIZE', 'number'),
    ('copies', 'under 64 bytes', 'provenance', 'SMALL_FILE', 'number'),
    ('copies', 'within 2 s', 'network_downloads.correlation', 'CREATE_TOLERANCE', 'timedelta'),
    ('run-status', 'exit status 7', 'core.integrity', 'EXIT_REDUCED', 'number'),
)

# Sentences that earlier versions printed and that are not true of this one: (last version that could say it,
# the words, what is true now). None of them may appear in a report, a sample report or a current document.
RETIRED = (
    ('3.1', 'Clock changes on the examined system are not detected',
     'since 3.2 the changes recorded as Security event 4616 are read and no association in time is made across one'),
    ('3.1', 'Mail stores, attachment caches and Office registry records are read per volume',
     'since 3.2 e-mail evidence is read once for the whole case'),
    ('3.2', 'inferred = pattern only; indeterminate = no evidence or a conflict',
     'since 3.3 a program that only the time connects with a file is indeterminate, and a recorded tie makes a lead'),
    ('3.2', 'A program that ran when a file appeared is reported as associated in time, never as the creator',
     'since 3.3 the report says whether a record ties the program to the file (a lead) or nothing but the time does'),
    ('3.2', 'A program named as "associated in time" can be unrelated',
     'since 3.3 a program that only the time connects with a file is not named in the verdict'),
    ('3.3', 'archives were read in the main process, within the limits checked there',
     'since 3.4 an archive whose reader process cannot be started is not examined unless the analyst asks for it'),
    ('3.3', 'records are combined only when their process ids agree',
     'the rule was never that strict: a record without a process id is attached by program and time, and since 3.4 '
     'the report says which records are tied in which way'),
    ('3.6.1', 'The memory limit of the reader on Windows (a Job Object) has not been tested',
     "the team's runs on Windows 11 report it applied; since 3.7 the audit section says whether every reader applied it, and "
     'only that a reader is stopped at the limit is untested on Windows'),
)

# What the tool does, where a report could be tempted to say that it does not: (identifier, since version,
# what is done, patterns of words that would deny it). The patterns are tried on every statement above and on
# every sentence qualifications() can produce.
CAPABILITIES = (
    ('clock-changes', '3.2', 'recorded changes of the system clock (Security 4616) are read and respected',
     (r'clock changes[^.]{0,60}\bare not detected', r'\bdoes not detect\b[^.]{0,40}\bclock')),
    ('email-case-wide', '3.2', 'e-mail evidence is read once for the whole case',
     (r'mail stores[^.]{0,120}\bper volume', r'e-?mail[^.]{0,80}\bonly (?:for|with) (?:files on )?(?:its|their) own volume')),
    ('time-only-not-named', '3.3', 'a program that only the time connects with a file is not named in the verdict',
     (r'named as "associated in time"', r'inferred = pattern only')),
    ('archive-isolation', '3.3', 'archives other than stored or deflated ZIP are read by a separate, limited process',
     (r'archives?[^.]{0,80}\bread in the main process\b(?![^.]*analyst)',)),
    ('coverage-in-status', '3.4', 'a source that was not read in full changes the run status',
     (r'run status[^.]{0,80}\bdoes not (?:depend on|consider)\b[^.]{0,60}\bsources?',)),
)


def statement(identifier):
    # The text of one statement by its identifier (KeyError when there is none of that name).
    # Used where one particular limit is quoted outside the list, so that it is not typed twice.
    return dict(STATEMENTS)[identifier]



def general_statements():
    # The statements that hold for every run of this version, in the order reports print them.
    # A fresh list each time: callers add the sentences of their own run to it.
    return [text for _, text in STATEMENTS]



def clock_sentence(clock):
    # What this run can say about the system clock, from the case section of the report
    # (core.clock.clock_summary). Three cases: the Security log could not be read, it records changes,
    # or it records none - and the last is true only for the span of time the log covers.
    if not clock:
        return None
    if not clock.get('examined'):
        return ('This run: changes of the system clock could not be checked (' + (clock.get('reason') or 'no Security log was read')
                + '). Every comparison of times in this report assumes a clock that was not changed.')
    changes = clock.get('changes') or []
    span = ''
    if clock.get('log_first_record_utc') and clock.get('log_last_record_utc'):
        span = f" between {clock['log_first_record_utc']} and {clock['log_last_record_utc']} (the span of the Security log)"
    if changes:
        return (f'This run: {len(changes)} change(s) of the system clock are recorded{span} and listed in the case section; no program '
                'is associated in time across one. A change outside that span would have left no record.')
    return (f'This run: no change of the system clock of 2 s or more is recorded{span}. A change outside that span, or one made '
            'while its auditing was off, would have left no record.')



def coverage_sentences(coverage):
    # What this run must say about sources that were not read in full or were left out, from the evidence
    # coverage (core.status.evidence_coverage). Absent sources are not repeated here: they are in the list
    # of gaps of every finding they bear on.
    if not coverage:
        return []
    out = []
    reduced = coverage.get('not_read_in_full') or []
    if reduced:
        named = '; '.join(coverage_name(entry) for entry in reduced[:6]) + (f'; and {len(reduced) - 6} more' if len(reduced) > 6 else '')
        out.append(f'This run: {len(reduced)} evidence source(s) were present but could not be read in full - {named}. '
                   'What they hold is not part of the result; the run is complete with reduced evidence coverage.')
    skipped = coverage.get('left_out_at_request') or []
    if skipped:
        named = '; '.join(coverage_name(entry) for entry in skipped[:8]) + (f'; and {len(skipped) - 8} more' if len(skipped) > 8 else '')
        out.append(f'This run: {len(skipped)} evidence source(s) were left out at the analyst\'s request - {named}.')
    return out



def reader_sentences(coverage):
    # What a run must say first when the computer that made it could not load an event-log reader (3.5): the logs
    # of the image were left unread, so no program could be named as the writer of a file, and how it is repaired.
    # Taken from the states of the logs in the findings, so a report read on its own still says it.
    # The logs counted are the ones that were there: a log a volume does not hold is absent, reader or not (review of 3.5).
    # What is lost is said for the logs that were left unread, each once (second review of 3.5: the Sysmon clause was
    # said when only the Security log was unread - the analyst had skipped Sysmon, or the image holds none).
    from core.evtx import EVTX_REPAIR, NO_READER
    from core.install import UNREAD_LOGS
    unread = [entry for entry in (coverage or {}).get('not_read_in_full') or []
              if str(entry.get('detail') or '').startswith(NO_READER)]
    if not unread:
        return []
    why = unread[0]['detail'][len(NO_READER):].strip(' ()')
    costs = {'Sysmon Operational log': f'Without the Sysmon log {UNREAD_LOGS}.',
             'Security event log': 'Without the Security log, process starts and ends (4688, 4689) and changes of the system '
                                   'clock (4616) are not known.',
             'Exported event log': 'Without the event log(s) given with --extra-evtx, their process starts and ends and changes '
                                   'of the system clock are not known.',
             'Office Alerts event log': 'Without the Office Alerts log, the alerts Office showed are not known.'}
    said = []
    for entry in unread:
        cost = costs.get(entry['artifact'], f"Without the {entry['artifact']}, what it records is not known.")
        if cost not in said:
            said.append(cost)
    return [f'This run: {NO_READER} on the computer that made it ({why}). {len(unread)} event log(s) were left unread. '
            + ' '.join(said) + f' Repair: {EVTX_REPAIR}.']



def coverage_name(entry):
    # One source of the coverage list in a few words: its name, where it lies and the state it ended in.
    # The detail (the parser's own message) stays in the list of evidence sources; it can be long.
    where = f" [{entry['source']}]" if entry.get('source') else ''
    return f"{entry['artifact']}{where} ({str(entry['state']).replace('_', ' ')})"



def qualifications(report, integrity=None):
    # The sentences that this run adds to the statements of every run, most important first: the state of
    # the evidence itself, then what was not read, then the settings that change what a result means.
    # Everything is taken from the findings part of the report, so two runs over the same evidence with
    # the same options print the same sentences.
    options = report.get('analysis_options') or {}
    out = []
    if integrity and integrity.get('notice'):
        out.append(integrity['notice'] + ' Reason: ' + integrity['reason'] + '.')
    if options.get('skip_image_hash'):
        out.append('This run: image hashing was skipped at the analyst\'s request (--skip-image-hash); the image was not '
                   'compared with any acquisition hash.')
    record = (report.get('evidence') or {}).get('hash_record') or {}
    if record.get('used'):
        out.append(f"This run: the hashes of the image were computed on {record.get('hashed_utc')} and taken from the hash record "
                   f"{record.get('file')}; the image was not read in full again. Its files have the path, size and modification time "
                   'they had then - which a deliberate change could keep as they were.')
    out += reader_sentences(report.get('evidence_coverage'))
    out += coverage_sentences(report.get('evidence_coverage'))
    sentence = clock_sentence((report.get('case') or {}).get('clock'))
    if sentence:
        out.append(sentence)
    if options.get('archive_reader_in_process'):
        out.append('This run: the analyst allowed archives to be read inside the main process when the separate reader process '
                   'cannot be started (--archive-reader-in-process). An archive read that way is decompressed without the '
                   'memory limit and the outside time limit of the reader process; the audit section says whether it happened.')
    window = options.get('association_window_seconds')
    if window is not None and int(window) != 120:
        out.append(f'This run: the association window was set to {int(window)} s by the analyst (default 120 s); programs '
                   'are looked for in that time before the creation of a file.')
    return out



def report_limitations(report, integrity=None):
    # The list a report prints: the sentences of this run first, then the statements of every run.
    # This is the only function that builds that list.
    return qualifications(report, integrity) + general_statements()



def retired_in(text):
    # The retired sentences that occur in a text, as [(last version, words, what is true now)].
    # White space is compared loosely (a report may wrap a sentence), letter case exactly.
    squeezed = ' '.join(str(text).split())
    return [entry for entry in RETIRED if ' '.join(entry[1].split()) in squeezed]



def denied_capabilities(sentences):
    # The capabilities that one of the given sentences denies, as [(capability, sentence)]. Used by the
    # tests on every statement and every per-run sentence; an empty list is the only acceptable result.
    found = []
    for identifier, _, _, patterns in CAPABILITIES:
        for sentence in sentences:
            if any(re.search(pattern, sentence, re.IGNORECASE) for pattern in patterns):
                found.append((identifier, sentence))
    return found



BEGIN_MARK = '<!-- BEGIN statements of every report (generated from core/limitations.py - do not edit by hand) -->'
END_MARK = '<!-- END statements of every report -->'


def document_section():
    # The statements as KNOWN_LIMITATIONS.md carries them: a numbered list with the identifiers, between
    # two marker lines. The document is the readable form; this module is the source.
    lines = [BEGIN_MARK, '',
             f'Tool version {VERSION}, limitations version {LIMITATIONS_VERSION}. Every report prints these {len(STATEMENTS)} '
             'statements, after the sentences that apply to the run itself (image not hashed, sources not read in full or '
             'left out, what is known of the system clock, settings changed by the analyst).', '']
    lines += [f'{number}. `{identifier}` - {text}' for number, (identifier, text) in enumerate(STATEMENTS, 1)]
    lines += ['', 'Sentences that earlier versions printed and that no longer hold (a report of this version must not make them):', '']
    lines += [f'- up to {version}: "{words}" - {now}.' for version, words, now in RETIRED]
    return '\n'.join(lines + ['', END_MARK])



def rewrite_document(path):
    # Replace the generated section of KNOWN_LIMITATIONS.md with the current statements. Returns True
    # when the file was changed. The text outside the two markers is never touched.
    text = Path(path).read_text(encoding='utf-8')
    if BEGIN_MARK not in text or END_MARK not in text:
        raise ValueError(f'{path} has no generated section (the two marker lines are missing)')
    head, rest = text.split(BEGIN_MARK, 1)
    tail = rest.split(END_MARK, 1)[1]
    updated = head + document_section() + tail
    if updated != text:
        Path(path).write_text(updated, encoding='utf-8')
    return updated != text



if __name__ == '__main__':
    for target in sys.argv[1:] or ['KNOWN_LIMITATIONS.md']:
        print(f"{target}: {'rewritten' if rewrite_document(target) else 'already up to date'}")
