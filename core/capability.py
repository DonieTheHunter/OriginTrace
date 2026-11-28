"""Evidence capability model: what each artifact can show, and what it cannot.

Four statements are easy to confuse and need different evidence:

  1. a program EXISTED on the system;
  2. a program EXECUTED;
  3. a file WAS CREATED (or written);
  4. the program CREATED THAT FILE.

Each artifact the tool reads is listed below with the kinds of statement it can support
('shows'), whether it ties a named process to a file operation ('links_process_to_file' - the only
basis for statement 4), what its timestamp means, the conditions under which it exists at all, and
what it cannot show. The correlation engine asks this table before it words a conclusion; the
same table is printed in EVIDENCE_MODEL.md, so the document and the code cannot drift apart.

The categories are a starting point for reasoning, not proof rules: an artifact that 'shows'
execution still has to be read with its own conditions and limits.
"""
from __future__ import annotations

EXISTENCE, EXECUTION, CREATION, ACQUISITION, INTERACTION = 'existence', 'execution', 'creation', 'acquisition', 'interaction'

CAPABILITIES = {
    EXISTENCE: 'a file was present on the volume (at a path, or with a given content) at some time',
    EXECUTION: 'a program ran',
    CREATION: 'a file record was created, or its content or streams were written, at a known time',
    ACQUISITION: 'content arrived from outside the host (download, e-mail, archive extraction)',
    INTERACTION: 'a file was opened or selected through the shell or an application',
}

# 'families' are the names the correlation code already uses for independent kinds of evidence.
ARTIFACTS = {
    'mft': {
        'name': 'NTFS $MFT record', 'shows': (EXISTENCE,), 'links_process_to_file': False, 'families': (),
        'time_means': '$STANDARD_INFORMATION and $FILE_NAME times of the record',
        'conditions': ['the record has not been reused by another file'],
        'cannot_show': ['which program created or changed the file',
                        'when content arrived if times were carried over by a copy or an extractor, or set by a program']},
    'usn': {
        'name': '$UsnJrnl:$J record', 'shows': (CREATION,), 'links_process_to_file': False, 'families': ('usn', 'usn_pattern'),
        'time_means': 'the moment NTFS logged the change to that exact file reference',
        'conditions': ['the journal is enabled and still holds records for that time (it wraps)'],
        'cannot_show': ['the process or the user responsible for the change']},
    'recycle_index': {
        'name': 'Recycle Bin $I record', 'shows': (EXISTENCE,), 'links_process_to_file': False, 'families': (),
        'time_means': 'the time the item was sent to the Recycle Bin',
        'conditions': ['the item was deleted through the shell'],
        'cannot_show': ['renames of the item before it was deleted', 'who deleted it']},
    'sysmon_1': {
        'name': 'Sysmon event 1 (process creation)', 'shows': (EXECUTION,), 'links_process_to_file': False,
        'families': ('sysmon_process',),
        'time_means': 'process start (UtcTime)',
        'conditions': ['Sysmon is installed and its configuration does not exclude the program', 'the log still reaches back that far'],
        'cannot_show': ['which files the process went on to write']},
    'sysmon_11': {
        'name': 'Sysmon event 11 (file create)', 'shows': (CREATION,), 'links_process_to_file': True,
        'families': ('sysmon', 'sysmon_extractor'),
        'time_means': 'the moment the named process created or overwrote the file at that path',
        'conditions': ['Sysmon is installed and its configuration includes the folder or the program'],
        'cannot_show': ['whether the file was created or an existing file overwritten (the event is logged for both)',
                        'which file record the path referred to - a path can be reused, so the time must be checked']},
    'sysmon_15': {
        'name': 'Sysmon event 15 (stream create)', 'shows': (CREATION, ACQUISITION), 'links_process_to_file': True,
        'families': ('sysmon',),
        'time_means': 'the moment the named process wrote an alternate data stream (usually Zone.Identifier)',
        'conditions': ['Sysmon is installed with FileCreateStreamHash enabled'],
        'cannot_show': ['that the process downloaded the content - extractors copy a mark from the archive',
                        # 3.6.1: the team's Windows 11 log; on it no such hash was ever the file's content. Not stated as what
                        # the event records (review of the 3.6.1 change: Microsoft describes the hash of the file's content).
                        "the file's content, when the event names a stream: on the one Windows 11 system examined the event on 'file:stream' hashed the stream's own bytes (the mark, its lines ended by CR LF and the text by one NUL byte), never the file's content, so only the event on the file itself can record a content that differs from the file's (an event on a stream whose hash is the file's content is reported as matching; one whose hash is no form of the file or the stream is not established)"]},
    'sysmon_23_26': {
        'name': 'Sysmon events 23/26 (file delete)', 'shows': (EXISTENCE,), 'links_process_to_file': True,
        'families': ('sysmon',),
        'time_means': 'the moment the named process deleted the file; the event keeps the file hash',
        'conditions': ['Sysmon is installed with file-delete monitoring'],
        'cannot_show': ['where the deleted content had come from']},
    'security_4688': {
        'name': 'Security event 4688 (process creation)', 'shows': (EXECUTION,), 'links_process_to_file': False,
        'families': ('process_audit',),
        'time_means': 'process start (event time)',
        'conditions': ['"Audit Process Creation" was enabled BEFORE the activity (it is off by default)',
                       'command lines are present only if "Include command line in process creation events" was also enabled',
                       'the Security log still reaches back that far and was not cleared'],
        'cannot_show': ['which files the process wrote', 'anything at all when auditing was off - absence of events is then no evidence']},
    'security_4689': {
        'name': 'Security event 4689 (process exit)', 'shows': (EXECUTION,), 'links_process_to_file': False,
        'families': ('process_audit',),
        'time_means': 'process end; with 4688 it bounds the time the process was running',
        'conditions': ['"Audit Process Termination" was enabled'],
        'cannot_show': ['what the process did while it ran']},
    'prefetch': {
        'name': 'Prefetch file (.pf)', 'shows': (EXECUTION,), 'links_process_to_file': False, 'families': ('prefetch',),
        'time_means': 'up to eight most recent start times of an executable with that name and path hash, and a run count',
        'conditions': ['Prefetch is enabled (it can be turned off, and is off by default on Windows Server)',
                       'the entry has not aged out (about 1024 files are kept on Windows 8 and later)',
                       'the file is written some seconds after the start, so a very short run or a crash may leave none'],
        'cannot_show': ['the user, the command line or the parent process',
                        'which files the program created: the file list names what was LOADED OR READ in the first seconds '
                        'of a run (a dropped DLL that is then loaded appears there; a file that is only written need not)',
                        'runs older than the eight it keeps']},
    'bam': {
        'name': 'Background Activity Moderator entry (SYSTEM hive)', 'shows': (EXECUTION,), 'links_process_to_file': False,
        'families': ('bam',),
        'time_means': 'the last time Windows recorded activity of that executable for that user (one time per program and user)',
        'conditions': ['Windows 10 version 1709 or later', 'entries are kept for a short period only (commonly reported as about a week)',
                       'the value is written to the hive file when the system flushes it; a hard power-off can lose recent entries'],
        'cannot_show': ['earlier runs, the command line, or what the program wrote',
                        'an exact start time: the time may be updated by later activity of the same program']},
    'amcache_file': {
        'name': 'Amcache.hve file entry', 'shows': (EXISTENCE,), 'links_process_to_file': False, 'families': ('amcache',),
        'time_means': 'key last-write time: when Windows wrote or refreshed the inventory entry, not when the program ran',
        'conditions': ['the Application Experience inventory task has processed the file'],
        'cannot_show': ['that the file was executed', 'who ran it, how often, or with which arguments',
                        'full content identity for large files: the stored SHA-1 covers the first 31,457,280 bytes only']},
    'shimcache': {
        'name': 'Application Compatibility Cache (Shimcache)', 'shows': (EXISTENCE,), 'links_process_to_file': False,
        'families': ('shimcache',),
        'time_means': "the file's own last-modified time when Windows looked at it - not a time of execution",
        'conditions': ['the cache is written to the registry at shutdown or restart only; entries from the last session are '
                       'missing after a crash or a hard power-off', 'older entries roll off (about 1024 are kept)'],
        'cannot_show': ['that the program ran - on Windows 10 and 11 a file can be cached without being executed',
                        'when it was seen: position in the list gives order only']},
    'browser_history': {
        'name': 'Browser download history (Chromium History, Firefox places.sqlite)', 'shows': (ACQUISITION,),
        'links_process_to_file': False, 'families': ('browser_db',),
        'time_means': 'start and end of the download as the browser recorded them',
        'conditions': ['history was not cleared and the download was not made in a private window'],
        'cannot_show': ['that the file now at that path is the one downloaded - the path can be reused, so times are compared']},
    'zone_identifier': {
        'name': 'Zone.Identifier stream (Mark-of-the-Web)', 'shows': (ACQUISITION,), 'links_process_to_file': False,
        'families': ('zone_identifier',),
        'time_means': 'no timestamp of its own',
        'conditions': ['the writing program applies the mark (browsers and mail clients do; many command-line tools do not)',
                       'the mark was not removed (Unblock) and the file stayed on NTFS'],
        'cannot_show': ['who wrote or removed the mark', 'a download of THIS file when the mark was copied from an archive by an extractor',
                        'browser versus e-mail when the mark has no URL']},
    'mailbox': {
        'name': 'Mail store attachment (PST/OST, .msg, .eml)', 'shows': (ACQUISITION,), 'links_process_to_file': False,
        'families': ('mailbox',),
        'time_means': 'delivery or sent time of the stored message',
        'conditions': ['the message is still stored on the volume or was supplied by the analyst'],
        'cannot_show': ['that this copy of the file was saved from that message - only that identical content was attached',
                        'who sent it: header fields can be forged']},
    'attachment_cache': {
        'name': 'Mail client attachment cache (Content.Outlook and similar)', 'shows': (ACQUISITION, INTERACTION),
        'links_process_to_file': False, 'families': ('secure_temp',),
        'time_means': 'file system and journal times of the cached copy',
        'conditions': ['the attachment was opened or previewed; Outlook removes most cached copies when the message closes'],
        'cannot_show': ['which message carried the attachment']},
    'archive_member': {
        'name': 'Archive member with identical content', 'shows': (ACQUISITION,), 'links_process_to_file': False,
        'families': ('member_hash',),
        'time_means': 'member time stored in the archive (local time of the packer, not of this host)',
        'conditions': ['the archive is still on the volume, or its deleted content has not been overwritten'],
        'cannot_show': ['which of several archives with the same member was the source', 'which program extracted it']},
    # 3.6: the record of an earlier file that holds the same content with the same last-write time - what a copy keeps of
    # its source. It shows that identical content existed earlier, not that this file was made from it: the copy itself
    # is never recorded, so a step that rests on it is at most 'inferred'.
    'copy_match': {
        'name': 'Earlier file with identical content and last-write time ($MFT and content)', 'shows': (EXISTENCE,),
        'links_process_to_file': False, 'families': ('copy_match',),
        'time_means': 'the $STANDARD_INFORMATION last-write time both files carry, and the creation of the earlier file',
        'conditions': ['the earlier file is still on a volume of the image, or its deleted record and content survive',
                       'neither file was written again after the copy'],
        'cannot_show': ['that a copy was made: nothing records a copy; it is inferred from identical content and last-write time',
                        'whether the copy was made from that file or from another copy of it',
                        'which program made the copy, unless Sysmon recorded the write']},
    'office_registry': {
        'name': 'Office TrustRecords / File MRU (NTUSER.DAT)', 'shows': (INTERACTION,), 'links_process_to_file': False,
        'families': ('registry',),
        'time_means': 'when the user enabled editing/content, or the last time Office opened the document',
        'conditions': ['the document was opened in an Office application by that user'],
        'cannot_show': ['where the document came from, unless the recorded path lies in a mail attachment cache']},
    'lnk': {
        'name': 'Shortcut file (.lnk)', 'shows': (INTERACTION, EXISTENCE), 'links_process_to_file': False, 'families': ('lnk',),
        'time_means': "the shortcut's own creation and modification times (first and last recorded opening), and the target's "
                      'times, size and MFT reference as they were then',
        'conditions': ['the target was opened through Explorer or a common file dialog, or a program created the shortcut'],
        'cannot_show': ['which person opened the file', 'that it was opened deliberately: programs and the shell create shortcuts too']},
    'jump_list': {
        'name': 'Jump List (automatic/custom destinations)', 'shows': (INTERACTION,), 'links_process_to_file': False,
        'families': ('jump_list',),
        'time_means': 'last time the application recorded the item, and (Windows 10 and later) how often',
        'conditions': ['the application takes part in jump lists and the list has not been cleared'],
        'cannot_show': ['which person used the application', 'what was done with the file']},
    'usb_registry': {
        'name': 'USB device records (USBSTOR, MountedDevices, MountPoints2)', 'shows': (), 'links_process_to_file': False,
        'families': (),
        'time_means': 'registry key last-write times, which are not verified connection times',
        'conditions': ['the device was connected and its keys were not cleaned'],
        'cannot_show': ['that any particular file was copied from or to the device']},
}

# Artifacts that are known to exist but are not read by this build (listed so the gap is explicit).
NOT_PARSED = {
    'recent_docs': 'RecentDocs (NTUSER.DAT) - file names recently opened through the shell',
    'userassist': 'UserAssist (NTUSER.DAT) - programs started through Explorer, with run counts',
    'srum': 'SRUM database - per-application resource use by hour',
    'security_4663': 'Security event 4663 (object access) - a process handle to a named file, when object auditing is enabled',
    'logfile': 'NTFS $LogFile - recent metadata transactions',
    # 3.6 (review of 3.5.0): the usual corroboration that a user browsed the folder a file was copied from.
    'shellbags': 'ShellBags (NTUSER.DAT, UsrClass.dat) - folders a user browsed in Explorer',
}

# What each kind of conclusion needs. 'link' means an artifact that itself ties the process to the file.
CLAIMS = {
    'file_existed': {'needs': (EXISTENCE,), 'link': False,
                     'wording': 'The file was present on the volume.'},
    'program_executed': {'needs': (EXECUTION,), 'link': False,
                         'wording': 'The program ran.'},
    'file_created': {'needs': (CREATION,), 'link': False,
                     'wording': 'The file record was created at that time.'},
    # Only a record that names the process AND the creation of the file carries this claim. A stream
    # write (event 15) or a deletion (events 23/26) also names a process and a file, but not its creation.
    'program_created_file': {'needs': (CREATION,), 'link': True, 'link_artifacts': ('sysmon_11',),
                             'wording': 'The program created the file.'},
    'file_acquired': {'needs': (ACQUISITION,), 'link': False,
                      'wording': 'The content arrived from outside the host.'},
    'file_opened': {'needs': (INTERACTION,), 'link': False,
                    'wording': 'The file was opened through the shell or an application.'},
}

ASSOCIATION_WORDING = ('{file} was created shortly after {program} executed; the available evidence does not establish '
                       'whether {program} created {file}.')
# A program that merely started (or was recorded as active) shortly before a file appeared, with nothing
# else connecting the two, is a coincidence in time. It is reported as potentially related activity and is
# never the headline of a finding (review of 3.2.0: naming it in the verdict anchors the reader on a
# program that may have nothing to do with the file - the project's own scenario Y5 shows one that has not).
COINCIDENCE_WORDING = ('{program} {relation}; {only}. {others} Nothing but the time connects {program} with {file}: this is '
                       'a coincidence in time, and what created {file} is not established.')
COINCIDENCE_VERDICT = 'Origin not established; one program ran close to that time (a coincidence in time, not an attribution)'
TIE, TIME_ONLY = 'recorded tie', 'time only'


def lead_heading(basis):
    # How a report introduces a program named beside a finding: a lead when a record ties the program to
    # the file, potentially related activity when only the time does. Neither is part of the verdict.
    if basis == TIME_ONLY:
        return 'Potentially related activity (a coincidence in time, not part of the verdict)'
    return 'Lead (not part of the verdict)'


def lead_intro(basis):
    # How a sentence about such a program begins when it stands beside an established conclusion.
    # The two beginnings keep a recorded tie and a mere coincidence in time apart wherever they are read.
    if basis == TIME_ONLY:
        return 'Potentially related, not part of the conclusion: '
    return 'Lead, not part of the conclusion: '


# What a count of other processes cannot say without a log of every process start at that moment (other_programs).
NOT_COVERED = ("Which other processes were running then is not known: neither Sysmon nor the Security log's process starts "
               'cover this time, and Prefetch and BAM keep only the last runs of each program.')


def other_programs(count, covered=True):
    # The sentence that says how many more processes were, or may have been, running at that moment.
    # A process that is merely running is context; the number shows how little a single start says.
    # They are counted as processes: two instances of one program are two. Without a log of every process start at that
    # moment ('covered': Sysmon event 1, Security 4688) the count says little, and the sentence says so: Prefetch and BAM keep
    # only the last runs of each program (3.7, check of the validation, V5: 'No other process is recorded' read as if no
    # other process had run, on a system without either log).
    unknown = '' if covered else ' ' + NOT_COVERED
    if count <= 0:
        return 'No other process is recorded as running or possibly running then.' + unknown
    if count == 1:
        return '1 other process is recorded as running or possibly running then.' + unknown
    return f'{count} other processes are recorded as running or possibly running then.' + unknown


def artifact(key):
    # Look up one artifact's entry; an unknown key is a programming error and is reported as such,
    # so that no evidence is ever classified by a silently missing table row.
    if key not in ARTIFACTS:
        raise ValueError(f'Unknown artifact in the capability model: {key}')
    return ARTIFACTS[key]



def shows(key, capability):
    # True when the artifact can support statements of that kind (see CAPABILITIES).
    # Whether it does so in a given case still depends on its conditions.
    if capability not in CAPABILITIES:
        raise ValueError(f'Unknown capability: {capability}')
    return capability in artifact(key)['shows']



def artifacts_showing(capability):
    # The artifacts that can support a kind of statement, in table order.
    # Used for documentation and for naming what is missing when a claim cannot be supported.
    if capability not in CAPABILITIES:
        raise ValueError(f'Unknown capability: {capability}')
    return [key for key, entry in ARTIFACTS.items() if capability in entry['shows']]



def links_process_to_file(keys):
    # True when at least one of the artifacts names a process together with an operation on the file
    # (its creation, a stream write, its deletion). Which operation decides what may be claimed: see
    # CLAIMS, where "program X created file Y" accepts only the file-create record.
    return any(artifact(key)['links_process_to_file'] for key in keys)



def capabilities_of(keys):
    # Group a set of artifacts by what they show: {capability: [artifact keys]}.
    # A finding lists this so the reader sees which kind of statement each record supports.
    grouped = {}
    for key in keys:
        for capability in artifact(key)['shows']:
            grouped.setdefault(capability, []).append(key)
    return grouped



def claim_support(claim, keys):
    # Decide how far a set of artifacts supports a claim:
    #   'supported'  - the kinds of evidence the claim needs are present (and the link, if it needs one);
    #   'associated' - "program created file" without a linking artifact, but with evidence that the
    #                  program ran and that the file was created: an association in time, not a cause;
    #   'unsupported' - the needed kind of evidence is missing.
    if claim not in CLAIMS:
        raise ValueError(f'Unknown claim: {claim}')
    rule, grouped = CLAIMS[claim], capabilities_of(keys)
    have = all(capability in grouped for capability in rule['needs'])
    if not rule['link']:
        return 'supported' if have else 'unsupported'
    if have and any(key in rule['link_artifacts'] for key in keys):
        return 'supported'
    if EXECUTION in grouped and (CREATION in grouped or EXISTENCE in grouped):
        return 'associated'
    return 'unsupported'



def limits_for(keys):
    # The 'cannot show' and 'conditions' statements of the artifacts a finding rests on, without
    # repeats and in a fixed order, for the limitations section of that finding.
    notes = []
    for key in sorted(set(keys)):
        entry = artifact(key)
        for text in entry['cannot_show']:
            note = f"{entry['name']} cannot show {text}."
            if note not in notes:
                notes.append(note)
    return notes



def artifacts_for_family(family):
    # Map one of the correlation code's evidence-family names to the artifacts behind it.
    # A family may rest on more than one artifact ('sysmon' covers events 11, 15 and 23/26).
    return [key for key, entry in ARTIFACTS.items() if family in entry['families']]



def model_table():
    # The whole model as rows for documents and reports: one row per artifact, plain values only.
    # EVIDENCE_MODEL.md is checked against this by a test, so the two cannot disagree.
    rows = []
    for key, entry in ARTIFACTS.items():
        rows.append({'key': key, 'name': entry['name'], 'shows': list(entry['shows']),
                     'links_process_to_file': entry['links_process_to_file'], 'time_means': entry['time_means'],
                     'conditions': list(entry['conditions']), 'cannot_show': list(entry['cannot_show'])})
    return rows
