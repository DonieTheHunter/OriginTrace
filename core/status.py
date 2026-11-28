"""Explicit artifact states.

Every evidence source the tool looks for ends in exactly one of the states below, with a reason.
A report reader can then tell "the log was read and holds nothing relevant" apart from "the log
is missing", "the log is damaged" or "this build cannot read it". Only the first of these says
anything about what happened on the system; the others are gaps, never negative findings.
"""
from __future__ import annotations

from core.effects import HANDLERS, note

STATES = {
    'analysed': 'read successfully; records were found (which of them bear on the file is said with each step)',
    'analysed_no_results': 'read successfully; no record in it concerns the selected file',
    'absent': 'not present in the image',
    'unsupported': 'present, but this build cannot read the format (or a library is not installed)',
    'damaged': 'present, but structurally damaged',
    'incomplete': 'read only in part',
    'parse_failed': 'the parser reported an error',
    'access_failed': 'could not be read (the source names the image or the file it was to be read from)',
    'skipped': "not examined, at the analyst's request",
}
# States in which nothing can be concluded from the lack of matching records.
GAP_STATES = ('absent', 'unsupported', 'damaged', 'incomplete', 'parse_failed', 'access_failed', 'skipped')
# States of a source that IS in the evidence and was not read in full. They reduce the evidence coverage of
# a run (review of 3.3.0, finding D): such a run did everything it could, and still did not read everything.
# 'absent' is not among them - the image does not hold the source, which no run can change - and neither
# is 'skipped', which is the analyst's decision; both are listed, and neither changes the run status.
REDUCED_STATES = ('unsupported', 'damaged', 'incomplete', 'parse_failed', 'access_failed')


def record_status(state_holder, artifact, state, detail=None, source=None, **extra):
    # Record the outcome for one artifact instance (one log, one hive, one database, ...).
    # A later call for the same artifact and source replaces the earlier one, so a parser can
    # first say 'absent' and a fallback can then say 'analysed' without leaving both in the report.
    if state not in STATES:
        raise ValueError(f'Unknown artifact state: {state}')
    # A result being made keeps this note, to leave it again in a later trace of a batch (core.effects, 3.7).
    note('status', state_holder, artifact, state, detail=detail, source=source, **extra)
    entries = state_holder.setdefault('artifact_status', [])
    entry = {'artifact': artifact, 'source': source, 'state': state, 'meaning': STATES[state], 'detail': detail}
    entry.update({k: v for k, v in extra.items() if v is not None})
    for index, existing in enumerate(entries):
        if existing['artifact'] == artifact and existing.get('source') == source:
            entries[index] = entry
            return entry
    entries.append(entry)
    return entry



HANDLERS['status'] = record_status


def status_of(state_holder, artifact, source=None):
    # Look up the recorded state of an artifact (None when no parser reported on it yet).
    # With source=None the first entry for that artifact is returned.
    for entry in state_holder.get('artifact_status', []):
        if entry['artifact'] == artifact and (source is None or entry.get('source') == source):
            return entry
    return None



def evidence_gaps(state_holder):
    # Every artifact whose state means "nothing can be concluded from it".
    # These are listed in the report so a missing source is never read as a negative finding.
    return [e for e in state_holder.get('artifact_status', []) if e['state'] in GAP_STATES]



def evidence_coverage(entries, examined=True):
    # How much of the evidence a run read, from the states of its sources (the list of the whole case):
    #   full     every source that was found was read in full;
    #   reduced  one or more sources were present and not read in full (REDUCED_STATES) - each is listed;
    #   none     nothing was examined (the run was stopped before the analysis).
    # Sources left out by the analyst and sources the image does not hold are counted and listed apart.
    # The summary is part of the findings: the same evidence, options and traced file give the same coverage. The case-wide
    # sources are the same for every trace of one image (3.7); what belongs to the traced file (its content, its Zone.Identifier
    # stream, its journal history, an archive or attachment named for it) has the state it had for that file (second skeptic, CV6).
    if not examined:
        return {'state': 'none', 'meaning': 'no evidence source was examined', 'sources': 0, 'read_in_full': 0,
                'not_read_in_full': [], 'left_out_at_request': [], 'absent': []}
    entries = list(entries or [])
    brief = lambda entry: {key: entry.get(key) for key in ('artifact', 'source', 'state', 'detail', 'volume_offset')
                           if entry.get(key) is not None}
    reduced = [brief(entry) for entry in entries if entry['state'] in REDUCED_STATES]
    skipped = [brief(entry) for entry in entries if entry['state'] == 'skipped']
    absent = [brief(entry) for entry in entries if entry['state'] == 'absent']
    full = sum(1 for entry in entries if entry['state'] not in GAP_STATES)
    meaning = ('every evidence source that was found was read in full' if not reduced else
               f'{len(reduced)} evidence source(s) were present but could not be read in full; what they hold is not part of the result')
    return {'state': 'reduced' if reduced else 'full', 'meaning': meaning, 'sources': len(entries), 'read_in_full': full,
            'not_read_in_full': reduced, 'left_out_at_request': skipped, 'absent': absent}



def gap_sentence(entry):
    # One plain sentence for a gap, used in report limitations and in each finding.
    # The wording always says the source was not usable, not that the activity did not happen.
    where = f" ({entry['source']})" if entry.get('source') else ''
    reason = f": {entry['detail']}" if entry.get('detail') else ''
    return f"{entry['artifact']}{where} - {entry['meaning']}{reason}"



# Sources that are used only for the volume they lie on. Every other source is about the system as a whole
# (event logs, execution artifacts, browser history, shortcuts, the USB registry keys, the archive search):
# the tool pools it for the case, and one usable copy on any volume serves the files of every volume.
#   BOUND_TO_VOLUME: by nature - a change journal or a file's own content says nothing about another volume.
#   NOT_YET_ACROSS_VOLUMES: sources whose records could concern files on other volumes but are compared
#   only with files on their own volume. Version 3.1 had the e-mail sources here; since 3.2 mail stores,
#   attachment caches, Office registry records and the mail clients' logs serve every volume
#   (email_attachments.correlation.case_email_views), and the list is empty. It stays for a source that
#   is added before it is made case-wide.
BOUND_TO_VOLUME = ('$MFT', '$UsnJrnl:$J', 'Target content', 'File content', 'Zone.Identifier stream', 'Recycle Bin index')
NOT_YET_ACROSS_VOLUMES = ()
ONLY_ON_THAT_VOLUME = ('the copy on another volume of this image is compared only with files on that volume '
                       '(a limit of this version)')


def coverage_place(entry, letters=None):
    # Where a source of the coverage list lies when it is bound to a volume (per_volume): ' - volume at byte offset N (C:)',
    # so that one volume's absent journal is not read as another's (3.7, audit of the team's 3.6.1 reports, AU15: the row
    # named no volume beside the C: journal read in full). '' for a source of the whole system or an entry without one.
    offset = entry.get('volume_offset')
    if offset is None or not per_volume(entry.get('artifact')):
        return ''
    letter = (letters or {}).get(offset)
    return f" - volume at byte offset {offset}" + (f" ({letter}:)" if letter else ' (no drive letter)' if letters is not None else '')



def per_volume(artifact):
    # True for a source that is used only for the volume it lies on (the two groups above).
    # Whether another volume holds such a source says nothing about a file on this one.
    return str(artifact).startswith(BOUND_TO_VOLUME + tuple(NOT_YET_ACROSS_VOLUMES))



def merge_states(holders):
    # The artifact states of all volumes of an image as one list without contradictions. Returns pairs
    # (index of the volume in holders, entry); each entry also names its volume ('volume_offset').
    #   * Sources about the system as a whole: one copy serves every volume. A volume that does not hold the
    #     source adds nothing when another volume holds it (in whatever state); when no volume holds it, one
    #     entry says so. Read in several places, each place is listed once, 'analysed' before 'analysed,
    #     nothing relevant'. A state that describes the run, not a volume (skipped, unsupported), is said once.
    #   * Sources used only for their own volume: every volume's entry is kept as it is.
    # With several volumes the wording of 'absent' says which of the two is meant.
    several = len(holders) > 1
    entries = [(index, dict(entry, volume_offset=holder.get('offset')))
               for index, holder in enumerate(holders) for entry in holder.get('artifact_status', [])]
    present = {entry['artifact'] for _, entry in entries if entry['state'] != 'absent'}
    usable = {entry['artifact'] for _, entry in entries if entry['state'] not in GAP_STATES}
    if any(name.endswith('history database') for name in present):
        present.add('Browser history databases')          # the collective entry a volume without any browser profile gets
    best = {}
    for _, entry in entries:
        key = (entry['artifact'], entry.get('source'))
        better = key not in best or (entry['state'] == 'analysed' and best[key]['state'] != 'analysed')
        if not per_volume(entry['artifact']) and entry['state'] not in GAP_STATES and better:
            best[key] = entry
    kept, said = [], set()
    for index, entry in entries:
        key = (entry['artifact'], entry.get('source'))
        if per_volume(entry['artifact']):
            if several and entry['state'] == 'absent':
                entry['meaning'] = 'not present on this volume'
                if entry['artifact'].startswith(NOT_YET_ACROSS_VOLUMES) and entry['artifact'] in usable:
                    entry['detail'] = '; '.join(part for part in (entry.get('detail'), ONLY_ON_THAT_VOLUME) if part)
            kept.append((index, entry))
        elif entry['state'] not in GAP_STATES:
            if best[key] is entry:
                kept.append((index, entry))
        elif entry['state'] == 'absent':
            if entry['artifact'] not in present and entry['artifact'] not in said:
                said.add(entry['artifact'])
                if several:
                    entry['meaning'] = 'not present on any volume of this image'
                    entry['detail'] = (entry.get('detail') or '').replace(' on this volume', '') or None
                kept.append((index, entry))
        else:
            once = (entry['artifact'], entry.get('source'), entry['state'], entry.get('detail'))
            # A file supplied on the command line ('file:' source) is one place, whichever volume its state was recorded
            # with: said once (second review of 3.5: a supplied Sysmon log that could not be read counted once per volume).
            if (entry['state'] in ('skipped', 'unsupported') or str(entry.get('source') or '').startswith('file:')) and once in said:
                continue
            said.add(once)
            kept.append((index, entry))
    return kept



def merged_status(holders):
    # The states of the evidence sources of the whole image (see merge_states), each naming its volume.
    # This is the list a report shows for the case; with one volume it is that volume's own list.
    return [entry for _, entry in merge_states(holders)]



def volume_view(holder, holders):
    # The part of the case list that lies on one volume: what a report shows in that volume's section.
    # A source about the whole system that another volume holds is not repeated here as 'absent'; the
    # sections of all volumes together are exactly the case list, so nothing is said twice or two ways.
    return [{key: value for key, value in entry.items() if key != 'volume_offset'}
            for index, entry in merge_states(holders) if holders[index] is holder]



def applicable_status(holder, holders):
    # The states that bear on a file of one volume: the sources about the system as a whole, from whichever
    # volume holds them, and this volume's own entries for the sources that are used per volume. Another
    # volume's journal or mail store is not among them - it was not compared with this volume's files.
    if not any(item is holder for item in holders):
        return merged_status([holder])
    return [entry for index, entry in merge_states(holders) if holders[index] is holder or not per_volume(entry['artifact'])]



def served_from_elsewhere(holder, holders):
    # The sources about the whole system that this volume does not hold but another volume of the image
    # does: [{artifact, source, state, volume_offset}]. A volume's section names them, so that the reader
    # does not take 'no log on this volume' for 'no log'.
    own = {entry['artifact'] for entry in holder.get('artifact_status', []) if entry['state'] != 'absent'}
    return [{'artifact': entry['artifact'], 'source': entry.get('source'), 'state': entry['state'], 'volume_offset': entry['volume_offset']}
            for index, entry in merge_states(holders)
            if holders[index] is not holder and not per_volume(entry['artifact']) and entry['state'] != 'absent'
            and entry['artifact'] not in own]



# What a report says about a volume whose drive letter could not be established while other volumes hold
# sources about the whole system: their records name a file by a path with a drive letter, and such a
# record cannot be tied to this volume.
LETTER_NOT_ESTABLISHED = ('Drive letter of this volume not established - records on other volumes of the image that name a file by a '
                          'path with a drive letter (browser history, Sysmon and Security events, Amcache, Shimcache) could not be '
                          'used for the files of this volume')


def letter_gap(holder, holders):
    # The sentence above, as a list, when it applies to this volume: the image has other volumes that hold
    # usable sources about the whole system, and this volume has no established drive letter. Otherwise [].
    # A volume examined on its own, or one that holds those sources itself, has no such gap.
    if (holder.get('identity') or {}).get('drive_letter'):
        return []
    usable_elsewhere = [item for item in served_from_elsewhere(holder, holders) if item['state'] not in GAP_STATES]
    return [LETTER_NOT_ESTABLISHED] if usable_elsewhere else []

