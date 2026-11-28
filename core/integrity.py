"""Evidence integrity and the outcome of a run.

Three questions are answered here, apart from any finding about a file:

  * Is the image that was examined the evidence as it was acquired? ('verified', 'verified_earlier', 'unverified',
    'failed'; 'verified_earlier' since 3.5: the hash of the image was computed in an earlier run and kept in the hash
    record, and this run compared that kept hash with the acquisition hash without reading the image again)
  * Did the run do everything it was asked to do? ('complete', 'partial', 'incomplete', 'stopped')
  * Were the evidence sources that are present read in full? ('full', 'reduced', 'none')

All three are written into the report and decide the exit status, so that a script, a batch run or a hurried
reader cannot take a run on unverified, damaged or half-read evidence for a clean result.

Exit status
  0  the analysis is complete and the selected file was found
  1  the analysis is complete; no file record matches the target
  2  the command line was not valid (nothing was read)
  3  the evidence FAILED integrity verification; nothing was analysed
  4  the analysis failed or is incomplete (the image could not be opened, a volume could not be analysed,
     an encrypted Windows volume was left out, or a report could not be written)
  5  the evidence failed integrity verification and was examined all the same because the investigator
     asked for it (--allow-integrity-failure); every report of the run says so
  6  the analysis is complete for the part of the matching records that was asked for (--candidate-limit /
     --candidate-offset); the other matching records were not analysed in this run
  7  the analysis ran to its end, but one or more evidence sources that are present could not be read in
     full (unsupported, damaged, incomplete, parse failed, access failed): complete with reduced evidence
     coverage. Until 3.4 such a run ended with 0 or 1

An image that could not be verified (not hashed, or no acquisition hash to compare with) is examined, with
a warning that cannot be overlooked; that alone does not change the exit status. An image that could not
be READ in full while it was hashed is another matter: part of the evidence may be unreadable, so the run
is incomplete (4). So is a run in which an evidence file supplied on the command line could not be read, or
changed while it was examined.
"""
from __future__ import annotations

import hashlib
import os
from collections import Counter
from pathlib import Path
import re

EXIT_OK, EXIT_NOT_FOUND, EXIT_USAGE, EXIT_INTEGRITY, EXIT_INCOMPLETE, EXIT_INTEGRITY_OVERRIDE, EXIT_PARTIAL, EXIT_REDUCED = 0, 1, 2, 3, 4, 5, 6, 7
EXIT_MEANING = {
    EXIT_OK: 'the analysis is complete and the selected file was found',
    EXIT_NOT_FOUND: 'the analysis is complete; no file record matches the target',
    EXIT_USAGE: 'the command line was not valid',
    EXIT_INTEGRITY: 'the evidence failed integrity verification; nothing was analysed',
    EXIT_INCOMPLETE: 'the analysis failed or is incomplete',
    EXIT_INTEGRITY_OVERRIDE: 'the evidence failed integrity verification and was examined at the explicit request of the investigator',
    EXIT_PARTIAL: 'the analysis is complete for the requested part of the matching records; the others were not analysed',
    EXIT_REDUCED: 'the analysis ran to its end, but one or more evidence sources that are present could not be read in full '
                  '(complete with reduced evidence coverage)',
}
HASH_LENGTHS = {'MD5': 32, 'SHA1': 40, 'SHA256': 64}
SUPPLIED_ROLES = (('sysmon_evtx', 'Sysmon log'), ('extra_evtx', 'exported event log'), ('mailbox', 'mail store'))
NOTICE_FAILED = ('EVIDENCE FAILED INTEGRITY VERIFICATION. This result was derived from an image whose hash does not equal the '
                 'acquisition hash. It was produced only because the investigator asked for it (--allow-integrity-failure).')
NOTICE_UNVERIFIED = ('EVIDENCE NOT VERIFIED. This result describes the image as it was read; that the image is the evidence as '
                     'acquired has not been checked (see evidence.integrity).')
# 3.5: a hash taken from the hash record (--image-hash-record) is not presented as one computed by reading the image in this
# run. Until then such a run was 'verified' like one that read and hashed the image; only the reason said otherwise. The
# first wording of 3.5, "verified in an earlier run, not in this one", was wrong in the team's own way of working (review of
# 3.5): the acquisition hash given for the first time in a later run is compared in that run - with the hash kept earlier.
# The second, "the image was not read in this run", was wrong too (second review of 3.5): the run reads the image for its
# findings; only the hash is not computed again.
HEADLINE_EARLIER = 'EVIDENCE VERIFIED WITH A HASH FROM AN EARLIER RUN - THE IMAGE WAS NOT HASHED AGAIN IN THIS RUN'
NOTICE_EARLIER = (HEADLINE_EARLIER + '. The hash computed from the image when the hash record was written equals the acquisition '
                  'hash; this run took that hash from the record and checked only the path, size and modification time of the '
                  'image\'s file(s), not their content (see evidence.integrity).')


def expected_hash(algorithm, text):
    # An acquisition hash typed by the analyst, in the form it is compared in: lower-case hexadecimal.
    # Spaces, colons and a leading 'sha256:' style prefix are accepted; anything else of the wrong length
    # or alphabet is refused, because a mistyped reference hash must never look like a mismatch.
    value = re.sub(r'^(md5|sha-?1|sha-?256)\s*[:=]\s*', '', (text or '').strip(), flags=re.I)
    value = re.sub(r'[\s:]', '', value).lower()
    if len(value) != HASH_LENGTHS[algorithm] or not re.fullmatch(r'[0-9a-f]+', value):
        raise ValueError(f'{algorithm} must be {HASH_LENGTHS[algorithm]} hexadecimal digits')
    return value



def integrity_state(evidence, override=False):
    # Reduce the hash comparison of the evidence to one of three states, with the reason in words.
    #   verified   - at least one hash recomputed in this run equals an acquisition hash, and none differs;
    #   failed     - a recomputed hash differs from an acquisition hash;
    #   unverified - nothing was compared: the image was not hashed, could not be hashed, or there is
    #                no acquisition hash (stored in the image or given by the analyst) to compare with.
    check = evidence.get('verification') or {}
    status = check.get('status')
    compared = dict(check.get('per_algorithm') or {})
    compared.update({f'{name} (given by the analyst)': result for name, result in (check.get('expected_per_algorithm') or {}).items()})
    differing = sorted(name for name, result in compared.items() if result != 'match')
    # With --image-hash-record the hashes may come from an earlier run of the same image (3.4.1). The reason then
    # says when they were computed and that this run did not read the image in full again.
    record = evidence.get('hash_record') or {}
    source = (f"the hash computed from the image on {record.get('hashed_utc')} (kept in the hash record {record.get('file')}; the "
              "image's file(s) have the size and modification time they had then, and it was not read in full again in this run)"
              if record.get('used') else 'the hash recomputed from the image')
    if status == 'FAILED':
        return {'state': 'failed', 'override': bool(override),
                'reason': f'{source} differs from the acquisition hash: ' + ', '.join(differing),
                'compared': compared, 'notice': NOTICE_FAILED if override else None}
    if status == 'verified' and record.get('used'):
        return {'state': 'verified_earlier', 'override': False, 'compared': compared, 'notice': NOTICE_EARLIER,
                'reason': f'{source} equals the acquisition hash: ' + ', '.join(sorted(compared))}
    if status == 'verified':
        return {'state': 'verified', 'override': False, 'compared': compared, 'notice': None,
                'reason': f'{source} equals the acquisition hash: ' + ', '.join(sorted(compared))}
    if evidence.get('hash_error'):
        reason = f"the image could not be hashed: {evidence['hash_error']}"
    elif not evidence.get('computed_hashes'):
        reason = 'the image was not hashed (--skip-image-hash)' + ('; it holds a stored acquisition hash that was therefore not checked'
                                                                    if evidence.get('stored_hashes') else '')
    elif check.get('detail'):
        reason = check['detail']
    else:
        reason = ('the image was hashed' + (f" on {record.get('hashed_utc')} (hash record {record.get('file')})" if record.get('used') else '')
                  + ', but there is no acquisition hash to compare with (none is stored in the image and none was given with '
                  '--expected-sha256, --expected-sha1 or --expected-md5, or in the front end\'s "Acquisition SHA-256" field of the '
                  'case); the computed hash is in the report. A hash computed later from the same file - by this tool or any other '
                  '- is no acquisition hash: it shows only that the file has not changed since then')
    return {'state': 'unverified', 'override': False, 'reason': reason, 'compared': compared, 'notice': NOTICE_UNVERIFIED}



def integrity_lines(integrity, stopped=False):
    # The integrity state as lines for the screen. Anything but 'verified' is framed so that it cannot
    # be overlooked, and a failure says what happens next (stop, or the override that is in effect).
    if integrity['state'] == 'verified':
        return [f"Evidence integrity: VERIFIED ({integrity['reason']})"]
    bar = '*' * 78
    if integrity['state'] == 'verified_earlier':
        return [bar, f"{HEADLINE_EARLIER}: {integrity['reason']}.",
                'This run did not read the image in full: it checked only the path, size and modification time of its file(s),',
                'which a deliberate change could keep as they were. Run without --image-hash-record to verify the image again.', bar]
    if integrity['state'] == 'unverified':
        return [bar, f"EVIDENCE NOT VERIFIED: {integrity['reason']}.",
                'The findings describe the image as it was read. That it is the evidence as acquired has NOT been checked.', bar]
    lines = [bar, f"EVIDENCE INTEGRITY FAILURE: {integrity['reason']}."]
    if stopped:
        lines += ['Nothing was analysed (exit status 3).',
                  'To examine this image all the same, run again with --allow-integrity-failure; every report is then marked.']
    else:
        lines += ['The image is examined because --allow-integrity-failure was given. Every report of this run is marked as',
                  'derived from evidence that failed integrity verification (exit status 5).']
    return lines + [bar]



def hash_file(path, chunk=1024 * 1024):
    # SHA-256 and size of a file outside the image (an evidence file supplied on the command line), read
    # in pieces. An OSError is passed on: the caller records the file as unreadable.
    digest, size = hashlib.sha256(), 0
    with open(path, 'rb') as handle:
        for block in iter(lambda: handle.read(chunk), b''):
            digest.update(block)
            size += len(block)
    return digest.hexdigest(), size



def copy_and_hash(path, copy, chunk=1024 * 1024):
    # Read a supplied evidence file once, hashing it and writing the same bytes to 'copy'. Returns
    # (SHA-256, size, True when the copy is complete). An error while READING is passed on (OSError): the
    # file is unreadable. An error while WRITING (no space left) abandons the copy, the hashing goes on,
    # and the caller is told that the file has to be read in place.
    digest, size, target = hashlib.sha256(), 0, None
    try:
        target = open(copy, 'wb') if copy is not None else None
    except OSError:
        target = None
    copied = target is not None
    try:
        with open(path, 'rb') as handle:
            for block in iter(lambda: handle.read(chunk), b''):
                digest.update(block)
                size += len(block)
                if copied:
                    try:
                        target.write(block)
                    except OSError:
                        copied = False
    finally:
        if target is not None:
            target.close()
    if not copied and copy is not None:
        try:
            Path(copy).unlink()
        except OSError:
            pass
    return digest.hexdigest(), size, copied



def supplied_evidence(args, snapshot_dir=None):
    # Every evidence file supplied on the command line (--sysmon-evtx, --extra-evtx, --mailbox), hashed once
    # before the analysis, so that a report says exactly which bytes it rests on. Each gets a tag
    # ('file:<name>'; a second file with the same name 'file:<name>#2') by which reports name it and its
    # records - never by where it lay on the examiner's machine. How the file was obtained is not known to
    # the tool and belongs in the examiner's notes.
    # With 'snapshot_dir' the file is copied there in the same pass that hashes it, and the options in
    # 'args' are pointed at the copies: the tool then parses the very bytes it hashed (review of 3.2.0,
    # finding 4 - the file used to be hashed and later opened again by its path; had it been replaced in
    # between, the hash in the report would have described other bytes than those analysed). When a copy
    # cannot be made (no space), the file is read where it lies and hashed again after the analysis
    # (verify_in_place). Returns (the manifest, {path as given or path of the copy: tag}).
    manifest, tags, seen, known = [], {}, Counter(), {}
    for option, role in SUPPLIED_ROLES:
        given = getattr(args, option, None)
        single = isinstance(given, str)
        used = []
        for path in ([given] if single else list(given or [])):
            same = known.get(os.path.realpath(str(path)))
            if same is not None:
                # The same file given a second time (under another option, or twice): one evidence item.
                entry, reader = same
                flag = '--' + option.replace('_', '-')
                if role not in entry['role'].split('; '):
                    entry['role'] += '; ' + role
                if flag not in entry['option'].split(', '):
                    entry['option'] += ', ' + flag
                used.append(reader)
                continue
            name = Path(path).name
            seen[name] += 1
            tag = f'file:{name}' + (f'#{seen[name]}' if seen[name] > 1 else '')
            entry = {'item': tag, 'role': role, 'option': '--' + option.replace('_', '-'), 'file_name': name}
            copy = None
            if snapshot_dir is not None:
                folder = Path(snapshot_dir) / str(len(manifest) + 1)
                folder.mkdir(parents=True, exist_ok=True)
                copy = folder / name            # the copy keeps the file's name, in a folder of its own
            try:
                digest, size, copied = copy_and_hash(path, copy)
                entry.update(sha256=digest, size=size, state='hashed')
                if copied:
                    entry['read_from'] = 'a private copy made while the file was hashed'
                    try:
                        copy.chmod(0o444)
                    except OSError:
                        pass
                elif snapshot_dir is not None:
                    # No path is written into the manifest: where the file lay is not part of the findings.
                    entry.update(read_from='the file itself; hashed again after the analysis', read_in_place=True)
            except OSError as exc:
                entry.update(state='unreadable', error=f'{type(exc).__name__}: {exc.strerror or exc}')
                copied = False
            manifest.append(entry)
            tags[str(path)] = tag
            if copied:
                tags[str(copy)] = tag
            reader = str(copy) if copied else path
            known[os.path.realpath(str(path))] = (entry, reader)
            used.append(reader)
        if given is not None and snapshot_dir is not None:
            setattr(args, option, used[0] if single else used)
    return manifest, tags



def verify_in_place(manifest, tags):
    # After the analysis: a supplied file that could not be copied was read where it lies. Hash it again;
    # if the hash is no longer the one recorded before the analysis, the bytes that were analysed are not
    # known to be the bytes that were hashed, and the entry says so (the run is then incomplete).
    # 'tags' ({path: tag}, from supplied_evidence) tells where the file of an entry lies.
    for entry in manifest or []:
        path = next((place for place, tag in (tags or {}).items() if tag == entry['item']), None)
        if not entry.get('read_in_place') or path is None or entry.get('state') != 'hashed':
            continue
        try:
            again = hash_file(path)[0]
        except OSError as exc:
            again = f'unreadable ({type(exc).__name__})'
        entry['unchanged_after_the_analysis'] = again == entry['sha256']
        if again != entry['sha256']:
            entry.update(state='changed', error=f"the file changed while it was being examined: SHA-256 {entry['sha256']} before "
                                                f'the analysis, {again} after it')



def encrypted_volumes(evidence):
    # Partitions that hold a Windows volume which could not be examined because it is encrypted.
    # Unformatted, reserved and non-Windows partitions are listed in the report but are not a failure.
    return [part for part in evidence.get('partitions_not_readable') or [] if 'BitLocker' in (part.get('reason') or '')]



def run_status(report, integrity, stopped=False, write_errors=()):
    # The outcome of the run as a whole, with the exit status that follows from it (see the module text).
    # Two things are kept apart (review of 3.3.0, finding D):
    #   execution          did the run do what was asked - 'incomplete' covers every case in which part of it
    #                      could not be done: a volume that raised an error, an encrypted Windows volume, a
    #                      report that could not be written;
    #   evidence coverage  were the sources that the evidence holds read in full (core.status.evidence_coverage).
    # 'complete' is stated only when both hold. A run that did everything asked of it and still could not read a
    # source in full is 'complete_reduced_coverage' (exit status 7): until 3.4 such a run ended as 'complete'.
    volumes = report.get('volumes') or []
    failed = [{'offset': v.get('offset'), 'error': v.get('error')} for v in volumes if v.get('error')]
    analysed = [v for v in volumes if not v.get('error')]
    found = any(v.get('matches') for v in analysed)
    encrypted = encrypted_volumes(report.get('evidence') or {})
    partial = [{'offset': v.get('offset'), 'analysed': len(v.get('origin') or []),
                'matching': (v.get('candidate_selection') or {}).get('total')}
               for v in analysed if (v.get('candidate_selection') or {}).get('not_analysed')]
    evidence = report.get('evidence') or {}
    unreadable = [e for e in evidence.get('external') or [] if e.get('state') in ('unreadable', 'changed')]
    coverage = report.get('evidence_coverage') or {}
    reduced = coverage.get('not_read_in_full') or []
    notes = []
    if evidence.get('hash_error'):
        notes.append(f"the image could not be read in full while it was hashed ({evidence['hash_error']}); part of the evidence "
                     'may be unreadable')
    if unreadable:
        notes.append(f'{len(unreadable)} supplied evidence file(s) could not be read, or changed while they were examined: '
                     + '; '.join(f"{e['option']} {e['file_name']} ({e.get('error')})" for e in unreadable))
    if failed:
        notes.append(f"{len(failed)} volume(s) could not be analysed: " + '; '.join(f"offset {f['offset']}: {f['error']}" for f in failed))
    if encrypted:
        notes.append(f"{len(encrypted)} encrypted Windows volume(s) were not examined: "
                     + '; '.join(f"offset {p['offset']} ({p['label']})" for p in encrypted))
    if write_errors:
        notes += [f'a report could not be written: {text}' for text in write_errors]
    if partial:
        notes.append('by request (--candidate-limit / --candidate-offset) only part of the matching records was analysed: '
                     + '; '.join(f"offset {p['offset']}: {p['analysed']} of {p['matching']}" for p in partial))
    if reduced:
        shown = '; '.join(f"{e['artifact']}" + (f" [{e['source']}]" if e.get('source') else '') + f" ({e['state'].replace('_', ' ')})"
                          for e in reduced[:8])
        notes.append(f'{len(reduced)} evidence source(s) are present but were not read in full: {shown}'
                     + (f'; and {len(reduced) - 8} more' if len(reduced) > 8 else '')
                     + '. Nothing is concluded from the lack of records in them')
    broken = failed or encrypted or write_errors or evidence.get('hash_error') or unreadable
    if stopped:
        execution = 'stopped'
    elif broken or not volumes:
        execution = 'incomplete'
    else:
        execution = 'partial' if partial else 'complete'
    if stopped:
        state, code = 'stopped', EXIT_INTEGRITY
    elif integrity['state'] == 'failed':
        state, code = (execution if execution != 'complete' or not reduced else 'complete_reduced_coverage'), EXIT_INTEGRITY_OVERRIDE
    elif execution == 'incomplete':
        state, code = 'incomplete', EXIT_INCOMPLETE
    elif execution == 'partial':
        state, code = 'partial', EXIT_PARTIAL
    elif reduced:
        state, code = 'complete_reduced_coverage', EXIT_REDUCED
    else:
        state, code = 'complete', (EXIT_OK if found else EXIT_NOT_FOUND)
    if not volumes and not stopped:
        notes.append('no NTFS volume was analysed')
    if code == EXIT_REDUCED and not found:
        notes.append('no file record matches the target')
    return {'state': state, 'exit_status': code, 'meaning': EXIT_MEANING[code], 'execution': execution,
            'evidence_coverage': coverage.get('state') or ('none' if stopped else 'not assessed'),
            'sources_not_read_in_full': len(reduced), 'sources_left_out_at_request': len(coverage.get('left_out_at_request') or []),
            'evidence_integrity': integrity['state'],
            'integrity_override': bool(integrity.get('override')), 'target_found': found, 'volumes_analysed': len(analysed),
            'volumes_failed': failed, 'encrypted_volumes_not_examined': [{'offset': p['offset'], 'label': p['label']} for p in encrypted],
            'candidates_partly_analysed': partial, 'all_matching_records_analysed': not partial,
            'image_read_in_full': not evidence.get('hash_error'), 'supplied_files_unreadable': [e['item'] for e in unreadable],
            'notes': notes}
