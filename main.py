"""OriginTrace: read-only tracing of where a file on a Windows NTFS image came from."""
from __future__ import annotations

import argparse
import copy
import importlib.util
import json
import os
from pathlib import Path
import shutil
import sys
import tempfile
import traceback
from core.audit import build_audit, findings_digest, now_utc, tool_identity
from core.constants import CHUNK
from core.image_reader import discover_volumes, hash_evidence
from core.integrity import (EXIT_INCOMPLETE, EXIT_OK, EXIT_USAGE, expected_hash, integrity_lines, integrity_state, run_status,
                            supplied_evidence, verify_in_place)
from core.limitations import report_limitations
from core.outputs import move_new, publish_outputs, remove_quietly, staging_name
from core.case import build_case, describe as describe_case, drive_letter, infer_letters, is_about
from core.recycle import recycle_index
from core.status import (GAP_STATES, evidence_coverage, evidence_gaps, gap_sentence, letter_gap, merged_status, record_status,
                         served_from_elsewhere, status_of, volume_view)
from archive_extractions.archive import allow_in_process, new_reader_record, reader_state, set_batch_size
from core.clock import clock_summary
from core.effects import first_use, new_trace
from core.export import write_batch_timeline_csv, write_timeline_csv, write_timeline_jsonl
from core.version import SCHEMA_VERSION
from core.mft import index_mft, find_records, record_summary
from core.usn import collect_history, note_absent_journal
from core.utils import clock_text, progress, readable_value, run_seconds, start_timing, step_timings
from usb.registry import NO_SYSTEM_HIVE, get_usb_history, get_mountpoints
from usb.correlation import link_device_registry, device_timeline_context
from usb.shortcuts import scan_shortcuts
from reporting import print_audit, print_case, print_evidence, print_volume_report, time_line
from core.extract import sha256_inode
from network_downloads.zone_identifier import collect_zone_identifier
from network_downloads.browser_history import browser_rows, collect_browser_downloads
from network_downloads.correlation import sysmon_field
from provenance import make_context, node_from_record, process_index, walk, replaced_by
from timeline import attach_sources, build_timeline, origin_verdict
from findings import build_finding
from core.evtx import NO_SYSMON_LOG, collect_sysmon, collect_from_path, log_artifact, reader_text
from core.install import check_text, installation_report
from core.version import VERSION
from email_attachments.correlation import case_email_views, collect_email_context, context_summary
from core.utils import warn
from execution.process_audit import UNREADABLE_STATES
from execution.evidence import (DEFAULT_WINDOW, about_volume, collect_execution_evidence, combine_execution, evidence_summary,
                                execution_sources)

FRN_MASK = (1 << 48) - 1
CANDIDATE_ORDER = ('the singled-out record first; then existing files, files in the Recycle Bin, deleted records; '
                   'within each group by MFT record number')


def analyse_candidates(ctx, records, singled_out):
    # Walk the lineage for each of the given candidate records and attach a verdict and a chain of
    # events. No record is left out here: which records are analysed is decided, and reported, by
    # select_candidates. 'primary' marks the one record that was singled out for a stated reason
    # (none when several records match and nothing justifies preferring one). 'ctx' is the context of
    # the volume the records are on; the walk moves to the contexts of other volumes where a chain leads there.
    volume = ctx['volume']
    origins, downloads, first_evidence = [], [], []
    for rec in records:
        chain, evidence = walk(ctx, node_from_record(volume, rec))
        verdict = origin_verdict(chain, evidence)
        timeline = build_timeline(ctx, chain, evidence)
        sources = attach_sources(chain, timeline)
        gaps = [{'hop': hop_no, 'file': (ev['node']['paths'] or ['?'])[0].rsplit('/', 1)[-1], 'note': note}
                for hop_no, ev in enumerate(evidence) for note in ev.get('path_gaps', [])]
        origins.append(dict(verdict, candidate_mft_reference=rec['reference'], primary=rec is singled_out,
                            record_allocated=bool(rec.get('allocated', True)),
                            candidate_paths=volume['paths'].get(rec['inode'], []), chain=chain,
                            timeline=timeline, sources=sources, path_history_notes=gaps))
        # The same material arranged for a reviewer: observations apart from inference (see findings.py).
        origins[-1]['finding'] = build_finding(origins[-1])
        first_evidence.append(evidence[0] if evidence else None)
        first = evidence[0]['download'] if evidence else {}
        downloads.append({k: first.get(k) for k in ('relationship', 'label', 'families', 'source_urls', 'conflicts',
                                                    'support', 'sysmon', 'usn_renames', 'notes')}
                         | {'target_mft_reference': rec['reference']})
    mark_superseded(origins, first_evidence)
    return origins, downloads



def in_recycle_bin(volume, rec):
    # True when every current path of the record lies in the Recycle Bin (a recycled file or a file
    # inside a recycled folder). Such a record still exists, but not where the user last kept it.
    paths = volume['paths'].get(rec['inode'], [])
    return bool(paths) and all(p.casefold().startswith('/$recycle.bin/') for p in paths)



def candidate_order(volume, rec):
    # Order in which same-name candidates are analysed and shown: live records first, records that
    # now sit in the Recycle Bin after the others, then by MFT record number (stable between runs).
    return (not rec.get('allocated', True), in_recycle_bin(volume, rec), rec['inode'])



def wanted_record(text):
    # The MFT record an analyst names with --record, as (record number, sequence number or None).
    # Accepted: the full file reference as reports print it (281474976710905), 'record-sequence'
    # (249-1), or a bare record number (249, any sequence).
    text = (text or '').strip()
    if '-' in text:
        number, _, sequence = text.partition('-')
        return int(number), int(sequence)
    value = int(text)
    return (value & FRN_MASK, value >> 48) if value > FRN_MASK else (value, None)



def analyst_selection(matches, hashes, args, volume=None):
    # The records that are left once the analyst's own selection is applied: --on-volume (the volume the
    # file lies on), --record (a record number, with or without its sequence number) and --sha256 (the
    # content). Returns (records, options used). 'volume' is the volume the matches are from.
    kept, narrowed = list(matches), []
    if getattr(args, 'on_volume', None) is not None:
        if volume is not None and volume.get('offset') != args.on_volume:
            kept = []
        narrowed.append(f'--on-volume {args.on_volume}')
    if getattr(args, 'record', None):
        number, sequence = wanted_record(args.record)
        kept = [r for r in kept if r['inode'] == number and (sequence is None or int(r['reference']) >> 48 == sequence)]
        narrowed.append(f'--record {args.record}')
    if getattr(args, 'sha256', None):
        kept = [r for r in kept if (hashes.get(r['reference']) or {}).get('sha256') == args.sha256]
        narrowed.append(f'--sha256 {args.sha256}')
    return kept, narrowed



def select_candidates(volume, matches, match_type, hashes, args, elsewhere=(0, 0)):
    # Decide which matching records are analysed and whether one of them is singled out.
    # Every record that matches the name or path is enumerated; none is dropped silently.
    #   * --record and --sha256 are the analyst's own selection and narrow the set.
    #   * One record is singled out ('primary') only for a stated reason: it is the only record left,
    #     or it is the only one of them that still exists (the others are deleted records). When
    #     several existing files match, none is preferred: each is analysed and reported.
    #   * The count is that of the whole image: 'elsewhere' gives the records (all, existing) that the
    #     same selection leaves on the other volumes. A name found once on each of two volumes is two
    #     candidates, and neither volume may present its own as "the only record".
    #   * --candidate-offset / --candidate-limit page through the set; what was left out is reported.
    # Returns (records to analyse, the singled-out record or None, the selection as it is reported).
    kept, narrowed = analyst_selection(matches, hashes, args, volume)
    existing = [r for r in kept if r.get('allocated', True)]
    kept_elsewhere, existing_elsewhere = elsewhere
    total, total_existing = len(kept) + kept_elsewhere, len(existing) + existing_elsewhere
    other_volumes = f' ({kept_elsewhere} of them on other volumes of the image)' if kept_elsewhere else ''
    singled_out, reason = None, None
    if len(kept) == 1 and total == 1:
        singled_out = kept[0]
        reason = ('it is the only record that fits the analyst\'s selection (' + ', '.join(narrowed) + ')' if narrowed and len(matches) > 1
                  else 'it is the only record that matches')
    elif len(existing) == 1 and total_existing == 1:
        singled_out = existing[0]
        where = 'at the path given' if match_type == 'exact path' else 'with this name'
        reason = (f'it is the only file {where} that still exists; the other {total - 1} matching record(s){other_volumes} are deleted '
                  'records, which are analysed and listed as well')
    elif kept:
        reason = (f'{total} records match{other_volumes} and {total_existing} of them exist; nothing recorded justifies preferring one, '
                  'so none is singled out. Give the full path, --record or --sha256 to select one.')
    ordered = sorted(kept, key=lambda r: (r is not singled_out,) + candidate_order(volume, r))
    offset, limit = getattr(args, 'candidate_offset', 0) or 0, getattr(args, 'candidate_limit', 0) or 0
    page = ordered[offset:offset + limit] if limit else ordered[offset:]
    chosen = {id(r) for r in page}
    listing = []
    for rec in sorted(matches, key=lambda r: (r is not singled_out,) + candidate_order(volume, r)):
        left_out = None
        if rec not in kept:
            left_out = 'not selected by the analyst (' + ', '.join(narrowed) + ')'
        elif id(rec) not in chosen:
            left_out = 'outside the requested page (--candidate-offset / --candidate-limit)'
        listing.append({'mft_reference': rec['reference'], 'record_number': rec['inode'], 'paths': volume['paths'].get(rec['inode'], []),
                        'exists': bool(rec.get('allocated', True)), 'in_recycle_bin': in_recycle_bin(volume, rec),
                        'sha256': (hashes.get(rec['reference']) or {}).get('sha256'), 'singled_out': rec is singled_out,
                        'analysed': left_out is None, 'not_analysed_because': left_out})
    selection = {'total': len(matches), 'match_type': match_type, 'after_analyst_selection': len(kept), 'analyst_selection': narrowed,
                 'on_other_volumes': {'selected': kept_elsewhere, 'existing': existing_elsewhere},
                 'analysed': len(page), 'not_analysed': len(kept) - len(page), 'page': {'offset': offset, 'limit': limit or None},
                 'singled_out': singled_out['reference'] if singled_out is not None else None, 'reason': reason,
                 'order': CANDIDATE_ORDER, 'candidates': listing}
    return page, (singled_out if singled_out is not None and id(singled_out) in chosen else None), selection



def mark_superseded(origins, first_evidence):
    # Flag deleted candidates that were replaced by a live candidate at the same path, so a
    # browser's empty placeholder is not mistaken for a second, separate copy of the file.
    for origin, dead in zip(origins, first_evidence):
        if origin['record_allocated'] or dead is None:
            continue
        for other, live in zip(origins, first_evidence):
            hit = replaced_by(dead, live) if live is not None and other['record_allocated'] else None
            if hit:
                origin['superseded_by'] = hit
                origin['verdict'] = f"Superseded record (replaced by MFT {hit['mft_reference']})"
                origin['narrative'] = (f"This deleted record held the path until {hit['deleted_utc']}, when MFT "
                                       f"{hit['mft_reference']} took it over (e.g. a browser placeholder replaced by "
                                       f"the finished download). Its own evidence: " + origin['narrative'])
                origin['finding'] = build_finding(origin)
                break


def build_parser():
    # Command-line options. Every option that changes what is analysed is copied into the report's
    # 'analysis_options', because the same evidence analysed with different options can differ.
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('image', nargs='?', help='Raw/dd image or E01 set (first segment); never modified')
    parser.add_argument('target', nargs='?', help='Full image path or filename (old or current)')
    parser.add_argument('--list-partitions', action='store_true')
    parser.add_argument('--check-install', action='store_true',
                        help='List the packages this installation can and cannot load, with the Python that runs the tool, '
                             'and end: exit status 0 when every required package loads, otherwise 1. No image is read.')
    parser.add_argument('--offset', type=int, help='Restrict to filesystem at this BYTE offset')
    parser.add_argument('--record', metavar='REFERENCE',
                        help='Analyse only this MFT record among the matches: the file reference as reports print it, '
                             'RECORD-SEQUENCE (249-1) or a record number')
    parser.add_argument('--sha256', metavar='HEX', help='Analyse only the matching records whose content has this SHA-256')
    parser.add_argument('--on-volume', type=int, metavar='BYTES',
                        help='Analyse only the matching records on the NTFS volume at this byte offset. Unlike --offset, every '
                             'volume of the image is still read as evidence (a file on D: is traced with the logs on C:)')
    parser.add_argument('--candidate-limit', type=int, default=0, metavar='N',
                        help='Analyse at most N matching records in this run (default 0: all of them)')
    parser.add_argument('--candidate-offset', type=int, default=0, metavar='N',
                        help='Skip the first N matching records (to continue after --candidate-limit)')
    parser.add_argument('--expected-sha256', metavar='HEX', help='SHA-256 of the image from the acquisition record; compared with the image')
    parser.add_argument('--expected-sha1', metavar='HEX', help='SHA-1 of the image (E01: of the media data) from the acquisition record')
    parser.add_argument('--expected-md5', metavar='HEX', help='MD5 of the image (E01: of the media data) from the acquisition record')
    parser.add_argument('--allow-integrity-failure', action='store_true',
                        help='Examine the image although its hash differs from the acquisition hash; every report is marked '
                             '(default: stop with exit status 3)')
    parser.add_argument('--work-dir', metavar='DIR',
                        help='Folder for the temporary copies of artifacts (browser databases, logs, hives, archives); '
                             'default: the system temporary folder. Copies are removed when the run ends')
    parser.add_argument('--json', dest='json_path', help='Write complete report to a NEW JSON file')
    parser.add_argument('--html', dest='html_path', help='Write an evidence-linked HTML report to a NEW file')
    parser.add_argument('--timeline-csv', dest='timeline_csv', metavar='FILE',
                        help='Write the event timeline of every analysed candidate to a NEW CSV file (one row per event, with its source id)')
    parser.add_argument('--timeline-jsonl', dest='timeline_jsonl', metavar='FILE',
                        help='Write the same timeline to a NEW file with one JSON object per line')
    parser.add_argument('--output-manifest', dest='output_manifest', metavar='FILE',
                        help='Write a NEW JSON file that lists every output of this run with its size and SHA-256, the run '
                             'status and the findings digest')
    parser.add_argument('--batch', metavar='FILE',
                        help='Trace every file FILE names (one full image path or file name per line; empty lines and lines '
                             'beginning with # are left out) in one run: the image is opened and its evidence read once, and each '
                             'file gets the report it gets alone (the same findings digest). A name is looked for as a trace by '
                             'name does: a deleted file whose path a live file holds now is listed in that file\'s report beside '
                             'it - as a superseded record when the live file took its path at its deletion, else with a verdict of '
                             'its own (the live file is singled out, and batch.json gives its result); to trace the deleted file '
                             'alone, name it by --record in a run of its own. Needs --batch-out; not with a target on the '
                             'command line, --record, '
                             '--sha256 or the output options above')
    parser.add_argument('--batch-out', metavar='DIR',
                        help='A NEW folder for the reports of --batch: a folder per file (report.json, report.html, timeline.csv, '
                             'timeline.jsonl, outputs.json), batch.json (every file with its verdict, label, findings digest and '
                             'exit status) and timeline_all.csv (the timelines of all files in one table)')
    parser.add_argument('--skip-image-hash', action='store_true', help='Skip hashing the whole image (faster; flagged in report)')
    parser.add_argument('--image-hash-record', metavar='FILE',
                        help='Keep the hashes of the image in FILE and use them again in later runs: the whole image is read and '
                             'hashed only when FILE does not exist yet or no longer fits the image (its files changed size or '
                             'modification time). Every report says when the hashes were computed. For repeated runs on a large image.')
    parser.add_argument('--sysmon-evtx', help='Use this extracted Sysmon .evtx instead of the one inside the image')
    parser.add_argument('--skip-sysmon', action='store_true', help='Do not read Sysmon; lineage/download use only disk artifacts')
    parser.add_argument('--skip-zip-scan', action='store_true', help='Do not index archives on the volume (faster; disables content-based extraction matching)')
    parser.add_argument('--archive-budget-mb', type=int, default=2048,
                        help='Total size of non-ZIP archives to copy out and hash (ZIP is unlimited); the rest are reported')
    parser.add_argument('--archive-batch', type=int, default=64, metavar='N',
                        help='Archives (other than ZIP) that one reader process reads one after the other (default 64; 1 gives '
                             'every archive a process of its own, as before 3.5). The results do not depend on it')
    parser.add_argument('--archive-decompress-budget-mb', type=float, default=4096,
                        help='Bytes that hashing archive members may decompress per volume, the case-wide archive search '
                             'and what a trace reads itself together (default 4096 MiB; a fraction such as 0.1 is allowed). A '
                             'member that would go beyond it, beyond its declared size or beyond 120 s per archive is '
                             'reported as not examined')
    parser.add_argument('--archive-reader-in-process', action='store_true',
                        help='When the separate, limited reader process for archives cannot be started, read such archives '
                             'inside the main process instead of listing them as not examined. NOT for untrusted evidence: '
                             'a crafted archive can then exhaust the memory of the tool. Every report of the run says so')
    parser.add_argument('--usn-max-mb', type=int, default=0, help='Limit journal tail bytes scanned; 0 means all surviving data')
    parser.add_argument('--skip-email', action='store_true', help='Do not collect email-attachment evidence')
    parser.add_argument('--skip-mailbox-scan', action='store_true', help='Do not index PST/OST/.msg/.eml attachments in the image')
    parser.add_argument('--skip-security-evtx', action='store_true', help='Do not read Security.evtx (process starts 4688, clock changes 4616); it can be large')
    parser.add_argument('--skip-prefetch', action='store_true', help='Do not read Prefetch files')
    parser.add_argument('--skip-registry-execution', action='store_true',
                        help='Do not read BAM, Shimcache and Amcache from the registry hives')
    parser.add_argument('--skip-shell-items', action='store_true', help='Do not read shortcuts (.lnk) and Jump Lists')
    parser.add_argument('--skip-execution', action='store_true',
                        help='Do not collect execution evidence at all (no program is associated with a file in time)')
    parser.add_argument('--association-window', type=int, default=int(DEFAULT_WINDOW.total_seconds()), metavar='SECONDS',
                        help='How long before the creation of a file a program start is still reported as associated '
                             '(default %(default)s)')
    parser.add_argument('--mailbox', action='append', default=[], metavar='PATH',
                        help='Also index this exported PST/OST/.msg/.eml (repeatable)')
    parser.add_argument('--extra-evtx', action='append', default=[], metavar='PATH',
                        help='Also read this exported Security/OAlerts .evtx (repeatable)')
    parser.add_argument('--examiner', help='Examiner name for the audit record')
    parser.add_argument('--case-id', help='Case identifier for the audit record')
    parser.add_argument('--evidence-id', help='Evidence item identifier for the audit record')
    return parser



def analysis_options(args):
    # The options that influence findings, in a fixed shape. Paths supplied by the analyst are kept
    # by file name only, so the same evidence gives the same findings wherever it is stored.
    return {'offset': args.offset, 'record': args.record, 'sha256': args.sha256, 'on_volume': getattr(args, 'on_volume', None),
            'archive_reader_in_process': bool(getattr(args, 'archive_reader_in_process', False)),
            'candidate_limit': args.candidate_limit,
            'candidate_offset': args.candidate_offset, 'allow_integrity_failure': args.allow_integrity_failure,
            'expected_hashes': {name: value for name, value in sorted((getattr(args, 'expected', None) or {}).items())},
            'skip_image_hash': args.skip_image_hash, 'skip_sysmon': args.skip_sysmon,
            'external_sysmon_evtx': Path(args.sysmon_evtx).name if args.sysmon_evtx else None,
            'skip_zip_scan': args.skip_zip_scan, 'archive_budget_mb': args.archive_budget_mb,
            'archive_decompress_budget_mb': getattr(args, 'archive_decompress_budget_mb', 4096),
            'usn_max_mb': args.usn_max_mb, 'skip_email': args.skip_email, 'skip_mailbox_scan': args.skip_mailbox_scan,
            'skip_security_evtx': args.skip_security_evtx, 'skip_prefetch': args.skip_prefetch,
            'skip_registry_execution': args.skip_registry_execution, 'skip_shell_items': args.skip_shell_items,
            'skip_execution': args.skip_execution, 'association_window_seconds': args.association_window,
            'external_mailboxes': sorted(Path(p).name for p in args.mailbox),
            'external_evtx': sorted(Path(p).name for p in args.extra_evtx)}



def default_analysis_options():
    # The analysis options of a run given no option at all: what a report compares its own with, to list only the options
    # that were changed (3.6.1, verification of the review of the team's 3.6.0 reports: the HTML report listed every option
    # that held a value - the default budgets and window, an empty set of hashes - under "Options that differ from the defaults").
    return analysis_options(build_parser().parse_args([]))



def enabled_modules(args):
    # Which evidence modules ran, for the audit record (a skipped module is a gap, not a negative).
    # Kept as a plain mapping so reports from different runs are easy to compare.
    return {'mft': True, 'usn_journal': True, 'recycle_bin_index': True, 'zone_identifier': True,
            'browser_history': True, 'sysmon': not args.skip_sysmon, 'archive_member_search': not args.skip_zip_scan,
            'email_attachments': not args.skip_email, 'mailbox_scan': not (args.skip_email or args.skip_mailbox_scan),
            'security_evtx': not args.skip_security_evtx, 'usb_context': True, 'image_hash': not args.skip_image_hash,
            'prefetch': not (args.skip_execution or args.skip_prefetch),
            'registry_execution': not (args.skip_execution or args.skip_registry_execution),
            'shell_items': not (args.skip_execution or args.skip_shell_items),
            'execution_association': not args.skip_execution}



def collect_execution(volume, sysmon_events, args):
    # Read the execution, presence and interaction sources once for the volume (Prefetch, BAM, Shimcache,
    # Amcache, Security 4688/4689, shortcuts, Jump Lists). Every source the analyst switched off is
    # recorded as skipped. Returns None with --skip-execution: no program is then associated in time.
    if args.skip_execution:
        for name in ('Prefetch files', 'Background Activity Moderator (BAM)', 'Application Compatibility Cache (Shimcache)',
                     'Amcache.hve (application inventory)', 'Jump Lists', 'Execution association'):
            record_status(volume, name, 'skipped', '--skip-execution')
        return None
    progress(f"Collecting execution evidence on volume at byte {volume.get('offset')} (Prefetch, BAM, Shimcache, Amcache, Security 4688, "
             'shortcuts, Jump Lists) ...')
    if args.association_window <= 0:
        raise ValueError('--association-window must be a positive number of seconds')
    return collect_execution_evidence(volume, sysmon_events, {
        'prefetch': not args.skip_prefetch, 'registry': not args.skip_registry_execution,
        'shell_items': not args.skip_shell_items, 'security': not args.skip_security_evtx,
        'extra_evtx': args.extra_evtx, 'window_seconds': args.association_window})



def read_volume(volume, args, supplied_logs=()):
    # Read everything on one NTFS volume that does not depend on the selected file: the MFT, the USB
    # registry keys (with the drive letters), the Sysmon log and the execution sources. Each reader
    # records its own outcome in volume['artifact_status']; nothing is silently skipped. 'supplied_logs'
    # are the event logs given with --extra-evtx: they are read with the first volume only, so that the
    # case counts each of their records once.
    volume['usn_max_bytes'] = args.usn_max_mb * CHUNK
    volume['archive_budget_bytes'] = args.archive_budget_mb * CHUNK
    # A fraction of a MiB is allowed (3.7): tests/validation/batch_check.py runs with budgets of some ten thousand bytes,
    # which the members of the test image exceed (check of batch mode, DB6).
    volume['archive_decompress_budget_bytes'] = int(getattr(args, 'archive_decompress_budget_mb', 4096) * CHUNK)
    index_mft(volume)
    # 3.7 (audit of the team's 3.6.1 reports, AU10): what a trace reads only when it needs it is noted here, once for the case,
    # so that every report of one image lists the same case-wide sources - the Recycle Bin index (small, read now) and a change journal
    # the volume does not have.
    recycle_index(volume)
    note_absent_journal(volume)
    progress(f"Reading SYSTEM USB registry on volume at byte {volume['offset']} ...")
    usb = get_usb_history(volume)
    progress(f"Reading user MountPoints2 on volume at byte {volume['offset']} ...")
    mountpoints = get_mountpoints(volume)
    if args.skip_sysmon:
        events = []
        volume['sysmon_status'] = {'status': 'skipped (--skip-sysmon)', 'events_kept': 0}
        record_status(volume, 'Sysmon Operational log', 'skipped', '--skip-sysmon')
    elif args.sysmon_evtx:
        events = []            # the log given on the command line is read once for the whole case
    else:
        events = collect_sysmon(volume)
    for event in events:
        event['_volume_offset'] = volume['offset']
    return {'usb': usb, 'mountpoints': mountpoints, 'events': events,
            'execution_sources': execution_parts(volume, args, supplied_logs)}



def execution_parts(volume, args, supplied_logs=()):
    # The execution, presence and interaction sources of one volume (Prefetch, BAM, Shimcache, Amcache,
    # Security 4688/4689, shortcuts, Jump Lists), or None with --skip-execution - every source is then
    # recorded as skipped, and no program is associated with a file in time.
    if args.skip_execution:
        for name in ('Prefetch files', 'Background Activity Moderator (BAM)', 'Application Compatibility Cache (Shimcache)',
                     'Amcache.hve (application inventory)', 'Jump Lists', 'Execution association'):
            record_status(volume, name, 'skipped', '--skip-execution')
        return None
    progress(f"Collecting execution evidence on volume at byte {volume.get('offset')} (Prefetch, BAM, Shimcache, Amcache, Security 4688, "
             'shortcuts, Jump Lists) ...')
    return execution_sources(volume, execution_options(args, supplied_logs))



def execution_options(args, supplied_logs=None):
    # The options of the execution collectors as they are passed on: which sources are on, exported
    # logs to read as well (by default all of them; a case passes them to one volume only), and the
    # association window in seconds.
    return {'prefetch': not args.skip_prefetch, 'registry': not args.skip_registry_execution,
            'shell_items': not args.skip_shell_items, 'security': not args.skip_security_evtx,
            'extra_evtx': args.extra_evtx if supplied_logs is None else list(supplied_logs), 'window_seconds': args.association_window}



def event_concerns(model, by_offset, event, volume):
    # Does a Sysmon event concern files on this volume? A process start (event 1) is a fact about the
    # computer and concerns every volume. An event about a file concerns the volume its TargetFilename
    # means: the drive letter decides, not the volume the log happens to lie on.
    if int(sysmon_field(event, 'EventID') or 0) == 1 or not sysmon_field(event, 'TargetFilename'):
        return True
    return is_about(model, sysmon_field(event, 'TargetFilename'), volume, by_offset.get(event.get('_volume_offset')))



def supplied_sysmon(volumes, path):
    # Read the Sysmon log given with --sysmon-evtx: once for the whole case, with the first volume that
    # could be read, its state shown with every volume. It is a step of its own; until 3.4.1 its time was
    # counted to the step before it (the execution evidence of the last volume). Returns its events.
    first = volumes[0]
    tag = (first.get('_evidence_items') or {}).get(str(path)) or 'file:' + Path(path).name
    progress(f'Reading supplied Sysmon log {tag} ({reader_text()}) ...')
    events = collect_from_path(path, state=first, source=tag, item=tag)
    external = status_of(first, 'Sysmon Operational log', tag)
    for volume in volumes[1:]:
        volume['sysmon_status'] = first.get('sysmon_status')
        if external:
            record_status(volume, external['artifact'], external['state'], external.get('detail'), source=external.get('source'))
    return events



def open_case(volumes, args):
    # Read every NTFS volume of the image, settle which drive letter each one had, pool the evidence of
    # all volumes and prepare, for each volume, the view of that evidence which concerns files on it.
    # A volume that cannot be read is listed with its error and takes no part; the others go on.
    # Returns the case state: {'volumes', 'failed', 'read', 'model', 'events', 'execution', 'contexts'}.
    state = {'volumes': [], 'failed': [], 'read': {}, 'contexts': {}, 'external_sysmon': None}
    for volume in volumes:
        progress(f"Indexing $MFT on volume at byte {volume['offset']} ...")
        try:
            # The supplied event logs go with the first volume that can be read, and with no other.
            state['read'][volume['offset']] = read_volume(volume, args, () if state['volumes'] else args.extra_evtx)
            state['volumes'].append(volume)
        except Exception as exc:
            state['failed'].append({'offset': volume['offset'], 'label': volume.get('label'), 'error': str(exc),
                                    'artifact_status': volume.get('artifact_status', []), 'warnings': volume.get('warnings', [])})
            print(f"ERROR on volume {volume['offset']}: {exc}")
    by_offset = {v['offset']: v for v in state['volumes']}
    model = build_case(state['volumes'], {offset: read['usb'].get('mounted_devices') for offset, read in state['read'].items()})
    events = [event for volume in state['volumes'] for event in state['read'][volume['offset']]['events']]
    if args.sysmon_evtx and not args.skip_sysmon and state['volumes']:
        # A log exported from the system is read once; its state is shown with every volume.
        events = supplied_sysmon(state['volumes'], args.sysmon_evtx)
    progress('Reading browser history databases ...')
    pooled = []
    for volume in state['volumes']:
        for row in browser_rows(volume)['rows']:
            row['locator']['db_volume_offset'] = volume['offset']
            pooled.append((volume, row))
    recorded = [sysmon_field(e, 'TargetFilename') or sysmon_field(e, 'Image') or '' for e in events]
    infer_letters(model, recorded + [row.get('target_path') or row.get('current_path') or '' for _, row in pooled])
    for volume in state['volumes']:
        volume['_case_rows'] = [row for source, row in pooled
                                if is_about(model, row.get('target_path') or row.get('current_path') or '', volume, source)]
        volume['_case_all_rows'] = [row for _, row in pooled]
    parts = [state['read'][v['offset']]['execution_sources'] for v in state['volumes']]
    progress('Combining the execution evidence of all volumes (process starts and ends, Prefetch, BAM) ...')
    # Records of two Windows installations are never taken for one process (execution.evidence.merge_runs).
    options = dict(execution_options(args), installations=set((model or {}).get('installations') or ()))
    execution = combine_execution(parts, events, options) if parts and all(p is not None for p in parts) else None
    processes = process_index(events)
    link = {'model': model, 'volumes': state['volumes'], 'context': lambda volume: state['contexts'][volume['offset']]}
    state.update(model=model, events=events, execution=execution, by_offset=by_offset)
    # E-mail evidence: collected on each volume once (the supplied mail stores and logs with the first
    # volume only), then seen case-wide by every volume (email_attachments.correlation.case_email_views).
    parts = {}
    for volume in state['volumes']:
        if args.skip_email:
            record_status(volume, 'Email attachment evidence', 'skipped', '--skip-email')
            continue
        progress(f"Collecting email-attachment evidence on volume at byte {volume['offset']} (Outlook caches, Office registry, mail stores, "
                 'logs) ...')
        first = volume is state['volumes'][0]
        parts[volume['offset']] = collect_email_context(volume, [], external_mailboxes=args.mailbox if first else (),
                                                        extra_evtx=args.extra_evtx if first else (),
                                                        usn_max_bytes=args.usn_max_mb * CHUNK,
                                                        read_security=not args.skip_security_evtx,
                                                        scan_mailboxes=not args.skip_mailbox_scan)
        if args.skip_mailbox_scan:
            record_status(volume, 'Mail stores (PST/OST/.msg/.eml)', 'skipped', '--skip-mailbox-scan')
    views = case_email_views(parts, state['volumes'], model, events,
                             lambda event, volume: event_concerns(model, by_offset, event, volume)) if parts else {}
    for volume in state['volumes']:
        own_events = [e for e in events if event_concerns(model, by_offset, e, volume)]
        identity = volume.get('identity') or {}
        email_ctx = views.get(volume['offset'])
        if args.skip_zip_scan:
            record_status(volume, 'Archive member search', 'skipped', '--skip-zip-scan')
        view = about_volume(execution, volume, identity.get('drive_letter'), identity.get('serial_short')) if execution else None
        state['contexts'][volume['offset']] = make_context(volume, own_events, {}, not args.skip_zip_scan, email_ctx, view,
                                                           case=link, processes=processes)
    return state



def target_on_volume(model, target, volume):
    # Is the selected path to be looked for on this volume? Returns (yes or no, the reason when not or
    # a note when the answer rests on an unresolved letter).
    #   * A path with a drive letter is searched only on the volume that letter means, so the same path
    #     on another volume is not taken for it.
    #   * A bare name is searched on every volume.
    #   * A letter that could not be tied to any volume may be any volume that has no letter yet: the
    #     path is searched on those (never on a volume known to be another letter), and the report says so.
    #   * A letter the registry gives to another device is not searched.
    letter = drive_letter(target)
    if letter is None:
        return True, None
    mapped = model['letters'].get(letter)
    if mapped is volume:
        return True, None
    own = (volume.get('identity') or {}).get('drive_letter')
    if mapped is None and letter not in model['not_in_image']:
        if own:
            return False, f'not searched: the selected path names drive {letter}:, and this volume was {own}:'
        return True, (f'Drive letter {letter}: could not be tied to a volume of this image (no registry record, too few recorded '
                      'paths). The selected path was looked for on every volume without an established letter; records that '
                      f'name {letter}: were not used for any volume.')
    if mapped is None:
        return False, (f'not searched: the selected path names drive {letter}:, which is not a volume of this image '
                       f"({model['not_in_image'][letter]})")
    return False, (f"not searched: the selected path names drive {letter}:, which is the volume at byte offset "
                   f"{mapped['offset']} ({mapped['identity']['drive_letter_basis']})")



def scan_case_shortcuts(volumes, matches, history, target, registry_links):
    # Shortcuts that name the selected file, from every volume of the case: shortcuts lie in the user
    # profile on the system volume whatever volume their target is on. Each hit keeps the volume its
    # shortcut file was read from; each volume records its own state for the shortcut files it holds.
    merged = {'status': 'unavailable', 'stats': {}, 'hits': [], 'errors': [], 'parser_warnings': []}
    states = []
    for holder in volumes:
        found = scan_shortcuts(holder, matches, history, target, registry_links)
        states.append(found.get('status'))
        for name in ('hits', 'errors', 'parser_warnings'):
            merged[name] += [dict(item, shortcut_volume_offset=holder.get('offset')) for item in found.get(name) or []]
        for key, count in (found.get('stats') or {}).items():
            merged['stats'][key] = merged['stats'].get(key, 0) + count
    if 'partial' in states:
        merged['status'] = 'partial'
    elif 'parsed' in states:
        merged['status'] = 'parsed'
    return merged



def machine_registry(state, volume):
    # The USB and mount-point records that apply to a volume. They are registry records and the registry
    # describes the machine, not the volume it lies on: a volume without a SYSTEM hive (or without user
    # hives) of its own uses the records of the first volume of the case that has them. Returns the two
    # record sets and, for each that was taken from another volume, the byte offset of that volume.
    chosen, taken_from = {}, {}
    # With several Windows installations it is not known which machine a volume without one belongs to:
    # nothing is borrowed then.
    several = len(((state.get('model') or {}).get('installations')) or {}) > 1
    for key in ('usb', 'mountpoints'):
        chosen[key] = state['read'][volume['offset']][key]
        if chosen[key].get('status') == 'unavailable' and not several:
            for other in state['volumes']:
                found = state['read'][other['offset']][key]
                if other is not volume and found.get('status') != 'unavailable':
                    chosen[key], taken_from[key] = found, other['offset']
                    break
    return chosen['usb'], chosen['mountpoints'], taken_from



def target_candidates(state, volume, args):
    # The records on one volume that match the selected file, with their content hashes, after the
    # analyst's own selection. Returns (searched?, note, all matching records, kind of match, records kept).
    # The hashes are kept in the volume's context, so a file is hashed once however often this is asked.
    searched, why_not = target_on_volume(state['model'], args.target, volume)
    matches, match_type = find_records(volume, args.target) if searched else ([], why_not)
    hashes = state['contexts'][volume['offset']]['hashes']
    for rec in matches:
        # Hash each candidate so identity rests on content, not on the filename.
        if rec['reference'] in hashes:
            continue
        try:
            hashes[rec['reference']] = sha256_inode(volume, rec['inode'])
        except Exception as exc:
            warn(volume, f"Could not hash MFT {rec['reference']}: {exc}")
            record_status(volume, 'Target content', 'access_failed', str(exc), source=f"MFT {rec['reference']}")
    kept, _ = analyst_selection(matches, hashes, args, volume)
    return searched, why_not, matches, match_type, kept



def candidates_elsewhere(state, volume, args):
    # How many records the selection leaves on the OTHER volumes of the image: (all, those that exist).
    # Candidate selection counts the whole image - a name found once on each of two volumes is two
    # candidates. Counted once per run and kept in the case state.
    counts = state.setdefault('candidate_counts', {})
    if not counts:
        for other in state['volumes']:
            kept = target_candidates(state, other, args)[4]
            counts[other['offset']] = (len(kept), len([r for r in kept if r.get('allocated', True)]))
    return (sum(n for offset, (n, _) in counts.items() if offset != volume['offset']),
            sum(n for offset, (_, n) in counts.items() if offset != volume['offset']))



def settle_states(state, sections):
    # Once every volume has been analysed, give each volume's section of the report the evidence states
    # that belong in it (core.status.volume_view): a log that another volume holds is named as read from
    # there instead of being listed as missing here, and the two notes that say "not found on this
    # volume ... unavailable" are withdrawn for a volume the case serves from another one. With a single
    # volume nothing changes. Done at the end because tracing a file can still add states to any volume.
    holders = state['volumes']
    by_offset = {volume['offset']: volume for volume in holders}
    for section in sections:
        volume = by_offset.get(section.get('offset'))
        if volume is None or section.get('error'):
            continue
        view, elsewhere = volume_view(volume, holders), served_from_elsewhere(volume, holders)
        served = {item['artifact'] for item in elsewhere if item['state'] not in GAP_STATES}
        withdrawn = [note for note, artifact in ((NO_SYSMON_LOG, 'Sysmon Operational log'), (NO_SYSTEM_HIVE, 'SYSTEM registry hive (USB history)'))
                     if artifact in served]
        section['artifact_status'] = view
        section['evidence_gaps'] = [gap_sentence(entry) for entry in view if entry['state'] in GAP_STATES]
        section['sources_on_other_volumes'] = elsewhere
        section['evidence_gaps'] += letter_gap(volume, holders)
        section['warnings'] = [note for note in section.get('warnings') or [] if note not in withdrawn]



def analyse_target(state, volume, args):
    # Look for the selected file on one volume and trace every matching record. Returns the volume's
    # section of the report. Evidence comes from the whole case; the section lists the states of the
    # sources of this volume, and the case section of the report lists them for the image as a whole.
    ctx = state['contexts'][volume['offset']]
    searched, why_not, matches, match_type, _ = target_candidates(state, volume, args)
    if searched and why_not and matches:
        warn(volume, why_not)
    matches = sorted(matches, key=lambda r: candidate_order(volume, r))
    usb, mountpoints, registry_from = machine_registry(state, volume)
    registry_links = link_device_registry(usb, mountpoints)
    if searched:
        progress(f"Reading $UsnJrnl:$J on volume at byte {volume['offset']} for current/historical names ...")
        history = collect_history(volume, args.target, matches, args.usn_max_mb * CHUNK)
        progress(f"Matching shortcut targets for volume at byte {volume['offset']} ...")
        shortcuts = scan_case_shortcuts(state['volumes'], matches, history, args.target, registry_links)
    else:
        # The selected path names another volume: a file of the same name here is another file, and its
        # journal records and shortcuts are not listed as if they concerned the selected one.
        history = {'status': 'not searched on this volume', 'events': [], 'renames': [], 'stats': {}, 'journal_linked_mft_records': []}
        shortcuts = {'status': 'not searched on this volume', 'hits': []}
    progress(f"Reading Zone.Identifier and browser history of the candidates on volume at byte {volume['offset']} ...")
    hashes = ctx['hashes']
    zone = collect_zone_identifier(volume, matches)
    browser = collect_browser_downloads(volume, matches)
    progress(f"Linking evidence and walking the lineage on volume at byte {volume['offset']} ...")
    records, singled_out, selection = select_candidates(volume, matches, match_type, hashes, args,
                                                        elsewhere=candidates_elsewhere(state, volume, args))
    if selection['not_analysed']:
        warn(volume, f"{selection['after_analyst_selection']} records are selected; {selection['analysed']} were analysed in this run "
                     f"(--candidate-offset {selection['page']['offset']}, --candidate-limit {selection['page']['limit']}).")
    origins, downloads = analyse_candidates(ctx, records, singled_out)
    lineage = next((o['chain'] for o in origins if o['primary']), [])
    email_ctx, execution = ctx.get('email_ctx'), ctx.get('execution')
    return {'origin': origins, 'candidate_selection': selection, 'hashes': dict(hashes), 'lineage': lineage, 'zone_identifier': zone,
            'identity': dict(volume.get('identity') or {}),
            'browser_databases': browser['databases'], 'sysmon_status': volume.get('sysmon_status'),
            'browser_hits': browser['hits'], 'download_links': downloads,
            'email_context': context_summary(email_ctx) if email_ctx is not None else None,
            'execution_evidence': evidence_summary(execution) if execution is not None else None,
            'log_status': volume.get('log_status'),
            'device_timeline_context': device_timeline_context(matches, registry_links),
            'mountpoints': mountpoints, 'registry_links': registry_links, 'shortcuts': shortcuts,
            'registry_read_from': registry_from,
            'offset': volume['offset'], 'label': volume['label'], 'mft_stats': volume['mft_stats'],
            'match_type': match_type, 'matches': [record_summary(volume, r) for r in matches], 'searched': searched,
            'usb': usb, 'history': history, 'warnings': volume['warnings'],
            'artifact_status': volume.get('artifact_status', []),
            'evidence_gaps': [gap_sentence(e) for e in evidence_gaps(volume)]}



def analyse_volume(volume, args):
    # One volume examined on its own (a case of a single volume): read it, then trace the selected file.
    # Kept for callers that have one volume; main() opens the whole image as one case.
    state = open_case([volume], args)
    if state['failed']:
        raise RuntimeError(state['failed'][0]['error'])
    return analyse_target(state, volume, args)



def case_report(state):
    # The case as the report shows it: every volume's identity and drive letter (with the basis), the
    # state of every evidence source seen across the whole image, the evidence index - which artifact
    # was read from which volume, where it lies, and what time span its records cover - and what is
    # known of the computer's clock: recorded changes of it (core.clock) and its time zone.
    model = state.get('model')
    if model is None:
        return None
    index = []
    for volume in state['volumes']:
        identity = volume.get('identity') or {}
        spans = {'Sysmon Operational log': volume.get('sysmon_status') or {}}
        spans.update({log_artifact(label): status for label, status in (volume.get('log_status') or {}).items()})
        for entry in volume.get('artifact_status', []):
            if entry['state'] == 'absent':
                continue
            span = spans.get(entry['artifact'], {})
            index.append({'artifact': entry['artifact'], 'volume_offset': volume['offset'], 'drive_letter': identity.get('drive_letter'),
                          'location': entry.get('source'), 'state': entry['state'], 'detail': entry.get('detail'),
                          'first_record_utc': span.get('first_record_utc'), 'last_record_utc': span.get('last_record_utc')})
    execution = state.get('execution')
    zones = [dict(read['usb']['time_zone'], volume_offset=offset) for offset, read in sorted(state['read'].items())
             if (read.get('usb') or {}).get('time_zone')]
    return dict(describe_case(model), artifact_status=merged_status(state['volumes']), evidence_index=index,
                clock=clock_summary(execution['audit'] if execution else None, UNREADABLE_STATES), time_zones=zones)



def main(argv=None):
    # This is the command-line starting point: read options, then run each collection step.
    # Keep everything read-only on the image and write reports to a separate new file.
    # Run as the command (no arguments given: the 'origintrace' command, 'python main.py', the front end's runs), an error the
    # run does not handle ends with exit status 4, 'the analysis failed or is incomplete' (command_line); a caller that gives
    # the arguments - the tests - gets the error as it was raised.
    if argv is None:
        return command_line()
    # Older Windows consoles cannot show every Unicode filename. Escape unsupported
    # characters on screen; the JSON file still keeps the original Unicode text. A byte that is no UTF-8 is written as
    # the reports write it ('\\xe9', core.utils.console_escape; 3.7, fifth check of the archive search breakdown, X3).
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, 'reconfigure'):
            stream.reconfigure(errors='origintrace-readable')
    start_timing()
    started = now_utc()
    arguments = list(sys.argv[1:] if argv is None else argv)
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.check_install:
        installation = installation_report()
        print(f'OriginTrace {VERSION} - installation check')
        for line in check_text(installation):
            print(line)
        return 1 if installation['problems'] else EXIT_OK
    if not args.image:
        parser.error('Supply the evidence image (or --check-install).')
    if not args.list_partitions and not args.target and not args.batch:
        parser.error('Supply a target path/filename, --batch or --list-partitions.')
    targets = []
    if args.batch:
        problem = batch_problem(args)
        if problem:
            parser.error(problem)
        try:
            targets = read_batch_file(args.batch)
        except (OSError, UnicodeDecodeError) as exc:
            parser.error(f'--batch: {exc}')
        if not targets:
            parser.error('--batch: the file names no file to trace.')
    elif args.batch_out:
        parser.error('--batch-out goes with --batch.')
    if args.usn_max_mb < 0 or args.archive_budget_mb < 0 or args.archive_decompress_budget_mb < 0 or (args.offset is not None and args.offset < 0):
        parser.error('Limits and offsets must be nonnegative.')
    if args.archive_batch < 1:
        parser.error('--archive-batch must be at least 1.')
    if args.candidate_limit < 0 or args.candidate_offset < 0:
        parser.error('--candidate-limit and --candidate-offset must be nonnegative.')
    if args.association_window <= 0:
        parser.error('--association-window must be a positive number of seconds.')
    if args.html_path and importlib.util.find_spec('html_report') is None:
        parser.error('--html is not available in this build yet (planned for Phase 3).')
    args.expected = {}
    for name, given in (('SHA256', args.expected_sha256), ('SHA1', args.expected_sha1), ('MD5', args.expected_md5)):
        if given:
            try:
                args.expected[name] = expected_hash(name, given)
            except ValueError as exc:
                parser.error(f'--expected-{name.lower()}: {exc}.')
    if args.sha256:
        try:
            args.sha256 = expected_hash('SHA256', args.sha256)
        except ValueError as exc:
            parser.error(f'--sha256: {exc}.')
    if args.record:
        try:
            wanted_record(args.record)
        except ValueError:
            parser.error('--record must be a file reference, RECORD-SEQUENCE or a record number.')
    if args.skip_image_hash and args.expected:
        parser.error('--expected-* needs the image to be hashed; do not combine it with --skip-image-hash.')
    if args.skip_image_hash and args.image_hash_record:
        parser.error('--image-hash-record keeps the hashes of the image; do not combine it with --skip-image-hash.')
    if args.image_hash_record and Path(args.image_hash_record).resolve() == Path(args.image).resolve():
        parser.error('--image-hash-record must not name the evidence image.')
    if args.on_volume is not None and args.on_volume < 0:
        parser.error('--on-volume must be a nonnegative byte offset.')
    if args.on_volume is not None and args.offset is not None and args.on_volume != args.offset:
        parser.error('--on-volume and --offset name different volumes; with --offset only that volume is opened.')
    outputs = [out_path for out_path in (args.json_path, args.html_path, args.timeline_csv, args.timeline_jsonl, args.output_manifest)
               if out_path]
    if args.image_hash_record and any(Path(args.image_hash_record).resolve() == Path(out_path).resolve() for out_path in outputs):
        parser.error('--image-hash-record must be a file of its own, not one of the reports.')
    for out_path in outputs:
        if Path(out_path).resolve() == Path(args.image).resolve():
            parser.error('The report must not overwrite the evidence image.')
        if Path(out_path).exists():
            parser.error('Report already exists. Choose a new report filename.')
    if len({Path(out_path).resolve() for out_path in outputs}) != len(outputs):
        parser.error('Two outputs were given the same file name. Give each its own file.')
    if args.work_dir:
        problem = use_work_dir(args.work_dir, args.image)
        if problem:
            parser.error(f'--work-dir: {problem}')
    # What this installation cannot load is said before anything else (3.5): a run whose event-log reader
    # did not load once read none of the logs of a 68 GB image, and nothing said so where it was seen.
    installation = installation_report()
    for problem in installation['problems']:
        print(f'WARNING (installation, Python {installation["python"]}): {problem}', file=sys.stderr)
    for warning in installation['warnings']:
        print(f'NOTE (installation): {warning}', file=sys.stderr)
    try:
        progress('Opening the evidence image ...')
        volumes = discover_volumes(args.image, args.offset)
    except Exception as exc:
        print(f'ERROR: {exc}', file=sys.stderr)
        return EXIT_INCOMPLETE
    if args.on_volume is not None and not any(v['ntfs'] and v['offset'] == args.on_volume for v in volumes):
        print(f'ERROR: --on-volume {args.on_volume}: the image has no NTFS volume at that byte offset '
              f"(NTFS volumes at: {', '.join(str(v['offset']) for v in volumes if v['ntfs']) or 'none'}).", file=sys.stderr)
        return EXIT_USAGE
    allow_in_process(args.archive_reader_in_process)
    set_batch_size(args.archive_batch)
    image_info = volumes[0].get('image_info') or {'format': 'raw'}
    try:
        if not args.list_partitions and not args.skip_image_hash:
            progress('Hashing evidence image ...')
        evidence = hash_evidence(args.image, image_info, skip=args.list_partitions or args.skip_image_hash, expected=args.expected,
                                 record_path=None if args.list_partitions else args.image_hash_record)
    except Exception as exc:
        evidence = hash_evidence(args.image, image_info, skip=True, expected=args.expected)
        evidence.update(hash_method=None, hash_error=str(exc))
        print(f'WARNING: evidence could not be hashed: {exc}', file=sys.stderr)
    integrity = integrity_state(evidence, override=args.allow_integrity_failure)
    evidence['integrity'] = integrity
    stopped = integrity['state'] == 'failed' and not args.allow_integrity_failure
    # Evidence files given on the command line: hashed once, named by a tag, part of the findings. Unless
    # nothing is going to be analysed, each is copied into a private folder in the same pass, and that
    # copy is what the readers open (core.integrity.supplied_evidence).
    snapshots = None if stopped or args.list_partitions else tempfile.mkdtemp(prefix='origintrace_supplied_')
    supplied, tags = supplied_evidence(args, snapshots)
    if supplied:
        evidence['external'] = supplied
    for volume in volumes:
        volume['_evidence_items'] = tags
    run = {'evidence': evidence, 'integrity': integrity, 'stopped': stopped, 'started': started, 'arguments': arguments,
           'installation': installation, 'tags': tags}
    try:
        for volume in volumes:
            print(f"Readable volume: offset={volume['offset']} bytes | {'NTFS' if volume['ntfs'] else 'non-NTFS'} | {volume['label']}")
        if args.list_partitions:
            return EXIT_OK
        print_evidence(evidence)
        for line in integrity_lines(integrity, stopped):
            print(line)
        state = None if stopped else open_case([v for v in volumes if v['ntfs']], args)
        if args.batch:
            return run_batch(state, args, targets, run)
        return trace_and_report(state, args, run, requested_outputs(args), args.output_manifest)[1]
    finally:
        for volume in volumes:
            volume['fs'] = None
        if volumes:
            close = getattr(volumes[0]['img'], 'close', None)
            if close:
                close()
        if snapshots:
            remove_folder(snapshots)



def trace_and_report(state, args, run, outputs, manifest, batch=None):
    # Trace args.target in the opened case and write its reports: the part of a run that is done once per file (main()
    # does it once; run_batch once for every file of a batch). 'run' holds what was settled for the run before the case
    # was opened (the evidence, its integrity, the start, the command line, the installation, the supplied files);
    # 'outputs' and 'manifest' are where the reports go; 'batch' is None, or this file's place in a batch with the steps
    # the batch shared. Returns (the report, its exit status).
    evidence, integrity, stopped = run['evidence'], run['integrity'], run['stopped']
    report = {'schema_version': SCHEMA_VERSION, 'tool': tool_identity(), 'target': args.target, 'evidence': evidence,
              'analysis_options': analysis_options(args), 'analysis_option_defaults': default_analysis_options(),
              'volumes': [], 'limitations': [],
              'image': str(Path(args.image).resolve()), 'image_sha256': evidence.get('sha256'), 'generated_utc': run['started']}
    for volume in (state['volumes'] if state else []):
        try:
            item = analyse_target(state, volume, args)
            for origin in item['origin']:
                mark_integrity(origin, integrity)
            report['volumes'].append(item)
        except Exception as exc:
            report['volumes'].append({'offset': volume['offset'], 'error': str(exc),
                                      'artifact_status': volume.get('artifact_status', []),
                                      'warnings': volume.get('warnings', [])})
            print(f"ERROR on volume {volume['offset']}: {exc}")
    if state:
        # The sections are printed only now: which sources a volume is served from another volume
        # is settled once every volume has been analysed.
        settle_states(state, report['volumes'])
        for item in report['volumes']:
            if not item.get('error'):
                print_volume_report(item)
        report['volumes'] += state['failed']
        report['volumes'].sort(key=lambda item: item.get('offset') or 0)
        report['case'] = case_report(state)
        print_case(report['case'])
        note_supplied_states(evidence.get('external'), state['volumes'])
    verify_in_place(evidence.get('external'), run['tags'])
    # How much of the evidence was read, and the limits this run must state: both are part of the
    # findings, and both are known only now that every source has reported its state.
    holders = (list(state['volumes']) + list(state.get('failed') or [])) if state else []
    report['evidence_coverage'] = evidence_coverage(merged_status(holders), examined=state is not None)
    report['limitations'] = report_limitations(report, integrity)
    report['findings_sha256'] = findings_digest(report)
    report['audit'] = build_audit(Path(__file__).resolve().parent, run['arguments'], run['started'], args.image,
                                  {'examiner': args.examiner, 'case_id': args.case_id, 'evidence_id': args.evidence_id},
                                  enabled_modules(args), report)
    report['audit']['work_directory'] = tempfile.gettempdir()
    report['audit']['archive_reader'] = reader_state()
    # 3.7 (second skeptic, SK2): the case-wide archive searches this trace used, with what their time is made of.
    report['audit']['archive_searches'] = archive_searches(state, used_only=True)
    progress('Writing the reports ...')
    # How long each step of the run took (not part of the findings: it differs from run to run). A report
    # cannot hold the time it takes to write itself: its figures end here, and it says so; the console line
    # at the end and the output manifest, written last, give the time with the writing (3.5).
    report['audit'].update(steps=step_timings(), run_seconds=run_seconds(),
                           timing_note='measured until the reports were prepared; writing them is not included (the '
                                       'console line "Time taken" and the output manifest include it)')
    if batch:
        # A file of a batch: its own steps and time, and the steps the batch did once for all its files (3.7), with the
        # case-wide archive searches it used and the file that made each (check of batch mode, DB5).
        report['audit'].update(batch_timing(batch, archive_searches(state, used_only=True)))
    report['run_status'] = run_status(report, integrity, stopped)
    print_audit(report)
    # The outputs are staged and published together (core.outputs): each of them states the final
    # run status, also when one of the others could not be written.
    published, failed = publish_outputs(report, outputs, lambda errors: run_status(report, integrity, stopped, errors), manifest)
    for kind, out_path, detail, size, digest in published:
        print(f"{kind} saved: {out_path}" + (f' ({detail} event(s))' if detail is not None else '') + f' | {size} bytes | SHA-256 {digest}')
    for kind, out_path, error in failed:
        print(f'{kind} NOT written: {out_path}: {error}', file=sys.stderr)
    status = report['run_status']
    if status['state'] != 'complete' or integrity['state'] != 'verified':
        for line in ([] if integrity['state'] == 'verified' else integrity_lines(integrity, stopped)):
            print(line)
        for note in status['notes']:
            print(f'RUN {status["state"].upper().replace("_", " ")}: {note}')
    for problem in run['installation']['problems']:
        print(f'INSTALLATION PROBLEM: {problem}')
    written = {'steps': step_timings(), 'run_seconds': run_seconds()}
    if time_line(written) and not batch:
        print(time_line(written))
    print(f"Run status: {status['state'].replace('_', ' ')} - {status['meaning']} (exit status {status['exit_status']})")
    print(f"Evidence coverage: {status['evidence_coverage']}"
          + (f" - {status['sources_not_read_in_full']} source(s) present but not read in full" if status['sources_not_read_in_full'] else '')
          + (f" - {status['sources_left_out_at_request']} left out at the analyst's request" if status['sources_left_out_at_request'] else ''))
    return report, status['exit_status']



# The results kept from one file of a batch to the next (run_batch). Each rests on the image alone - the same whichever
# file asked for it first - and leaves on the case what it left when it was made, again, for every file that uses it
# (core.effects): the archive catalogue (a minute and more on a large image) with the reader processes that read it, and
# indexes of the MFT that leave nothing. Kept as well, inside objects made when the case was opened: the hashes of mail-cache
# files (email_attachments.secure_temp.cached_hash) and of PST/OST attachments (email_attachments.mailbox), with their notes
# (core.effects.kept_value), and the journal's map of names (core.usn.references_by_name) and its first and last times
# (core.paths.journal_window), which leave none (3.7, check of batch mode, DB7; KEPT_IN_PLACE). Everything else a trace adds to the case is dropped before the next file, which starts from the case as
# it was opened; so is the record of the archive reader processes (archive.new_reader_record).
KEPT_ACROSS_FILES = ('_archive_catalogue', '_size_index', '_copy_index', '_name_index')
# What is kept from one file of a batch to the next inside objects made when the case was opened, as (the key that holds
# the object in the case, the key it is kept under): the hashes of mail-cache files and of PST/OST attachments with their
# notes, and the journal's map of names and its first and last times (core.paths.journal_window), which leave none.
# restore_case leaves them; the check of the case after a restore allows these and nothing else
# (tests/test_review_361_real.BatchRestoreTests; 3.7, check of batch mode, DB7).
KEPT_IN_PLACE = (('secure_temp', '_hashes'), ('secure_temp', '_hash_notes'), ('mailbox_index', '_pff_hashes'),
                 ('mailbox_index', '_pff_notes'), ('_usn_index', 'by_name'), ('_usn_index', 'window'))
BATCH_FILES = (('HTML report', 'report.html', 'write_html'), ('Timeline (CSV)', 'timeline.csv', 'write_timeline_csv'),
               ('Timeline (JSONL)', 'timeline.jsonl', 'write_timeline_jsonl'), ('Report', 'report.json', 'write_json_report'))


def batch_problem(args):
    # Why the command line cannot run as a batch, or None. A batch writes its reports into a new folder of its own, one
    # folder per file; the options that select records of one file, or name one file's reports, do not go with it.
    outputs = [args.json_path, args.html_path, args.timeline_csv, args.timeline_jsonl, args.output_manifest]
    if args.list_partitions:
        return '--batch does not go with --list-partitions.'
    if args.target:
        return '--batch traces the files its file names; do not name a target on the command line as well.'
    if args.record or args.sha256:
        return '--record and --sha256 select records of one file; they do not go with --batch.'
    if any(outputs):
        return ('The reports of --batch are written into --batch-out; do not give --json, --html, --timeline-csv, '
                '--timeline-jsonl or --output-manifest.')
    if not args.batch_out:
        return '--batch needs --batch-out (a new folder for the reports).'
    if Path(args.batch_out).exists():
        return '--batch-out must name a folder that does not exist yet.'
    if Path(args.batch_out).resolve() == Path(args.image).resolve():
        return '--batch-out must not name the evidence image.'
    return None



def read_batch_file(path):
    # The files a batch traces, in the order the file names them: one full image path or file name per line. Empty lines
    # and lines beginning with '#' are left out; a name that appears twice is traced once.
    targets = []
    for line in Path(path).read_text(encoding='utf-8-sig').splitlines():
        name = line.strip()
        if name and not name.startswith('#') and name not in targets:
            targets.append(name)
    return targets



def batch_folder_name(position, target):
    # The folder of one file's reports: its place in the batch and its file name, made safe for any file system
    # ('007_payload.dll'). The place keeps two files of the same name apart.
    name = target.replace('\\', '/').rstrip('/').rsplit('/', 1)[-1]
    cleaned = ''.join(char if char.isalnum() or char in '.-_ ' else '_' for char in name).strip(' .')[:60]
    return f'{position:03d}_{cleaned or "file"}'



def case_snapshot(state, evidence):
    # What the case holds once it is opened and before any file is traced: its own keys (a trace keeps results of its file
    # in the case state too: the count of matching records on every volume), for every volume its keys (the results a
    # trace adds come after), the states of its evidence sources and its caveats; for every context its keys; and the
    # supplied evidence files' entries. restore_case() brings the case back to this before the next file of a batch.
    return {'keys': set(state or {}),
            'volumes': [(volume, set(volume), [dict(entry) for entry in volume.get('artifact_status') or []],
                         list(volume.get('warnings') or [])) for volume in (state or {}).get('volumes') or []],
            'contexts': [(ctx, set(ctx)) for ctx in ((state or {}).get('contexts') or {}).values()],
            'external': copy.deepcopy(evidence.get('external'))}



def restore_case(state, snapshot, evidence):
    # Bring the case back to its snapshot (case_snapshot) before the next file of a batch: what the last trace added is
    # dropped - results it made (but those of KEPT_ACROSS_FILES), states, caveats, content hashes, the evidence of its
    # own file, the record of the archive reader processes (3.7, DB4) - so that every file is traced from the case as it
    # was opened, as in a run of its own.
    for key in [key for key in state or {} if key not in snapshot['keys']]:
        del state[key]
    for volume, keys, statuses, warnings in snapshot['volumes']:
        for key in [key for key in volume if key not in keys and key not in KEPT_ACROSS_FILES]:
            del volume[key]
        volume['artifact_status'] = [dict(entry) for entry in statuses]
        volume['warnings'] = list(warnings)
    for ctx, keys in snapshot['contexts']:
        for key in [key for key in ctx if key not in keys]:
            del ctx[key]
        ctx['hashes'] = {}
        ctx['injected'] = {'zone': {}, 'browser': {}, 'usn': {}}
    if snapshot['external'] is not None:
        evidence['external'] = copy.deepcopy(snapshot['external'])
    new_reader_record()



def batch_timing(batch, searches=()):
    # The times of one file of a batch, for its audit section: its own steps and seconds (from its first step to its
    # reports), and the steps the batch did once for all its files before the first (opening the image, reading the
    # evidence of the case), which no single file's time includes. 3.7 (check of batch mode, DB5): when this file began
    # ('began_utc'; the run's start is the batch's), and the case-wide archive searches it used ('searches'), each with the
    # file that made it - a search made by an earlier file is in that file's time.
    steps = step_timings()
    return {'steps': steps[batch['first_step']:], 'run_seconds': round(run_seconds() - batch['began_seconds'], 1),
            'batch': {'position': batch['position'], 'files': batch['files'], 'shared_steps': batch['shared_steps'],
                      'shared_seconds': batch['shared_seconds'], 'began_after_seconds': batch['began_seconds'],
                      'began_utc': batch.get('began_utc'), 'archive_searches': list(searches)},
            'timing_note': ('this file of a batch: its own steps, measured until its reports were prepared (writing them is '
                            'not included; its output manifest includes it); the steps the batch did once for all its files, '
                            'and the case-wide archive searches an earlier file made, are listed apart')}



def archive_searches(state, used_only=False):
    # The case-wide archive searches of the case (archive.build_archive_catalogue), one per volume that has one: the volume,
    # the file of the batch that made it (1 for the first) and the seconds that took. With 'used_only', only those the
    # running file used (3.7, check of batch mode, DB5).
    found = []
    for volume in (state or {}).get('volumes') or []:
        catalogue = volume.get('_archive_catalogue')
        if catalogue is None or (used_only and first_use(catalogue.get('made'))):
            continue
        found.append({'volume_offset': volume.get('offset'), 'made_during_file': (catalogue.get('made_in_trace') or 0) + 1,
                      'seconds': catalogue.get('made_seconds'), 'breakdown': catalogue.get('breakdown')})
    return found



def run_batch(state, args, targets, run):
    # Trace every file of a batch in the case opened once (main --batch). Before every file but the first the case is
    # brought back to the state it had when it was opened (restore_case), and the results kept across files leave their
    # notes again when a file uses them (core.effects): each file gets the report - and the findings digest - it gets in a
    # run of its own. Writes a folder per file, batch.json and timeline_all.csv into --batch-out. Returns the exit status
    # of the batch: that of its files when they agree; otherwise the first of 4 (incomplete), 7 (reduced coverage), 6
    # (part of the records), 1 (not found) that a file has.
    folder = Path(args.batch_out)
    folder.mkdir(parents=True)
    snapshot = case_snapshot(state, run['evidence'])
    shared = {'shared_steps': step_timings(), 'shared_seconds': run_seconds()}
    results, reports = [], []
    for position, target in enumerate(targets, 1):
        if position > 1:
            new_trace()
            restore_case(state, snapshot, run['evidence'])
        args.target = target
        own = folder / batch_folder_name(position, target)
        own.mkdir()
        began = run_seconds()
        progress(f'File {position} of {len(targets)} of the batch: {target} ...')
        batch = dict(shared, position=position, files=len(targets), first_step=len(step_timings()) - 1, began_seconds=began,
                     began_utc=now_utc())
        writers = {'write_html': write_html, 'write_timeline_csv': write_timeline_csv, 'write_timeline_jsonl': write_timeline_jsonl,
                   'write_json_report': write_json_report}
        outputs = [(kind, str(own / name), writers[writer]) for kind, name, writer in BATCH_FILES]
        try:
            report, status = trace_and_report(state, args, run, outputs, str(own / 'outputs.json'), batch=batch)
        except Exception as exc:
            print(f'ERROR on file {position} of the batch ({target}): {exc}', file=sys.stderr)
            results.append({'position': position, 'target': target, 'folder': own.name, 'exit_status': EXIT_INCOMPLETE,
                            'error': str(exc)})
            continue
        reports.append(report)
        origins = [origin for section in report.get('volumes') or [] for origin in section.get('origin') or []]
        primary = next((origin for origin in origins if origin.get('primary')), None)
        results.append({'position': position, 'target': target, 'folder': own.name, 'exit_status': status,
                        'run_status': (report.get('run_status') or {}).get('state'), 'findings_sha256': report.get('findings_sha256'),
                        'records_analysed': len(origins), 'verdict': (primary or {}).get('verdict'), 'label': (primary or {}).get('label'),
                        'seconds': round(run_seconds() - began, 1)})
    statuses = [item['exit_status'] for item in results]
    exit_status = statuses[0] if len(set(statuses)) == 1 else next(code for code in (EXIT_INCOMPLETE, 7, 6, 1, EXIT_OK) if code in statuses)
    summary = {'tool': tool_identity(), 'evidence': {'image': str(Path(args.image).resolve()), 'sha256': run['evidence'].get('sha256')},
               'analysis_options': analysis_options(args), 'files': results, 'exit_status': exit_status,
               'shared_steps': shared['shared_steps'], 'shared_seconds': shared['shared_seconds'], 'run_seconds': run_seconds(),
               'archive_searches': archive_searches(state),
               'note': ('Every file was traced in the case opened once and has the findings a run of its own gives (the same '
                        'findings digest); its audit section describes the batch: its start, the steps done once for all its '
                        'files (before the first), and the case-wide archive searches it used, made by the file named in '
                        'archive_searches and not in the time of the files after it.')}
    try:
        events = write_batch_outputs(folder, summary, reports)
    except OSError as exc:
        # The files' own reports are written; the batch's summary is not (3.7, fifth check, X4): the batch is incomplete.
        print(f'ERROR: the summary of the batch (batch.json, timeline_all.csv) could not be written: {exc}', file=sys.stderr)
        return EXIT_INCOMPLETE
    print(f"Batch: {len(results)} file(s) traced; reports in {folder} (batch.json, timeline_all.csv with {events} event(s)); "
          f"time taken {clock_text(run_seconds())}, of which {clock_text(shared['shared_seconds'])} opening the case once")
    for item in results:
        print(f"  {item['position']:3d}. {item['target']}: {item.get('verdict') or item.get('error') or 'no record analysed'}"
              + (f" [{item['label']}]" if item.get('label') else '') + f" (exit status {item['exit_status']})")
    return exit_status


def command_line():
    # main() as the command runs it: an error it does not handle is printed as it was raised and ends with exit status 4
    # (the analysis failed or is incomplete). 3.7 (fifth check of the archive search breakdown, X4): it ended with Python's
    # 1, which the exit table gives to a complete run in which no record matches - a batch whose summary could not be
    # written said so. An interruption (Ctrl+C) and the exit of the option parser are passed on as they are.
    try:
        return main(sys.argv[1:])
    except Exception:
        traceback.print_exc()
        print(f'ERROR: the run ended on an error it does not handle; exit status {EXIT_INCOMPLETE} (the analysis failed or is '
              'incomplete)', file=sys.stderr)
        return EXIT_INCOMPLETE



def write_batch_outputs(folder, summary, reports):
    # batch.json and timeline_all.csv of a batch (run_batch), each written to a staging name and given its final name only
    # once it is complete, from texts UTF-8 can hold (core.utils.readable_value), as every report of the batch is. Returns
    # the number of events of the timeline. 3.7 (fifth check of the archive search breakdown, X4): batch.json was written
    # straight to its name and strictly - a text that is not UTF-8 left it cut off and the timeline unwritten.
    events = 0
    for name in ('batch.json', 'timeline_all.csv'):
        final = folder / name
        staging = staging_name(str(final))
        try:
            if name == 'batch.json':
                with open(staging, 'x', encoding='utf-8', errors='backslashreplace') as out:
                    json.dump(readable_value(summary), out, indent=2, ensure_ascii=False, default=str)
            else:
                events = write_batch_timeline_csv([readable_value(report) for report in reports], staging)
            move_new(staging, str(final))
        except BaseException:
            remove_quietly(staging)
            raise
    return events



def write_json_report(report, path):
    # The complete report as a NEW JSON file. Values that JSON does not know (paths, times) are written
    # as text, as everywhere else in the tool. A character UTF-8 cannot hold (an unpaired surrogate) is written as its
    # escape, so that it can never keep the report from being written (3.7, fourth check of the archive search breakdown, V7).
    with open(path, 'x', encoding='utf-8', errors='backslashreplace') as out:
        json.dump(report, out, indent=2, ensure_ascii=False, default=str)



def write_html(report, path):
    # The HTML report as a NEW file. The module is loaded only when a report is asked for, so a build
    # without it can still run the analysis.
    from html_report import write_html_report
    write_html_report(report, path)



def requested_outputs(args):
    # The outputs the analyst asked for, in the order they are written: (what it is, where it goes, the
    # function that writes it to a new file). The output manifest is added by core.outputs: it comes last.
    wanted = (('HTML report', args.html_path, write_html), ('Timeline (CSV)', args.timeline_csv, write_timeline_csv),
              ('Timeline (JSONL)', args.timeline_jsonl, write_timeline_jsonl), ('Report', args.json_path, write_json_report))
    return [(kind, path, write) for kind, path, write in wanted if path]



def remove_folder(path):
    # Delete the private copies of the supplied evidence files. They were made read-only; on Windows a
    # read-only file must be made writable before it can be deleted. Failures are ignored: nothing of the
    # result depends on it (a copy left behind lies in the work folder, like any temporary file).
    def writable(function, name, _):
        # Called by rmtree for an entry it could not remove: clear the read-only flag and try once more.
        # A second failure is left alone.
        try:
            os.chmod(name, 0o700)
            function(name)
        except OSError:
            pass
    shutil.rmtree(path, onerror=writable)



def note_supplied_states(supplied, volumes):
    # After the analysis: what became of each supplied evidence file, taken from the evidence-source states
    # (read, read with nothing relevant, damaged, ...). A file that no reader reported on is said to be so.
    for entry in supplied or []:
        states = [{'artifact': e['artifact'], 'state': e['state'], 'detail': e.get('detail'), 'volume_offset': volume.get('offset')}
                  for volume in volumes for e in volume.get('artifact_status') or [] if e.get('source') == entry['item']]
        entry['processing'] = states or [{'state': 'not reported', 'detail': 'no reader reported on this file (see the warnings)'}]



def mark_integrity(origin, integrity):
    # Carry the integrity state of the evidence into every result, so that a finding read on its own
    # (one candidate cut out of a report) still says when the evidence failed verification or was not
    # verified. The text is fixed; the reason is in evidence.integrity.
    origin['evidence_integrity'] = integrity['notice']
    if integrity['notice'] and origin.get('finding'):
        origin['finding']['limitations']['evidence_integrity'] = integrity['notice']



def use_work_dir(folder, image):
    # Direct every temporary copy the tool makes (browser databases, event logs, registry hives,
    # archives) to the folder the analyst names. The folder is created if needed and must be writable;
    # it must not be the folder that holds the evidence. Returns a problem text, or None when in use.
    path = Path(folder).resolve()
    if path == Path(image).resolve().parent:
        return 'the working folder must not be the folder that holds the evidence image'
    try:
        path.mkdir(parents=True, exist_ok=True)
        with tempfile.NamedTemporaryFile(dir=path):
            pass
    except OSError as exc:
        return f'{path} cannot be used: {exc}'
    tempfile.tempdir = str(path)
    return None



if __name__ == "__main__":
    raise SystemExit(main())
