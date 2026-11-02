"""Reverse provenance chain: walk a selected file back through the processes that created it.

Each hop answers two questions from recorded evidence: which process wrote this file,
and where did that process's executable itself come from. The walk stops at an
acquisition link (browser download or archive extraction), a missing creator, a loop,
or the depth limit. Sysmon events are plain dicts using Sysmon's own field names.
"""
from __future__ import annotations

from core.mft import find_records
from core.utils import normalize_path
from network_downloads.correlation import sysmon_field, assess_download_origin
from archive_extractions.archive import extractor_info, verify_member, find_source_archive


def strip_stream(path):
    # Remove any trailing :stream so an ADS write is matched to its base file.
    # The stream name never identifies which file was created.
    path = (path or '').replace('/', '\\')
    if len(path) > 2 and ':' in path[2:]:
        path = path[:2] + path[2:].rsplit(':', 1)[0]
    return normalize_path(path).casefold()



def creator_event(events, target_paths):
    # Find the Sysmon EID 11 whose TargetFilename is the selected file.
    # Return the earliest write so a later overwrite does not hide the original create.
    wanted = {strip_stream(p) for p in target_paths}
    hits = [e for e in events if int(sysmon_field(e, 'EventID') or 0) == 11
            and strip_stream(sysmon_field(e, 'TargetFilename')) in wanted]
    hits.sort(key=lambda e: sysmon_field(e, 'UtcTime') or '')
    return hits[0] if hits else None



def process_image(events, process_guid):
    # Resolve a ProcessGuid to the EID 1 that started it, giving the creator's image path.
    # Without a matching EID 1 the creating executable cannot be named with confidence.
    if not process_guid:
        return None
    for e in events:
        if int(sysmon_field(e, 'EventID') or 0) == 1 and sysmon_field(e, 'ProcessGuid') == process_guid:
            return e
    return None



def is_first_appearance(history, reference, utc_time):
    # Decide whether the creating event is the file's earliest recoverable record.
    # A USN FILE_CREATE for this reference supports a true create over an overwrite.
    if not reference:
        return None
    reasons = [e.get('reasons', []) for e in history.get('events', []) if e['reference'] == reference]
    if any('FILE_CREATE' in r for r in reasons):
        return True
    if any(any(x in r for x in ('DATA_OVERWRITE', 'DATA_TRUNCATION')) for r in reasons):
        return False
    return None



def acquisition_link(volume, paths, reference, sha256, zone_hits, browser, sysmon_events, history):
    # Ask whether this file is itself an acquisition endpoint (a browser download).
    # Reuses the download assessor so one labelling rule serves the whole chain.
    zone_one = [z for z in zone_hits if z['locator'].get('mft_reference') == reference]
    browser_one = {'hits': [h for h in browser.get('hits', []) if h['locator'].get('target_mft_reference') == reference]}
    return assess_download_origin(paths, sha256, zone_one, browser_one, sysmon_events, history)



def next_archive(volume, sysmon_events, ev11, ev1, paths, sha, extractor, chain, hashes):
    # Record an extraction link for this file and return the archive to pivot into.
    # Verified by the ZIP member hash; a missing archive stops the walk as indeterminate.
    verify = verify_member(volume, extractor['archive'], paths, sha, extractor.get('destination'))
    status = verify.get('status')
    label = {'member_hash_match': 'corroborated', 'member_found': 'directly recorded',
             'member_absent': 'inferred', 'archive_unavailable': 'indeterminate'}.get(status, 'indeterminate')
    locators = [{'artifact': 'Sysmon', 'EventID': 1, 'EventRecordID': sysmon_field(ev1, 'EventRecordID'),
                 'CommandLine': sysmon_field(ev1, 'CommandLine')},
                {'artifact': 'Sysmon', 'EventID': 11, 'EventRecordID': sysmon_field(ev11, 'EventRecordID')}]
    chain.append({'node': paths, 'kind': 'archive', 'extracted_from': extractor['archive'],
                  'extractor_image': sysmon_field(ev1, 'Image'), 'member': verify.get('member'),
                  'member_hash': 'match' if status == 'member_hash_match' else None,
                  'label': label, 'verify': verify, 'locators': locators})
    if status == 'archive_unavailable' or not verify.get('archive_inode'):
        chain.append({'node': [extractor['archive']], 'label': 'indeterminate',
                      'reason': 'source archive not recoverable from image; cannot trace further'})
        return None, None, None
    rec = volume['records'][verify['archive_inode']]
    return rec['reference'], (verify.get('archive_paths') or [extractor['archive']]), rec



def archive_by_content(volume, paths, reference, sha, sysmon_events, chain):
    # Match this file's content to a member of some archive on disk, whatever tool extracted it.
    # Corroborated when a Sysmon write to this path also exists; directly recorded on hash alone.
    source = find_source_archive(volume, sha)
    if source is None:
        return None, None, None
    ev11 = creator_event(sysmon_events, paths)
    locators = [{'artifact': 'ZIP member hash', 'archive_reference': source['archive_reference'],
                 'member': source['member'], 'sha256': sha}]
    if ev11:
        locators.append({'artifact': 'Sysmon', 'EventID': 11, 'EventRecordID': sysmon_field(ev11, 'EventRecordID'),
                         'Image': sysmon_field(process_image(sysmon_events, sysmon_field(ev11, 'ProcessGuid')) or {}, 'Image')})
    chain.append({'node': paths, 'mft_reference': reference, 'kind': 'archive',
                  'extracted_from': (source['archive_paths'] or [source['member']])[0],
                  'member': source['member'], 'member_hash': 'match', 'archive_downloaded': source['archive_downloaded'],
                  'label': 'corroborated' if ev11 else 'directly recorded', 'locators': locators})
    rec = volume['records'][source['archive_inode']]
    return rec['reference'], (source['archive_paths'] or [source['member']]), rec



def build_lineage(volume, matches, sysmon_events, history, hashes, zone_hits, browser, max_depth=16, scan_archives=True):
    # Walk from the selected file to its earliest on-host origin, one creator process per hop.
    # Every node keeps its evidence locators and a label, so no link is asserted as bare fact.
    from core.extract import sha256_inode
    chain, seen = [], set()
    paths, reference = [], None
    for rec in matches:
        paths, reference = volume['paths'].get(rec['inode'], []), rec['reference']
        break
    for depth in range(max_depth):
        if not paths:
            break
        key = tuple(sorted(strip_stream(p) for p in paths))
        if key in seen:
            chain.append({'node': paths, 'label': 'indeterminate', 'reason': 'loop detected; stopping'})
            break
        seen.add(key)
        if reference and reference not in hashes:
            # Hash the current node up front so download and archive checks can match on content.
            # Derive the inode from the file reference (low 48 bits) to avoid plumbing it through.
            try:
                hashes[reference] = sha256_inode(volume, int(reference) & ((1 << 48) - 1))
            except Exception:
                pass
        sha = hashes.get(reference, {}).get('sha256') if reference else None
        acq = acquisition_link(volume, paths, reference, sha, zone_hits, browser, sysmon_events, history)
        if acq['label'] != 'indeterminate':
            chain.append({'node': paths, 'mft_reference': reference, 'kind': 'acquisition',
                          'relationship': acq['relationship'], 'label': acq['label'],
                          'families': acq['families'], 'source_urls': acq['source_urls'], 'support': acq['support']})
            break
        if scan_archives:
            # Content-based extraction check: catches Explorer, 7-Zip, drag-drop - any extractor.
            # If the file's bytes are a member of an archive on disk, pivot to that archive.
            a_ref, a_paths, a_rec = archive_by_content(volume, paths, reference, sha, sysmon_events, chain)
            if a_rec is not None:
                paths, reference = a_paths, a_ref
                if reference not in hashes:
                    try:
                        hashes[reference] = sha256_inode(volume, a_rec['inode'])
                    except Exception:
                        pass
                continue
        ev11 = creator_event(sysmon_events, paths)
        if ev11 is None:
            chain.append({'node': paths, 'mft_reference': reference, 'kind': 'creator', 'creator_image': None,
                          'label': 'indeterminate', 'reason': 'no Sysmon EID 11 recorded a write to this path'})
            break
        guid = sysmon_field(ev11, 'ProcessGuid')
        ev1 = process_image(sysmon_events, guid)
        creator_image = sysmon_field(ev1, 'Image') if ev1 else None
        command_line = sysmon_field(ev1, 'CommandLine') if ev1 else None
        extractor = extractor_info(creator_image, command_line) if ev1 else None
        if extractor:
            # The writer was an archive extractor, so pivot to the archive, not to the extractor.
            # The member-hash check is what turns this into a corroborated link.
            archive_ref, archive_paths, archive_rec = next_archive(volume, sysmon_events, ev11, ev1, paths, sha, extractor, chain, hashes)
            if archive_rec is None:
                break
            paths, reference = archive_paths, archive_ref
            if reference not in hashes:
                try:
                    hashes[reference] = sha256_inode(volume, archive_rec['inode'])
                except Exception:
                    pass
            continue
        first = is_first_appearance(history, reference, sysmon_field(ev11, 'UtcTime'))
        label = 'indeterminate' if first is False else ('corroborated' if (ev1 and first) else ('directly recorded' if ev1 else 'inferred'))
        locators = [{'artifact': 'Sysmon', 'EventID': 11, 'EventRecordID': sysmon_field(ev11, 'EventRecordID'), 'ProcessGuid': guid}]
        if ev1:
            locators.append({'artifact': 'Sysmon', 'EventID': 1, 'EventRecordID': sysmon_field(ev1, 'EventRecordID'), 'Image': creator_image})
        chain.append({'node': paths, 'mft_reference': reference, 'kind': 'creator',
                      'creator_image': creator_image, 'command_line': sysmon_field(ev1, 'CommandLine') if ev1 else None,
                      'process_guid': guid, 'first_appearance': first, 'label': label, 'locators': locators})
        if first is False or not creator_image:
            break
        recs, _ = find_records(volume, creator_image)
        if not recs:
            chain.append({'node': [creator_image], 'mft_reference': None, 'label': 'indeterminate',
                          'reason': 'creator image not found in this image; off-host or deleted'})
            break
        rec = recs[0]
        paths, reference = volume['paths'].get(rec['inode'], []) or [creator_image], rec['reference']
        if reference not in hashes:
            try:
                hashes[reference] = sha256_inode(volume, rec['inode'])
            except Exception:
                pass
    else:
        chain.append({'label': 'indeterminate', 'reason': 'maximum depth reached; chain may be incomplete'})
    return chain
