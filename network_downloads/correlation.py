"""Combine Sysmon, browser DB, Zone.Identifier and USN evidence into one labelled link.

Sysmon events are plain dicts using Sysmon's own field names
(EventID, EventRecordID, UtcTime, ProcessGuid, Image, TargetFilename, Hashes, Contents).
Adapt sysmon_field() if your EVTX parser uses different keys.
"""
from __future__ import annotations

from core.utils import normalize_path
from network_downloads.zone_identifier import parse_zone_identifier

BROWSER_IMAGES = ('msedge.exe', 'chrome.exe', 'firefox.exe')
PARTIAL_SUFFIXES = ('.crdownload', '.part', '.partial', '.tmp')


def sysmon_field(event, name):
    # Read a Sysmon field regardless of key capitalisation used by the EVTX parser.
    # Missing fields return None so a partial event never crashes correlation.
    if name in event:
        return event[name]
    lowered = {k.casefold(): v for k, v in event.items()}
    return lowered.get(name.casefold())



def sysmon_hash(hashes, algorithm='SHA256'):
    # Sysmon writes hashes as 'SHA256=...,MD5=...'; pick the requested algorithm.
    # Comparison is case-insensitive because tools differ in hex case.
    for part in (hashes or '').split(','):
        key, _, value = part.partition('=')
        if key.strip().upper() == algorithm:
            return value.strip().lower()
    return None



def sysmon_evidence(events, target_paths, target_sha256):
    # Find EID 11 (browser wrote the file) and EID 15 (Zone.Identifier stream created).
    # EID 15 Contents is parsed like the on-disk ADS, so the two can be compared.
    wanted = {p.casefold() for p in target_paths}
    found = []
    for event in events:
        event_id = int(sysmon_field(event, 'EventID') or 0)
        if event_id not in (11, 15):
            continue
        path = sysmon_field(event, 'TargetFilename') or ''
        stream = None
        if ':' in path[2:]:
            path, stream = path[:2] + path[2:].rsplit(':', 1)[0], path[2:].rsplit(':', 1)[1]
        if normalize_path(path).casefold() not in wanted:
            continue
        image = (sysmon_field(event, 'Image') or '').replace('/', '\\').rsplit('\\', 1)[-1].casefold()
        item = {'event_id': event_id, 'image': sysmon_field(event, 'Image'), 'browser_process': image in BROWSER_IMAGES,
                'locator': {'artifact': 'Sysmon', 'EventRecordID': sysmon_field(event, 'EventRecordID'),
                            'ProcessGuid': sysmon_field(event, 'ProcessGuid'), 'UtcTime': sysmon_field(event, 'UtcTime')}}
        if event_id == 15:
            item['stream'] = stream
            recorded = sysmon_hash(sysmon_field(event, 'Hash') or sysmon_field(event, 'Hashes'))
            item['hash_check'] = None if not (recorded and target_sha256) else ('match' if recorded == target_sha256 else 'mismatch')
            contents = sysmon_field(event, 'Contents')
            item['zone'] = parse_zone_identifier(contents) if contents and contents != '-' else None
        found.append(item)
    return found



def usn_partial_rename(history, target_paths):
    # Browsers write to a temporary name and rename it when the download completes.
    # This pattern supports a download but cannot prove one, so it is only 'inferred'.
    basenames = {p.rsplit('/', 1)[-1].casefold() for p in target_paths}
    return [r for r in history.get('renames', [])
            if r['new_name'].casefold() in basenames and r['old_name'].casefold().endswith(PARTIAL_SUFFIXES)]



def assess_download_origin(target_paths, target_sha256, zone_hits, browser, sysmon_events, history):
    # Decide one label for 'this file was acquired by browser download' from all families.
    # Two agreeing independent families -> corroborated; one -> directly recorded;
    # pattern-only -> inferred; nothing or a conflict -> indeterminate.
    families, conflicts, support = set(), [], []
    db_hits = [h for h in browser.get('hits', []) if h['match'] == 'exact path']
    db_urls = {h['row']['source_url'] for h in db_hits if h['row'].get('source_url')}
    if db_hits:
        families.add('browser_db')
        support += [{'family': 'browser_db', 'locator': h['locator']} for h in db_hits]
        conflicts += [f"Browser DB size mismatch (row {h['locator']['row_id']})" for h in db_hits if h['size_check'] == 'mismatch']
    internet = [z for z in zone_hits if z.get('status') == 'present' and z.get('zone_id') == 3]
    if internet:
        families.add('zone_identifier')
        support += [{'family': 'zone_identifier', 'locator': z['locator']} for z in internet]
        for z in internet:
            if z.get('host_url') and db_urls and z['host_url'] not in db_urls:
                conflicts.append(f"Zone.Identifier HostUrl {z['host_url']} not in browser URL chain")
    sysmon = sysmon_evidence(sysmon_events, target_paths, target_sha256)
    if any((e['event_id'] == 11 and e['browser_process']) or
           (e['event_id'] == 15 and e.get('zone') and e['zone'].get('zone_id') == 3) for e in sysmon):
        families.add('sysmon')
        support += [{'family': 'sysmon', 'locator': e['locator']} for e in sysmon]
    conflicts += [f"Sysmon EID 15 hash mismatch ({e['locator']['EventRecordID']})" for e in sysmon if e.get('hash_check') == 'mismatch']
    renames = usn_partial_rename(history, target_paths)
    support += [{'family': 'usn_pattern', 'locator': {'artifact': '$UsnJrnl:$J', 'old_usn': r['old_usn'],
                 'new_usn': r['new_usn'], 'reference': r['reference']}} for r in renames]
    if conflicts:
        label = 'indeterminate'
    elif len(families) >= 2:
        label = 'corroborated'
    elif families:
        label = 'directly recorded'
    elif renames or any(h['match'] != 'exact path' for h in browser.get('hits', [])):
        label = 'inferred'
    else:
        label = 'indeterminate'
    return {'relationship': 'acquired via browser download', 'label': label,
            'families': sorted(families), 'source_urls': sorted(db_urls | {z['host_url'] for z in internet if z.get('host_url')}),
            'conflicts': conflicts, 'support': support, 'sysmon': sysmon, 'usn_renames': renames}
