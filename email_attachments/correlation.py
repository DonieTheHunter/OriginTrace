"""Decide whether a file was acquired as an email attachment, and reconcile that with
the browser-download verdict so the two never both claim the same file.

Evidence families (independent sources) for 'acquired as email attachment':
  mailbox        attachment bytes in a PST/OST/.msg/.eml equal the file (SHA-256)
  sysmon         Sysmon: a mail client wrote the file / its Zone.Identifier, launched it,
                 or deleted a byte-identical copy from its cache
  secure_temp    the file is/was in a mail attachment cache (same MFT reference),
                 or a byte-identical copy sits there
  registry       Office TrustRecords/File MRU point at the file's cache path
  process_audit  Security 4688: a mail client launched a program on the file
  zone_identifier Mark-of-the-Web without a URL (what Outlook writes); counts only
                 together with another family, because a private-browsing download looks the same
Labels follow the browser module: >=2 families corroborated, 1 directly recorded,
name-only candidates inferred, nothing or a conflict indeterminate.
"""
from __future__ import annotations

import re
from datetime import timedelta

from core.sources import event_origin
from core.utils import normalize_path, parse_time
from network_downloads.correlation import (event15_hash_check, hash_algorithms, in_spans, judge_content_hash, judge_stream_hash,
                                           stream_fields, unresolved_entry,
                                           sysmon_field, sysmon_hash)
from network_downloads.zone_identifier import classify_motw
from email_attachments.clients import (client_for_image, classify_cache_path, page_save_service, same_attachment_name,
                                       webmail_attachment_service, webmail_page_service, windows_tail)
from email_attachments.secure_temp import collect_secure_temp, secure_temp_evidence
from email_attachments.office_registry import collect_office_registry
from email_attachments.mailbox import build_mailbox_index, mailbox_evidence
from email_attachments.event_logs import collect_email_logs, process_audit_evidence, office_alert_context
from email_attachments.clients import PAGE_CLIENTS, names_on_volume
from core.evtx import unique_events

WRITER_KINDS = {'saved_by_client', 'cache_write_by_client', 'target_in_cache', 'moved_out_of_cache', 'cache_history', 'executed_from_client'}
# The Sysmon records of a mail client writing this file or its mark: those that can name the program that saved it from a page.
PAGE_WRITER_KINDS = {'saved_by_client', 'cache_write_by_client', 'motw_by_client'}
METHOD_TEXT = {
    'saved_by_client': 'saved to disk by the email client (Save As / Save All Attachments)',
    'cache_write_by_client': "written into its attachment cache by the email client (attachment opened/previewed)",
    'motw_by_client': 'Mark-of-the-Web written by the email client',
    'motw_page_by_client': 'Mark-of-the-Web naming the web page it was saved from, written by the email client (new Outlook shows '
                           'Outlook on the web in WebView2)',
    # The client's write of a file saved from the page it shows: no attachment command is recorded (final check of the 3.6.1
    # changes: "Save As / Save All Attachments" was said of new Outlook's save from a page).
    'saved_by_page_client': 'written to disk by the email client, saving from the web page it shows (which command saved it is not '
                            'recorded)',
    'motw_page': 'Mark-of-the-Web naming the web page it was saved from',
    'opened_from_client': 'opened from the email client (a viewer launched on the copy in its attachment cache)',
    'launched_from_client_outside_cache': 'the email client launched a program on this file outside its attachment cache '
                                          '(not counted: it shows the file was opened from the client, not that it was attached)',
    'executed_from_client': 'executed directly from the email client',
    'target_in_cache': "stored in the email client's attachment cache (opened/previewed from the message)",
    'moved_out_of_cache': "moved out of the email client's attachment cache",
    'cache_history': "written inside the email client's attachment cache (USN)",
    'identical_copy_in_cache': "byte-identical copy present in the email client's attachment cache",
    'deleted_cache_copy': "byte-identical copy was deleted from the email client's attachment cache (Sysmon)",
    'registry_cache_path': 'Office recorded opening this file from the attachment cache',
    'audit_opened': 'Security log shows the email client launching a program on this file',
    'mailbox_match': 'content matches an attachment in a stored email',
    'webmail_download': 'downloaded from a webmail attachment URL',
}


def split_stream(path):
    # Separate 'C:\x\file.zip:Zone.Identifier' into the file path and the stream name.
    # The drive-letter colon is skipped so it is never mistaken for a stream separator.
    path = path or ''
    if ':' in path[2:]:
        head, stream = path[2:].rsplit(':', 1)
        return path[:2] + head, stream
    return path, None



def collect_email_context(volume, sysmon_events, external_mailboxes=(), extra_evtx=(), usn_max_bytes=0,
                          read_security=True, scan_mailboxes=True):
    # Gather all email-related artifacts of a volume once; every lineage hop then reuses them.
    # Registry runs first because a custom OutlookSecureTempFolder widens the cache folder list.
    registry = collect_office_registry(volume)
    extra = registry['secure_temp_folders']
    secure = collect_secure_temp(volume, extra, usn_max_bytes)
    logs = collect_email_logs(volume, extra_evtx, read_security)
    index = build_mailbox_index(volume, external_mailboxes) if scan_mailboxes else None
    proc_index = {}
    for event in sysmon_events:
        if int(sysmon_field(event, 'EventID') or 0) == 1 and sysmon_field(event, 'ProcessGuid'):
            proc_index.setdefault(sysmon_field(event, 'ProcessGuid'), event)
    return {'registry': registry, 'extra_folders': extra, 'secure_temp': secure, 'logs': logs,
            'mailbox_index': index, 'proc_index': proc_index, 'mailbox_scanned': scan_mailboxes,
            'sysmon_email_events': email_relevant_sysmon(sysmon_events, proc_index, extra)}



def merged_mailbox_index(indexes):
    # One attachment index of the mail stores of every volume (and the supplied ones): a file's content is
    # compared with every attachment of the case, wherever the store lies. Each store keeps its volume.
    merged = {'stores': [], 'by_sha': {}, 'by_name': {}, 'pff': [], '_pff_hashes': {}, 'message_files_not_examined': 0}
    for index in indexes:
        if index is None:
            continue
        merged['stores'] += index.get('stores') or []
        merged['pff'] += index.get('pff') or []
        merged['message_files_not_examined'] += index.get('message_files_not_examined') or 0
        for key in ('by_sha', 'by_name'):
            for value, hits in (index.get(key) or {}).items():
                merged[key].setdefault(value, []).extend(hits)
    return merged



def entry_volume(model, entry, hive_volume):
    # The volume an Office registry entry's recorded path means: the drive letter in its raw path, resolved
    # through the case (core.case.volume_of; None when the letter is not a volume of the image). A path
    # without a letter (expanded from %USERPROFILE%) lies on the volume that holds the hive.
    from core.case import volume_of
    raw = str(entry.get('raw_path') or entry.get('raw') or '')
    named = re.search(r'(?<![A-Za-z])([A-Za-z]):[\\/]', raw)        # not the 'e:' of 'file:///D:/...'
    if not named or model is None:
        return hive_volume
    return volume_of(model, f'{named.group(1)}:\\x', hive_volume)[0]



def case_email_views(parts, volumes, model, events, concerns):
    # The e-mail evidence as each volume of the case sees it (review of 3.1.0, finding 7). 'parts' holds
    # what was collected on each volume ({byte offset: collect_email_context result}). Mail stores, the
    # copies in attachment caches, the Office registry records and the mail clients' log records of every
    # volume serve the files of every volume: the content of a file on D: is compared with the attachments
    # of a mailbox on C:, a TrustRecord on C: that names D:\\x serves the file D:\\x, and a log record must
    # name the file on its own volume. What only a file's own volume can say - its path inside a cache
    # folder, its journal records in a cache - stays with that volume. 'concerns(event, volume)' says
    # whether a Sysmon file event's path means a volume. Returns {byte offset: view}.
    by_offset = {volume['offset']: volume for volume in volumes}
    mailbox = merged_mailbox_index([part.get('mailbox_index') for part in parts.values()])
    proc_index = {}
    for event in events:
        if int(sysmon_field(event, 'EventID') or 0) == 1 and sysmon_field(event, 'ProcessGuid'):
            proc_index.setdefault(sysmon_field(event, 'ProcessGuid'), event)
    folders = [folder for part in parts.values() for folder in part['registry'].get('secure_temp_folders') or []]
    extra = sorted({folder['path'] for folder in folders}, key=str)
    alerts = unique_events([e for part in parts.values() for e in part['logs']['office_alerts']])[0]
    audit = unique_events([e for part in parts.values() for e in part['logs']['process_audit']])[0]
    launches = [e for e in events if int(sysmon_field(e, 'EventID') or 0) == 1]
    views = {}
    for offset, part in parts.items():
        volume = by_offset[offset]
        letter = (volume.get('identity') or {}).get('drive_letter')
        registry = dict(part['registry'], volume_letter=letter, secure_temp_folders=folders,
                        trust_records=[], file_mru=[])
        for other_offset, other in parts.items():
            for key in ('trust_records', 'file_mru'):
                registry[key] += [entry for entry in other['registry'].get(key) or []
                                  if entry_volume(model, entry, by_offset[other_offset]) is volume]
        own = [e for e in events if int(sysmon_field(e, 'EventID') or 0) != 1 and concerns(e, volume)]
        views[offset] = dict(part, registry=registry, extra_folders=extra, home=offset, volume_letter=letter,
                             foreign_caches=[(by_offset[o], p['secure_temp']) for o, p in parts.items() if o != offset],
                             logs=dict(part['logs'], office_alerts=alerts, process_audit=audit),
                             mailbox_index=mailbox if any(p.get('mailbox_index') is not None for p in parts.values()) else None,
                             proc_index=proc_index, sysmon_email_events=email_relevant_sysmon(own + launches, proc_index, extra))
    return views



def email_relevant_sysmon(events, proc_index, extra_folders):
    # Keep only Sysmon events that could ever match an email rule, once per volume.
    # The filter mirrors email_sysmon_evidence exactly, so it changes speed, not results.
    kept = []
    for event in events:
        eid = int(sysmon_field(event, 'EventID') or 0)
        if eid in (11, 15) and process_client(proc_index, event):
            kept.append(event)
        elif eid in (23, 26):
            path = split_stream(sysmon_field(event, 'TargetFilename'))[0]
            cache = classify_cache_path(path, extra_folders) if path else None
            if cache and cache['inside']:
                kept.append(event)
        elif eid == 1 and client_for_image(sysmon_field(event, 'ParentImage'), sysmon_field(event, 'ParentCommandLine')):
            kept.append(event)
    return kept



def context_summary(ctx):
    # JSON-safe view of the collected email context for the report (no open handles or caches).
    # Lists are complete; the console shows a shorter version.
    if not ctx:
        return None
    secure = ctx['secure_temp']
    index = ctx.get('mailbox_index') or {'stores': []}
    return {'cache_folders': [{k: f.get(k) for k in ('path', 'client', 'kind', 'user', 'reference', 'allocated')} for f in secure['folders']],
            'cache_files': [{k: f.get(k) for k in ('path', 'reference', 'size', 'allocated', 'client', 'si_times')} for f in secure['files']],
            'cache_usn': {'status': secure['usn']['status'], 'stats': secure['usn'].get('stats', {}),
                          'events': [{k: e.get(k) for k in ('timestamp_utc', 'path', 'reasons', 'reference', 'usn', 'client')}
                                     for e in secure['usn']['events']]},
            'registry': {k: ctx['registry'].get(k) for k in ('status', 'hives_parsed', 'errors', 'secure_temp_folders', 'trust_records', 'file_mru')},
            'office_alerts': len(ctx['logs']['office_alerts']),
            'process_audit_events': ctx['logs']['process_audit'],
            'security_log_read': ctx['logs']['security_read'],
            'mail_stores': [{k: v for k, v in s.items()} for s in index['stores']],
            'mailbox_scanned': ctx.get('mailbox_scanned')}



def process_client(proc_index, event):
    # Resolve which email client (if any) a Sysmon event's process belongs to.
    # The matching EID 1 supplies the command line/parent needed to recognise new Outlook's WebView2.
    guid = sysmon_field(event, 'ProcessGuid')
    start = proc_index.get(guid) or {}
    return client_for_image(sysmon_field(event, 'Image'), sysmon_field(start, 'CommandLine'),
                            sysmon_field(start, 'ParentImage'))



def email_sysmon_evidence(events, proc_index, wanted, tails, basenames, sha256, extra_folders, letter=None, home=None,
                          cache_tails=None, history=None, stream_digest=None, spans=None):
    # Find Sysmon records that tie the file to a mail client, split into exact and name-only hits.
    # EID 11/15 = client wrote file/MOTW; EID 1 = client launched it; EID 23/26 = cache copy deleted.
    # File events reach this function already sorted by volume (their path is resolved through the case).
    # A launch (EID 1) names the file only in its image path or command line: with 'home' (the byte offset
    # of the file's volume) that name must mean the file's volume - its drive letter ('letter'), or no
    # letter in a log on that volume. Without 'home' every volume is one (as before 3.2).
    # An event 15 is a record of the file's content only when it is on the file itself, not on one of its named streams, and a
    # differing hash is weighed against the journal ('history') as for a download (3.6.1: every event 15 by new Outlook on the
    # file's Zone.Identifier stream was a conflict). With journal name intervals ('spans') an event 11 or 15 must also fall in
    # the time its path belonged to this record, as on the download side (review of the 3.6.1 change: the records of another
    # file at a reused path were taken for this file's, and its creation after them for content written after them).
    # Returns (exact, candidates, conflicts, notes, anomalies, hashes not established).
    exact, candidates, conflicts, notes, anomalies, unresolved = [], [], [], [], [], []
    for event in events:
        eid = int(sysmon_field(event, 'EventID') or 0)
        locator = dict({'artifact': 'Sysmon', 'EventID': eid, 'EventRecordID': sysmon_field(event, 'EventRecordID'),
                        'UtcTime': sysmon_field(event, 'UtcTime'), 'Image': sysmon_field(event, 'Image'),
                        'ProcessGuid': sysmon_field(event, 'ProcessGuid')}, **event_origin(event))
        if eid in (11, 15, 23, 26):
            path, stream = split_stream(sysmon_field(event, 'TargetFilename'))
            norm = normalize_path(path).casefold() if path else ''
            name = norm.rsplit('/', 1)[-1]
            client = process_client(proc_index, event)
            cache = classify_cache_path(path, extra_folders) if path else None
            same_name = any(same_attachment_name(name, b) for b in basenames)
            if eid in (11, 15) and client and norm in wanted and in_spans(norm, parse_time(sysmon_field(event, 'UtcTime')), spans):
                kind = 'motw_by_client' if eid == 15 else ('cache_write_by_client' if cache and cache['inside'] else 'saved_by_client')
                item = dict(locator, client=client, kind=kind, TargetFilename=sysmon_field(event, 'TargetFilename'))
                if eid == 15:
                    field = sysmon_field(event, 'Hash') or sysmon_field(event, 'Hashes')
                    recorded = sysmon_hash(field)
                    contents = sysmon_field(event, 'Contents')
                    check = event15_hash_check(recorded, stream, sha256, contents, stream_digest)
                    item.update(recorded_sha256=recorded, hash_algorithms=hash_algorithms(field), stream=stream,
                                utc_time=sysmon_field(event, 'UtcTime'), locator=locator, target=sysmon_field(event, 'TargetFilename'),
                                hash_check=check, image=sysmon_field(event, 'Image'),
                                **stream_fields(recorded, stream, contents, stream_digest, check))
                exact.append(item)
            elif eid in (23, 26) and cache and cache['inside']:
                recorded = sysmon_hash(sysmon_field(event, 'Hashes'))
                if recorded and sha256 and recorded == sha256:
                    exact.append(dict(locator, client=cache['client'], kind='deleted_cache_copy', TargetFilename=path))
                elif same_name:
                    candidates.append(dict(locator, client=cache['client'], kind='deleted_cache_same_name', TargetFilename=path))
            elif eid == 11 and client and cache and same_name:
                candidates.append(dict(locator, client=client, kind='client_wrote_same_name_in_cache', TargetFilename=path))
        elif eid == 1:
            parent_client = client_for_image(sysmon_field(event, 'ParentImage'), sysmon_field(event, 'ParentCommandLine'))
            if not parent_client:
                continue
            command = (sysmon_field(event, 'CommandLine') or '').replace('/', '\\').casefold()
            image_norm = normalize_path(sysmon_field(event, 'Image') or '').casefold()
            image_text = (sysmon_field(event, 'Image') or '').replace('/', '\\').casefold()
            item = dict(locator, client=parent_client, CommandLine=sysmon_field(event, 'CommandLine'),
                        ParentImage=sysmon_field(event, 'ParentImage'))
            on_volume = home is None or event.get('_volume_offset') in (home, None)
            executed = image_norm in wanted and (home is None or any(names_on_volume(image_text, t, letter, on_volume) for t in tails))
            hits = [t for t in tails if (t in command if home is None else names_on_volume(command, t, letter, on_volume))]
            # 3.6 (review of the 3.6 labels): a program the mail client launched on the file is e-mail evidence when the file
            # was in its attachment cache then - an attachment opened from the message. Launched on a file elsewhere (a
            # document saved earlier, linked from a message) it shows the file was opened from the client, not that it
            # arrived by e-mail; it is kept as a candidate.
            in_cache = (cache_tails is None or bool(classify_cache_path(image_norm.rsplit('/', 1)[0], extra_folders)) if executed
                        else cache_tails is None or any(t in cache_tails for t in hits))
            if executed and in_cache:
                exact.append(dict(item, kind='executed_from_client'))
            elif hits and in_cache:
                exact.append(dict(item, kind='opened_from_client'))
            elif executed or hits:
                candidates.append(dict(item, kind='launched_from_client_outside_cache'))
            elif ('\\content.outlook\\' in command or '\\olk\\attachments\\' in command) and any(b.casefold() in command for b in basenames):
                candidates.append(dict(item, kind='opened_same_name_from_cache'))
    # The hashes of the client's events 15, weighed as on the download side once every event is known (a later event on the
    # file that records the content it holds now shows an earlier state). The end of a save by a mail client is not recorded.
    marks = [item for item in exact if item.get('hash_check')]
    for item in marks:
        check, when = item['hash_check'], parse_time(item.get('utc_time'))
        if check == 'other':
            # 3.7: a hash that is not established is listed apart from the notes, as on the download side.
            kind_of, said = judge_stream_hash(item, history, None, sha256, saved=True)
            if kind_of == 'anomaly':
                anomalies.append(said)
            else:
                unresolved.append(unresolved_entry(item, said))
        elif check == 'unchecked' and not item.get('stream'):
            notes.append(f"Sysmon event 15 ({item['EventRecordID']}) recorded the SHA-256 {item.get('recorded_sha256')} for the file; it "
                         "was not compared: the file's content could not be read.")
        elif check in ('mismatch', 'empty'):
            later = sorted(t for t in (parse_time(m.get('utc_time')) for m in marks if not m.get('stream') and m['hash_check'] == 'match')
                           if t and when and t > when)
            kind_of, said = judge_content_hash(item, history, None, sha256, later[0] if later else None, saved=True)
            if kind_of == 'conflict':
                conflicts.append(f"{said} (written by {item['client']})")
            elif kind_of == 'anomaly':
                anomalies.append(said)
            else:
                notes.append(said)
    return exact, candidates, conflicts, notes, anomalies, unresolved



def registry_evidence(registry, paths, historical, basenames, extra_folders):
    # Match Office TrustRecords / File MRU paths against the file's current and past cache paths.
    # Only cache paths are email evidence; a match elsewhere is kept as timeline context.
    current = {normalize_path(p).casefold() for p in paths}
    past = {normalize_path(p).casefold() for p in historical}
    exact, candidates, context = [], [], []
    letter = registry.get('volume_letter')
    for entry in registry.get('trust_records', []) + registry.get('file_mru', []):
        path = entry.get('path')
        if not path:
            continue
        named = re.match(r'^\s*([A-Za-z]):', entry.get('raw_path') or '')
        if letter and named and named.group(1).upper() != letter:
            continue            # the registry names a file on another drive: not a record about this volume
        norm = path.casefold()
        cache = classify_cache_path(path, extra_folders)
        in_cache = bool(cache and cache['inside'])
        summary = {k: entry.get(k) for k in ('artifact', 'application', 'path', 'raw_path', 'raw', 'trusted_utc',
                                             'opened_utc', 'trust_level', 'macros_enabled', 'user', 'key_path', 'hive_path',
                                             'value_name', 'volume_offset')}
        if norm in current or norm in past:
            if in_cache:
                exact.append(dict(summary, kind='registry_cache_path', client=cache['client']))
            else:
                context.append(dict(summary, detail='Office recorded opening/trusting this file at its current path'))
        elif in_cache and any(same_attachment_name(norm.rsplit('/', 1)[-1], b) for b in basenames):
            candidates.append(dict(summary, kind='registry_same_name_in_cache', client=cache['client']))
    return exact, candidates, context



def motw_and_browser_evidence(zone_hits, browser):
    # Classify URLs already collected by the browser module: webmail attachment endpoints,
    # Outlook-style Mark-of-the-Web (no URL) and browser-style MOTW (a website URL).
    webmail, context, motw_no_url, browser_style = [], [], [], []
    downloaded = any(hit.get('match') == 'exact path' for hit in browser.get('hits', []))
    for z in zone_hits:
        if z.get('status') != 'present':
            continue
        # A mark copied from an archive by the extracting program (Explorer: ReferrerUrl = the local
        # archive path; 7-Zip: HostUrl names the archive) describes the archive, not this file.
        # It is extraction evidence, so it never counts as email (or browser-style) evidence here.
        kind = (z.get('motw') or classify_motw(z)).get('kind', '')
        if kind.startswith('propagated_') or (kind == 'webmail_page' and not downloaded):
            # A mark naming the web page of a message is handled by page_marks (3.6.1): a save by that page - unless the
            # browser's history records a download of this file, whose mark it then is (review of the 3.6.1 change).
            continue
        host, ref = z.get('host_url'), z.get('referrer_url')
        service = webmail_attachment_service(host)
        if service:
            webmail.append({'source': 'Zone.Identifier HostUrl', 'url': host, 'service': service, 'locator': z.get('locator')})
        elif z.get('zone_id') == 3 and (not host or host.casefold() == 'about:internet'):
            motw_no_url.append({'artifact': 'Zone.Identifier ADS', 'zone_id': 3, 'host_url': host, 'locator': z.get('locator'),
                                'detail': 'Internet-zone MOTW with no source URL (what Outlook writes on Save As/Open)'})
        elif host:
            browser_style.append(host)
        page = webmail_page_service(ref)
        if page:
            context.append({'source': 'Zone.Identifier ReferrerUrl', 'url': ref, 'service': page,
                            'detail': 'Download started from a webmail page; may be a link in a message, not an attachment'})
    for hit in browser.get('hits', []):
        if hit.get('match') != 'exact path':
            continue
        row = hit.get('row', {})
        for url in list(row.get('url_chain') or []) + [row.get('source_url'), row.get('site_url')]:
            service = webmail_attachment_service(url)
            if service:
                webmail.append({'source': 'browser downloads URL chain', 'url': url, 'service': service, 'locator': hit.get('locator')})
                break
        for key in ('tab_url', 'referrer', 'tab_referrer_url'):
            page = webmail_page_service(row.get(key))
            if page:
                context.append({'source': f'browser downloads.{key}', 'url': row.get(key), 'service': page,
                                'detail': 'Download started from a webmail page; may be a link in a message, not an attachment'})
                break
    return webmail, context, motw_no_url, browser_style



def page_marks(zone_hits, exact, downloaded=False):
    # Marks naming the web page of a message - https://outlook.office.com/mail/inbox/id/<id> (3.6.1, the team's run of
    # 3.6.0). A webmail page names itself when it saves a file; new Outlook (olk.exe) is Outlook on the web in WebView2, so
    # an attachment saved from a message gets a mark naming the message's page, written by olk.exe's WebView2. Such a mark
    # records a save from the page, not a website download, and the page is not the address its bytes came from - unless the
    # browser's history records a download of this file ('downloaded'): the mark is then that download's. 'client' is the
    # mail client that shows the page when Sysmon records ITS process writing this file or its mark ('exact', the client's
    # Sysmon items), and 'writer_records' those records; else None: the program that saved it is not recorded (review of
    # the 3.6.1 change: any evidence of new Outlook - a cache copy, or classic Outlook's write - made new Outlook the writer,
    # citing Sysmon events that did not exist).
    if downloaded:
        return []
    pages = []
    for z in zone_hits:
        if z.get('status') != 'present' or (z.get('motw') or classify_motw(z)).get('kind') != 'webmail_page':
            continue
        service = page_save_service(z.get('host_url'))
        if service:
            own = PAGE_CLIENTS.get(service)
            records = [{key: item.get(key) for key in ('EventID', 'EventRecordID', 'Image', 'UtcTime', 'stream')}
                       for item in exact if item.get('kind') in PAGE_WRITER_KINDS and own and item.get('client') == own]
            # The item the page shows: '/id/<id>' in a folder's view, or '/deeplink/<verb>/<id>' in a window of its own (a
            # message opened apart) - check of the 3.6.1 documents: a deep link was said to name no message.
            item = re.search(r'/(?:id|deeplink/[a-z]+)/([^/?#]+)', z['host_url'], re.IGNORECASE)
            pages.append({'url': z['host_url'], 'service': service, 'client': own if records else None, 'writer_records': records,
                          'item_id': item.group(1) if item else None, 'id_kind': exchange_id_kind(item.group(1) if item else None),
                          'referrer_url': z.get('referrer_url'), 'locator': z.get('locator')})
    return pages



def exchange_id_kind(identifier):
    # What an Exchange identifier in an Outlook on the web address names, from its first bytes (the storage type): 'AAQk'
    # is a conversation id, 'AAMk' a message (item) id (verification of the 3.6.1 change: the team's page named a
    # conversation, not a message). Anything else is 'id', which the report names as a message or a conversation.
    head = (identifier or '')[:4]
    return {'AAQk': 'conversation id', 'AAMk': 'message id'}.get(head, 'id')



def crswap_save(history, paths):
    # The journal's rename of 'x.crswap' to the file's name: how Chromium's file-save API (used by a web page, as new
    # Outlook's does when a file is saved from a message) writes a file - a swap file, renamed into place. None without one.
    names = {p.rsplit('/', 1)[-1].casefold() for p in paths}
    return next((r for r in (history or {}).get('renames') or []
                 if (r.get('old_name') or '').casefold().endswith('.crswap') and (r.get('new_name') or '').casefold() in names), None)



def label_for(families, conflicts, candidates, zone_alone_counts=False):
    # Apply the tool-wide labelling rule to one set of families.
    # A URL-less zone_identifier alone is too ambiguous to stand as a family, so it then counts as a candidate.
    counted = set(families)
    if counted == {'zone_identifier'} and not zone_alone_counts:
        counted = set()
        candidates = True
    if conflicts:
        return 'indeterminate'
    if len(counted) >= 2:
        return 'corroborated'
    if counted:
        return 'directly recorded'
    return 'inferred' if candidates else 'indeterminate'



def assess_email_origin(volume, ctx, paths, reference, sha256, size, zone_hits, browser, sysmon_events,
                        historical_paths=None, history=None, stream_digest=None, spans=None, left_out=()):
    # Produce one labelled 'acquired as email attachment' link for one file, from every email family.
    # Also reports whether the browser-style MOTW or an email-client writer was seen, for reconciliation.
    # historical_paths (earlier names from the USN journal) widen the process/registry/audit matching,
    # so a saved attachment that was later renamed still matches; cache placement uses current paths only.
    paths = paths or []
    every = sorted(set(paths) | set(historical_paths or []))
    basenames = {p.rsplit('/', 1)[-1] for p in every}
    wanted = {normalize_path(p).casefold() for p in every}
    tails = {windows_tail(p) for p in every}
    extra = ctx.get('extra_folders', [])
    support, candidates, context, conflicts = [], [], [], []
    families, kinds, clients = set(), set(), set()

    def add(family, items):
        # Record exact items under one evidence family and remember their method kinds/clients.
        # Families are counted once however many records support them.
        for item in items:
            families.add(family)
            kinds.add(item.get('kind'))
            if item.get('client'):
                clients.add(item['client'])
            support.append({'family': family, 'kind': item.get('kind'), 'detail': METHOD_TEXT.get(item.get('kind'), item.get('detail')),
                            'locator': item})

    relevant = ctx['sysmon_email_events'] if 'sysmon_email_events' in ctx else sysmon_events
    if left_out:
        # Records at a deleted record's paths that are another file's (provenance.deleted_record_spans).
        relevant = [event for event in relevant if id(event) not in left_out]
    letter, home = ctx.get('volume_letter'), ctx.get('home')
    # The file's names inside a mail client's attachment cache (now or earlier): a launch on one of them is e-mail evidence.
    cache_tails = {windows_tail(p) for p in every if classify_cache_path(p.rsplit('/', 1)[0], extra)}
    s_exact, s_cand, s_conf, s_notes, s_anomalies, s_unresolved = email_sysmon_evidence(relevant, ctx.get('proc_index', {}), wanted, tails,
                                                                          basenames, sha256, extra, letter, home, cache_tails, history,
                                                                          stream_digest, spans)
    add('sysmon', s_exact)
    candidates += s_cand
    conflicts += s_conf
    st = secure_temp_evidence(volume, ctx['secure_temp'], paths, reference, sha256, size, extra, ctx.get('foreign_caches') or ())
    add('secure_temp', st['exact'])
    candidates += st['candidates']
    r_exact, r_cand, r_ctx = registry_evidence(ctx['registry'], every, st['historical_cache_paths'], basenames, extra)
    add('registry', r_exact)
    candidates += r_cand
    context += r_ctx
    a_exact, a_cand = process_audit_evidence(ctx['logs']['process_audit'], tails, basenames, letter, home, cache_tails)
    # One launch is one record of it, however many logs hold it: a Security 4688 of the launch Sysmon event 1 records is not a
    # second kind of evidence (review of the 3.6 labels: the two were counted as two, and the step was 'corroborated').
    launches = [i for i in s_exact if i.get('kind') in ('opened_from_client', 'executed_from_client')]
    def same_launch(item):
        # True when a Sysmon event 1 records the same launch: the same command line, within two seconds - the two logs
        # stamp one process start independently.
        when = parse_time(item.get('TimeCreated'))
        command = (item.get('CommandLine') or '').casefold()
        return any(command and (launch.get('CommandLine') or '').casefold() == command and when and parse_time(launch.get('UtcTime'))
                   and abs(parse_time(launch.get('UtcTime')) - when) <= timedelta(seconds=2) for launch in launches)
    add('process_audit', [dict(i, kind='audit_opened') for i in a_exact if not same_launch(i)])
    support += [{'family': 'sysmon', 'kind': 'audit_opened', 'detail': 'the same launch, also in the Security log', 'locator': i}
                for i in a_exact if same_launch(i)]
    candidates += a_cand
    context += office_alert_context(ctx['logs']['office_alerts'], basenames)
    messages = []
    if ctx.get('mailbox_index') is not None:
        mb = mailbox_evidence(volume, ctx['mailbox_index'], sha256, size, basenames)
        add('mailbox', [dict(kind='mailbox_match', **{'store': h['store'].get('path'), 'store_format': h['store'].get('format'),
                                                       'message': h['message'], 'attachment': h['attachment'],
                                                       'message_position': h.get('message_position'),
                                                       'volume_offset': h['store'].get('volume_offset'),
                                                       'evidence_item': h['store'].get('evidence_item')}) for h in mb['exact']])
        messages = [{'store': h['store'].get('path'), 'attachment_name': h['attachment'].get('name'),
                     'attachment_index': h['attachment'].get('index'), 'message_position': h.get('message_position'),
                     **h['message']} for h in mb['exact']]
        candidates += [{'kind': 'mailbox_same_name', 'store': h['store'].get('path'), 'attachment': h['attachment'],
                        'message': h['message'], 'detail': 'Same-name attachment in a mail store; bytes differ or not verified'}
                       for h in mb['candidates']]
    webmail, w_ctx, motw_no_url, browser_style = motw_and_browser_evidence(zone_hits, browser)
    context += w_ctx
    if motw_no_url:
        add('zone_identifier', [dict(m, kind='motw_no_url') for m in motw_no_url])
    writer = bool(kinds & WRITER_KINDS)
    # A mark naming the web page of a message: a save by that page - new Outlook's own mark when Sysmon records new Outlook
    # writing the file or the mark - so no website download competes with it (3.6.1). Alone it is a pattern, and the step
    # inferred.
    downloaded = any(hit.get('match') == 'exact path' for hit in browser.get('hits', []))
    pages = page_marks(zone_hits, s_exact, downloaded)
    if pages:
        add('zone_identifier', [dict(page, kind='motw_page_by_client' if page['client'] else 'motw_page') for page in pages])
        # The client's write of a file saved from the page it shows is worded as such in the support as in the methods (final
        # check of the 3.6.1 changes).
        for item in support:
            if item['kind'] == 'saved_by_client':
                item['detail'] = METHOD_TEXT['saved_by_page_client']
        # A mail client recorded writing the file that does not show the page: the records disagree (as 3.6.0 said of them;
        # review of the 3.6.1 change: classic Outlook's or Thunderbird's write became "a program that is not recorded").
        own = {PAGE_CLIENTS.get(page['service']) for page in pages}
        for other in sorted({i['client'] for i in s_exact if i.get('kind') in PAGE_WRITER_KINDS and i.get('client') not in own}):
            conflicts.append(f"The Mark-of-the-Web names a page of {pages[0]['service']}, which {other} does not show, and {other} "
                             'is recorded writing the file')
    if browser_style and writer:
        conflicts.append('Zone.Identifier HostUrl names a website (browser-style MOTW) but the email client is recorded as the writer')
    if pages:
        # A save from a page states two things, each recorded once: the program that saved it (Sysmon) and the page (the
        # mark). Neither shows the other, so the step is at most directly recorded - corroborated only beside a record of the
        # e-mail that neither of them is: a stored message, a copy in an attachment cache, the Office registry, the Security
        # log, or another Sysmon record of the client (review of the 3.6.1 change: the two were counted as two kinds).
        recorded = any(page['client'] for page in pages)
        writes = {id(i) for i in s_exact if i.get('kind') in PAGE_WRITER_KINDS and i.get('client') in own}
        independent = (families - {'sysmon', 'zone_identifier'}) | ({'sysmon'} if any(id(i) not in writes for i in s_exact) else set())
        label = ('indeterminate' if conflicts else 'corroborated' if recorded and independent else
                 'directly recorded' if recorded or independent else 'inferred')
    else:
        label = label_for(families, conflicts, bool(candidates))
    if webmail and label == 'indeterminate' and not conflicts:
        label = 'inferred'
    methods = [METHOD_TEXT['saved_by_page_client'] if k == 'saved_by_client' and pages else METHOD_TEXT[k]
               for k in METHOD_TEXT if k in kinds]
    if webmail:
        methods.append(METHOD_TEXT['webmail_download'])
        clients.update(w['service'] for w in webmail)
    # A file new Outlook saved from a page of Outlook on the web is said to be that, not an attachment: a file linked in a
    # message and saved by the page leaves the same records (verification of the 3.6.1 change). The page is named by its
    # service: the team's page showed a conversation, which the step called a message's beside a verdict that named the
    # conversation (check of the 3.6.1 documents).
    relationship = ('acquired as email attachment' if not pages else
                    f"saved from new Outlook (from a page of {pages[0]['service']})" if pages[0]['client'] else
                    f"saved from a page of {pages[0]['service']} (the program that saved it is not recorded)")
    return {'relationship': relationship, 'label': label, 'families': sorted(families),
            'methods': methods, 'clients': sorted(clients), 'messages': messages,
            'webmail': webmail, 'email_writer': writer, 'browser_style_motw': browser_style,
            'source_urls': sorted({w['url'] for w in webmail}), 'saved_from_pages': pages,
            'file_save_api': crswap_save(history, every) if pages else None,
            'conflicts': conflicts, 'support': support, 'candidates': candidates, 'context': context, 'notes': s_notes,
            'anomalies': s_anomalies, 'not_established': s_unresolved}



def reconcile_acquisition(browser_link, email_link):
    # Combine the browser-download and email-attachment verdicts into one acquisition link.
    # Webmail = browser evidence + email meaning; two different recorded writers = conflict.
    if not email_link:
        return dict(browser_link, chosen='browser')
    b_fam, e_fam = set(browser_link['families']), set(email_link['families'])
    # Changes of the content after it was written, told by either side, stay with whichever step is chosen (review of the
    # 3.6.1 change: the e-mail step and a browser's save from a webmail page dropped them).
    anomalies = list(dict.fromkeys(list(browser_link.get('anomalies') or []) + list(email_link.get('anomalies') or [])))
    browser_writer = ('browser_db' in b_fam or bool(email_link.get('browser_style_motw'))
                      or any(e['event_id'] == 11 and e.get('browser_process') for e in browser_link.get('sysmon', [])))
    pages = email_link.get('saved_from_pages') or []
    # A browser's Sysmon record of writing this file, or of writing the page's mark onto it (review of the 3.6.1 change: a
    # browser recorded writing only the mark was taken for a download).
    page_browser = any(e.get('browser_process') and ((e['event_id'] == 11 and not e.get('stream')) or
                                                     (e['event_id'] == 15 and (e.get('motw') or {}).get('kind') == 'webmail_page'))
                       for e in browser_link.get('sysmon', []))
    if pages and not pages[0].get('client') and page_browser and not email_link['email_writer']:
        # A browser showing the web page of a message saved the file from it (3.6.1): an e-mail step - the page names
        # itself, so there is no download address - with the browser as the program that saved it. The browser by its Sysmon
        # record and the page by the mark are two parts of one statement: at most directly recorded, corroborated only beside
        # a record of the e-mail that neither is (review of the 3.6.1 change).
        families = sorted(b_fam | e_fam)
        conflicts = browser_link['conflicts'] + email_link['conflicts']
        label = ('indeterminate' if conflicts else 'corroborated' if set(e_fam) - {'zone_identifier'} else 'directly recorded')
        return dict(browser_link, relationship=f"saved from a page of {pages[0]['service']} by a browser",
                    label=label, families=families, conflicts=conflicts, uncounted=[],
                    chosen='webmail', email=email_link, source_urls=[], support=browser_link['support'] + email_link['support'],
                    anomalies=anomalies)
    if email_link['webmail'] and browser_link['label'] != 'indeterminate':
        families = sorted(b_fam | e_fam)
        conflicts = browser_link['conflicts'] + email_link['conflicts']
        label = label_for(families, conflicts, True, zone_alone_counts=True)
        new_outlook = any('/microsoft/olk/' in normalize_path(str((s.get('locator') or {}).get('db_path') or '')).casefold()
                          or 'olk' in str((s.get('locator') or {}).get('artifact', '')).casefold()
                          for s in browser_link['support'])
        relationship = ('acquired as email attachment (new Outlook download)' if new_outlook
                        else 'acquired as email attachment (webmail, downloaded by browser)')
        return dict(browser_link, relationship=relationship,
                    label=label, families=families, conflicts=conflicts, chosen='webmail', email=email_link,
                    source_urls=sorted(set(browser_link['source_urls']) | set(email_link['source_urls'])),
                    support=browser_link['support'] + email_link['support'], anomalies=anomalies)
    if email_link['email_writer'] and browser_writer:
        conflicts = ['Both a browser download and an email client are recorded as writing this file']
        return dict(browser_link, relationship='contested acquisition (browser vs email)', label='indeterminate',
                    families=sorted(b_fam | e_fam), conflicts=browser_link['conflicts'] + email_link['conflicts'] + conflicts,
                    chosen='conflict', email=email_link, support=browser_link['support'] + email_link['support'],
                    anomalies=anomalies)
    if (not browser_writer and set(e_fam) == {'zone_identifier'} and not email_link['webmail'] and not pages
            and not [u for u in browser_link['source_urls'] if u.casefold() != 'about:internet']):
        # Only a URL-less Internet-zone MOTW exists: browsers in private mode and Outlook both write that.
        # Say so instead of picking a side; the label stays 'inferred' (pattern-level). Checked on the
        # email side because the browser module does not count a URL-less mark as download evidence.
        return dict(browser_link, relationship='acquired from the Internet (browser download or email attachment; '
                    'Mark-of-the-Web has no source URL)', label='inferred', chosen='ambiguous', email=email_link)
    strong_email = email_link['label'] in ('directly recorded', 'corroborated')
    weak_ok = email_link['label'] == 'inferred' and browser_link['label'] in ('inferred', 'indeterminate')
    if not browser_writer and (strong_email or weak_ok):
        notes = []
        # Not when the file was saved from a page by a program that is not recorded or identified: a browser showing the page
        # leaves the same mark (final check of the 3.6.1 changes).
        unknown_saver = any(not page.get('client') for page in email_link.get('saved_from_pages') or [])
        if ('zone_identifier' in b_fam or 'zone_identifier' in e_fam) and not unknown_saver:
            notes.append('Mark-of-the-Web is attributed to the email client, not a browser')
        extra = [c for c in browser_link['conflicts'] if c not in email_link['conflicts']]
        if extra:
            notes.append('Browser-module conflicts also present: ' + '; '.join(extra))
        return {'relationship': email_link['relationship'], 'label': email_link['label'],
                'families': email_link['families'], 'source_urls': email_link['source_urls'],
                'support': email_link['support'], 'conflicts': email_link['conflicts'],
                'chosen': 'email', 'email': email_link, 'note': ' | '.join(notes) or None, 'anomalies': anomalies}
    if (not browser_writer and b_fam == {'zone_identifier'} and 'zone_identifier' in e_fam
            and not email_link['webmail'] and not pages
            and not [u for u in browser_link['source_urls'] if u.casefold() != 'about:internet']):
        # Only a URL-less Internet-zone MOTW exists: browsers in private mode and Outlook both write that.
        # Say so instead of picking a side; the label stays 'inferred' (pattern-level).
        return dict(browser_link, relationship='acquired from the Internet (browser download or email attachment; '
                    'Mark-of-the-Web has no source URL)', label='inferred', chosen='ambiguous', email=email_link)
    result = dict(browser_link, chosen='browser')
    if email_link['families']:
        result['email'] = email_link
        result['note'] = 'Email evidence also exists for this content: ' + ', '.join(email_link['families'])
    return result
