"""Mark-of-the-Web (Zone.Identifier ADS) collection and interpretation."""
from __future__ import annotations

import re
from urllib.parse import unquote, urlsplit
from core.constants import ARCHIVE_EXTENSIONS
from core.extract import read_named_stream
from core.status import record_status
from core.utils import warn
from email_attachments.clients import page_save_service, webmail_attachment_service

ZONES = {0: 'Local machine', 1: 'Local intranet', 2: 'Trusted sites', 3: 'Internet', 4: 'Restricted sites'}
FLAT_SPLIT = re.compile(r'\s+(?=\[[^\]]+\]|[A-Za-z][A-Za-z0-9]*=)')


def decode_stream_text(data):
    # Zone.Identifier is usually ANSI/UTF-8 text, but UTF-16 with a BOM also occurs.
    # Decode leniently; the raw hex is kept by the caller so nothing is lost.
    if data.startswith(b'\xff\xfe') or data.startswith(b'\xfe\xff'):
        return data.decode('utf-16', 'replace')
    return data.decode('utf-8-sig', 'replace')



def zone_lines(text):
    # Split Zone.Identifier text into lines, including Sysmon's flattened form.
    # Sysmon EID 15 'Contents' can show CR/LF as spaces ("[ZoneTransfer]  ZoneId=3  HostUrl=...").
    text = (text or '').replace('\0', '')
    lines = text.splitlines()
    if len(lines) <= 1 and '[zonetransfer]' in text.casefold():
        lines = FLAT_SPLIT.split(text.strip())
    return lines



def parse_zone_identifier(text):
    # Read the [ZoneTransfer] key=value lines, keeping every key that is present.
    # Unknown keys are preserved because newer Windows builds add fields.
    fields, section = {}, None
    for raw in zone_lines(text):
        line = raw.strip()
        if not line or line.startswith(';'):
            continue
        if line.startswith('[') and line.endswith(']'):
            section = line[1:-1]
            continue
        if '=' in line and section and section.casefold() == 'zonetransfer':
            key, value = line.split('=', 1)
            fields[key.strip()] = value.strip()
    zone = fields.get('ZoneId')
    zone_id = int(zone) if zone is not None and zone.lstrip('-').isdigit() else None
    return {'zone_id': zone_id, 'zone_name': ZONES.get(zone_id), 'host_url': fields.get('HostUrl'),
            'referrer_url': fields.get('ReferrerUrl'), 'fields': fields,
            'has_zonetransfer_section': section is not None or bool(fields)}



def is_local_path(value):
    # True for drive-letter, UNC or file: locations, which are not web origins.
    # Explorer writes the source archive's local path into ReferrerUrl when it extracts.
    value = (value or '').strip()
    return bool(re.match(r'^[A-Za-z]:[\\/]', value) or value.startswith('\\\\') or value.lower().startswith('file:'))



def location_name(value):
    # Last path component of a URL or Windows path, without query string or fragment.
    # Used to compare the name in a URL with the name of the file on disk.
    value = (value or '').strip()
    if not value:
        return ''
    if is_local_path(value):
        return value.replace('/', '\\').rstrip('\\').rsplit('\\', 1)[-1]
    return unquote(urlsplit(value).path.rstrip('/').rsplit('/', 1)[-1])



def has_archive_extension(name):
    # Extension test for container formats (zip, 7z, rar, tar.*, cab).
    # Extension-based on purpose: this only decides how to read MOTW text, never proves an archive.
    return (name or '').casefold().endswith(ARCHIVE_EXTENSIONS)



def classify_motw(parsed, file_paths=()):
    """Explain what a Zone.Identifier says about where this file's content came from."""
    # A browser writes HostUrl = the URL it fetched. Explorer copies an archive's mark onto the
    # files it extracts, with ReferrerUrl = the archive's local path. 7-Zip can copy the archive's
    # mark verbatim, so HostUrl then names the archive (.zip URL) rather than the extracted file.
    if not parsed or parsed.get('zone_id') is None:
        return {'kind': 'none'}
    host, referrer = parsed.get('host_url') or '', parsed.get('referrer_url') or ''
    names = {location_name(p).casefold() for p in file_paths}
    is_archive_itself = any(has_archive_extension(n) for n in names)
    if is_local_path(referrer) and has_archive_extension(referrer):
        return {'kind': 'propagated_from_local_archive', 'archive_path': referrer, 'zone_id': parsed['zone_id']}
    host_name = location_name(host)
    if host_name and has_archive_extension(host_name) and not is_archive_itself and host_name.casefold() not in names:
        return {'kind': 'propagated_from_archive_url', 'archive_url': host, 'archive_name': host_name,
                'zone_id': parsed['zone_id']}
    if host.lower().startswith(('http://', 'https://', 'ftp://')):
        page = None if webmail_attachment_service(host) else page_save_service(host)
        if page:
            # 3.6.1 (the team's run of 3.6.0): the web page of a webmail application - new Outlook's, or one in a browser -
            # names itself when it saves a file (Chromium's file-save API marks the file with the page's address). The file
            # was saved from the page, not downloaded from that address: not a web-download mark.
            return {'kind': 'webmail_page', 'url': host, 'service': page, 'zone_id': parsed['zone_id']}
        return {'kind': 'web_download', 'url': host, 'zone_id': parsed['zone_id']}
    if parsed['zone_id'] >= 3:
        return {'kind': 'internet_zone_without_url', 'zone_id': parsed['zone_id']}
    return {'kind': 'other_zone', 'zone_id': parsed['zone_id']}



def read_zone(volume, rec):
    # Read and interpret the Zone.Identifier of one MFT record (allocated or deleted), cached.
    # A missing stream is 'absent', which is not evidence against a download.
    cache = volume.setdefault('_zone_cache', {})
    if rec['inode'] in cache:
        return cache[rec['inode']]
    paths = volume['paths'].get(rec['inode'], [])
    locator = {'artifact': 'Zone.Identifier ADS', 'mft_reference': rec['reference'], 'inode': rec['inode'],
               'paths': paths, 'record_allocated': rec.get('allocated', True), 'volume_offset': volume.get('offset')}
    try:
        data = read_named_stream(volume, rec['inode'], 'Zone.Identifier')
    except Exception as exc:
        warn(volume, f"Zone.Identifier unreadable on MFT {rec['reference']}: {exc}")
        record_status(volume, 'Zone.Identifier stream', 'access_failed', str(exc),
                      source=f"MFT {rec['reference']} ({(paths or ['?'])[0]})")
        hit = {'status': 'error', 'locator': locator, 'error': str(exc), 'motw': {'kind': 'none'}}
    else:
        if data is None:
            hit = {'status': 'absent', 'locator': locator, 'motw': {'kind': 'none'}}
        else:
            parsed = parse_zone_identifier(decode_stream_text(data))
            hit = dict(parsed, status='present', locator=locator, raw_hex=data.hex(),
                       motw=classify_motw(parsed, paths))
    cache[rec['inode']] = hit
    return hit



def collect_zone_identifier(volume, matches):
    # Look for Mark-of-the-Web on each candidate MFT record for the selected file.
    # Results are shared with the lineage walk through the per-volume cache.
    return [read_zone(volume, rec) for rec in matches]
