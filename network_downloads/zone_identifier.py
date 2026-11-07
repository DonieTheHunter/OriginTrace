"""Mark-of-the-Web (Zone.Identifier ADS) collection for selected files."""
from __future__ import annotations

from core.extract import read_named_stream
from core.utils import warn

ZONES = {0: 'Local machine', 1: 'Local intranet', 2: 'Trusted sites', 3: 'Internet', 4: 'Restricted sites'}


def decode_stream_text(data):
    # Zone.Identifier is usually ANSI/UTF-8 text, but UTF-16 with a BOM also occurs.
    # Decode leniently; the raw hex is kept by the caller so nothing is lost.
    if data.startswith(b'\xff\xfe') or data.startswith(b'\xfe\xff'):
        return data.decode('utf-16', 'replace')
    return data.decode('utf-8-sig', 'replace')



def parse_zone_identifier(text):
    # Read the [ZoneTransfer] key=value lines, keeping every key that is present.
    # Unknown keys are preserved because newer Windows builds add fields.
    fields, section = {}, None
    for raw in text.replace('\0', '').splitlines():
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



def collect_zone_identifier(volume, matches):
    # Look for Mark-of-the-Web on each candidate MFT record for the selected file.
    # A missing stream is recorded as 'absent', which is not evidence against a download.
    hits = []
    for rec in matches:
        locator = {'artifact': 'Zone.Identifier ADS', 'mft_reference': rec['reference'],
                   'inode': rec['inode'], 'paths': volume['paths'].get(rec['inode'], [])}
        try:
            data = read_named_stream(volume, rec['inode'], 'Zone.Identifier')
        except Exception as exc:
            warn(volume, f"Zone.Identifier unreadable on MFT {rec['reference']}: {exc}")
            hits.append({'status': 'error', 'locator': locator, 'error': str(exc)})
            continue
        if data is None:
            hits.append({'status': 'absent', 'locator': locator})
            continue
        parsed = parse_zone_identifier(decode_stream_text(data))
        hits.append(dict(parsed, status='present', locator=locator, raw_hex=data.hex()))
    return hits
