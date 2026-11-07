"""Join USB device identifiers, volume mappings and timing evidence."""
from __future__ import annotations

from datetime import datetime
import re


def device_identity(text):
    # Some MountedDevices values contain a USBSTOR device-interface path.
    # Match its complete class and instance, never just a serial-number substring.
    match = re.search(r'USBSTOR#([^#]+)#([^#]+)#', text or '', re.I)
    return (match.group(1).casefold(), match.group(2).casefold()) if match else None



def volume_guid(text):
    # Pull out only a properly shaped volume GUID so it can be compared reliably.
    # Drive letters and filesystem serials are different identifiers.
    match = re.search(r'\{[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\}', text or '', re.I)
    return match.group(0).casefold() if match else None



def link_device_registry(usb, mountpoints):
    # Equal MountedDevices bytes connect a drive-letter name to a volume name.
    # A decoded USBSTOR path can then identify a device; opaque values stay unresolved.
    groups = {}
    for mapping in usb.get('mounted_devices', []):
        raw = mapping.get('binary_hex')
        if raw:
            groups.setdefault(raw, []).append(mapping)
    links = []
    for raw, mappings in groups.items():
        names = [m['name'] for m in mappings]
        identities = {device_identity(m.get('decoded_text')) for m in mappings} - {None}
        devices = [d for d in usb.get('devices', [])
                   if (d['device_class'].casefold(), d['instance_id'].casefold()) in identities]
        guids = {volume_guid(name) for name in names} - {None}
        profiles = [entry for entry in mountpoints.get('entries', [])
                    if volume_guid(entry['mount_name']) in guids]
        letters = [name[-2:].upper() for name in names
                   if re.fullmatch(r'\\DosDevices\\[A-Za-z]:', name, re.I)]
        links.append({'mapping_names': names, 'drive_letters': letters,
            'volume_guids': sorted(guids), 'binary_hex': raw,
            'device_matches': devices, 'user_mountpoints': profiles,
            'assessment': 'Exact device-interface identifier match' if devices else 'Device unresolved',
            'time_limit': 'Registry snapshot mapping; historical drive-letter assignment is not verified'})
    return links



def device_timeline_context(matches, registry_links):
    # Put device-related key writes near the file's creation time in the report.
    # Timing alone stays context: a key write does not prove insertion or copying.
    result = []
    for rec in matches:
        created = rec.get('si_times', {}).get('created')
        if not created:
            continue
        for link in registry_links:
            if not link['device_matches']:
                continue
            evidence = [('USBSTOR', d.get('key_last_write_utc'), d['key_path']) for d in link['device_matches']]
            evidence += [('MountPoints2', p.get('key_last_write_utc'), p['hive_path'] + ':' + p['mount_name']) for p in link['user_mountpoints']]
            for artifact, when, source in evidence:
                if not when:
                    continue
                delta = (datetime.fromisoformat(when) - datetime.fromisoformat(created)).total_seconds()
                if abs(delta) <= 600:
                    result.append({'reference': rec['reference'], 'artifact': artifact,
                        'source': source, 'key_last_write_utc': when,
                        'seconds_from_file_creation': delta,
                        'interpretation': 'Nearby registry key write only; not a verified device arrival or file copy'})
    return result
