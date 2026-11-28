"""USB registry and shortcut evidence display."""
from __future__ import annotations




def print_shortcut_report(report):
    # Keep the terminal readable; the JSON report keeps all source details.
    # Say "candidate" where the available evidence cannot confirm the whole chain.
    shortcuts = report['shortcuts']
    print(f"\nSHORTCUT SOURCE SEARCH: {shortcuts['status']} | {len(shortcuts['hits'])} candidate(s)")
    for hit in shortcuts['hits'][:50]:
        print(f"  {hit['target_path']} | {hit['assessment']}")
        print(f"    Evidence: {hit['shortcut_paths']}")
        print(f"    Volume label={hit['volume_label']!r}; filesystem serial={hit['filesystem_volume_serial']}")
        for mapping in hit['registry_mapping_candidates']:
            if not mapping['device_matches']:
                print('    Snapshot mapping found, but USB device identity remains unresolved.')
            for device in mapping['device_matches']:
                print(f"    Possible device via drive-letter snapshot: {device['friendly_name'] or device['device_class']} | {device['instance_id']}")
        print('    This is a source-reference lead, not proof of a copy.')
    if not shortcuts['hits']:
        print('  No matching supported shortcut targets recovered. Copying alone may leave no shortcut.')
    print(f"  Scan counters: {shortcuts['stats']}")
    taken = (report.get('registry_read_from') or {}).get('mountpoints')
    where = f" (user hives of the volume at byte offset {taken})" if taken is not None else ''
    print(f"  User MountPoints2{where}: {report['mountpoints']['status']}; {len(report['mountpoints']['entries'])} entries")
    for link in report['registry_links']:
        for device in link['device_matches']:
            print(f"  Registry identifier match: {device['friendly_name'] or device['device_class']} -> {link['volume_guids']}")
            if not link['drive_letters']:
                print('    No drive letter survives for this mapping; E: cannot be assigned from it.')
    for item in report['device_timeline_context']:
        print(f"  Timing context: {item['artifact']} key write is {item['seconds_from_file_creation']:+.1f}s from file creation; not a verified insertion/copy event.")



def print_usb_registry(report):
    # Show the device facts separately from the selected file facts.
    # Registry timestamps and identifiers are clues, not proof of a copy.
    usb = report['usb']
    taken = (report.get('registry_read_from') or {}).get('usb')
    where = f" (SYSTEM hive of the volume at byte offset {taken}: the registry describes the machine)" if taken is not None else ''
    print(f"\nUSB registry{where}: {usb['status']}; {len(usb['devices'])} instance entries (control sets may repeat devices)")
    for device in usb['devices']:
        print(f"  {device['friendly_name'] or device['device_class']} | {device['instance_id']} | {device['control_set']}")
        print(f"    Key last written: {device['key_last_write_utc']} (not a verified connection time)")
    print(f"MountedDevices: {len(usb['mounted_devices'])} mappings")
    for item in usb['mounted_devices']:
        print(f"  {item['name']} -> {item['decoded_text'] or item['binary_hex']}")
    print('USB history alone cannot establish the origin of the selected file.')
