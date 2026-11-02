"""Overall report display; delegates USB-specific output to usb.reporting."""
from __future__ import annotations

import json
from usb.reporting import print_shortcut_report, print_usb_registry


def print_volume_report(report):
    # Show the file metadata, device history and name changes together.
    # Keep the evidence source visible so someone can check the conclusions.
    print(f"\nNTFS volume at byte offset {report['offset']}")
    print(f"MFT: {report['mft_stats'].get('base_records', 0):,} base records indexed")
    print(f"Target search: {report['match_type']}; {len(report['matches'])} candidate(s)")
    for rec in report['matches']:
        print(f"  MFT {rec['inode']}:{rec['sequence']} | {'allocated' if rec['allocated'] else 'deleted/unallocated'} | size={rec['size']}")
        for path in rec['paths']:
            print(f'    {path}')
        print('    $STANDARD_INFORMATION: ' + json.dumps(rec['si_times']))
        for name in rec['names']:
            print(f"    $FILE_NAME {name['name']!r} (namespace {name['namespace']}): {json.dumps(name['times'])}")
    if not report['matches']:
        print('  No matching base MFT record. Checking surviving journal names independently.')
    print_usb_registry(report)
    history = report['history']
    print(f"\nUSN history: {history['status']}; {len(history['events'])} matching events")
    for rec in history['journal_linked_mft_records']:
        print(f"  Historical filename candidate now links to MFT {rec['inode']}:{rec['sequence']}: {rec['paths']}")
    for rename in history['renames']:
        print(f"  Candidate rename: {rename['old_name']} -> {rename['new_name']} at {rename['timestamp_utc']}")
        print(f"    File reference {rename['reference']}; USNs {rename['old_usn']} -> {rename['new_usn']}")
    if not history['renames']:
        print('  No pairable rename events recovered; this does not establish that the file was never renamed.')
    for event in history['events'][:100]:
        print(f"  {event['timestamp_utc']} | {event['filename']} | {','.join(event['reasons'])} | ref={event['reference']} | {event['association']}")
    if len(history['events']) > 100:
        print('  Console limited to 100 events; --json includes all collected events.')
    print_shortcut_report(report)
    chain = report.get('lineage', [])
    if chain:
        print('\nReverse lineage (selected file -> earliest on-host origin):')
        for step, node in enumerate(chain):
            where = node.get('node', ['?'])[0] if node.get('node') else node.get('reason', '')
            print(f"  [{step}] {where}  ({node.get('label', '-')})")
            if node.get('creator_image'):
                print(f"        created by process: {node['creator_image']}")
            if node.get('kind') == 'archive':
                dl = ' [downloaded archive]' if node.get('archive_downloaded') else ''
                print(f"        extracted from: {node.get('extracted_from')}{dl} (member: {node.get('member')}, hash {'MATCH' if node.get('member_hash') == 'match' else 'not confirmed'})")
            if node.get('kind') == 'acquisition':
                for url in node.get('source_urls', []):
                    print(f"        acquired from: {url}")
            if node.get('reason'):
                print(f"        note: {node['reason']}")
    for link in report.get('download_links', []):
        print(f"\nBrowser-download link for MFT {link['target_mft_reference']}: {link['label'].upper()}")
        print(f"  Evidence families: {', '.join(link['families']) or 'none'}")
        for url in link['source_urls']:
            print(f'  Source URL: {url}')
        for conflict in link['conflicts']:
            print(f'  CONFLICT: {conflict}')
    for warning in report['warnings']:
        print('NOTE: ' + warning)
