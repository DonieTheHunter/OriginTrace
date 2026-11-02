"""Read-only file-origin tool. USB analysis is implemented.
Network download and archive extraction folders are reserved for future work.

Install: python -m pip install -r requirements.txt
Run: python main.py IMAGE.dd TEST.txt --json report.json
     python main.py IMAGE.dd --list-partitions"""
from __future__ import annotations

import argparse
from datetime import datetime, timezone
import json
from pathlib import Path
import sys
from core.constants import CHUNK
from core.image_reader import discover_volumes
from core.mft import index_mft, find_records, record_summary
from core.usn import collect_history
from core.utils import progress
from usb.registry import get_usb_history, get_mountpoints
from usb.correlation import link_device_registry, device_timeline_context
from usb.shortcuts import scan_shortcuts
from reporting import print_volume_report
from core.extract import sha256_image, sha256_inode
from network_downloads.zone_identifier import collect_zone_identifier
from network_downloads.browser_history import collect_browser_downloads
from network_downloads.correlation import assess_download_origin
from provenance import build_lineage
from core.evtx import collect_sysmon, collect_from_path


def main(argv=None):
    # This is the command-line starting point: read options, then run each collection step.
    # Keep everything read-only on the image and write reports to a separate new file.
    # Older Windows consoles cannot show every Unicode filename. Escape unsupported
    # characters on screen; the JSON file still keeps the original Unicode text.
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, 'reconfigure'):
            stream.reconfigure(errors='backslashreplace')
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('image', help='Raw/dd image; never modified')
    parser.add_argument('target', nargs='?', help='Full image path or filename (old or current)')
    parser.add_argument('--list-partitions', action='store_true')
    parser.add_argument('--offset', type=int, help='Restrict to filesystem at this BYTE offset')
    parser.add_argument('--json', dest='json_path', help='Write complete report to a NEW JSON file')
    parser.add_argument('--skip-image-hash', action='store_true', help='Skip SHA-256 of the whole image (faster; flagged in report)')
    parser.add_argument('--sysmon-evtx', help='Use this extracted Sysmon .evtx instead of the one inside the image')
    parser.add_argument('--skip-sysmon', action='store_true', help='Do not read Sysmon; lineage/download use only disk artifacts')
    parser.add_argument('--skip-zip-scan', action='store_true', help='Do not hash-index archives on the volume (faster; disables content-based extraction matching)')
    parser.add_argument('--usn-max-mb', type=int, default=0, help='Limit journal tail bytes scanned; 0 means all surviving data')
    args = parser.parse_args(argv)
    if not args.list_partitions and not args.target:
        parser.error('Supply a target path/filename or --list-partitions.')
    if args.usn_max_mb < 0 or (args.offset is not None and args.offset < 0):
        parser.error('Limits and offsets must be nonnegative.')
    if args.json_path and Path(args.json_path).resolve() == Path(args.image).resolve():
        parser.error('The report must not overwrite the evidence image.')
    if args.json_path and Path(args.json_path).exists():
        parser.error('Report already exists. Choose a new --json filename.')
    try:
        volumes = discover_volumes(args.image, args.offset)
    except Exception as exc:
        print(f'ERROR: {exc}', file=sys.stderr)
        return 1
    image_hash = None
    if not args.list_partitions and not args.skip_image_hash:
        progress('Hashing evidence image (SHA-256) ...')
        image_hash = sha256_image(args.image)
    report = {'image': str(Path(args.image).resolve()), 'image_sha256': image_hash, 'target': args.target,
              'generated_utc': datetime.now(timezone.utc).isoformat(), 'volumes': [],
              'limitations': [
                  'MFT names are current/surviving metadata, not a complete filename history.',
                  'Basename matches, including historical names, are candidates; they may be unrelated files.',
                  'Full file references include sequence numbers to avoid merging reused MFT slots.',
                  'Only base MFT records are decoded; attribute-list extension names may be absent.',
                  'USN V2/V3 are parsed; expired, deleted, or overwritten history cannot be inferred.',
                  'Rename pairing is conservative and may miss legitimate renames; raw events are retained.',
                  'USB device presence and registry key timestamps do not prove that a particular file was copied.',
                  'Content-change events describe writes, not previous file contents or an exact content diff.',
                  'Shortcut and registry associations are evidence candidates; no numerical USB-origin score is assigned.'
              ]}
    if args.skip_image_hash:
        report['limitations'].append('Image SHA-256 was skipped at the analyst\'s request (--skip-image-hash).')
    try:
        for volume in volumes:
            print(f"Readable volume: offset={volume['offset']} bytes | {'NTFS' if volume['ntfs'] else 'non-NTFS'} | {volume['label']}")
        if args.list_partitions:
            return 0
        for volume in volumes:
            if not volume['ntfs']:
                continue
            progress(f"Indexing $MFT on volume at byte {volume['offset']} ...")
            try:
                index_mft(volume)
                matches, match_type = find_records(volume, args.target)
                progress('Reading SYSTEM USB registry ...')
                usb = get_usb_history(volume)
                progress('Reading $UsnJrnl:$J for current/historical names ...')
                history = collect_history(volume, args.target, matches, args.usn_max_mb * CHUNK)
                progress('Reading user MountPoints2 and matching shortcut targets ...')
                mountpoints = get_mountpoints(volume)
                registry_links = link_device_registry(usb, mountpoints)
                shortcuts = scan_shortcuts(volume, matches, history, args.target, registry_links)
                progress('Hashing target candidates, reading Zone.Identifier and browser history ...')
                hashes = {}
                for rec in matches:
                    # Hash each candidate so identity rests on content, not on the filename.
                    try:
                        hashes[rec['reference']] = sha256_inode(volume, rec['inode'])
                    except Exception as exc:
                        volume['warnings'].append(f"Could not hash MFT {rec['reference']}: {exc}")
                zone = collect_zone_identifier(volume, matches)
                browser = collect_browser_downloads(volume, matches)
                if args.skip_sysmon:
                    sysmon_events = []
                elif args.sysmon_evtx:
                    sysmon_events = collect_from_path(args.sysmon_evtx, state=volume)
                else:
                    sysmon_events = collect_sysmon(volume)
                downloads = []
                for rec in matches:
                    paths = volume['paths'].get(rec['inode'], [])
                    one = {'hits': [h for h in browser['hits'] if h['locator']['target_mft_reference'] == rec['reference']]}
                    zone_one = [z for z in zone if z['locator']['mft_reference'] == rec['reference']]
                    link = assess_download_origin(paths, hashes.get(rec['reference'], {}).get('sha256'),
                                                  zone_one, one, sysmon_events, history)
                    downloads.append(dict(link, target_mft_reference=rec['reference']))
                lineage = build_lineage(volume, matches, sysmon_events, history, hashes, zone, browser, scan_archives=not args.skip_zip_scan)
                item = {'hashes': hashes, 'lineage': lineage, 'zone_identifier': zone, 'browser_databases': browser['databases'],
                        'browser_hits': browser['hits'], 'download_links': downloads,
                        'device_timeline_context': device_timeline_context(matches, registry_links),
                        'mountpoints': mountpoints, 'registry_links': registry_links, 'shortcuts': shortcuts, 'offset': volume['offset'], 'mft_stats': volume['mft_stats'],
                        'match_type': match_type, 'matches': [record_summary(volume, r) for r in matches],
                        'usb': usb, 'history': history, 'warnings': volume['warnings']}
                report['volumes'].append(item)
                print_volume_report(item)
            except Exception as exc:
                report['volumes'].append({'offset': volume['offset'], 'error': str(exc)})
                print(f"ERROR on volume {volume['offset']}: {exc}")
        print('\nUSB history alone cannot establish the origin of the selected file.')
        if args.json_path:
            with open(args.json_path, 'x', encoding='utf-8') as out:
                json.dump(report, out, indent=2, ensure_ascii=False, default=str)
            print(f'Report saved: {args.json_path}')
        return 0 if any('matches' in v for v in report['volumes']) else 1
    finally:
        for volume in volumes:
            volume['fs'] = None
        if volumes:
            close = getattr(volumes[0]['img'], 'close', None)
            if close:
                close()



if __name__ == "__main__":
    raise SystemExit(main())
