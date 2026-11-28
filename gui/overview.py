"""Describe a case for the graphical front end: the volumes, their drive letters, the evidence sources.

usage (internal):  python -m gui.overview IMAGE OUT.json [--skip-... options of the command-line tool]

When the examiner opens an evidence image, the front end starts this as a job of its own. It opens the
case exactly as a trace does - the same functions of main.py read every NTFS volume, the registry, the
event logs and the execution artifacts - and writes what a trace would print in its case section, without
looking for any file:

  * every volume with its identity and the drive letter it had (and how that is known);
  * the state of every evidence source (read, read with nothing relevant, absent, damaged, ...);
  * what is known of the system clock and the time zone;
  * the evidence coverage of the sources read when the case is opened - a trace adds the case-wide archive member search
    and the sources of the file it traces, so its coverage can differ (3.7, check of the wording, F2).

It is a description of the evidence, not a finding about a file, and it writes one JSON file. The image is
not hashed here; every trace hashes it (unless the examiner switched that off) and reports the result.
"""
from __future__ import annotations

import json
import sys

import main as tool
from core.audit import tool_identity
from core.image_reader import discover_volumes
from core.status import evidence_coverage, merged_status


def describe(image, options):
    # Open the case the way a trace does and return its description. 'options' are options of the
    # command-line tool that switch evidence sources off; the placeholder target is never looked for.
    args = tool.build_parser().parse_args([image, 'case overview'] + list(options))
    args.expected = {}
    volumes = discover_volumes(image)
    try:
        for volume in volumes:
            volume['_evidence_items'] = {}
        state = tool.open_case([volume for volume in volumes if volume['ntfs']], args)
        holders = list(state['volumes']) + list(state.get('failed') or [])
        info = volumes[0].get('image_info') or {}
        return {'tool': tool_identity(), 'image_format': info.get('format'), 'partition_table': info.get('partition_table'),
                'partitions_not_readable': info.get('partitions_not_readable') or [],
                'volumes_not_ntfs': [{'offset': volume['offset'], 'label': volume['label']} for volume in volumes if not volume['ntfs']],
                'volumes_failed': [{'offset': item.get('offset'), 'error': item.get('error')} for item in state.get('failed') or []],
                'case': tool.case_report(state), 'evidence_coverage': evidence_coverage(merged_status(holders)),
                'options': list(options)}
    finally:
        for volume in volumes:
            volume['fs'] = None
        close = getattr(volumes[0]['img'], 'close', None) if volumes else None
        if close:
            close()



def run(arguments):
    # Describe the case of the given image and write it to a NEW JSON file. Returns the exit status:
    # 0 when the description was written, 4 when the image could not be opened or described.
    if len(arguments) < 2:
        print('usage: python -m gui.overview IMAGE OUT.json [options]', file=sys.stderr)
        return 2
    image, out_path, options = arguments[0], arguments[1], arguments[2:]
    try:
        description = describe(image, options)
    except Exception as exc:
        print(f'ERROR: the case could not be described: {type(exc).__name__}: {exc}', file=sys.stderr)
        return 4
    try:
        with open(out_path, 'x', encoding='utf-8') as out:
            json.dump(description, out, indent=2, ensure_ascii=False, default=str)
    except OSError as exc:
        # 'x': a file that is already there is never replaced - it may be the description of another run.
        print(f'ERROR: the case description could not be written: {type(exc).__name__}: {exc}', file=sys.stderr)
        return 4
    print(f'Case description saved: {out_path}')
    return 0


if __name__ == '__main__':
    sys.exit(run(sys.argv[1:]))
