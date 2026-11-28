"""Shortcut target searches used by the USB-origin investigation."""
from __future__ import annotations

from collections import Counter
from datetime import datetime
import ntpath
import re
import warnings
from core.image_reader import read_artifact
from core.status import record_status
from core.utils import filetime, warn

# The 'f' (forward) and 'r' (reverse) folders of a component in the Windows component store
# (\Windows\WinSxS\<component>\f\ and \r\, Windows 10 1809 and later) hold differentials that rebuild another
# version of a file. They keep the file's name - a .lnk among them - but they are not shortcuts (they begin with a
# delta signature such as PA30). 3.5: on the team's Windows 11 image one of them made the shortcut search
# "incomplete", which made every run "complete with reduced evidence coverage".
COMPONENT_DELTA_FOLDER = re.compile(r'^/windows/winsxs/[^/]+/[fr]/[^/]+$', re.IGNORECASE)
try:
    from LnkParse3.lnk_file import LnkFile
except ImportError:
    LnkFile = None


def lnk_timestamp(value):
    # LnkParse3 normally supplies datetime values, while tests may use ISO strings.
    # Keep UTC explicit; a missing timestamp is not the same thing as a mismatch.
    if not value:
        return None
    if isinstance(value, datetime):
        return filetime(value)
    try:
        return filetime(datetime.fromisoformat(str(value).replace('Z', '+00:00')))
    except ValueError:
        return None



def shortcut_paths(parsed):
    # Use embedded destination fields, not the shortcut's own filename or arguments.
    # Prefer Unicode paths so names with non-English characters survive intact.
    info, data = parsed.get('link_info') or {}, parsed.get('data') or {}
    base = info.get('local_base_path_unicode') or info.get('local_base_path')
    suffix = info.get('common_path_suffix_unicode') or info.get('common_path_suffix')
    paths = []
    if isinstance(base, str) and base:
        base = base.replace('/', '\\').rstrip('\0')
        suffix = suffix.replace('/', '\\').strip('\\\0') if isinstance(suffix, str) else ''
        if suffix and not (base.casefold() == suffix.casefold() or base.casefold().endswith('\\' + suffix.casefold())):
            base = ntpath.join(base, suffix)
        paths.append({'path': base, 'source': 'LinkInfo local path'})
    location = info.get('location_info') or {}
    net = location.get('net_name_unicode') or location.get('net_name')
    if isinstance(net, str) and net:
        paths.append({'path': ntpath.join(net, suffix or ''), 'source': 'LinkInfo network path'})
    relative = data.get('relative_path')
    working = data.get('working_directory')
    if not paths and isinstance(relative, str) and relative:
        path = ntpath.normpath(ntpath.join(working, relative)) if isinstance(working, str) and working else relative
        paths.append({'path': path, 'source': 'StringData path; may be relative'})
    return paths



def file_name_groups(matches, history, query):
    # Only borrow old names from the same full file reference as a selected candidate.
    # Otherwise an unrelated file called TEST.txt could pollute our search.
    records = matches or history.get('journal_linked_mft_records', [])
    groups = []
    for rec in records:
        names = {n['name'].casefold() for n in rec['names']}
        names.update(e['filename'].casefold() for e in history.get('events', []) if e['reference'] == rec['reference'])
        groups.append({'reference': rec['reference'], 'names': sorted(names), 'record': rec})
    if not groups:
        groups.append({'reference': None, 'names': [ntpath.basename(query).casefold()], 'record': None})
    return groups



def compare_shortcut_metadata(header, rec):
    # Matching size/time adds context, but edits can legitimately change either one.
    # We report differences instead of throwing the shortcut away or calling it proof.
    if rec is None:
        return {'status': 'No current MFT record available'}
    size = header.get('file_size')
    size_match = None if size is None or rec.get('size') is None else size == (rec['size'] & 0xffffffff)
    target_time = rec.get('si_times', {}).get('modified')
    shortcut_time = lnk_timestamp(header.get('modified_time'))
    delta = None
    if target_time and shortcut_time:
        delta = (datetime.fromisoformat(shortcut_time) - datetime.fromisoformat(target_time)).total_seconds()
    return {'size_matches_low_32_bits': size_match, 'modified_time_delta_seconds': delta,
            'modified_within_2_seconds': None if delta is None else abs(delta) <= 2,
            'note': 'Metadata similarity is supporting evidence, not content identity; edits may explain differences'}



def component_store_delta(paths):
    # True when every name of the record lies in an f or r folder of a WinSxS component: a differential of the
    # component store, not a shortcut. Only a record that is not a valid shortcut is asked; one that is would be
    # read as a shortcut wherever it lies.
    return bool(paths) and all(COMPONENT_DELTA_FOLDER.match(path.replace('\\', '/')) for path in paths)



def scan_shortcuts(volume, matches, history, query, registry_links):
    # Walk all indexed .lnk files, including Recent shortcuts, without opening targets.
    # Preserve the candidate file reference and the exact shortcut that supplied each clue.
    result = {'status': 'unavailable', 'stats': {}, 'hits': [], 'errors': [], 'parser_warnings': []}
    artifact = 'Shortcut files (.lnk)'
    if LnkFile is None:
        warn(volume, 'LnkParse3 missing; install it with python -m pip install LnkParse3')
        record_status(volume, artifact, 'unsupported', 'LnkParse3 is not installed (python -m pip install LnkParse3)')
        return result
    groups = file_name_groups(matches, history, query)
    stats, set_aside = Counter(), []
    for inode, paths in volume['paths'].items():
        lnk_paths = [p for p in paths if p.casefold().endswith('.lnk')]
        if not lnk_paths:
            continue
        stats['shortcuts_considered'] += 1
        try:
            data = read_artifact(volume, inode)
            if len(data) < 76 or data[:4] != b'L\0\0\0' or data[4:20] != bytes.fromhex('0114020000000000c000000000000046'):
                if component_store_delta(lnk_paths):
                    stats['shortcuts_considered'] -= 1
                    stats['component_store_deltas'] += 1
                    set_aside.append(lnk_paths[0])
                    continue
                raise ValueError('Not a valid Shell Link header')
            with warnings.catch_warnings(record=True) as messages:
                warnings.simplefilter('always')
                parsed = LnkFile(indata=data).get_json()
            if messages:
                stats['parsed_with_warnings'] += 1
                if len(result['parser_warnings']) < 50:
                    result['parser_warnings'].append({'inode': inode, 'shortcut_paths': lnk_paths,
                        'messages': [str(m.message) for m in messages]})
            stats['parsed'] += 1
            destinations = shortcut_paths(parsed)
            if not destinations:
                stats['without_supported_target_path'] += 1
            info, header = parsed.get('link_info') or {}, parsed.get('header') or {}
            loc = info.get('location_info') or {}
            for destination in destinations:
                path = destination['path']
                name = ntpath.basename(path.replace('/', '\\')).casefold()
                candidates = [g for g in groups if name in g['names']]
                if not candidates:
                    continue
                drive = ntpath.splitdrive(path)[0].upper()
                drive = drive if re.fullmatch(r'[A-Z]:', drive) else None
                mappings = [link for link in registry_links if drive and drive in link['drive_letters']]
                removable = loc.get('r_drive_type') == 2 or 'REMOVABLE' in str(loc.get('drive_type', '')).upper()
                result['hits'].append({'shortcut_paths': lnk_paths, 'shortcut_inode': inode,
                    'shortcut_allocated': volume['records'][inode]['allocated'],
                    'shortcut_si_times': volume['records'][inode].get('si_times', {}),
                    'target_path': path, 'path_source': destination['source'],
                    'drive_letter': drive, 'drive_type': loc.get('drive_type'),
                    'volume_label': loc.get('volume_label_unicode') or loc.get('volume_label'),
                    'filesystem_volume_serial': loc.get('drive_serial_number'),
                    'target_times': {key: lnk_timestamp(header.get(key)) for key in ('creation_time', 'modified_time', 'accessed_time')},
                    'target_size': header.get('file_size'), 'removable_in_shortcut': removable,
                    'file_candidates': [{'reference': g['reference'], 'matched_name': name,
                        'comparison': compare_shortcut_metadata(header, g['record'])} for g in candidates],
                    'registry_mapping_candidates': mappings,
                    'assessment': 'Removable-media reference candidate' if removable else 'Filename/path reference candidate',
                    'limitations': ['A matching filename does not establish the same file or a copy operation.',
                        'Drive-letter mappings can change; this snapshot does not confirm the mapping when the shortcut was written.',
                        'A filesystem volume serial is NOT a USB hardware serial.']})
        except Exception as exc:
            stats['failed_or_skipped'] += 1
            if len(result['errors']) < 50:
                result['errors'].append({'shortcut_paths': lnk_paths, 'inode': inode, 'error': str(exc)})
    result['stats'] = dict(stats)
    result['status'] = 'partial' if stats['failed_or_skipped'] or stats['parsed_with_warnings'] else 'parsed'
    detail = (f"{stats['shortcuts_considered']} shortcut(s) on the volume, {stats['parsed']} read, "
              f"{len(result['hits'])} naming the selected file")
    if stats['component_store_deltas']:
        # The first three are named (review of 3.5): a damaged real shortcut in such a folder is set aside the same way,
        # and the examiner can then look at the files with another tool.
        detail += (f"; {stats['component_store_deltas']} file(s) named .lnk in an f or r folder of the component store "
                   '(\\Windows\\WinSxS) are differentials of the component store, not shortcuts, and are not counted (' +
                   '; '.join(sorted(set_aside)[:3]) + (', ...' if len(set_aside) > 3 else '') + ')')
    if not stats['shortcuts_considered']:
        record_status(volume, artifact, 'absent', 'no .lnk files on this volume' if not stats['component_store_deltas'] else
                      'no shortcut on this volume' + detail[detail.index(';'):])
    elif stats['failed_or_skipped']:
        examples = '; '.join(f"{(e['shortcut_paths'] or ['?'])[0]}: {e['error']}" for e in result['errors'][:3])
        record_status(volume, artifact, 'incomplete', f"{detail}; {stats['failed_or_skipped']} could not be read ({examples})")
    else:
        record_status(volume, artifact, 'analysed' if result['hits'] else 'analysed_no_results', detail)
    return result
