"""Background Activity Moderator (BAM), SYSTEM hive:
ControlSet00N\\Services\\bam\\State\\UserSettings\\<SID> (Windows 10 1809 and later) or
ControlSet00N\\Services\\bam\\UserSettings\\<SID> (1709 and 1803).

For each user SID Windows keeps one value per executable: the value name is the program's full path
in device form ('\\Device\\HarddiskVolume3\\Users\\...\\x.exe'), the data begins with a FILETIME.
An entry shows that the program ran under that account and gives ONE time, the most recent the
system recorded; entries are kept for a short period only (see core.capability, 'bam').
"""
from __future__ import annotations

import re
import struct
from core.registry import SYSTEM_PATHS, as_bytes, find_hive, hive_outcome, load_hive, subkeys, values
from core.sources import registry_source
from core.status import record_status
from core.utils import filetime, normalize_path
from execution.shimcache import control_sets

ARTIFACT = 'Background Activity Moderator (BAM)'
KEY_FORMS = (r'Services\bam\State\UserSettings', r'Services\bam\UserSettings')
DEVICE = re.compile(r'^\\Device\\HarddiskVolume(\d+)(\\.*)$', re.I)
SID = re.compile(r'^S-\d-\d+(-\d+)+$')


def program_path(value_name):
    # Split a BAM value name into (volume number, image path). Names that are not device paths
    # (packaged-app identifiers such as 'Microsoft.WindowsStore_...') give (None, None).
    match = DEVICE.match(value_name or '')
    if not match:
        return None, None
    return int(match.group(1)), normalize_path(match.group(2))



def parse_bam(hive, hive_path='/Windows/System32/config/SYSTEM'):
    # Read every BAM entry of the active control set: (entries, control set used, read errors).
    # Only the active set is used; an older set holds the state of an earlier boot.
    errors, entries = [], []
    sets, active = control_sets(hive)
    for name in sets[:1]:
        for form in KEY_FORMS:
            base = f'\\{name}\\{form}'
            for sid_key in subkeys(hive, base, errors):
                if not SID.match(sid_key.name):
                    continue
                key_path = f'{base}\\{sid_key.name}'
                for value in values(hive, key_path, errors)[1]:
                    raw = as_bytes(value.value)
                    volume_number, image = program_path(value.name)
                    if raw is None or len(raw) < 8 or (image is None and '\\' not in value.name and '.' not in value.name):
                        continue
                    when = filetime(struct.unpack_from('<Q', raw, 0)[0])
                    if when is None:
                        continue
                    entries.append({'user_sid': sid_key.name, 'program': value.name, 'image_path': image,
                                    'device_volume': volume_number, 'time_utc': when, 'control_set': name,
                                    'ref': registry_source(hive_path, key_path, value.name)})
    entries.sort(key=lambda e: (e['time_utc'], e['user_sid'], e['program']))
    return entries, (sets[0] if sets else None), errors



def collect_bam(volume):
    # Read BAM once per volume and record the outcome as an artifact state.
    # Returns {'status', 'entries', 'by_path'}; 'by_path' maps a lower-case image path to its entries.
    cached = volume.get('_bam')
    if cached is not None:
        return cached
    result = {'status': 'unavailable', 'entries': [], 'by_path': {}}
    source = 'image:/Windows/System32/config/SYSTEM'
    inode = find_hive(volume, SYSTEM_PATHS)
    if inode is None:
        record_status(volume, ARTIFACT, 'absent', 'no allocated SYSTEM hive on this volume', source=source)
    else:
        hive, header = load_hive(volume, inode, ARTIFACT, source)
        if hive is not None:
            try:
                entries, used, errors = parse_bam(hive, volume['paths'][inode][0])
            except Exception as exc:
                record_status(volume, ARTIFACT, 'parse_failed', str(exc), source=source)
            else:
                result.update(status='parsed', entries=entries, control_set=used)
                for entry in entries:
                    if entry['image_path']:
                        result['by_path'].setdefault(entry['image_path'].casefold(), []).append(entry)
                detail = f'{len(entries)} entr(ies) in {used}' if entries else (
                    'no BAM entries (the key is absent on Windows versions before 10 1709, or holds nothing recent)')
                hive_outcome(volume, ARTIFACT, source, header, bool(entries), detail,
                             errors=[f'key could not be read ({e})' for e in errors])
    volume['_bam'] = result
    return result
