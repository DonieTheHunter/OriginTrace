"""Registry hive access shared by every collector that reads a hive out of the image.

A hive is copied out once, opened with regipy and kept for the rest of the run, so the USB, Office and
execution collectors do not each copy the same SYSTEM or NTUSER.DAT file. Every way the read can go
wrong ends in an explicit artifact state (see core.status): the library is missing, the hive is not
in the image, it cannot be copied, it is not a hive, or the parser rejects it. A hive that opens but
is marked dirty is reported as read in part, because changes still sitting in its transaction logs
(.LOG1/.LOG2) are not applied by this build.
"""
from __future__ import annotations

import os
import re
import struct
import tempfile
from core.constants import CHUNK
from core.image_reader import read_artifact
from core.status import record_status
from core.utils import filetime, warn
try:
    from regipy.registry import RegistryHive
    from regipy.exceptions import NoRegistrySubkeysException, RegistryKeyNotFoundException
    KEY_MISSING = (RegistryKeyNotFoundException, NoRegistrySubkeysException, KeyError)
except ImportError:
    RegistryHive = None
    KEY_MISSING = (KeyError,)

MAX_HIVE_BYTES = 512 * CHUNK
USER_HIVE = re.compile(r'/Users/[^/]+/NTUSER\.DAT', re.I)
SYSTEM_PATHS = ('/windows/system32/config/system', '/winnt/system32/config/system')


def hive_header(data):
    # Read the base block (first 4096 bytes) of a hive: signature, the two sequence numbers that
    # differ while a write is unfinished, the header checksum and the declared size of the hive data.
    # Returns a description; 'valid' False means the bytes are not a registry hive at all.
    if len(data) < 4096 or data[:4] != b'regf':
        return {'valid': False, 'problem': 'not a registry hive (signature missing or file shorter than its header)'}
    primary, secondary = struct.unpack_from('<II', data, 4)
    checksum = 0
    for (word,) in struct.iter_unpack('<I', data[:508]):
        checksum ^= word
    checksum = {0xFFFFFFFF: 0xFFFFFFFE, 0: 1}.get(checksum, checksum)
    declared = 4096 + struct.unpack_from('<I', data, 40)[0]
    return {'valid': True, 'dirty': primary != secondary, 'primary_sequence': primary, 'secondary_sequence': secondary,
            'checksum_ok': checksum == struct.unpack_from('<I', data, 508)[0], 'declared_size': declared,
            'truncated': len(data) < declared, 'last_written_utc': filetime(struct.unpack_from('<Q', data, 12)[0])}



def header_problems(header):
    # The reasons, in words, why a hive that could be opened may still be missing data.
    # An empty list means the hive is clean and complete as far as its header can tell.
    problems = []
    if header.get('dirty'):
        problems.append('the hive is marked dirty: changes still in its transaction logs (.LOG1/.LOG2) are not applied')
    if header.get('truncated'):
        problems.append('the file is shorter than the size its header declares')
    if header.get('checksum_ok') is False:
        problems.append('the header checksum does not match')
    return problems



def load_hive(volume, inode, artifact, source):
    # Copy one hive out of the image and open it; returns (hive, header) or (None, header or None).
    # The opened hive is cached per volume. A failure is recorded as the artifact's state here; the
    # caller records the outcome of a successful read with hive_outcome().
    cache = volume.setdefault('_hives', {})
    if inode in cache:
        return cache[inode]
    if RegistryHive is None:
        record_status(volume, artifact, 'unsupported', 'regipy is not installed (python -m pip install regipy)', source=source)
        cache[inode] = (None, None)
        return cache[inode]
    try:
        data = read_artifact(volume, inode, max_size=MAX_HIVE_BYTES)
    except Exception as exc:
        record_status(volume, artifact, 'access_failed', f'could not be read from the image: {exc}', source=source)
        cache[inode] = (None, None)
        return cache[inode]
    header = hive_header(data)
    if not header['valid']:
        record_status(volume, artifact, 'damaged', header['problem'], source=source)
        cache[inode] = (None, header)
        return cache[inode]
    path = None
    try:
        with tempfile.NamedTemporaryFile(delete=False, suffix='.hive') as out:
            path = out.name
            out.write(data)
        hive = RegistryHive(path)
    except Exception as exc:
        record_status(volume, artifact, 'parse_failed', f'regipy could not open the hive: {exc}', source=source)
        hive = None
    finally:
        if path is not None:
            os.remove(path)
    cache[inode] = (hive, header)
    return cache[inode]



def hive_outcome(volume, artifact, source, header, found, detail, errors=()):
    # Record the result of reading keys from a hive that opened. 'found' says whether anything
    # relevant was read; 'errors' are problems met while reading individual keys.
    problems = header_problems(header or {}) + list(errors)
    if problems:
        state = 'incomplete'
        warn(volume, f"{artifact} ({source}): {'; '.join(problems)}.")
    else:
        state = 'analysed' if found else 'analysed_no_results'
    record_status(volume, artifact, state, '; '.join([detail] + problems) if problems else detail, source=source,
                  hive_last_written_utc=(header or {}).get('last_written_utc'))



def user_hives(volume):
    # Every allocated NTUSER.DAT directly under a user profile: [(inode, image path, profile name)].
    # Deleted hives are left out; their content is not reliably complete.
    found = []
    for inode, paths in sorted(volume['paths'].items()):
        profile_paths = [p for p in paths if USER_HIVE.fullmatch(p)]
        if profile_paths and volume['records'][inode].get('allocated'):
            found.append((inode, profile_paths[0], profile_paths[0].split('/')[2]))
    return found



def find_hive(volume, lowered_paths):
    # The first allocated record at one of the given (lower-case) image paths, or None.
    # Used for machine hives such as SYSTEM and Amcache.hve, which have fixed locations.
    for path in lowered_paths:
        for inode in volume['path_index'].get(path, []):
            if volume['records'][inode].get('allocated'):
                return inode
    return None



def subkeys(hive, path, errors=None):
    # List child key objects of a registry path, or nothing if the key is absent.
    # Absence is normal (a feature never used). Any other failure means the hive could not be read at
    # that point: it is appended to 'errors' (when given) so the caller reports the hive as read in part.
    # regipy 6.5.0 yields nothing, without an error, for a subkey list whose signature it does not know:
    # the count the key itself declares is compared with what was read, so such a loss is not silent.
    try:
        key = hive.get_key(path)
        found = list(key.iter_subkeys())
    except KEY_MISSING:
        return []
    except Exception as exc:
        if errors is not None:
            errors.append(f'{path}: {exc}')
        return []
    declared = getattr(key, 'subkey_count', None)
    if errors is not None and isinstance(declared, int) and declared != len(found):
        errors.append(f'{path}: the key declares {declared} subkey(s), {len(found)} could be read')
    return found



def values(hive, path, errors=None):
    # List values of a key without trimming long data: (key, values), or (None, []) if absent.
    # trim_values=False keeps full binary data; fakes and older regipy ignore the keyword.
    # Failures other than "key absent" are appended to 'errors' (when given).
    try:
        key = hive.get_key(path)
    except KEY_MISSING:
        return None, []
    except Exception as exc:
        if errors is not None:
            errors.append(f'{path}: {exc}')
        return None, []
    try:
        try:
            return key, list(key.iter_values(trim_values=False))
        except TypeError:
            return key, list(key.iter_values())
    except Exception as exc:
        if errors is not None:
            errors.append(f'{path} (values): {exc}')
        return key, []



def as_bytes(value):
    # regipy may return REG_BINARY as bytes or as a hex string depending on version.
    # Convert both to bytes; anything else is returned as None.
    if isinstance(value, (bytes, bytearray)):
        return bytes(value)
    if isinstance(value, str):
        try:
            return bytes.fromhex(value)
        except ValueError:
            return None
    return None



def signed32(value):
    # REG_DWORD values are unsigned, the time-zone biases are signed minutes: -480 is stored as 4294966816.
    # Anything that is not a number gives None.
    if isinstance(value, int) and not isinstance(value, bool):
        return value - 2 ** 32 if value >= 2 ** 31 else value
    return None



def offset_text(minutes):
    # An offset from UTC in minutes as 'UTC+08:00' / 'UTC-05:30', the way Windows names zones;
    # None when unknown.
    if minutes is None:
        return None
    sign = '+' if minutes >= 0 else '-'
    return f'UTC{sign}{abs(minutes) // 60:02d}:{abs(minutes) % 60:02d}'



def time_zone(hive, control_set, errors=None):
    # The time zone the Windows installation was set to, from SYSTEM\<control set>\Control\TimeZoneInformation:
    # its name, the offset from UTC in force when the key was last written (-ActiveTimeBias), the standard
    # offset (-Bias) and the key's last-write time. File-system and event-log times are UTC whatever the
    # zone; the zone matters for values a program stored in local time (ZIP member times, for one).
    # Returns None when the control set or the key is absent.
    if not control_set:
        return None
    path = '\\' + control_set + r'\Control\TimeZoneInformation'
    key, found = values(hive, path, errors)
    if key is None:
        return None
    by_name = {value.name: value.value for value in found}
    active, standard = signed32(by_name.get('ActiveTimeBias')), signed32(by_name.get('Bias'))
    name = by_name.get('TimeZoneKeyName') or by_name.get('StandardName')
    try:
        written = filetime(key.header.last_modified)
    except Exception:
        written = None
    return {'key_path': path, 'zone_name': name.strip('\0').strip() if isinstance(name, str) else None,
            'utc_offset_minutes': -active if active is not None else None,
            'utc_offset': offset_text(-active if active is not None else None),
            'standard_offset': offset_text(-standard if standard is not None else None),
            'daylight_saving_disabled': bool(signed32(by_name.get('DynamicDaylightTimeDisabled'))),
            'key_last_write_utc': written}
