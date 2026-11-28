"""USB evidence from offline SYSTEM and per-user registry hives."""
from __future__ import annotations

import re
from core.registry import KEY_MISSING, SYSTEM_PATHS, find_hive, hive_outcome, load_hive, time_zone, user_hives
from core.status import record_status, status_of
from core.utils import filetime, warn
try:
    from regipy.registry import RegistryHive
    from regipy.exceptions import RegistryKeyNotFoundException
except ImportError:
    RegistryHive = None
    RegistryKeyNotFoundException = KeyError


def safe_value(key, name):
    # Registry values can be absent or unreadable in a disk image.
    # Return None for that optional field and let the other evidence still be processed.
    try:
        return key.get_value(name)
    except Exception:
        return None



def binary_value(value):
    # Some parser versions return raw bytes; others may return hexadecimal text.
    # Bring both forms back to bytes before comparing identifiers.
    if isinstance(value, bytes):
        return value
    if isinstance(value, str):
        try:
            return bytes.fromhex(value)
        except ValueError:
            pass
    return None



def parse_usb_registry(hive, warnings):
    """Registry last-write times are key changes, not verified connection times."""
    # USBSTOR describes devices, while MountedDevices describes volume mappings.
    # Keep their exact identifiers; a key modification time is not a guaranteed connection time.
    result = {'devices': [], 'mounted_devices': [], 'active_control_set': None, 'time_zone': None}
    try:
        current = safe_value(hive.get_key(r'\Select'), 'Current')
        if isinstance(current, int):
            result['active_control_set'] = f'ControlSet{current:03d}'
    except KEY_MISSING:
        pass
    except Exception as exc:
        warnings.append(f'Select key (active control set) unreadable: {exc}')
    control_sets = [k.name for k in hive.root.iter_subkeys()
                    if re.fullmatch(r'ControlSet\d{3}', k.name, re.I)]
    # The machine's time zone (core.registry.time_zone) is read from the same hive, from the active set.
    result['time_zone'] = time_zone(hive, result['active_control_set'] or (sorted(control_sets) or [None])[0], warnings)
    for cs in control_sets:
        key_path = '\\' + cs + r'\Enum\USBSTOR'
        try:
            root = hive.get_key(key_path)
        except KEY_MISSING:
            continue
        except Exception as exc:
            warnings.append(f'USBSTOR key unreadable in {cs}: {exc}')
            continue
        try:
            for device_class in root.iter_subkeys():
                for instance in device_class.iter_subkeys():
                    result['devices'].append({
                        'control_set': cs, 'active': cs == result['active_control_set'],
                        'key_path': key_path + '\\' + device_class.name + '\\' + instance.name,
                        'device_class': device_class.name, 'instance_id': instance.name,
                        'friendly_name': safe_value(instance, 'FriendlyName'),
                        'description': safe_value(instance, 'DeviceDesc'),
                        'key_last_write_utc': filetime(instance.header.last_modified),
                    })
        except Exception as exc:
            warnings.append(f'Partial USBSTOR read in {cs}: {exc}')
    try:
        mounted = hive.get_key(r'\MountedDevices')
        values = list(mounted.iter_values(trim_values=False))
        for value in values:
            raw = binary_value(value.value)
            text = None
            if raw and len(raw) % 2 == 0:
                try:
                    decoded = raw.decode('utf-16-le').rstrip('\0')
                    if decoded and all(c.isprintable() for c in decoded) and ('#' in decoded or decoded.startswith('\\')):
                        text = decoded
                except UnicodeDecodeError:
                    pass
            result['mounted_devices'].append({'name': value.name,
                'binary_hex': raw.hex() if raw is not None else None,
                'decoded_text': text,
                'same_identifier_names': [v.name for v in values if v.name != value.name
                                          and raw is not None and binary_value(v.value) == raw]})
    except Exception as exc:
        warnings.append(f'MountedDevices unavailable: {exc}')
    return result



# The note a volume without a SYSTEM hive gets. In an image with several volumes the note is withdrawn
# for a volume when another volume holds the hive (main.settle_states): the hive describes the machine.
NO_SYSTEM_HIVE = 'Allocated SYSTEM hive not found on this volume; USB history unavailable.'


def get_usb_history(volume):
    # Use the SYSTEM hive inside the image, not the registry on this computer.
    # Every outcome (library missing, hive absent, unreadable, read in part) is recorded as a state.
    result = {'status': 'unavailable', 'devices': [], 'mounted_devices': []}
    artifact, source = 'SYSTEM registry hive (USB history)', 'image:/Windows/System32/config/SYSTEM'
    if RegistryHive is None:
        warn(volume, 'regipy missing: USB registry not parsed. Install with python -m pip install regipy')
        record_status(volume, artifact, 'unsupported', 'regipy is not installed (python -m pip install regipy)', source=source)
        return result
    inode = find_hive(volume, SYSTEM_PATHS)
    if inode is None:
        warn(volume, NO_SYSTEM_HIVE)
        record_status(volume, artifact, 'absent', 'no allocated SYSTEM hive on this volume', source=source)
        return result
    hive, header = load_hive(volume, inode, artifact, source)
    if hive is None:
        warn(volume, 'SYSTEM hive parsing failed: ' + ((status_of(volume, artifact, source) or {}).get('detail') or 'unreadable'))
        return result
    problems = []
    try:
        result = parse_usb_registry(hive, problems)
        result.update(status='parsed', hive_inode=inode)
    except Exception as exc:
        warn(volume, f'SYSTEM hive parsing failed: {exc}')
        record_status(volume, artifact, 'parse_failed', str(exc), source=source)
        return result
    for problem in problems:
        warn(volume, problem)
    hive_outcome(volume, artifact, source, header, bool(result['devices'] or result['mounted_devices']),
                 f"{len(result['devices'])} USBSTOR instance(s), {len(result['mounted_devices'])} MountedDevices value(s)",
                 errors=problems)
    return result



def get_mountpoints(volume):
    # Each user's NTUSER.DAT can remember volumes seen by that user.
    # This is user/volume context, not a list of files copied from those volumes.
    result = {'status': 'unavailable', 'entries': [], 'hives_parsed': 0, 'errors': []}
    artifact = 'NTUSER.DAT registry hive (MountPoints2)'
    if RegistryHive is None:
        record_status(volume, artifact, 'unsupported', 'regipy is not installed (python -m pip install regipy)')
        return result
    hives = user_hives(volume)
    if not hives:
        record_status(volume, artifact, 'absent', 'no NTUSER.DAT under /Users/<profile> on this volume')
    for inode, path, profile in hives:
        source = 'image:' + path
        hive, header = load_hive(volume, inode, artifact, source)
        if hive is None:
            result['errors'].append({'hive_path': path, 'error': (status_of(volume, artifact, source) or {}).get('detail')})
            continue
        result['hives_parsed'] += 1
        count, errors = 0, []
        try:
            key = hive.get_key(r'\Software\Microsoft\Windows\CurrentVersion\Explorer\MountPoints2')
            for child in key.iter_subkeys():
                result['entries'].append({'hive_path': path, 'hive_inode': inode, 'profile': profile,
                                          'mount_name': child.name, 'key_last_write_utc': filetime(child.header.last_modified)})
                count += 1
        except RegistryKeyNotFoundException:
            pass
        except Exception as exc:
            errors.append(f'MountPoints2 could not be read completely: {exc}')
            result['errors'].append({'hive_path': path, 'error': str(exc)})
        hive_outcome(volume, artifact, source, header, bool(count), f'{count} MountPoints2 entr(ies)', errors=errors)
    result['status'] = 'partial' if result['errors'] else ('parsed' if result['hives_parsed'] else 'unavailable')
    return result
