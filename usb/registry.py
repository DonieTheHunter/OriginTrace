"""USB evidence from offline SYSTEM and per-user registry hives."""
from __future__ import annotations

import os
import re
import tempfile
from core.constants import CHUNK
from core.image_reader import read_artifact
from core.utils import filetime, warn
try:
    from regipy.registry import RegistryHive
    from regipy.exceptions import RegistryKeyNotFoundException
except ImportError:
    RegistryHive = None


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
    result = {'devices': [], 'mounted_devices': [], 'active_control_set': None}
    try:
        current = safe_value(hive.get_key(r'\Select'), 'Current')
        if isinstance(current, int):
            result['active_control_set'] = f'ControlSet{current:03d}'
    except Exception:
        pass
    control_sets = [k.name for k in hive.root.iter_subkeys()
                    if re.fullmatch(r'ControlSet\d{3}', k.name, re.I)]
    for cs in control_sets:
        key_path = '\\' + cs + r'\Enum\USBSTOR'
        try:
            root = hive.get_key(key_path)
        except Exception:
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



def get_usb_history(volume):
    # Use the SYSTEM hive inside the image, not the registry on this computer.
    # The parser needs a temporary file, which we remove after the read.
    result = {'status': 'unavailable', 'devices': [], 'mounted_devices': []}
    if RegistryHive is None:
        warn(volume, 'regipy missing: USB registry not parsed. Install with python -m pip install regipy')
        return result
    candidates = []
    for path in ('/windows/system32/config/system', '/winnt/system32/config/system'):
        candidates.extend(volume['path_index'].get(path, []))
    candidates = [i for i in candidates if volume['records'][i]['allocated']]
    if not candidates:
        warn(volume, 'Allocated SYSTEM hive not found on this volume; USB history unavailable.')
        return result
    inode = candidates[0]
    tmp = None
    try:
        f = volume['fs'].open_meta(inode=inode)
        size = int(f.info.meta.size)
        with tempfile.NamedTemporaryFile(delete=False, suffix='.SYSTEM') as out:
            tmp = out.name
            for pos in range(0, size, CHUNK):
                wanted = min(CHUNK, size - pos)
                data = f.read_random(pos, wanted)
                if len(data) != wanted:
                    raise OSError('Short SYSTEM hive read')
                out.write(data)
        hive = RegistryHive(tmp)
        result = parse_usb_registry(hive, volume['warnings'])
        result.update(status='parsed', hive_inode=inode)
        warn(volume, 'SYSTEM transaction logs are not replayed; recent registry changes may be absent.')
    except Exception as exc:
        warn(volume, f'SYSTEM hive parsing failed: {exc}')
    finally:
        if tmp is not None:
            os.remove(tmp)
    return result



def get_mountpoints(volume):
    # Each user's NTUSER.DAT can remember volumes seen by that user.
    # This is user/volume context, not a list of files copied from those volumes.
    result = {'status': 'unavailable', 'entries': [], 'hives_parsed': 0, 'errors': []}
    if RegistryHive is None:
        return result
    for inode, paths in volume['paths'].items():
        profile_paths = [p for p in paths if re.fullmatch(r'/Users/[^/]+/NTUSER\.DAT', p, re.I)]
        if not profile_paths or not volume['records'][inode]['allocated']:
            continue
        tmp = None
        try:
            data = read_artifact(volume, inode, max_size=256 * CHUNK)
            with tempfile.NamedTemporaryFile(delete=False, suffix='.NTUSER') as out:
                tmp = out.name
                out.write(data)
            hive = RegistryHive(tmp)
            result['hives_parsed'] += 1
            try:
                key = hive.get_key(r'\Software\Microsoft\Windows\CurrentVersion\Explorer\MountPoints2')
            except RegistryKeyNotFoundException:
                continue
            for child in key.iter_subkeys():
                result['entries'].append({'hive_path': profile_paths[0], 'hive_inode': inode,
                    'profile': profile_paths[0].split('/')[2], 'mount_name': child.name,
                    'key_last_write_utc': filetime(child.header.last_modified)})
        except Exception as exc:
            result['errors'].append({'hive_path': profile_paths[0], 'error': str(exc)})
        finally:
            if tmp is not None:
                os.remove(tmp)
    result['status'] = 'partial' if result['errors'] else ('parsed' if result['hives_parsed'] else 'unavailable')
    return result
