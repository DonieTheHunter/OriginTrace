"""Per-user Office/Outlook registry evidence from NTUSER.DAT hives inside the image.

- OutlookSecureTempFolder: where this user's Outlook writes opened attachments.
- Trusted Documents\\TrustRecords: the user clicked Enable Editing / Enable Content on a
  document at that path (last 4 bytes FF FF FF 7F = macros/content enabled).
- File MRU: Office recently opened a document at that path (per-item FILETIME).
An Office entry pointing into Content.Outlook means the document was opened from email.
"""
from __future__ import annotations

import re
import struct
from urllib.parse import unquote
from core.registry import as_bytes, hive_outcome, load_hive, subkeys, user_hives, values
from core.status import record_status, status_of
from core.utils import filetime, normalize_path, warn
try:
    from regipy.registry import RegistryHive
except ImportError:
    RegistryHive = None

OFFICE_ROOTS = (r'\Software\Microsoft\Office', r'\Software\Policies\Microsoft\Office')
TRUST_LEVELS = {b'\x01\x00\x00\x00': 'editing enabled', b'\xff\xff\xff\x7f': 'content/macros enabled'}


def expand_user_path(raw, profile):
    # Turn an Office path string into an image path: expand %USERPROFILE% and friends, drop file:///.
    # Web locations (OneDrive/SharePoint URLs) are returned as None because they are not on this disk.
    text = (raw or '').strip()
    if re.match(r'^https?://', text, re.I):
        return None
    was_url = text.lower().startswith('file:')
    text = re.sub(r'^file:/*', '', text, flags=re.I)
    home = f'C:\\Users\\{profile}' if profile else 'C:\\Users\\[unknown]'
    for var, value in (('%USERPROFILE%', home), ('%LOCALAPPDATA%', home + '\\AppData\\Local'),
                       ('%APPDATA%', home + '\\AppData\\Roaming'), ('%TEMP%', home + '\\AppData\\Local\\Temp'),
                       ('%TMP%', home + '\\AppData\\Local\\Temp')):
        text = re.sub(re.escape(var), lambda m, v=value: v, text, flags=re.I)
    if was_url or '%20' in text:
        text = unquote(text)
    if text.startswith('\\\\') or text.startswith('//'):
        return None
    return normalize_path(text)



def parse_trust_record(name, data, profile, app, version, key_path):
    # Decode one TrustRecords value: the name is the document path, data starts with a FILETIME.
    # The final four bytes record how far the user trusted it (editing vs. content/macros).
    raw = as_bytes(data) or b''
    when = None
    if len(raw) >= 8:
        when = filetime(struct.unpack_from('<Q', raw)[0])
    tail = raw[-4:] if len(raw) >= 4 else b''
    return {'artifact': 'Office TrustRecords', 'application': app, 'office_version': version,
            'raw_path': name, 'path': expand_user_path(name, profile), 'trusted_utc': when,
            'trust_level': TRUST_LEVELS.get(tail, f'unknown ({tail.hex()})' if tail else None),
            'macros_enabled': tail == b'\xff\xff\xff\x7f', 'data_hex': raw.hex(), 'key_path': key_path}



def parse_mru_value(name, data, profile, app, version, key_path):
    # Decode '[F00000000][T01D9...][O00000000]*C:\path' into a timestamp and an image path.
    # The hex after T is the FILETIME written as a big-endian hexadecimal number.
    text = data if isinstance(data, str) else ''
    stamp = re.search(r'\[T([0-9A-Fa-f]{1,16})\]', text)
    path = text.split('*', 1)[1] if '*' in text else None
    return {'artifact': 'Office File MRU', 'application': app, 'office_version': version,
            'value_name': name, 'raw': text, 'path': expand_user_path(path, profile) if path else None,
            'opened_utc': filetime(int(stamp.group(1), 16)) if stamp else None, 'key_path': key_path}



def parse_office_hive(hive, profile, hive_path):
    # Walk every Office version and application key of one user's hive.
    # Only the three artifact kinds listed in the module docstring are extracted.
    result = {'secure_temp_folders': [], 'trust_records': [], 'file_mru': [], 'read_errors': []}
    errors = result['read_errors']
    for root in OFFICE_ROOTS:
        for version_key in subkeys(hive, root, errors):
            version = version_key.name
            if not re.fullmatch(r'\d+\.\d+', version):
                continue
            base = f'{root}\\{version}'
            key, items = values(hive, base + r'\Outlook\Security', errors)
            for value in items:
                if value.name.casefold() == 'outlooksecuretempfolder' and isinstance(value.value, str):
                    path = expand_user_path(value.value, profile)
                    if path:
                        result['secure_temp_folders'].append({'artifact': 'OutlookSecureTempFolder', 'path': path,
                            'raw': value.value, 'user': profile, 'hive_path': hive_path, 'key_path': base + r'\Outlook\Security',
                            'key_last_write_utc': filetime(getattr(getattr(key, 'header', None), 'last_modified', None))})
            for app_key in subkeys(hive, base, errors):
                app = app_key.name
                trust_path = f'{base}\\{app}\\Security\\Trusted Documents\\TrustRecords'
                for value in values(hive, trust_path, errors)[1]:
                    result['trust_records'].append(dict(parse_trust_record(value.name, value.value, profile, app, version, trust_path),
                                                        hive_path=hive_path, user=profile))
                mru_paths = [f'{base}\\{app}\\File MRU']
                mru_paths += [f'{base}\\{app}\\User MRU\\{k.name}\\File MRU' for k in subkeys(hive, f'{base}\\{app}\\User MRU', errors)]
                for mru_path in mru_paths:
                    for value in values(hive, mru_path, errors)[1]:
                        if value.name.casefold().startswith('item'):
                            result['file_mru'].append(dict(parse_mru_value(value.name, value.value, profile, app, version, mru_path),
                                                           hive_path=hive_path, user=profile))
    return result



def collect_office_registry(volume):
    # Read the Office keys of each user's NTUSER.DAT (opened once per run through core.registry).
    # Transaction logs are not replayed: a hive marked dirty is reported as read in part.
    result = {'status': 'unavailable', 'secure_temp_folders': [], 'trust_records': [], 'file_mru': [],
              'hives_parsed': 0, 'errors': []}
    artifact = 'NTUSER.DAT registry hive (Office)'
    if RegistryHive is None:
        warn(volume, 'regipy missing: Office/Outlook registry not parsed. Install with python -m pip install regipy')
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
        try:
            parsed = parse_office_hive(hive, profile, path)
        except Exception as exc:
            result['errors'].append({'hive_path': path, 'error': str(exc)})
            record_status(volume, artifact, 'parse_failed', str(exc), source=source)
            continue
        result['hives_parsed'] += 1
        for key in ('secure_temp_folders', 'trust_records', 'file_mru'):
            result[key].extend(dict(entry, volume_offset=volume.get('offset')) for entry in parsed[key])
        count = sum(len(parsed[key]) for key in ('secure_temp_folders', 'trust_records', 'file_mru'))
        hive_outcome(volume, artifact, source, header, bool(count),
                     f"{len(parsed['trust_records'])} TrustRecords, {len(parsed['file_mru'])} File MRU, "
                     f"{len(parsed['secure_temp_folders'])} OutlookSecureTempFolder value(s)",
                     errors=[f'key could not be read ({e})' for e in parsed.get('read_errors', [])])
    result['status'] = 'partial' if result['errors'] else ('parsed' if result['hives_parsed'] else 'unavailable')
    return result
