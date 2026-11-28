"""Amcache.hve (C:\\Windows\\AppCompat\\Programs\\Amcache.hve): the application inventory.

Windows records executables it has inventoried: full path, size, a SHA-1 of the first 31,457,280
bytes, link date, publisher. An entry shows that a file with that content WAS PRESENT at that path;
it is not, by itself, evidence that the file was executed, and its key time is the time the entry
was written, not a time of execution (see core.capability, 'amcache_file').

Two layouts are read: 'Root\\InventoryApplicationFile' (Windows 10 1709 and later, Windows 11) and
the older 'Root\\File\\<volume>\\<file reference>' (Windows 8 to early Windows 10).

Not read (3.6 reports them instead of passing over them): file keys without a path value - Windows 11
build 26200 keeps some InventoryApplicationFile keys with FileId and ProgramId only (DLEAPP PR #453/#710) -
and the Inventory*.db SQLite databases that hold the inventory beside the hive from Windows 11 26H1 on
(AmcacheParser 2026.10). Either makes the source 'incomplete': the hive alone is not the whole inventory.
"""
from __future__ import annotations

import hashlib
import re
from core.constants import CHUNK
from core.registry import find_hive, hive_outcome, load_hive, subkeys
from core.sources import registry_source
from core.status import record_status
from core.utils import filetime, normalize_path

AMCACHE_PATHS = ('/windows/appcompat/programs/amcache.hve',)
INVENTORY_DATABASE = re.compile(r'/windows/appcompat/programs/inventory[^/]*\.db')
AMCACHE_HASHED_BYTES = 31457280
ARTIFACT = 'Amcache.hve (application inventory)'


def clean_sha1(value):
    # Amcache stores the SHA-1 as 44 hex characters: four zeros followed by the 40-character digest.
    # Returns the 40-character digest in lower case, or None when the value has another shape.
    text = str(value or '').strip().lower()
    if len(text) == 44 and text.startswith('0000'):
        text = text[4:]
    return text if len(text) == 40 and all(c in '0123456789abcdef' for c in text) else None



def to_int(value):
    # Sizes appear as integers or as decimal/hexadecimal text depending on the Windows build.
    # Anything else is returned as None rather than guessed.
    if isinstance(value, int):
        return value
    try:
        return int(str(value), 0)
    except (TypeError, ValueError):
        return None



def inventory_entries(hive, hive_path, errors, counts=None):
    # Entries of Root\InventoryApplicationFile: one key per file, named '<name>|<hash>'.
    # The key's last-write time is when Windows wrote the entry. 'counts' (a dict, when given) receives
    # the number of keys and of keys without a path value, which are not used and must not go unsaid.
    found = []
    counts = {} if counts is None else counts
    base = r'\Root\InventoryApplicationFile'
    keys = subkeys(hive, base, errors)
    counts['inventory_keys'], counts['without_path'] = len(keys), 0
    held = counts.setdefault('values_without_path', {})
    for key in keys:
        try:
            data = {v.name: v.value for v in key.iter_values(trim_values=False)}
        except Exception as exc:
            errors.append(f'{base}\\{key.name}: {exc}')
            continue
        path = data.get('LowerCaseLongPath')
        if not path:
            counts['without_path'] += 1
            # Which values such a key holds, by name, for the report: without them a layout of a newer build cannot be told
            # from a damaged value list (3.6.1, verification of the review of the team's 3.6.0 reports: 1,155 such keys).
            for name in data:
                held[name] = held.get(name, 0) + 1
            continue
        found.append({'layout': 'InventoryApplicationFile', 'path': path, 'image_path': normalize_path(path),
                      'name': data.get('Name'), 'sha1': clean_sha1(data.get('FileId')), 'size': to_int(data.get('Size')),
                      'link_date': data.get('LinkDate') or None, 'publisher': data.get('Publisher') or None,
                      'product': data.get('ProductName') or None, 'version': data.get('Version') or None,
                      'program_id': data.get('ProgramId') or None, 'file_reference': None,
                      'key_last_write_utc': filetime(key.header.last_modified),
                      'ref': registry_source(hive_path, f'{base}\\{key.name}', 'LowerCaseLongPath',
                                             filetime(key.header.last_modified))})
    return found



def legacy_entries(hive, hive_path, errors, counts=None):
    # Entries of Root\File\<volume GUID>\<file reference>: value 15 is the path, 101 the SHA-1,
    # 17 the file's last-modified time. The key name is the NTFS file reference in hexadecimal
    # (sequence number above the record number), which identifies the MFT record exactly.
    found = []
    counts = {} if counts is None else counts
    counts['legacy_keys'], counts['legacy_without_path'] = 0, 0
    held = counts.setdefault('values_without_path', {})
    base = r'\Root\File'
    for volume_key in subkeys(hive, base, errors):
        for key in subkeys(hive, f'{base}\\{volume_key.name}', errors):
            counts['legacy_keys'] += 1
            try:
                data = {v.name: v.value for v in key.iter_values(trim_values=False)}
            except Exception as exc:
                errors.append(f'{base}\\{volume_key.name}\\{key.name}: {exc}')
                continue
            path = data.get('15')
            if not path:
                counts['legacy_without_path'] += 1
                for name in data:
                    held[name] = held.get(name, 0) + 1
                continue
            try:
                reference = int(key.name, 16)
            except ValueError:
                reference = None
            found.append({'layout': 'File', 'path': path, 'image_path': normalize_path(path), 'name': path.replace('/', '\\').rsplit('\\', 1)[-1],
                          'sha1': clean_sha1(data.get('101')), 'size': to_int(data.get('6')), 'link_date': None,
                          'publisher': data.get('1') or None, 'product': data.get('0') or None, 'version': data.get('5') or None,
                          'program_id': data.get('100') or None, 'file_reference': str(reference) if reference is not None else None,
                          'file_modified_utc': filetime(to_int(data.get('17'))), 'volume_guid': volume_key.name,
                          'key_last_write_utc': filetime(key.header.last_modified),
                          'ref': registry_source(hive_path, f'{base}\\{volume_key.name}\\{key.name}', '15',
                                                 filetime(key.header.last_modified))})
    return found



def parse_amcache(hive, hive_path='/Windows/AppCompat/Programs/Amcache.hve', counts=None):
    # Read both layouts from an opened hive: (entries, read errors).
    # A hive may hold both at once (a system upgraded across Windows versions). 'counts' (a dict, when
    # given) receives what was found besides the entries: keys per layout, keys without a path value,
    # and the keys directly under Root, so that an empty result can say what the hive held.
    errors = []
    counts = {} if counts is None else counts
    entries = inventory_entries(hive, hive_path, errors, counts) + legacy_entries(hive, hive_path, errors, counts)
    counts['root_keys'] = len(subkeys(hive, r'\Root', errors))
    try:
        hive.get_key(r'\Root')
        counts['root_present'] = True
    except Exception:
        counts['root_present'] = False                # a hive without a Root key is not an empty Root (3.6)
    return entries, errors



def inventory_databases(volume):
    # The allocated Inventory*.db files beside Amcache.hve: some recent Windows 11 builds keep there the inventory the
    # Root\Inventory* keys held (AmcacheParser 2026.10 documents it for 26H1/26H2; DLEAPP PR #710 saw them on build 26200).
    found = set()
    for path, inodes in volume['path_index'].items():
        if INVENTORY_DATABASE.fullmatch(path):
            found.update(p for i in inodes if volume['records'][i].get('allocated')
                         for p in volume['paths'].get(i, []) if p.casefold() == path)
    return sorted(found)



def amcache_sha1(volume, inode):
    # SHA-1 of the first 31,457,280 bytes of a file's content, the quantity Amcache stores.
    # For files up to that size it is the SHA-1 of the whole file.
    handle = volume['fs'].open_meta(inode=inode)
    size = min(int(handle.info.meta.size), AMCACHE_HASHED_BYTES)
    digest, offset = hashlib.sha1(), 0
    while offset < size:
        block = handle.read_random(offset, min(CHUNK, size - offset))
        if not block:
            raise OSError(f'short read at byte {offset}')
        digest.update(block)
        offset += len(block)
    return digest.hexdigest()



def collect_amcache(volume):
    # Read Amcache.hve once per volume and record the outcome as an artifact state.
    # Returns {'status', 'entries', 'by_path'}; 'by_path' maps a lower-case image path to its entries.
    cached = volume.get('_amcache')
    if cached is not None:
        return cached
    result = {'status': 'unavailable', 'entries': [], 'by_path': {}}
    source = 'image:/Windows/AppCompat/Programs/Amcache.hve'
    inode = find_hive(volume, AMCACHE_PATHS)
    databases = inventory_databases(volume)
    named = ', '.join(p.rsplit('/', 1)[-1] for p in databases)
    if inode is None:
        # The inventory may be kept in the databases alone (review of the 3.6 Amcache change: they were named only beside
        # a hive that could be read, and a volume with the databases and no hive read as 'absent', coverage full).
        if databases:
            # The source cited is what is there - the databases - not the missing hive (review of the 3.6 fixes).
            record_status(volume, ARTIFACT, 'unsupported', f'no Amcache.hve on this volume; {len(databases)} inventory database(s) '
                          f'(Inventory*.db) hold the application inventory and are not read by this build: {named}',
                          source='image:/Windows/AppCompat/Programs/Inventory*.db')
        else:
            record_status(volume, ARTIFACT, 'absent', 'no Amcache.hve on this volume', source=source)
    else:
        hive, header = load_hive(volume, inode, ARTIFACT, source)
        if hive is None and databases:
            record_status(volume, ARTIFACT, 'unsupported', f'{len(databases)} inventory database(s) (Inventory*.db) beside the hive '
                          f'are not read by this build either: {named}',
                          source='image:/Windows/AppCompat/Programs/Inventory*.db')
        if hive is not None:
            counts = {}
            try:
                entries, errors = parse_amcache(hive, volume['paths'][inode][0], counts)
            except Exception as exc:
                # The databases beside the hive are named here as well (review of the 3.6 fixes: only a hive that loaded
                # and parsed, or one that did not load, had them named).
                record_status(volume, ARTIFACT, 'parse_failed', str(exc) + (
                    f'; {len(databases)} inventory database(s) beside the hive (Inventory*.db) are not read by this build '
                    f'either: {named}' if databases else ''), source=source)
            else:
                entries.sort(key=lambda e: (e['image_path'].casefold(), e['key_last_write_utc'] or '', e['layout']))
                result.update(status='parsed', entries=entries)
                for entry in entries:
                    result['by_path'].setdefault(entry['image_path'].casefold(), []).append(entry)
                # Say what the hive held, so "0 file entries" is never read as "the inventory is empty" when it is not.
                root = (f"{counts['root_keys']} key(s) directly under Root" if counts.get('root_present', True) else
                        'no Root key')
                detail = (f"{len(entries)} file entr(ies); Root\\InventoryApplicationFile {counts['inventory_keys']} key(s), "
                          f"Root\\File {counts['legacy_keys']} key(s), {root}; "
                          f"hive data {(header or {}).get('declared_size', 0) // 1024} KiB")
                if not entries and not counts['inventory_keys'] and not counts['legacy_keys']:
                    # Other causes of an empty inventory than this build (review of the 3.6 Amcache change).
                    detail += ('; a hive without file keys can also mean that inventory collection was turned off by policy or '
                               'has not run on this system')
                problems = [f'key could not be read ({e})' for e in errors]
                skipped = counts['without_path'] + counts['legacy_without_path']
                if skipped:
                    # Not attributed to one Windows build: a damaged value list reads the same (review of the 3.6 change). The
                    # names of the values those keys hold are given, most frequent first (3.6.1).
                    held = sorted((counts.get('values_without_path') or {}).items(), key=lambda item: (-item[1], item[0]))
                    values = ('the values they hold: ' + ', '.join(f'{name} ({number})' for name, number in held[:12])
                              + (f' and {len(held) - 12} more' if len(held) > 12 else '') + '; ' if held else 'they hold no value; ')
                    # 3.7 (audit of the team's 3.6.1 reports, AU18): which value holds the path in each layout, and that the
                    # hive itself was read in full - what is not used is these keys, and what is not read is the databases.
                    problems.append(f'the hive was read in full, but {skipped} file key(s) hold no readable path (the value '
                                    "LowerCaseLongPath; in the older Root\\File layout the value named '15') and were not used "
                                    f'({values}some recent Windows 11 builds keep entries with FileId and ProgramId only, the '
                                    'rest of the inventory being in the Inventory*.db databases; a damaged value list reads the same)')
                if databases:
                    problems.append(f'{len(databases)} inventory database(s) beside the hive (Inventory*.db, which some recent '
                                    f'Windows 11 builds use) are not read by this build: {named}')
                hive_outcome(volume, ARTIFACT, source, header, bool(entries), detail, errors=problems)
    volume['_amcache'] = result
    return result
