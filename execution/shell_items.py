"""Shortcut files (.lnk) and Jump Lists: records that a file was opened through the shell or an
application.

A shortcut in a user's Recent folder is written when a file is opened through Explorer or a common
file dialog. It keeps the target's path, size, timestamps and volume serial as they were then and,
inside the item list, the NTFS file reference (record and sequence number) of the target and of each
folder above it - which identifies the MFT record even after later renames. Jump Lists
(*.automaticDestinations-ms, *.customDestinations-ms) hold the same shortcuts per application, with
the time the application last recorded the item and, on Windows 10 and later, a use count.

These are interaction records (see core.capability, 'lnk' and 'jump_list'): they show that a file was
opened, not who opened it or where it came from.
"""
from __future__ import annotations

import re
import struct
import warnings
from datetime import datetime, timezone
from core.cfb import NOSTREAM, cfb_children, cfb_read, parse_cfb
from core.image_reader import read_artifact
from core.sources import file_source
from core.status import record_status
from datetime import timedelta
from core.utils import filetime, normalize_path, parse_time, warn
try:
    from LnkParse3.lnk_file import LnkFile
except ImportError:
    LnkFile = None

LNK_HEADER = b'L\x00\x00\x00\x01\x14\x02\x00\x00\x00\x00\x00\xc0\x00\x00\x00\x00\x00\x00F'
EXTENSION_SIGNATURE = b'\x04\x00\xef\xbe'
AUTOMATIC = re.compile(r'/users/([^/]+)/appdata/roaming/microsoft/windows/recent/automaticdestinations/([0-9a-f]+)\.automaticdestinations-ms$')
CUSTOM = re.compile(r'/users/([^/]+)/appdata/roaming/microsoft/windows/recent/customdestinations/([0-9a-f]+)\.customdestinations-ms$')
# Application identifiers of common programs (the first part of a Jump List file name).
APP_IDS = {'f01b4d95cf55d32a': 'Windows Explorer', '5f7b5f1e01b83767': 'Windows Explorer (Quick Access)',
           '9b9cdc69c1c24e2b': 'Notepad', '1b4dd67f29cb1962': 'Windows Explorer (pinned and recent)',
           '5d696d521de238c3': 'Google Chrome', '9d1f905ce5044aee': 'Microsoft Edge', '6824f4a902c78fbd': 'Mozilla Firefox',
           'a7bd71699cd38d1c': 'Microsoft Word', 'b8ab77100df80ab2': 'Microsoft Excel', 'be71009ff8bb02a2': 'Microsoft Outlook',
           '23646679aaccfae0': 'Adobe Reader', 'b74736c2bd8cc8a5': 'WinZip', '290532160612e071': 'WinRAR',
           'c7a4093872176c74': 'Paint'}
MAX_LNK_BYTES, MAX_JUMP_LIST_BYTES = 4 * 1024 * 1024, 64 * 1024 * 1024
# DestList format versions whose layout is published: 1 (Windows 7 and 8), 2 to 4 (Windows 10) and 6 (Windows 11).
# No public description of a version 5 or of one above 6 exists; such a list is refused, not read with a guess.
DESTLIST_VERSIONS = (1, 2, 3, 4, 6)
# Streams of an automatic-destinations list other than its numbered shortcut streams: the DestList and, from Windows 10
# on, the list's own property store, which holds no item (Eric Zimmerman's JumpList library, AutomaticDestination.cs;
# Yamato Security's ys-jump-lists-parser, src/automatic.rs).
LIST_STREAMS = ('destlist', 'destlistpropertystore')


def dos_time(value):
    # A FAT date/time pair as stored in shell items (date in the low word, 2-second resolution, UTC).
    # Returns an ISO string, or None for the empty value or a value that is not a real date and time.
    date, time = value & 0xFFFF, value >> 16
    if not value:
        return None
    try:
        moment = datetime(1980 + (date >> 9), (date >> 5) & 15, date & 31, time >> 11, (time >> 5) & 63, (time & 31) * 2,
                          tzinfo=timezone.utc)
    except ValueError:
        return None
    return moment.isoformat()



def extension_blocks(data):
    # Every 0xBEEF0004 extension block in a shortcut: the long name of one path component with its
    # FAT creation/access times and, from block version 7 (Windows Vista) on, the NTFS file reference
    # of that component. Blocks that do not parse cleanly are skipped, never guessed at.
    found, start = [], 0
    while True:
        at = data.find(EXTENSION_SIGNATURE, start)
        if at < 4:
            if at < 0:
                break
            start = at + 1
            continue
        start = at + 1
        base = at - 4
        size, version = struct.unpack_from('<HH', data, base)
        if size < 20 or base + size > len(data) or version < 3 or version > 12:
            continue
        created, accessed = struct.unpack_from('<II', data, base + 8)
        record = sequence = None
        if version >= 7:
            if size < 46:
                continue
            reference = struct.unpack_from('<Q', data, base + 20)[0]
            record, sequence = reference & ((1 << 48) - 1), reference >> 48
            name_at = base + {7: 38, 8: 42}.get(version, 46)
        else:
            name_at = base + 20
        end = name_at
        while end + 1 < base + size and data[end:end + 2] != b'\0\0':
            end += 2
        name = data[name_at:end].decode('utf-16-le', 'replace')
        if not name or any(ord(c) < 32 for c in name):
            continue
        found.append({'name': name, 'record': record or None, 'sequence': sequence if record else None,
                      'created_utc': dos_time(created), 'accessed_utc': dos_time(accessed), 'block_version': version})
    return found



def parse_lnk(data):
    # Read one shortcut: target path, size, timestamps, volume, machine name and the file references
    # of the path components. LnkParse3 reads the documented structures; the extension blocks, which
    # it does not expose, are read by extension_blocks(). Returns (record, parser warnings).
    if LnkFile is None:
        raise RuntimeError('LnkParse3 is not installed')
    if len(data) < 76 or data[:20] != LNK_HEADER:
        raise ValueError('not a shortcut file (header missing)')
    with warnings.catch_warnings(record=True) as messages:
        warnings.simplefilter('always')
        try:
            parsed = LnkFile(indata=data).get_json()
        except ValueError:
            raise
        except Exception as exc:
            # The library met something in a damaged shortcut that it does not handle itself (found by the
            # malformed-input test of 3.4: "RuntimeError: generator raised StopIteration" from inside it). For
            # the tool that is a shortcut it cannot read, like any other damage, and it says so in the one
            # way every caller understands.
            raise ValueError(f'the shortcut is damaged or of a form the reader does not handle ({type(exc).__name__}: {exc})') from exc
    header, info, extra = parsed.get('header') or {}, parsed.get('link_info') or {}, parsed.get('extra') or {}
    location = info.get('location_info') or {}
    base = info.get('local_base_path_unicode') or info.get('local_base_path')
    suffix = info.get('common_path_suffix_unicode') or info.get('common_path_suffix') or ''
    target = None
    if isinstance(base, str) and base:
        target = base.rstrip('\0')
        if suffix and not target.casefold().endswith(suffix.casefold()):
            target = target.rstrip('\\') + '\\' + suffix.strip('\\')
    network = location.get('net_name_unicode') or location.get('net_name')
    if target is None and isinstance(network, str) and network:
        target = network.rstrip('\\') + ('\\' + suffix.strip('\\') if suffix else '')
    blocks = extension_blocks(data)
    tracker = extra.get('DISTRIBUTED_LINK_TRACKER_BLOCK') or {}
    # Some shortcuts name their target only through an environment variable ('%windir%\\...'). That is
    # reported as written; it is not expanded, because the variable's value on the system is not known here.
    variable = extra.get('ENVIRONMENTAL_VARIABLES_LOCATION_BLOCK') or {}
    unexpanded = variable.get('target_unicode') or variable.get('target_ansi')
    serial = location.get('drive_serial_number')
    last = blocks[-1] if blocks else {}
    local = bool(target and re.match(r'^[A-Za-z]:\\', target))
    return {'target_path': target, 'image_path': normalize_path(target) if local else None,
            'drive_letter': target[:2].upper() if local else None, 'network_path': bool(target and target.startswith('\\\\')),
            'drive_type': location.get('drive_type'), 'removable': location.get('r_drive_type') == 2,
            'volume_serial': serial.lower() if isinstance(serial, str) else (f'0x{serial:08x}' if isinstance(serial, int) else None),
            'volume_label': location.get('volume_label_unicode') or location.get('volume_label') or None,
            'target_size': header.get('file_size'), 'target_created_utc': iso(header.get('creation_time')),
            'target_modified_utc': iso(header.get('modified_time')), 'target_accessed_utc': iso(header.get('accessed_time')),
            'relative_path': (parsed.get('data') or {}).get('relative_path'),
            'arguments': (parsed.get('data') or {}).get('command_line_arguments'),
            'machine_id': tracker.get('machine_identifier'),
            'environment_path': unexpanded.rstrip('\0') if isinstance(unexpanded, str) and unexpanded.strip('\0') else None,
            'file_reference': (str((last['sequence'] << 48) | last['record']) if last.get('record') else None),
            'components': blocks}, [str(m.message) for m in messages]



def iso(value):
    # LnkParse3 returns datetimes (or their text form); give back an ISO UTC string or None.
    # The year-1601 placeholder that stands for "not set" becomes None.
    if not value:
        return None
    text = filetime(value) if not isinstance(value, str) else value.replace(' ', 'T', 1)
    return None if not text or text.startswith('1601-') else text



def parse_destlist(data):
    # Decode the DestList stream of an automatic-destinations Jump List: the list header and one record
    # per item with its entry number (the name of the stream that holds the shortcut), the last time the
    # application recorded the item, whether it is pinned and, from Windows 10 on, a use count.
    # Layout (libyal dtformats, "Jump lists format"): a 32-byte header; per entry 114 fixed bytes in version 1 and
    # 130 from version 2 on, the last two holding the path's length in characters; then the UTF-16 path; then,
    # from version 2 on, the 32-bit size of the entry's own property store and the store itself (Eric Zimmerman's
    # JumpList library, Yamato Security's ys-jump-lists-parser; libyal calls these 4 bytes unknown). The same two
    # parsers read version 6 (Windows 11) with the version 2 layout; checked in 3.5 on a public version-6 list.
    # A stream of 0 bytes is a list without items (libyal dtformats: it "can be 0 of bytes in size if the file is
    # empty"; plaso and JLECmd read it so); until 3.5 it was reported as damage. 1 to 31 bytes are damage.
    # 'data_after_entries' counts the bytes, not all zero, that follow the entries the header declares: the parsers
    # named above read entries to the end of the stream, so a header count that was lowered would hide the rest
    # (review of 3.5; parse_automatic reports it).
    if not data:
        return {'version': None, 'declared_entries': 0, 'entries': [], 'data_after_entries': 0}
    if len(data) < 32:
        raise ValueError('DestList stream is too short')
    version, count = struct.unpack_from('<II', data, 0)
    if version not in DESTLIST_VERSIONS:
        raise ValueError(f'DestList version {version} is not supported')
    fixed = 114 if version == 1 else 130
    entries, pos = [], 32
    while pos + fixed <= len(data) and len(entries) < count:
        number = struct.unpack_from('<I', data, pos + 88)[0]
        accessed = struct.unpack_from('<Q', data, pos + 100)[0]
        pin = struct.unpack_from('<i', data, pos + 108)[0]
        uses = struct.unpack_from('<I', data, pos + 116)[0] if version >= 2 else None
        length = struct.unpack_from('<H', data, pos + fixed - 2)[0]
        end = pos + fixed + length * 2
        if end > len(data):
            raise ValueError(f'DestList entry {len(entries)} runs past the end of the stream')
        following = end
        if version >= 2:
            # The property store is skipped by its size (its content is not read). Until 3.5 exactly 4 bytes were
            # skipped, so after an entry with a store the next entry was read from inside the store.
            if end + 4 > len(data):
                raise ValueError(f'DestList entry {len(entries)} runs past the end of the stream')
            following = end + 4 + struct.unpack_from('<I', data, end)[0]
            if following > len(data):
                raise ValueError(f'DestList entry {len(entries)}: its property store runs past the end of the stream')
        entries.append({'entry_number': number, 'path': data[pos + fixed:end].decode('utf-16-le', 'replace'),
                        'last_access_utc': filetime(accessed), 'pinned': pin != -1, 'access_count': uses,
                        'hostname': data[pos + 72:pos + 88].split(b'\0', 1)[0].decode('ascii', 'replace')})
        pos = following
    after = data[pos:] if len(entries) >= count else b''
    return {'version': version, 'declared_entries': count, 'entries': entries,
            'data_after_entries': len(after) if after.strip(b'\0') else 0}



def directory_damage(cfb):
    # What a walk of the directory tree from the root would pass over without a word: links that point past the end
    # of the directory (cfb_children skips them), and entries in use (of any type but 0, unused) that no link reaches.
    # A compound file keeps every stream and storage in the tree of its parent, and an unused entry is all zeros but
    # its links ([MS-CFB] 2.6.3, 2.6.4), so either is damage - which a reader that walks the tree (this one, olefile)
    # would otherwise take for a file without those streams: for a Jump List, an empty list (3.6).
    entries, reached, pending, outside = cfb['entries'], {0}, [cfb['entries'][0]['child']], 0
    while pending:
        index = pending.pop()
        if index == NOSTREAM or index in reached:
            continue
        if index >= len(entries):
            outside += 1
            continue
        reached.add(index)
        entry = entries[index]
        pending += [entry['left'], entry['right']] + ([entry['child']] if entry['type'] in (1, 5) else [])
    lost = [entry for entry in entries if entry['type'] != 0 and entry['index'] not in reached]
    found = [f"{outside} link(s) of its tree point past the end of the directory"] if outside else []
    if lost:
        found.append(f"{len(lost)} entr(ies) in use outside its tree ({', '.join(repr(entry['name']) for entry in lost[:3])}"
                     f"{', ...' if len(lost) > 3 else ''})")
    return found



def read_unlisted(cfb, streams, names):
    # Read numbered streams as shortcuts without the DestList data of an entry (no time of last use, pin state or use
    # count), in the order of their numbers. Returns (items, problems); a stream that is not a shortcut is a problem.
    items, problems = [], []
    for name in sorted(names, key=lambda name: int(name, 16)):
        try:
            link, _ = parse_lnk(cfb_read(cfb, streams[name]))
        except Exception as exc:
            problems.append(f'stream {name}: {exc}')
            continue
        items.append(dict(link, entry_number=int(name, 16), last_access_utc=None, pinned=None, access_count=None,
                          hostname=None, listed_path=None, not_in_destlist=True))
    return items, problems



def read_without_destlist(cfb, streams, shortcuts, unknown):
    # A list without a DestList stream. With no shortcut stream it holds no item: an empty list (Eric Zimmerman's
    # JumpList library reads it as "no DestList entries", Yamato Security's ys-jump-lists-parser as an empty list).
    # Shortcut streams are read as JLECmd --withDir and ys-jump-lists-parser read streams no DestList entry names: the
    # target is known, the time the application last recorded the item, its pin state and use count are not - which
    # is the problem reported. Until 3.6 the file was refused ("Jump List has no DestList stream") and its shortcuts lost.
    problems = []
    items, unreadable = read_unlisted(cfb, streams, shortcuts)
    if shortcuts:
        # Counted after reading: a numbered stream need not be a shortcut (review of the 3.6 Jump Lists).
        problems.append(f'no DestList stream: {len(items)} of {len(shortcuts)} numbered stream(s) read as shortcuts, without the '
                        'time of last use, pin state and use count')
    problems += unreadable
    if unknown:
        problems.append(f"{len(unknown)} entr(ies) of no published Jump List purpose not read ({', '.join(map(repr, unknown[:3]))}"
                        f"{', ...' if len(unknown) > 3 else ''})")
    return items, problems, None



def parse_automatic(data):
    # Read an automatic-destinations Jump List (an OLE compound file): the DestList records joined with
    # the shortcut held in the stream named after each entry number. Returns (items, problems, DestList version);
    # a list without items (an empty DestList stream, and no shortcut stream beside it) gives ([], [], None).
    cfb = parse_cfb(data)
    streams = cfb_children(cfb, 0)
    by_name = {name.casefold(): entry for name, entry in streams.items()}
    # A damaged tree hides streams. Checked for every list (review of the 3.6 Jump Lists: only a list without a DestList
    # was checked, so streams hidden beside a DestList were lost without a problem being reported).
    damage = directory_damage(cfb)
    if 'destlist' not in by_name:
        # 3.6 (verification of the review of 3.5.0): no reference parser refuses such a file - Eric Zimmerman's library
        # and JLECmd, plaso, Velociraptor, dissect, artemis and ys-jump-lists-parser all read it - and 3.5.0 lost its
        # shortcuts with it ("Jump List has no DestList stream", four files on the team's image). A damaged tree hides
        # streams, the DestList among them, so it is checked first. (With the DestList found, a shortcut stream the tree
        # hides is reported by its entry, as before.)
        if damage:
            raise ValueError(f"the compound file's directory is damaged: {'; '.join(damage)}")
        numbered = [name for name, entry in streams.items() if entry['type'] == 2 and re.fullmatch(r'[0-9a-f]+', name, re.IGNORECASE)]
        unknown = sorted(name for name in streams if name not in numbered and name.casefold() not in LIST_STREAMS)
        return read_without_destlist(cfb, streams, numbered, unknown)
    if by_name['destlist']['type'] != 2:
        # Read as an empty list until the review of 3.5: cfb_read gives b'' for an entry that is not a stream.
        raise ValueError(f"the DestList entry is not a stream (type {by_name['destlist']['type']})")
    listing = parse_destlist(cfb_read(cfb, by_name['destlist']))
    shortcuts = sorted(name for name, entry in streams.items() if entry['type'] == 2 and re.fullmatch(r'[0-9a-f]+', name, re.IGNORECASE))
    if listing['version'] is None and shortcuts:
        # An empty DestList beside shortcut streams is a damaged list, not an empty one (review of 3.5: its shortcuts
        # were dropped without a word, as 3.4.1 did not; real empty lists hold the DestList stream alone).
        raise ValueError(f"the DestList stream is empty but the file holds {len(shortcuts)} shortcut stream(s) "
                         f"({', '.join(shortcuts[:3])}{', ...' if len(shortcuts) > 3 else ''}): the list is damaged")
    if listing['version'] is None and damage:
        # An empty DestList in a damaged tree is not an empty list: the shortcut streams may be the ones the tree hides.
        raise ValueError(f"the DestList stream is empty and the compound file's directory is damaged: {'; '.join(damage)}")
    items, problems = [], []
    if damage:
        problems.append(f"the compound file's directory is damaged: {'; '.join(damage)} - streams outside its tree are not read")
    # A list cut off at the end of an entry reads without an error; its header still says how many entries it has
    # (3.5: until then the missing ones were lost without a word). The other way round, data after the declared
    # entries is reported too: a header count that was lowered hides the entries after it (review of 3.5).
    if len(listing['entries']) < listing['declared_entries']:
        problems.append(f"the DestList declares {listing['declared_entries']} entries but holds {len(listing['entries'])}: the "
                        'rest of the list is missing (cut off or damaged)')
    if listing['data_after_entries']:
        problems.append(f"the DestList holds {listing['data_after_entries']} byte(s) after its {listing['declared_entries']} declared "
                        'entries: its header count may be damaged, and entries there are not read')
    for record in listing['entries']:
        stream = by_name.get(format(record['entry_number'], 'x'))
        link = {}
        if stream is None:
            problems.append(f"entry {record['entry_number']}: shortcut stream missing")
        else:
            try:
                link, _ = parse_lnk(cfb_read(cfb, stream))
            except Exception as exc:
                problems.append(f"entry {record['entry_number']}: {exc}")
        items.append(dict(link, **{k: record[k] for k in ('entry_number', 'last_access_utc', 'pinned', 'access_count', 'hostname')},
                          listed_path=record['path'], target_path=link.get('target_path') or record['path'],
                          image_path=link.get('image_path') or (normalize_path(record['path'])
                                                                if re.match(r'^[A-Za-z]:\\', record['path']) else None)))
    # 3.6 (verification of the review of 3.5.0): shortcut streams that no DestList entry names - left behind by removed
    # entries - were passed over without a word; a shortcut to the examined file could be among them. They are read as
    # items without DestList data (JLECmd warns of them and reads them with --withDir). Streams of no known purpose are a
    # problem: they are not read.
    named = {format(record['entry_number'], 'x') for record in listing['entries']}
    extra, unreadable = read_unlisted(cfb, streams, [name for name in shortcuts if name.casefold() not in named])
    items += extra
    problems += unreadable
    unknown = sorted(name for name in streams if name not in shortcuts and name.casefold() not in LIST_STREAMS)
    if unknown:
        problems.append(f"{len(unknown)} entr(ies) of no published Jump List purpose not read ({', '.join(map(repr, unknown[:3]))}"
                        f"{', ...' if len(unknown) > 3 else ''})")
    return items, problems, listing['version']



def parse_custom(data):
    # Read a custom-destinations Jump List: a sequence of shortcuts written by the application itself.
    # Each shortcut is found by its header; a piece that does not parse is reported, not skipped silently.
    starts, at = [], data.find(LNK_HEADER)
    while at >= 0:
        starts.append(at)
        at = data.find(LNK_HEADER, at + 1)
    items, problems = [], []
    for index, begin in enumerate(starts):
        end = starts[index + 1] if index + 1 < len(starts) else len(data)
        try:
            link, _ = parse_lnk(data[begin:end])
            items.append(dict(link, entry_number=index, last_access_utc=None, pinned=None, access_count=None))
        except Exception as exc:
            problems.append(f'shortcut at offset {begin}: {exc}')
    return items, problems



def load_lnk(volume, inode):
    # Parse one shortcut file from the image, once per run: (record, parser warnings) or raises.
    # The USB context scan and the interaction collector both use this, so a shortcut is read once.
    cache = volume.setdefault('_lnk_cache', {})
    if inode not in cache:
        try:
            cache[inode] = parse_lnk(read_artifact(volume, inode, max_size=MAX_LNK_BYTES))
        except Exception as exc:
            cache[inode] = exc
    if isinstance(cache[inode], Exception):
        raise cache[inode]
    return cache[inode]



def collect_shell_items(volume):
    # Read every shortcut and Jump List on the volume once: {'items': [...], 'by_path', 'by_reference'}.
    # Each item says which file was opened, through what, and when; outcomes are recorded as artifact states.
    cached = volume.get('_shell_items')
    if cached is not None:
        return cached
    result = {'items': [], 'by_path': {}, 'by_reference': {}, 'status': 'unavailable'}
    if LnkFile is None:
        record_status(volume, 'Jump Lists', 'unsupported', 'LnkParse3 is not installed (python -m pip install LnkParse3)')
        volume['_shell_items'] = result
        return result
    counts = {'lnk': 0, 'lnk_failed': 0, 'lists': 0, 'lists_failed': 0, 'list_items': 0, 'list_problems': 0}
    examples = []
    for inode in sorted(volume['paths']):
        rec = volume['records'][inode]
        for path in volume['paths'][inode]:
            lowered = path.casefold()
            if not rec.get('allocated') or rec.get('directory'):
                continue
            if lowered.endswith('.lnk'):
                read_shortcut(volume, inode, path, rec, result, counts)
                break
            match = AUTOMATIC.search(lowered) or CUSTOM.search(lowered)
            if match:
                read_jump_list(volume, inode, path, rec, match, lowered.endswith('.automaticdestinations-ms'), result, counts, examples)
                break
    for item in result['items']:
        if item.get('image_path'):
            result['by_path'].setdefault(item['image_path'].casefold(), []).append(item)
        if item.get('file_reference'):
            result['by_reference'].setdefault(item['file_reference'], []).append(item)
    detail = f"{counts['lists']} Jump List file(s) read, {counts['list_items']} item(s)" + (
        f" ({counts['unlisted']} of them from shortcut streams no DestList entry names, without the time of last use)"
        if counts.get('unlisted') else '')
    if not counts['lists'] and not counts['lists_failed']:
        record_status(volume, 'Jump Lists', 'absent', 'no automatic or custom destinations files under any user profile')
    elif counts['lists_failed'] or counts['list_problems']:
        # Problems, not items (review of 3.5): one problem can stand for many items, as a list cut off after 2 of 30.
        # Every file not read is named, as the archive search names its archives (3.6: the detail names three, and the
        # fourth unread list of the team's image was in no output).
        record_status(volume, 'Jump Lists', 'incomplete', jump_list_detail(counts, examples),
                      unexamined=result.get('lists_not_read', [])[:200] or None,
                      unexamined_total=len(result.get('lists_not_read', [])) or None)
        warn(volume, 'Some Jump List data could not be read; items recorded only there are missing.')
    else:
        record_status(volume, 'Jump Lists', 'analysed' if counts['list_items'] else 'analysed_no_results', detail)
    result['status'] = 'parsed'
    result['counts'] = counts
    volume['_shell_items'] = result
    return result



def jump_list_detail(counts, examples):
    # The detail of a Jump Lists source read in part: what was read, how many files failed and how many problems the
    # files read hold, with the first three named - and how many more there are (3.6: until then the list stopped at
    # three without a word; the team's report named 3 of its 4 unread files).
    # 'more' counts what is not named: every file not read and every problem, of which the examples hold at most two a
    # file (review of the 3.6 Jump Lists: the examples kept were counted, not the problems).
    shown = examples[:3]
    more = counts['lists_failed'] + counts['list_problems'] - len(shown)
    named = '; '.join(shown) + (f'; and {more} more' if more > 0 else '')
    unlisted = (f" ({counts['unlisted']} of them from shortcut streams no DestList entry names, without the time of last use)"
                if counts.get('unlisted') else '')
    return (f"{counts['lists']} Jump List file(s) read, {counts['list_items']} item(s){unlisted}; {counts['lists_failed']} file(s) "
            f"could not be read, {counts['list_problems']} problem(s) in the files read ({named})")



def read_shortcut(volume, inode, path, rec, result, counts):
    # Add one .lnk file to the collection. The shortcut's own creation and modification times are the
    # first and the latest time the shell recorded the target being opened through it.
    try:
        link, _ = load_lnk(volume, inode)
    except Exception:
        counts['lnk_failed'] += 1
        return
    counts['lnk'] += 1
    times = rec.get('si_times') or {}
    result['items'].append(dict(link, kind='shortcut', source_path=path, source_reference=rec['reference'],
                                application=None, shortcut_created_utc=times.get('created'),
                                shortcut_modified_utc=times.get('modified'), last_access_utc=times.get('modified'),
                                ref=file_source('lnk', path, rec['reference'], target=link.get('target_path'),
                                                timestamp_utc=times.get('modified'))))



def read_jump_list(volume, inode, path, rec, match, automatic, result, counts, examples):
    # Add the items of one Jump List file. The application is named when its identifier is a known one;
    # otherwise the identifier itself is kept so it can be looked up.
    app_id = match.group(2)
    try:
        data = read_artifact(volume, inode, max_size=MAX_JUMP_LIST_BYTES)
        if automatic:
            items, problems, _ = parse_automatic(data)
        else:
            items, problems = parse_custom(data)
    except Exception as exc:
        counts['lists_failed'] += 1
        examples.append(f"{path.rsplit('/', 1)[-1]}: {exc}")
        # When the file was last written dates the moment the list was emptied or damaged (3.6, verification of the review
        # of 3.5.0: the team's Quick Access list was among those not read).
        written = (rec.get('si_times') or {}).get('modified')
        result.setdefault('lists_not_read', []).append({'path': path, 'reason': str(exc) + (f' (file last written {written})'
                                                                                             if written else ''),
                                                        'modified_utc': written, 'allocated': bool(rec.get('allocated', True))})
        return
    counts['lists'] += 1
    counts['list_items'] += len(items)
    counts['unlisted'] = counts.get('unlisted', 0) + sum(1 for item in items if item.get('not_in_destlist'))
    counts['list_problems'] += len(problems)
    examples += [f"{path.rsplit('/', 1)[-1]}: {p}" for p in problems[:2]]
    for item in items:
        result['items'].append(dict(item, kind='jump list (automatic)' if automatic else 'jump list (custom)',
                                    source_path=path, source_reference=rec['reference'], app_id=app_id,
                                    application=APP_IDS.get(app_id) or f'application {app_id}', user=match.group(1),
                                    ref=file_source('jump_list', path, rec['reference'], offset=item.get('entry_number'),
                                                    target=item.get('target_path'), app_id=app_id,
                                                    timestamp_utc=item.get('last_access_utc'))))



def on_volume(item, about):
    # Can a shortcut or Jump List entry mean a file on the volume described by 'about' (drive letter,
    # low half of the NTFS serial)? It cannot when it stores another volume serial, or - without a
    # serial - names another drive letter. Where neither is known the record is not excluded.
    if not about:
        return True
    serial = (item.get('volume_serial') or '').casefold().replace('0x', '')
    if serial and about.get('serial'):
        return serial.rjust(8, '0') == about['serial']
    match = re.match(r'^([A-Za-z]):', item.get('target_path') or item.get('path') or '')
    if match and about.get('letter'):
        return match.group(1).upper() == about['letter']
    return True



def volume_verified(item, about):
    # Is the volume a shortcut or Jump List entry means KNOWN to be the volume described by 'about'? It is
    # when the entry stores that volume's serial number, or - without a stored serial - names the volume's
    # drive letter. An entry that states neither, or a volume of which neither is known, is not verified:
    # it may mean the file, and it may mean a file of the same path or record number on another volume.
    if not about:
        return False
    serial = (item.get('volume_serial') or '').casefold().replace('0x', '')
    if serial and about.get('serial'):
        return serial.rjust(8, '0') == about['serial']
    match = re.match(r'^([A-Za-z]):', item.get('target_path') or item.get('path') or '')
    return bool(match and about.get('letter') and match.group(1).upper() == about['letter'])



# A record's times and the times a file had a path are compared with this tolerance (shell and journal times of one moment
# differ by milliseconds; the same 2 s the download side allows).
HELD_TOLERANCE = timedelta(seconds=2)


def items_for(shell, paths, reference, about=None, spans=None, left_out=None):
    # Interaction records that concern one file: those whose stored NTFS file reference equals the
    # file's (the strongest tie - it survives renames), and those that name one of its paths.
    # Each record is returned once, marked with how it was matched. With 'about' (the file's volume)
    # a record that means a file on another volume is left out: record numbers and paths repeat.
    # Each record says whether its volume is verified ('volume_verified', see above). A match by the
    # record number alone needs a verified volume (review of 3.3.0, finding F): the same number on a volume
    # that cannot be told apart is no match at all. A match by path on an unverified volume is returned and
    # marked; callers that draw a conclusion from a tie use only the verified ones.
    # 3.7 (audit of the team's 3.6.1 reports): a record found by path that concerns another file at that path - it stores
    # another file's reference, or none of its times lies in the time this file had the path ('spans', from the journal)
    # - is left out, and added to 'left_out' when a list is given (a Recent shortcut of an earlier bundle.zip was shown
    # as opens of the one traced). One whose first time lies outside is kept and marked 'created_for_another_file'.
    found, seen = [], set()
    for item in shell['by_reference'].get(str(reference), []) if reference else []:
        if on_volume(item, about) and (about is None or volume_verified(item, about)):
            seen.add(id(item))
            found.append(dict(item, matched_by='file reference', volume_verified=about is not None))
    for path in paths or []:
        for item in shell['by_path'].get(path.casefold(), []):
            if id(item) in seen or not on_volume(item, about):
                continue
            seen.add(id(item))
            why = other_file(item, reference, spans, path)
            if why:
                if left_out is not None:
                    left_out.append(dict(item, matched_by='path', not_this_file=why))
                continue
            first = parse_time(item.get('shortcut_created_utc'))
            found.append(dict(item, matched_by='path', volume_verified=volume_verified(item, about),
                              created_for_another_file=bool(first and held_spans_of(spans, path)
                                                            and not within(first, held_spans_of(spans, path)))))
    return found



def held_spans_of(spans, path):
    # The times (start, end) a file had one path, from its journal name spans (path, start, end); [] when none is known.
    # A start of None means "possibly earlier", an end of None "still has it".
    return [(start, end) for span_path, start, end in spans or [] if span_path == path.casefold()]



def within(when, held):
    # Whether a moment lies in one of the times a file had a path (held_spans_of), with HELD_TOLERANCE either side.
    # An open start or end counts as reaching that far.
    return any((start is None or when >= start - HELD_TOLERANCE) and (end is None or when <= end + HELD_TOLERANCE)
               for start, end in held)



def other_file(item, reference, spans, path):
    # Why a shell record found by one of a file's paths concerns another file at that path, or None: it stores the NTFS
    # reference of another file (another record, or the same record number used again), or every time it holds lies
    # outside the time this file had that path. A record without times, or a path whose times are unknown, is kept.
    stored = item.get('file_reference')
    if stored and reference and str(stored) != str(reference):
        number = int(stored)
        return f"it stores the file reference of another file (record {number & 0xFFFFFFFFFFFF}, sequence {number >> 48})"
    held = held_spans_of(spans, path)
    times = sorted(t for t in (parse_time(item.get(key)) for key in ('shortcut_created_utc', 'shortcut_modified_utc', 'last_access_utc')) if t)
    if not held or not times or any(within(t, held) for t in times):
        return None
    shown = sorted({t.isoformat(sep=' ', timespec='milliseconds').replace('+00:00', '') for t in times})
    return f"every time it holds ({', '.join(shown)}) is outside the time this file had that path"
