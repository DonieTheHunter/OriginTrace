"""The case: every NTFS volume of an image, the drive letter each one had, and which volume a recorded path means.

Windows artifacts name files by a path with a drive letter ('D:\\Work\\a.csv'). The artifact itself usually
lies on the system volume, whatever volume the file is on. To use a record for a file, the tool must know
which volume of the image that drive letter was - otherwise a record about 'D:\\Incoming\\x.pdf' would be
taken for the file '\\Incoming\\x.pdf' on C:, or would not be found at all when the file on D: is examined.

This module gives every volume an identity that does not depend on its letter (byte offset in the image,
NTFS serial number, GPT partition GUID or MBR disk signature) and works out the letters:

  1. from the registry: SYSTEM\\MountedDevices names the partition of each drive letter (by GPT partition
     GUID, or by MBR disk signature and partition offset);
  2. where the registry does not say: by inference - a letter is given to the volume on which the paths
     recorded under that letter actually exist, if that is clear-cut;
  3. otherwise the letter stays unresolved, and the report says so.

A record whose letter cannot be resolved is used only for the volume its own artifact lies on, which is
what a single-volume examination always did; it is never used for another volume.

Every evidence record keeps the identity of the volume its artifact was read from (the case-wide evidence
index in the report lists the artifacts per volume), so two files with the same path on different volumes
are never confused with each other.
"""
from __future__ import annotations

import re
import struct
import uuid
import zlib

GPT_SIGNATURE = b'EFI PART'
INFER_MINIMUM = 3          # recorded paths that must exist on a volume before a letter is inferred for it
INFER_RATIO = 3            # ... and how many times more than on any other volume
MAX_SAMPLES = 20000        # recorded paths looked at per letter when inferring


def drive_letter(path):
    # The drive letter a Windows path starts with ('C' for 'c:\\x'), or None when it names none.
    # Device forms ('\\Device\\HarddiskVolume3\\..') and image paths ('/Users/..') carry no letter.
    match = re.match(r'^\s*"?([A-Za-z]):', path or '')
    return match.group(1).upper() if match else None



def read_bytes(img, offset, size):
    # Read from the image object, giving b'' instead of an error: partition tables are optional
    # (a single-volume image has none) and an unreadable sector must not stop the analysis.
    try:
        return img.read(offset, size)
    except Exception:
        return b''



def gpt_sector_size(img):
    # The logical sector size of a GPT disk, and its header: the 'EFI PART' header lies in LBA 1, which is
    # byte 512 on most disks and byte 4096 on a 4Kn disk (4096-byte sectors). A header counts when it names
    # itself as LBA 1 and its CRC32 is right; failing that, the first one that names itself as LBA 1 (a header
    # whose checksum is damaged). Returns (sector size, header) or (None, None) when the disk has no GPT.
    fallback = (None, None)
    for size in (512, 4096, 1024, 2048, 8192):
        header = read_bytes(img, size, 512)
        if len(header) < 92 or header[:8] != GPT_SIGNATURE or struct.unpack_from('<Q', header, 24)[0] != 1:
            continue
        length, stored = struct.unpack_from('<II', header, 12)
        if 92 <= length <= len(header):
            check = bytearray(header[:length])
            check[16:20] = bytes(4)
            if zlib.crc32(bytes(check)) == stored:
                return size, header
        if fallback[0] is None:
            fallback = (size, header)
    return fallback



SECTOR_SIZES = (512, 4096, 1024, 2048, 8192)
EXTENDED_TYPES = (0x05, 0x0F, 0x85)


def boot_sector_size(boot):
    # The sector size a volume boot sector states about its own volume, or None when the 512 bytes are not
    # a boot sector of a kind the tool knows. NTFS, FAT and a BitLocker volume keep it at byte 11 of the
    # BIOS parameter block; exFAT keeps it as a power of two at byte 108.
    if len(boot) < 512 or boot[510:512] != b'\x55\xaa':
        return None
    if boot[3:11] == b'EXFAT   ':
        return 1 << boot[108] if boot[108] in (9, 10, 11, 12, 13) else None
    size = struct.unpack_from('<H', boot, 11)[0]
    known = boot[3:11] in (b'NTFS    ', b'-FVE-FS-') or boot[0] in (0xEB, 0xE9)
    return size if known and size in SECTOR_SIZES else None



def mbr_entries(mbr):
    # The primary entries of an MBR that name a first sector: [(number, partition type, first sector)].
    # The first sector is counted in sectors of the disk, whose length the MBR does not state. An entry
    # with a first sector counts even when its type byte is 0, as before.
    if len(mbr) < 512 or mbr[510:512] != b'\x55\xaa':
        return []
    entries = []
    for index in range(4):
        kind = mbr[0x1BE + 16 * index + 4]
        start = struct.unpack_from('<I', mbr, 0x1BE + 16 * index + 8)[0]
        if start:
            entries.append((index + 1, kind, start))
    return entries



def mbr_sector_size(img):
    # The sector size of a disk with an MBR partition table (review of 3.2.0: 512 was assumed, which is
    # wrong for an MBR on a disk with 4096-byte sectors). The table counts in sectors without saying how
    # long one is; the partitions say it: for each candidate size the place where each primary partition
    # would start is read, and a volume boot sector found there that states this very size confirms it.
    # Returns (size, number of partitions that confirm it); (512, 0) when no partition confirms any size -
    # the old assumption, now reported as an assumption.
    votes = {}
    for _, kind, start in mbr_entries(read_bytes(img, 0, 512)):
        if kind in EXTENDED_TYPES:
            continue
        for size in SECTOR_SIZES:
            if boot_sector_size(read_bytes(img, start * size, 512)) == size:
                votes[size] = votes.get(size, 0) + 1
    if not votes:
        return 512, 0
    best = max(votes.values())
    size = next(size for size in SECTOR_SIZES if votes.get(size) == best)
    return size, best



def gpt_problems(img):
    # What is wrong with the GPT of a disk, in words, for the notes of the case (review of 3.2.0: a header
    # with a wrong checksum was used without a word). Checked: the checksum of the header, the checksum of
    # the partition entries, and whether all entries the header announces could be read. An empty list
    # means a sound table, or no GPT at all.
    sector, header = gpt_sector_size(img)
    if header is None:
        return []
    problems = []
    length, stored = struct.unpack_from('<II', header, 12)
    check = bytearray(header[:length]) if 92 <= length <= len(header) else bytearray()
    check[16:20] = bytes(4) if check else b''
    if not check or zlib.crc32(bytes(check)) != stored:
        problems.append('the checksum of the GPT header is wrong')
    entries_lba, count, size = struct.unpack_from('<QII', header, 72)
    wanted = count * size
    if not 128 <= size <= 4096 or not 0 < count <= 4096:
        problems.append(f'the GPT header announces {count} partition entries of {size} bytes, which is not plausible')
    else:
        table = read_bytes(img, entries_lba * sector, wanted)
        if len(table) < wanted:
            problems.append(f'the partition entries are cut short ({len(table)} of {wanted} bytes could be read)')
        elif zlib.crc32(table) != struct.unpack_from('<I', header, 88)[0]:
            problems.append('the checksum of the GPT partition entries is wrong')
    return problems



def partition_identities(img, sector=None):
    # What identifies each partition apart from its position: {start byte: {'partition_guid': ..}} for a
    # GPT disk, {start byte: {'disk_signature': ..}} for an MBR disk. Reads at most the table itself.
    # The sector size is found from where the GPT header lies (gpt_sector_size) or, for an MBR disk, from
    # where the boot sectors of its partitions lie (mbr_sector_size). Review of 3.1.0: 512 was assumed, so
    # on a 4Kn disk no partition GUID was found and the drive letters of MountedDevices could not be tied
    # to the volumes; review of 3.2.0: that had been corrected for GPT only.
    found = {}
    mbr = read_bytes(img, 0, 512)
    signature = struct.unpack_from('<I', mbr, 0x1B8)[0] if len(mbr) == 512 and mbr[510:512] == b'\x55\xaa' else None
    detected, header = gpt_sector_size(img)
    sector = sector or detected or mbr_sector_size(img)[0]
    if header is not None and header[:8] == GPT_SIGNATURE and len(header) >= 92:
        entries_lba, count, size = struct.unpack_from('<QII', header, 72)
        count, size = min(count, 256), max(min(size, 512), 128)
        table = read_bytes(img, entries_lba * sector, count * size)
        for index in range(len(table) // size):
            entry = table[index * size:(index + 1) * size]
            if entry[:16] == bytes(16):
                continue
            first_lba = struct.unpack_from('<Q', entry, 32)[0]
            found[first_lba * sector] = {'partition_guid': str(uuid.UUID(bytes_le=bytes(entry[16:32]))), 'partition_number': index + 1}
        return found
    if signature is not None:
        for number, _, start in mbr_entries(mbr):
            found[start * sector] = {'disk_signature': f'{signature:08x}', 'partition_number': number}
    return found



def ntfs_serial(volume):
    # The 64-bit serial number in the NTFS boot sector as 16 hexadecimal digits, or None. Shortcuts and
    # Prefetch files store its low 32 bits for the volume a file was on.
    boot = read_bytes(volume.get('img'), volume['offset'], 512) if volume.get('img') is not None else b''
    if len(boot) < 0x50 or boot[3:7] != b'NTFS':
        return None
    return f"{struct.unpack_from('<Q', boot, 0x48)[0]:016x}"



def identify(volumes):
    # Give every volume its identity: offset, label, NTFS serial and partition identifiers.
    # The identity never changes with the drive letter, so records can refer to a volume by it.
    table = partition_identities(volumes[0]['img']) if volumes and volumes[0].get('img') is not None else {}
    for volume in volumes:
        serial = ntfs_serial(volume) if volume.get('ntfs') else None
        identity = {'offset': volume['offset'], 'label': volume.get('label'), 'filesystem': 'NTFS' if volume.get('ntfs') else 'other',
                    'ntfs_serial': serial, 'serial_short': serial[8:] if serial else None, 'drive_letter': None,
                    'drive_letter_basis': None}
        identity.update(table.get(volume['offset'], {}))
        volume['identity'] = identity
    return volumes



def mounted_letters(mounted_devices):
    # Drive letters from the values of SYSTEM\\MountedDevices: {'C': {'kind': 'gpt', 'partition_guid': ..}}.
    # A fixed disk is named by 'DMIO:ID:' + partition GUID (GPT) or by disk signature + byte offset (MBR);
    # removable media are named by a device path and can never be a volume of the image.
    letters = {}
    for entry in mounted_devices or []:
        match = re.fullmatch(r'\\DosDevices\\([A-Za-z]):', entry.get('name') or '')
        if not match:
            continue
        try:
            raw = bytes.fromhex(entry.get('binary_hex') or '')
        except ValueError:
            raw = b''
        if len(raw) == 24 and raw[:8] == b'DMIO:ID:':
            letters[match.group(1).upper()] = {'kind': 'gpt', 'partition_guid': str(uuid.UUID(bytes_le=raw[8:24]))}
        elif len(raw) == 12:
            signature, offset = struct.unpack('<IQ', raw)
            letters[match.group(1).upper()] = {'kind': 'mbr', 'disk_signature': f'{signature:08x}', 'offset': offset}
        else:
            letters[match.group(1).upper()] = {'kind': 'other', 'device': entry.get('decoded_text')}
    return letters



def letter_targets(ntfs, letters):
    # What one installation's MountedDevices says each letter was: {letter: (volume or None, basis)}.
    # None: a device or partition that is not an NTFS volume of this image.
    found = {}
    for letter, named in sorted(letters.items()):
        target, basis = None, ('registry: MountedDevices gives this letter to a device or partition that is not an NTFS volume of '
                               'this image' + (f" ({named.get('device')})" if named.get('device') else ''))
        for volume in ntfs:
            identity = volume['identity']
            if named['kind'] == 'gpt' and identity.get('partition_guid') == named['partition_guid']:
                target, basis = volume, f"registry: MountedDevices names GPT partition {named['partition_guid']}"
            elif named['kind'] == 'mbr' and named['offset'] == identity['offset'] and \
                    identity.get('disk_signature', named['disk_signature']) == named['disk_signature']:
                target, basis = volume, (f"registry: MountedDevices names disk signature {named['disk_signature']}, "
                                         f"partition at byte offset {named['offset']}")
        found[letter] = (target, basis)
    return found



def build_case(volumes, mounted_by_offset=None):
    # Assemble the case from the NTFS volumes and what each volume's SYSTEM hive says about drive
    # letters ({volume offset: MountedDevices entries}). Every SYSTEM hive is a Windows installation with
    # its own letters ('installations': {offset of the volume that holds the hive: {letter: volume or None}}).
    # A record is resolved with the letters of the installation whose artifact holds it (volume_of). For
    # the case as a whole - the letters reports show, and records on a volume that holds no installation -
    # a letter is used only where the installations agree; a letter they disagree about is 'ambiguous'
    # and is not used for such records at all (review of 3.1.0: the first installation's letters were
    # used for everything).
    ntfs = [v for v in volumes if v.get('ntfs')]
    identify(volumes)
    case = {'volumes': ntfs, 'letters': {}, 'not_in_image': {}, 'notes': [], 'registry_volume': None,
            'installations': {}, 'ambiguous': {}}
    damaged = gpt_problems(volumes[0]['img']) if volumes and volumes[0].get('img') is not None else []
    if damaged:
        # A damaged table is not trusted in silence: its identities are still read, and a drive letter is
        # only ever assigned where an identifier from the registry equals one in the table.
        case['notes'].append('The GPT partition table of the image is damaged or was altered: ' + '; '.join(damaged)
                             + '. Partition identifiers were read from it all the same; check the partition layout.')
    sources = [(offset, mounted_letters(entries)) for offset, entries in sorted((mounted_by_offset or {}).items())]
    sources = [(offset, letters) for offset, letters in sources if letters]
    maps = {offset: letter_targets(ntfs, letters) for offset, letters in sources}
    case['installations'] = {offset: {letter: target for letter, (target, _) in found.items()} for offset, found in maps.items()}
    if sources:
        case['registry_volume'] = sources[0][0]
    if len(sources) > 1:
        case['notes'].append(f'{len(sources)} Windows installations (SYSTEM hives on the volumes at byte offsets '
                             f"{', '.join(str(offset) for offset, _ in sources)}) name drive letters. A record is read with the "
                             'letters of the installation whose artifact holds it; letters they disagree about are not used '
                             'for records on a volume that holds no installation.')
    for letter in sorted({letter for found in maps.values() for letter in found}):
        claims = {offset: found[letter] for offset, found in maps.items() if letter in found}
        targets = {id(target): (target, basis) for target, basis in claims.values()}
        if len(targets) > 1:
            said = '; '.join(f"the installation on the volume at byte offset {offset} gives it to "
                             + (f"the volume at byte offset {target['offset']}" if target is not None else 'a device outside the image')
                             for offset, (target, _) in sorted(claims.items()))
            case['ambiguous'][letter] = f'the installations disagree: {said}'
            case['notes'].append(f'Drive letter {letter}: {case["ambiguous"][letter]}.')
            continue
        target, basis = next(iter(targets.values()))
        if target is not None:
            assign(case, letter, target, basis)
        else:
            case['not_in_image'][letter] = basis
    return case



def assign(case, letter, volume, basis):
    # Record that a drive letter was a volume, with the reason. A volume keeps the first letter it is
    # given; a second letter for the same volume is kept as a note and not used.
    if volume['identity'].get('drive_letter'):
        case['notes'].append(f"Drive letter {letter}: also points at the volume at byte offset {volume['offset']}, which is "
                             f"already {volume['identity']['drive_letter']}: ({basis}); not used.")
        return
    case['letters'][letter] = volume
    volume['identity'].update(drive_letter=letter, drive_letter_basis=basis)



def infer_letters(case, recorded_paths):
    # For letters the registry does not settle: give a letter to the volume on which the paths recorded
    # under it exist. 'recorded_paths' are Windows paths taken from artifacts (Sysmon, browser history).
    # A letter is inferred only when at least INFER_MINIMUM of its paths exist on one volume and that is
    # INFER_RATIO times more than on any other; anything less clear stays unresolved.
    by_letter = {}
    for path in recorded_paths:
        letter = drive_letter(path)
        if letter and letter not in case['letters'] and letter not in case['not_in_image'] and letter not in case.get('ambiguous', {}):
            listed = by_letter.setdefault(letter, set())
            if len(listed) < MAX_SAMPLES:
                listed.add(image_form(path).casefold())
    free = [v for v in case['volumes'] if not v['identity'].get('drive_letter')]
    for letter in sorted(by_letter):
        scores = sorted(((sum(1 for p in by_letter[letter] if p in v.get('path_index', {})), v['offset'], v) for v in free
                         if not v['identity'].get('drive_letter')), key=lambda item: (-item[0], item[1]))
        if not scores:
            continue
        best, second = scores[0], (scores[1][0] if len(scores) > 1 else 0)
        if best[0] >= INFER_MINIMUM and (second == 0 or best[0] >= INFER_RATIO * second):
            assign(case, letter, best[2], f'inferred: {best[0]} of {len(by_letter[letter])} paths recorded under {letter}: exist on this '
                                          f'volume ({second} on the next best); no registry record names the letter')
    return case



def image_form(path):
    # A Windows path as the tool writes paths of the image: forward slashes, no drive letter.
    # ('C:\\Users\\a.txt' -> '/Users/a.txt'). Kept here so this module needs nothing from the others.
    text = re.sub(r'^\s*"?[A-Za-z]:', '', (path or '').strip().replace('\\', '/'))
    return '/' + '/'.join(part for part in text.split('/') if part)



def volume_of(case, path, source=None):
    # Which volume of the image a recorded path means: (volume or None, how).
    #   'letter'        - the path's drive letter is a volume of this image;
    #   'not in image'  - its drive letter is not one: the registry gives it to another device, or other
    #                     letters of this system are known and this one is not among them;
    #   'ambiguous'     - two Windows installations of the image give the letter to different volumes, and
    #                     the record lies on a volume that holds neither: it is not used for any volume;
    #   'unresolved'    - no drive letter of this system could be tied to a volume at all: the artifact's
    #                     own volume is taken ('source'), as a single-volume examination does;
    #   'no letter'     - it names no drive: likewise the artifact's own volume.
    # 'source' is the volume that holds the artifact. When the image has several installations and the
    # artifact lies on the volume of one of them, that installation's own letters decide.
    letter = drive_letter(path)
    if letter is None:
        return source, 'no letter'
    installations = case.get('installations') or {}
    own = installations.get((source or {}).get('offset')) if len(installations) > 1 else None
    if own is not None:
        if own.get(letter) is not None:
            return own[letter], 'letter'
        return None, 'not in image'
    if letter in case['letters']:
        return case['letters'][letter], 'letter'
    if letter in (case.get('ambiguous') or {}):
        return None, 'ambiguous'
    if letter in case['not_in_image'] or case['letters']:
        return None, 'not in image'
    return source, 'unresolved'



def is_about(case, path, volume, source=None):
    # True when a recorded path can mean a file on 'volume' (see volume_of). A record from an artifact
    # that lies outside the image (a log given on the command line) has no volume of its own; an
    # unresolved path in it is then tried on every volume, as before.
    target, how = volume_of(case, path, source)
    if how in ('letter', 'not in image', 'ambiguous'):
        return target is volume
    return target is volume or target is None



def describe(case):
    # The case as it is written into the report: each volume's identity and letter with the reason, the
    # letters that are not volumes of the image, and anything unusual that was noticed.
    return {'volumes': [dict(v['identity']) for v in case['volumes']],
            'drive_letters': {letter: {'volume_offset': v['offset'], 'basis': v['identity']['drive_letter_basis']}
                              for letter, v in sorted(case['letters'].items())},
            'drive_letters_not_in_image': dict(sorted(case['not_in_image'].items())),
            'drive_letters_ambiguous': dict(sorted((case.get('ambiguous') or {}).items())),
            'installations': {str(offset): {letter: (target['offset'] if target is not None else None)
                                            for letter, target in sorted(letters.items())}
                              for offset, letters in sorted((case.get('installations') or {}).items())},
            'drive_letters_from_registry_of_volume': case.get('registry_volume'), 'notes': list(case['notes'])}



def where(volume):
    # A volume in words for sentences and report fields: 'D: (volume at byte offset 621805568)'.
    # The letter is given only when it was established.
    identity = volume.get('identity') or {'offset': volume.get('offset')}
    letter = f"{identity['drive_letter']}: " if identity.get('drive_letter') else ''
    return f"{letter}(volume at byte offset {identity['offset']})"
