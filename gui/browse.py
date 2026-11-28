"""Read-only browsing of an evidence image for the graphical front end.

The graphical front end shows the image the way an examiner expects from a forensic browser: the
volumes, their folders, the files in a folder with their times, and - for one file - its metadata, its
data streams and the first bytes of its content. Everything here is for LOOKING at the evidence. No
finding is made in this module: where a file came from is worked out by the command-line tool, which
the front end runs unchanged (gui.jobs), so a result is the same with and without the front end.

The image is opened with the tool's own reader (core.image_reader), read-only. Nothing is ever written
to it, and nothing read from it is executed or interpreted: file names and contents are returned as data
and shown as text.

pytsk3 objects must not be used from two threads at once; the server serialises every call into this
module with one lock (gui.server).

A file is named here as the tool's reports name it: by its MFT record AND the sequence number of that file
('record-sequence'). A record number alone is not a file - NTFS gives a freed record to the next file that
needs one - so a folder entry is compared with the record it points at (record_state), and metadata and
content are handed out only for the record-sequence a row of a listing gave (same_file).
"""
from __future__ import annotations

import hashlib
import os
import time
from datetime import datetime, timezone

try:
    import pytsk3
except ImportError:        # the front end still starts and says what is missing (core.install)
    pytsk3 = None

from core.image_reader import discover_volumes

# The most entries one folder listing returns, and the most bytes one read of file content returns. A
# folder with more entries is cut and says so; the viewer reads larger content piece by piece.
MAX_ENTRIES = 20000
MAX_READ = 256 * 1024
# A search by name stops after this many hits, this many entries visited or this many seconds.
SEARCH_HITS, SEARCH_VISITS, SEARCH_SECONDS = 500, 400000, 25.0
# The sample of the content that the identity of an image holds (image_identity): this many blocks of this many
# bytes spread evenly from the first to the last byte of the media, and the first bytes of the $MFT of every NTFS
# volume - about 4 MiB read, whatever the size of the image.
IDENTITY_SAMPLE = (64, 64 * 1024, 64 * 1024)
# Asked about a record that no longer holds the file a row named: the text says what was found instead.
RecordChanged = type('RecordChanged', (Exception,), {'__doc__': 'The MFT record now holds another file than the one asked about.'})
ATTRIBUTE_NAMES = {0x10: '$STANDARD_INFORMATION', 0x20: '$ATTRIBUTE_LIST', 0x30: '$FILE_NAME', 0x40: '$OBJECT_ID',
                   0x50: '$SECURITY_DESCRIPTOR', 0x60: '$VOLUME_NAME', 0x70: '$VOLUME_INFORMATION', 0x80: '$DATA',
                   0x90: '$INDEX_ROOT', 0xA0: '$INDEX_ALLOCATION', 0xB0: '$BITMAP', 0xC0: '$REPARSE_POINT',
                   0xD0: '$EA_INFORMATION', 0xE0: '$EA', 0x100: '$LOGGED_UTILITY_STREAM'}


def text_of(value):
    # A name as pytsk3 returns it (bytes, or text) as text. Bytes that are not valid UTF-8 are kept
    # visible as replacement characters rather than dropped: a strange name is evidence too.
    if isinstance(value, bytes):
        return value.decode('utf-8', 'replace').rstrip('\0')
    return '' if value is None else str(value)



def time_of(seconds, nanoseconds=0):
    # A time of the file system (seconds since 1970, and the fraction where the file system keeps one)
    # as an ISO text in UTC, or None for "no time stored". Times outside what Python can show are None.
    if not seconds:
        return None
    try:
        stamp = datetime.fromtimestamp(int(seconds), tz=timezone.utc)
    except (OverflowError, OSError, ValueError):
        return None
    return stamp.strftime('%Y-%m-%d %H:%M:%S') + f'.{int(nanoseconds or 0) // 1000000:03d}' + ' UTC'



def filesystem_name(kind):
    # The name of a file system type as The Sleuth Kit numbers it ('FAT32', 'EXFAT', 'EXT4', ...), for
    # the volumes that are listed but not analysed. An unknown number is shown as it is.
    wanted = int(kind)
    for name in dir(pytsk3):
        if name.startswith('TSK_FS_TYPE_') and not name.endswith(('_DETECT', '_UNSUPP')):
            try:
                if int(getattr(pytsk3, name)) == wanted:
                    return name[len('TSK_FS_TYPE_'):]
            except (TypeError, ValueError):
                continue
    return f'type {wanted}'



def open_evidence(image_path):
    # Open the image read-only and return its volumes as the tool finds them (raw/dd or E01; GPT, MBR or a
    # single file system). Raises the tool's own error when nothing in the image can be read.
    return discover_volumes(image_path)



def volume_summary(volume):
    # One volume for the tree of the front end: where it starts, what the partition table calls it, its
    # file system and - for NTFS - the serial number from its boot sector. The drive letter is not known
    # here: it comes from the registry, which the tool reads when it describes the case.
    info = volume['fs'].info
    summary = {'offset': volume['offset'], 'label': volume['label'], 'ntfs': bool(volume['ntfs']),
               'filesystem': 'NTFS' if volume['ntfs'] else filesystem_name(info.ftype),
               'block_size': int(info.block_size), 'blocks': int(info.block_count),
               'size_bytes': int(info.block_size) * int(info.block_count), 'root': int(info.root_inum), 'serial': None}
    if volume['ntfs']:
        try:
            boot = volume['img'].read(volume['offset'], 512)
            summary['serial'] = boot[0x48:0x50][::-1].hex() if boot[3:7] == b'NTFS' else None
        except Exception:
            summary['serial'] = None
    return summary



def sampled_sha256(volumes, size, sample):
    # The SHA-256 of a sample of the image's content: 'blocks' blocks of 'block_bytes' bytes spread evenly from the
    # first to the last byte of the media, then the first 'mft_bytes' bytes of the $MFT of every NTFS volume (the
    # records of the file system's own files, which change as a volume is used). 'sample' is (blocks, block_bytes,
    # mft_bytes). A place that cannot be read (a damaged or cut image) goes into the digest as that place and the
    # word 'unreadable': the image can still be opened and looked at, and it fails there each time it is read.

    def piece(where, read):
        # The bytes of one sampled place, or the marker of a place that cannot be read.
        # 'where' names the place, so that two unreadable places are not taken for one.
        try:
            return read()
        except Exception:
            return b'\0unreadable:' + where.encode('ascii')

    def mft_start(volume):
        # The first bytes of the $MFT of an NTFS volume, read through The Sleuth Kit: the records of the volume's
        # own files.
        mft = volume['fs'].open_meta(inode=0)
        return mft.read_random(0, min(mft_bytes, int(mft.info.meta.size)))
    blocks, block_bytes, mft_bytes = (int(value) for value in sample)
    image, digest = volumes[0]['img'], hashlib.sha256()
    last = max(size - block_bytes, 0)
    for offset in sorted({last * index // max(blocks - 1, 1) for index in range(blocks)}):
        digest.update(piece(f'byte {offset}', lambda: image.read(offset, min(block_bytes, size - offset))))
    for volume in volumes:
        if volume['ntfs']:
            digest.update(piece(f"$MFT of the volume at byte {volume['offset']}", lambda: mft_start(volume)))
    return digest.hexdigest()



def image_identity(volumes, summaries):
    # What tells this evidence image apart from another without reading all of it. A case keeps it (case.json) and
    # compares it whenever the case is opened again (gui.jobs.image_problem): the format and size of the media; for
    # an E01 the size of every segment file, the acquisition hashes it stores and the case and evidence number of
    # the acquisition; the volumes (byte offset, size, NTFS serial number); and the SHA-256 of a sample of the
    # content. The path and the file name are no part of it: a moved or renamed image is the same image.
    # Different values show different images; equal values do not prove equal content. The SHA-256 of the whole
    # image ('sha256') is added from the first run that hashes it (gui.jobs.note_full_hash).
    info = volumes[0].get('image_info') or {}
    size = int(info.get('media_size') or volumes[0]['img'].get_size())
    acquisition = info.get('acquisition') or {}
    return {'format': info.get('format'), 'media_size': size,
            'segments': [os.stat(name).st_size for name in info.get('_segment_paths') or []] or None,
            'stored_hashes': dict(info.get('stored_hashes') or {}) or None,
            'acquisition': {key: str(acquisition[key]) for key in ('case_number', 'evidence_number') if acquisition.get(key)} or None,
            'volumes': [[int(summary['offset']), int(summary['size_bytes']), summary.get('serial')] for summary in summaries],
            'sample': list(IDENTITY_SAMPLE), 'sampled_sha256': sampled_sha256(volumes, size, IDENTITY_SAMPLE),
            'sha256': None, 'sha256_from': None}



def next_sequence(sequence):
    # The sequence number NTFS writes into a record when it frees it: one more than the file's own, where 0xFFFF
    # is followed by 1. A deleted file whose record has not been given to another file still has this number there.
    return 1 if int(sequence) >= 0xFFFF else int(sequence) + 1



def record_state(name_sequence, record_sequence, in_use):
    # How the MFT record a folder entry points at relates to the file the entry names, by their sequence numbers:
    # 'same' - the record holds that file; 'freed' - the record is free and NTFS raised its number once, when it
    # freed the record of that file: it still describes the deleted file; 'reused' - the record has been given to
    # another file since; 'unknown' - a number is missing. (NTFS raises the number when it frees a record, not when
    # it gives the record to the next file.)
    if name_sequence is None or record_sequence is None:
        return 'unknown'
    if int(record_sequence) == int(name_sequence):
        return 'same'
    if not in_use and int(record_sequence) == next_sequence(name_sequence):
        return 'freed'
    return 'reused'



def same_file(meta, sequence, what='file'):
    # Refuse to hand out a record as the file a row named when its sequence number is not the one the row gave
    # (RecordChanged): the record no longer holds that file, and what it holds now is not that file's.
    # 'meta' is the record as pytsk3 reads it now; 'sequence' is the number the request carries.
    if meta.seq is None or int(meta.seq) != int(sequence):
        raise RecordChanged(f'MFT record {int(meta.addr)} has the sequence number {meta.seq} now, not {int(sequence)} as asked: it no longer '
                            f'holds the {what} asked about, and what it holds now is not shown for that {what}')



def entry_row(entry, fs=None):
    # One line of a folder listing from a pytsk3 directory entry, or None for an entry that is not shown
    # ('.' and '..', and names without any record number). A row names its file by record AND sequence number
    # ('sequence': the one the tool's reports print, record-sequence). The Sleuth Kit leaves the record out
    # ('meta') when its sequence number differs from the folder entry's - for every deleted file whose record NTFS
    # freed, as NTFS raised the number then. With 'fs' (an NTFS volume) such a record is read here and compared
    # (record_state): while it still describes the deleted file the row gets its values and its sequence number;
    # when it has been given to another file since, the row says so ('record_reused') and gets no values and no
    # sequence number - they would be another file's. 'name_sequence' is the number the folder entry holds.
    name_info = entry.info.name
    if name_info is None:
        return None
    name = text_of(name_info.name)
    if name in ('.', '..') or not name:
        return None
    meta = entry.info.meta
    allocated = bool(int(name_info.flags) & int(pytsk3.TSK_FS_NAME_FLAG_ALLOC))
    kind = 'folder' if int(name_info.type) == int(pytsk3.TSK_FS_NAME_TYPE_DIR) else 'file'
    name_sequence = getattr(name_info, 'meta_seq', None)
    row = {'name': name, 'kind': kind, 'record': int(name_info.meta_addr), 'deleted': not allocated, 'size': None,
           'sequence': None, 'name_sequence': None if name_sequence is None else int(name_sequence),
           'created': None, 'modified': None, 'changed': None, 'accessed': None, 'record_reused': False}
    if meta is None and fs is not None and row['record']:
        try:
            meta = fs.open_meta(inode=row['record']).info.meta
            state = record_state(name_sequence, meta.seq, bool(int(meta.flags) & int(pytsk3.TSK_FS_META_FLAG_ALLOC)))
        except Exception:
            state = 'unknown'
        if state not in ('same', 'freed'):
            meta, row['record_reused'] = None, state == 'reused'
    if meta is not None:
        if meta.type is not None and int(meta.type) == int(pytsk3.TSK_FS_META_TYPE_DIR):
            row['kind'] = 'folder'
        row.update(size=int(meta.size), sequence=int(meta.seq) if meta.seq is not None else None,
                   created=time_of(meta.crtime, getattr(meta, 'crtime_nano', 0)),
                   modified=time_of(meta.mtime, getattr(meta, 'mtime_nano', 0)),
                   changed=time_of(meta.ctime, getattr(meta, 'ctime_nano', 0)),
                   accessed=time_of(meta.atime, getattr(meta, 'atime_nano', 0)))
    return row



def list_directory(volume, record=None, sequence=None):
    # The entries of one folder (the root folder when no record number is given), folders first, then
    # by name. Deleted entries are included and marked. Returns {'record', 'entries', 'cut', 'unreadable',
    # 'unreadable_reasons'}; 'cut' says that the folder holds more entries than are returned, 'unreadable' how
    # many entries could not be read and are not listed (3.5: until then they were left out without a word, and a
    # folder whose entries all failed was shown as empty). With 'sequence' the folder's record must still
    # hold the folder of that sequence number (same_file): a folder that was deleted and whose record now holds
    # another folder is not listed with that folder's entries.
    fs = volume['fs']
    number = int(fs.info.root_inum) if record is None else int(record)
    if sequence is not None:
        same_file(fs.open_meta(inode=number).info.meta, sequence, 'folder')
    rows, cut, unreadable, reasons = [], False, 0, []
    for entry in fs.open_dir(inode=number):
        try:
            row = entry_row(entry, fs if volume['ntfs'] else None)
        except Exception as exc:
            unreadable += 1
            if len(reasons) < 5:
                reasons.append(f'{type(exc).__name__}: {exc}')
            continue
        if row is None:
            continue
        if len(rows) >= MAX_ENTRIES:
            cut = True
            break
        rows.append(row)
    rows.sort(key=lambda row: (row['kind'] != 'folder', row['name'].casefold(), row['deleted']))
    return {'record': number, 'entries': rows, 'cut': cut, 'unreadable': unreadable, 'unreadable_reasons': reasons}



def attributes_of(handle):
    # Every attribute of a record as pytsk3 lists it: type, name, size and whether its content lies in
    # the record itself (resident). The named $DATA attributes are the alternate data streams.
    found = []
    for attribute in handle:
        info = attribute.info
        kind = int(info.type)
        found.append({'type': kind, 'type_name': ATTRIBUTE_NAMES.get(kind, f'type 0x{kind:x}'), 'name': text_of(info.name),
                      'id': int(info.id), 'size': int(info.size),
                      'resident': bool(int(info.flags) & int(pytsk3.TSK_FS_ATTR_RES))})
    return found



def describe_entry(volume, record, sequence):
    # What the file system records about one file or folder: its record number and sequence, whether the
    # record is in use, its size and four times ($STANDARD_INFORMATION for NTFS), every attribute, the data
    # streams, and the text of a Zone.Identifier stream (the Mark-of-the-Web) where the file has one.
    # These are the values as stored; a program can set the times, and the tool's report says which
    # times a conclusion rests on. Only for the file of the given sequence number (same_file).
    handle = volume['fs'].open_meta(inode=int(record))
    meta = handle.info.meta
    same_file(meta, sequence)
    flags = int(meta.flags)
    result = {'record': int(meta.addr), 'sequence': int(meta.seq) if meta.seq is not None else None,
              'in_use': bool(flags & int(pytsk3.TSK_FS_META_FLAG_ALLOC)),
              'kind': 'folder' if int(meta.type) == int(pytsk3.TSK_FS_META_TYPE_DIR) else 'file',
              'size': int(meta.size), 'links': int(meta.nlink) if meta.nlink is not None else None,
              'created': time_of(meta.crtime, getattr(meta, 'crtime_nano', 0)),
              'modified': time_of(meta.mtime, getattr(meta, 'mtime_nano', 0)),
              'changed': time_of(meta.ctime, getattr(meta, 'ctime_nano', 0)),
              'accessed': time_of(meta.atime, getattr(meta, 'atime_nano', 0)),
              'attributes': [], 'streams': [], 'zone_identifier': None, 'problems': []}
    try:
        result['attributes'] = attributes_of(handle)
    except Exception as exc:
        result['problems'].append(f'the attributes could not be listed: {exc}')
    result['streams'] = [{'name': item['name'], 'size': item['size'], 'id': item['id'], 'resident': item['resident']}
                         for item in result['attributes'] if item['type'] == 0x80]
    for stream in result['streams']:
        if stream['name'].casefold() == 'zone.identifier' and 0 < stream['size'] <= 65536:
            try:
                data = handle.read_random(0, stream['size'], 0x80, stream['id'])
                result['zone_identifier'] = data.decode('utf-8', 'replace')
            except Exception as exc:
                result['problems'].append(f'the Zone.Identifier stream could not be read: {exc}')
    return result



def read_content(volume, record, sequence, offset=0, length=4096, stream_id=None):
    # Bytes of a file's content for the viewer: 'length' bytes (at most MAX_READ) from 'offset' of the
    # main data stream, or of the named stream with the given attribute id. Returns {'offset', 'data',
    # 'size', 'end'}; reading beyond the end returns what there is. Only for the file of the given sequence
    # number (same_file): the content of a record that now holds another file is not that of the name asked about.
    handle = volume['fs'].open_meta(inode=int(record))
    same_file(handle.info.meta, sequence)
    size = int(handle.info.meta.size)
    if stream_id is not None:
        size = next((int(attribute.info.size) for attribute in handle
                     if int(attribute.info.type) == 0x80 and int(attribute.info.id) == int(stream_id)), 0)
    offset, length = max(int(offset), 0), max(min(int(length), MAX_READ), 0)
    wanted = max(min(length, size - offset), 0)
    if wanted == 0:
        data = b''
    elif stream_id is None:
        data = handle.read_random(offset, wanted)
    else:
        data = handle.read_random(offset, wanted, 0x80, int(stream_id))
    return {'offset': offset, 'data': data, 'size': size, 'end': offset + len(data) >= size}



def find_by_name(volume, text, limits=None):
    # Files and folders of one volume whose NAME contains the given text (letter case ignored), found by
    # walking the folders from the root. The walk is bounded (hits, entries visited, seconds) and says
    # when it stopped early. Deleted names that still hang in a folder are found; a deleted file whose
    # folder entry is gone is not - the tool's own search by name ("Trace by name") reads the $MFT and
    # finds those. A hit names the folder it lies in by record and sequence number ('parent', 'parent_sequence';
    # no sequence number for the root folder).
    hits_limit, visits_limit, seconds_limit = limits or (SEARCH_HITS, SEARCH_VISITS, SEARCH_SECONDS)
    wanted = (text or '').casefold()
    fs = volume['fs']
    # Folders that could not be listed, and entries that could not be read, are counted and named (3.5): until
    # then the search passed over them and its result looked complete.
    started, visited, hits, stopped = time.monotonic(), 0, [], None
    pending, seen, not_read, unreadable = [(int(fs.info.root_inum), '', None)], set(), [], 0
    while pending and stopped is None:
        number, path, sequence = pending.pop()
        if number in seen:
            continue
        seen.add(number)
        try:
            listing = list_directory(volume, number, sequence)
        except Exception as exc:
            not_read.append(f"{path or '/'}: {type(exc).__name__}: {exc}")
            continue
        unreadable += listing.get('unreadable') or 0
        if listing.get('cut'):
            # A folder of more entries than are read (MAX_ENTRIES) is searched only in part (second review of 3.5).
            not_read.append(f"{path or '/'}: holds more than {MAX_ENTRIES} entries; only the first {MAX_ENTRIES} were searched")
        for row in listing['entries']:
            visited += 1
            full = f"{path}/{row['name']}"
            if wanted in row['name'].casefold():
                hits.append(dict(row, path=full, parent=number, parent_sequence=sequence))
                if len(hits) >= hits_limit:
                    stopped = f'the first {hits_limit} matches are shown'
                    break
            if row['kind'] == 'folder' and not row['deleted'] and row['name'] != '$OrphanFiles':
                if row['sequence'] is None:
                    # A folder whose record cannot be read, or holds another file now, is not listed by record alone:
                    # it is named among the folders not searched (second review of 3.5: it was passed over silently).
                    not_read.append(f"{full}: its {'MFT ' if volume.get('ntfs') else ''}record {row['record']} "
                                    + ('holds another file now' if row.get('record_reused') else 'could not be read'))
                else:
                    pending.append((row['record'], full, row['sequence']))
        if stopped is None and visited >= visits_limit:
            stopped = f'the search stopped after {visited} entries'
        if stopped is None and time.monotonic() - started > seconds_limit:
            stopped = f'the search stopped after {seconds_limit:.0f} s'
    return {'text': text, 'hits': hits, 'visited': visited, 'stopped_early': stopped, 'folders_not_read': len(not_read),
            'folders_not_read_examples': not_read[:5], 'entries_not_read': unreadable}



def path_of(volume, record, limit=64):
    # The path of a folder from the root of its volume, by following the parent of each '..' entry:
    # used to show where a file that was found by a search lies. Returns '/' for the root and None when
    # the chain of parents cannot be followed (a deleted folder, a damaged index).
    fs = volume['fs']
    root, parts, number = int(fs.info.root_inum), [], int(record)
    for _ in range(limit):
        if number == root:
            return '/' + '/'.join(reversed(parts))
        try:
            directory = fs.open_dir(inode=number)
            parent = next((int(entry.info.name.meta_addr) for entry in directory if text_of(entry.info.name.name) == '..'), None)
            if parent is None:
                return None
            name = next((text_of(entry.info.name.name) for entry in fs.open_dir(inode=parent)
                         if int(entry.info.name.meta_addr) == number and text_of(entry.info.name.name) not in ('.', '..')), None)
        except Exception:
            return None
        if name is None:
            return None
        parts.append(name)
        number = parent
    return None
