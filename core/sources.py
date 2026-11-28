"""Evidence source references.

Every observation in a report points to the exact record it came from, in one consistent shape,
so another examiner can open the same record in another tool (MFTECmd, EvtxECmd, a SQLite
browser, Registry Explorer) and check it. Each reference has:

  artifact  - the kind of source ('MFT', 'USN', 'EVTX', 'SQLITE', 'REGISTRY', 'ARCHIVE', 'EMAIL', 'FILE')
  id        - a stable identifier, unique within one case, used to cross-link the report. It begins with
              where the record lies: 'vol@<byte offset>/' for a volume of the image, or the tag of an
              evidence file supplied on the command line ('file:Security.evtx/'). Record numbers, USNs,
              event record IDs and row ids repeat from one volume (or log, or database) to the next, so
              the native identifier alone would let two different records be taken for one.
  native_id - that native identifier on its own ('MFT:74:1', 'EVTX:Sysmon:11:3357'), for checking the
              record in another tool; 'volume_offset' or 'evidence_item' says where it lies
  ...       - the fields needed to find the record again (record numbers, offsets, row ids, key paths)
"""
from __future__ import annotations

from core.constants import FRN_MASK

CHANNEL_SHORT = {'microsoft-windows-sysmon/operational': 'Sysmon', 'security': 'Security',
                 'oalerts': 'OAlerts', 'system': 'System'}
# The file each channel is kept in. The tool reads exactly this file of a channel on a volume, so the
# volume and the channel name the log. A record read from any other file of that channel on the volume (an
# archived log, a copy lying in a folder) gets the file's name into its id, or two logs would share ids.
STANDARD_LOG_FILES = {'microsoft-windows-sysmon/operational': 'microsoft-windows-sysmon%4operational.evtx',
                      'security': 'security.evtx', 'oalerts': 'oalerts.evtx', 'system': 'system.evtx'}
# Fields that belong to the identity of a record. Two references with one id that disagree in one of
# them are two records (collect_sources keeps them apart and marks the second).
IDENTITY_FIELDS = ('artifact', 'log_path', 'member_index', 'member_sha256', 'member_size', 'attachment_index',
                   'attachment_sha256', 'message_position', 'file_reference', 'journal_offset', 'db_sha256')


def origin_prefix(volume=None, item=None):
    # Where a record lies, as the first part of its id: the tag of an evidence file supplied on the
    # command line, else 'vol@<byte offset>' of the volume of the image that holds it. None when unknown.
    if item:
        return str(item)
    if volume is not None:
        return f'vol@{volume}'
    return None



def qualified(native, volume=None, item=None):
    # The case-wide id of a record: its origin, a slash, and the native identifier. Without a known
    # origin the native identifier is returned unchanged (a single-volume examination of old callers).
    prefix = origin_prefix(volume, item)
    return f'{prefix}/{native}' if prefix else native



def place(native, volume=None, item=None):
    # The fields every reference carries about its identity: id, native id and origin.
    # Kept in one function so no constructor can build an id without its origin.
    return {'id': qualified(native, volume, item), 'native_id': native, 'volume_offset': volume, 'evidence_item': item}



def stamp(ref, volume=None, item=None):
    # Give a reference that was built without its origin (a parser that sees only a hive or a file) the
    # volume it was read from, and rebuild its id from the native id. A reference that already names its
    # origin is left as it is. Returns the reference, changed in place.
    if not isinstance(ref, dict) or not ref.get('id') or ref.get('volume_offset') is not None or ref.get('evidence_item'):
        return ref
    native = ref.get('native_id') or ref['id']
    ref.update({key: value for key, value in place(native, volume, item).items() if value is not None})
    return ref



def event_origin(event):
    # The origin of a record read from an event log, as locator fields: the volume that holds the log
    # ('_volume_offset', set when the log is read from the image) or the evidence file it came from.
    return {key: value for key, value in (('volume_offset', (event or {}).get('_volume_offset')),
                                          ('evidence_item', (event or {}).get('_evidence_item'))) if value is not None}



def clean(ref):
    # Drop empty fields so references stay compact and compare equal when they mean the same record.
    # False and 0 are kept: 'allocated': False and 'row_id': 0 are information.
    return {k: v for k, v in ref.items() if v is not None and v != '' and v != [] and v != {}}



def split_reference(reference):
    # Split a full NTFS file reference into (record number, sequence number).
    # Accepts the decimal string form used throughout the tool; returns (None, None) if unusable.
    try:
        number = int(reference)
    except (TypeError, ValueError):
        return None, None
    return number & FRN_MASK, number >> 48



def mft_source(reference, attribute=None, paths=None, allocated=None, timestamps=None, volume=None):
    # Reference to one MFT record (and optionally one attribute of it) on one volume.
    # Record and sequence number identify the file on its volume even after the entry is reused; every
    # volume numbers its records from 0, so the volume is part of the id.
    record, sequence = split_reference(reference)
    native = f'MFT:{record}:{sequence}' + (f'#{attribute}' if attribute else '')
    return clean(dict(place(native, volume), artifact='MFT', record=record, sequence=sequence,
                      file_reference=str(reference) if reference is not None else None, attribute=attribute,
                      paths=list(paths or []), allocated=allocated, timestamps=timestamps))



def usn_source(event, volume=None):
    # Reference to one $UsnJrnl:$J record. The USN is the record's position in its volume's journal
    # stream, unique on that volume only; the offset actually read is given too (they differ only for
    # sparse journals).
    return clean(dict(place(f"USN:{event.get('usn')}", volume), artifact='USN', usn=event.get('usn'),
                      journal_offset=event.get('stream_offset'), file_reference=event.get('reference'),
                      parent_reference=event.get('parent_reference'), reasons=list(event.get('reasons') or []),
                      filename=event.get('filename'), timestamp_utc=event.get('timestamp_utc')))



def evtx_source(channel, event_id, record_id, timestamp_utc=None, log_path=None, process_guid=None,
                process_id=None, image=None, volume=None, item=None):
    # Reference to one Windows event-log record: the log (its volume, or the supplied file), channel,
    # event ID and EventRecordID find it again. Record IDs restart in every log, so the log's origin is
    # part of the id - and the log's file name, when it is not the file the channel is normally kept in.
    # Process identifiers are included when the event has them.
    short = CHANNEL_SHORT.get((channel or '').casefold(), channel or 'EventLog')
    name = str(log_path or '').replace('\\', '/').rsplit('/', 1)[-1].casefold()
    usual = STANDARD_LOG_FILES.get((channel or '').casefold())
    if item is None and name.endswith('.evtx') and usual and name != usual:
        short = f'{short}@{name}'           # another file of this channel on the volume
    return clean(dict(place(f'EVTX:{short}:{event_id}:{record_id}', volume, item), artifact='EVTX', channel=channel,
                      log_path=log_path, event_id=event_id, event_record_id=record_id, timestamp_utc=timestamp_utc,
                      process_guid=process_guid, process_id=process_id, image=image))



def sqlite_source(db_path, table, row_id, browser=None, profile=None, user=None, db_sha256=None,
                  db_mft_reference=None, wal_included=None, fields=None, volume=None):
    # Reference to one row of a SQLite database inside the image (browser history): the database by its
    # volume and path, then table and row. Every profile's database numbers its rows from 1.
    # The database hash is included because the row was read from a copy of exactly those bytes.
    return clean(dict(place(f'SQLITE:{db_path}#{table}:{row_id}', volume), artifact='SQLITE', database_path=db_path,
                      table=table, row_id=row_id, browser=browser, profile=profile, user=user, database_sha256=db_sha256,
                      database_mft_reference=db_mft_reference, wal_included=wal_included, fields=fields))



def registry_source(hive_path, key_path, value_name=None, last_write_utc=None, hive_mft_reference=None, volume=None):
    # Reference to a registry key or value inside a hive file in the image (on the given volume: two
    # Windows installations have hives at the same paths).
    # The key's last-write time is given where the finding relies on it.
    native = f'REG:{hive_path}#{key_path}' + (f':{value_name}' if value_name else '')
    return clean(dict(place(native, volume), artifact='REGISTRY', hive_path=hive_path, key_path=key_path,
                      value_name=value_name, key_last_write_utc=last_write_utc, hive_mft_reference=hive_mft_reference))



def archive_source(archive_reference, archive_paths, member, member_sha256=None, member_size=None,
                   member_modified=None, archive_allocated=None, member_crc32=None, volume=None, member_index=None):
    # Reference to one member of an archive in the image, with the hash that was compared.
    # The archive is identified by its volume and MFT reference because its path may have changed since;
    # the member by its position in the archive's directory and its name - an archive can hold two
    # members of one name with different content (review of 3.2.0: the name alone was the id).
    record, sequence = split_reference(archive_reference)
    entry = member if member_index is None else f'{member_index}:{member}'
    return clean(dict(place(f'ARCHIVE:{record}:{sequence}#{entry}', volume), artifact='ARCHIVE',
                      archive_reference=str(archive_reference) if archive_reference is not None else None,
                      archive_paths=list(archive_paths or []), archive_allocated=archive_allocated, member=member,
                      member_index=member_index,
                      member_sha256=member_sha256, member_size=member_size, member_crc32=member_crc32,
                      member_modified=member_modified))



def email_source(store, message_id=None, attachment=None, subject=None, sender=None, delivery_time=None,
                 attachment_sha256=None, volume=None, item=None, attachment_index=None, message_position=None):
    # Reference to an attachment of a stored message (PST/OST folder item, .msg or .eml file), in a store
    # on a volume of the image or in a mail store supplied on the command line.
    # The Message-ID header names the message where it has one; inside a PST/OST the message's position
    # (folder path and number) is added, because two items can share a Message-ID or have none. The
    # attachment is named by its position in the message and its name: one message can carry two
    # attachments of the same name (review of 3.2.0).
    key = (message_id or subject or '') + (f'@{message_position}' if message_position else '')
    part = (attachment or '') if attachment_index is None else f'{attachment_index}:{attachment or ""}'
    return clean(dict(place(f'EMAIL:{store}#{key}#{part}', volume, item), artifact='EMAIL', store=store,
                      message_id=message_id, subject=subject, sender=sender, delivery_time=delivery_time,
                      attachment=attachment, attachment_sha256=attachment_sha256, attachment_index=attachment_index,
                      message_position=message_position))



def file_source(kind, path, mft_reference=None, offset=None, volume=None, **fields):
    # Reference to an artifact that is itself a file in the image (a Prefetch file, a shortcut,
    # a Jump List entry, a Recycle Bin index record, a Zone.Identifier stream), on the given volume.
    native = f'{kind.upper()}:{path}' + (f'#{offset}' if offset is not None else '')
    ref = dict(place(native, volume), artifact='FILE', kind=kind, path=path,
               mft_reference=str(mft_reference) if mft_reference is not None else None, offset=offset)
    ref.update(fields)
    return clean(ref)



def normalize_locator(locator, label=None):
    # Convert the locator shapes used by the collectors into the common reference shape.
    # Unknown shapes are passed through with an 'OTHER' artifact rather than being dropped,
    # so no observation loses its pointer to the underlying record.
    loc = dict(locator or {})
    if isinstance(loc.get('locator'), dict):
        # A support item that carries the record's own locator one level down (the e-mail module wraps
        # a Mark-of-the-Web or a history row this way): the record's fields identify it.
        loc = dict(loc, **loc.pop('locator'))
    if not loc:
        return clean({'artifact': 'DERIVED', 'id': f'DERIVED:{label}' if label else 'DERIVED', 'note': label})
    if loc.get('artifact') in ('MFT', 'USN', 'EVTX', 'SQLITE', 'REGISTRY', 'ARCHIVE', 'EMAIL', 'FILE') and loc.get('id'):
        return loc
    kind = str(loc.get('artifact') or '')
    # Where the record lies. Collectors name it under one of these keys; an archive member lies in the
    # archive, which may be on another volume than the file that was extracted from it.
    volume = next((loc[key] for key in ('volume_offset', 'db_volume_offset', '_volume_offset') if loc.get(key) is not None), None)
    item = loc.get('evidence_item') or loc.get('_evidence_item')
    if kind == 'Sysmon' or ('EventRecordID' in loc and 'Sysmon' in str(label or '')):
        return evtx_source('Microsoft-Windows-Sysmon/Operational', loc.get('EventID'), loc.get('EventRecordID'),
                           loc.get('UtcTime'), None, loc.get('ProcessGuid'), loc.get('ProcessId'), loc.get('Image'),
                           volume=volume, item=item)
    if 'EventRecordID' in loc:
        channel = 'Security' if 'Security' in str(label or '') or loc.get('EventID') == 4688 else (loc.get('Channel') or label)
        return evtx_source(channel, loc.get('EventID') or (4688 if channel == 'Security' else None),
                           loc.get('EventRecordID'), loc.get('TimeCreated') or loc.get('UtcTime'), volume=volume, item=item)
    if kind == '$UsnJrnl:$J' or 'usn' in loc or 'new_usn' in loc:
        event = {'usn': loc.get('usn', loc.get('new_usn')), 'stream_offset': loc.get('stream_offset'),
                 'reference': loc.get('reference'), 'parent_reference': loc.get('parent_reference'),
                 'reasons': loc.get('reasons'), 'filename': loc.get('filename') or loc.get('new_name'),
                 'timestamp_utc': loc.get('timestamp_utc')}
        ref = usn_source(event, volume)
        if loc.get('old_usn') is not None:
            ref.update(paired_usn=loc['old_usn'], old_name=loc.get('old_name'))
        return ref
    if kind == '$MFT':
        return mft_source(loc.get('reference'), loc.get('attribute'), loc.get('paths'), loc.get('record_allocated'), volume=volume)
    if kind == 'Zone.Identifier ADS':
        return mft_source(loc.get('mft_reference'), '$DATA:Zone.Identifier', loc.get('paths'), loc.get('record_allocated'),
                          volume=volume)
    if 'row_id' in loc and 'db_path' in loc:
        return sqlite_source(loc['db_path'], loc.get('table'), loc['row_id'], loc.get('browser'), loc.get('profile'),
                             loc.get('user'), loc.get('db_sha256'), loc.get('db_mft_reference'), loc.get('wal_included'),
                             volume=volume)
    if kind == 'ZIP member hash' or ('archive_reference' in loc and 'member' in loc):
        archive_volume = loc.get('archive_volume_offset', volume)
        return archive_source(loc.get('archive_reference'), loc.get('archive_paths'), loc.get('member'),
                              loc.get('sha256'), loc.get('member_size'), loc.get('member_modified'),
                              loc.get('archive_allocated'), volume=archive_volume, member_index=loc.get('member_index'))
    if 'store' in loc:
        message = loc.get('message') or {}
        attachment = loc.get('attachment')
        name = attachment.get('name') if isinstance(attachment, dict) else attachment
        return email_source(loc['store'], message.get('message_id'), name, message.get('subject'),
                            message.get('from') or message.get('sender_smtp'), message.get('delivery_time') or message.get('date'),
                            attachment.get('sha256') if isinstance(attachment, dict) else None, volume=volume, item=item,
                            attachment_index=attachment.get('index') if isinstance(attachment, dict) else None,
                            message_position=loc.get('message_position'))
    if 'key' in loc or 'key_path' in loc:
        return registry_source(loc.get('hive_path') or label, loc.get('key') or loc.get('key_path'),
                               loc.get('value_name'), loc.get('key_last_write_utc'), volume=volume)
    if 'mft_reference' in loc:
        return mft_source(loc['mft_reference'], loc.get('attribute'), [loc['path']] if loc.get('path') else loc.get('paths'),
                          loc.get('record_allocated'), volume=volume)
    native = 'OTHER:' + ','.join(f'{k}={loc[k]}' for k in sorted(loc) if isinstance(loc[k], (str, int)))[:160]
    return clean(dict(loc, artifact='OTHER', note=label, **place(native, volume, item)))



def same_record(known, ref):
    # False when two references with one id disagree in a field that belongs to a record's identity
    # (IDENTITY_FIELDS): they are then two records that were given the same id.
    for field in IDENTITY_FIELDS:
        first, second = known.get(field), ref.get(field)
        if first not in (None, '', [], {}) and second not in (None, '', [], {}) and str(first) != str(second):
            return False
    return True



def collect_sources(items):
    # Build the per-finding source table: id -> reference, in first-seen order.
    # Timeline lines and hop evidence refer to these ids, so each record is described once. The same
    # record can be pointed to from several places with more or less detail; the descriptions are
    # merged so the table keeps every field any of them supplied. Two references are merged only when
    # their ids are equal, and an id includes the volume or evidence file the record lies in, so records
    # with the same number on two volumes stay two entries.
    # A last guard (review of 3.2.0): references that share an id but disagree about what the record is
    # are never merged. The later one is given the id with '~2' (or '~3', ...) - in place, so that whoever
    # cites it cites the new id - and is marked 'id_collision_with'. No constructor should produce such a
    # pair; if one ever does, the report shows two records instead of quietly describing one.
    table = {}
    for item in items:
        ref = item if isinstance(item, dict) and item.get('id') else None
        if ref is None:
            continue
        wanted, number = ref['id'], 1
        while ref['id'] in table and not same_record(table[ref['id']], ref):
            number += 1
            ref['id'] = f'{wanted}~{number}'
            ref['id_collision_with'] = wanted
        known = table.setdefault(ref['id'], dict(ref))
        for key, value in ref.items():
            if known.get(key) in (None, '', [], {}) and value not in (None, '', [], {}):
                known[key] = value
    return table
