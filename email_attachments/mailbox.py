"""Mail stores: hash every attachment so a file can be matched to the email that carried it.

Supported: Outlook .msg (OLE/CFB), RFC 822 .eml, and Outlook .pst/.ost when
libpff-python (pypff) is installed. A SHA-256 match between the selected file and
an attachment is content identity; the message's sender/subject/time come with it.
PST/OST attachments are catalogued by size first and hashed only when a target
of that size is asked for, so a large mailbox stays tractable.
"""
from __future__ import annotations

import email
import email.policy
from email.parser import HeaderParser
import hashlib
from pathlib import Path
import struct
from types import SimpleNamespace
from core.cfb import parse_cfb, cfb_children, cfb_read
from core.effects import kept_value
from core.image_reader import read_artifact
from core.status import record_status
from core.utils import filetime, warn, progress
try:
    import pypff
except ImportError:
    pypff = None

MESSAGE_EXTS = ('.msg', '.eml')
STORE_EXTS = ('.pst', '.ost')
MSG_STRING_TAGS = {'0037': 'subject', '0C1A': 'sender_name', '0C1F': 'sender_email', '5D01': 'sender_smtp',
                   '0E04': 'to', '1035': 'message_id', '007D': 'transport_headers', '0042': 'sent_representing'}
ATTACH_NAME_TAGS = ('3707', '3704', '3001')
PT_SYSTIME = 0x0040


def header_fields(headers_text):
    # Pull the routing headers investigators quote from a raw RFC 822 header block.
    # Missing headers stay None; nothing is inferred from the body or display names.
    if not headers_text:
        return {}
    parsed = HeaderParser().parsestr(headers_text)
    return {k.lower().replace('-', '_'): (str(parsed[k]) if parsed[k] is not None else None)
            for k in ('From', 'To', 'Date', 'Subject', 'Message-ID', 'Return-Path')}



def hash_bytes(data):
    # SHA-256 of an attachment payload; the size is kept beside it for a cheap pre-check.
    # Hashing is the identity test, so it is done on the decoded attachment bytes.
    return hashlib.sha256(data).hexdigest(), len(data)



def parse_eml(data):
    # Parse an .eml message and hash each attachment part (base64/QP already decoded).
    # Nested message/rfc822 parts are walked too, so a forwarded email's files are included.
    msg = email.message_from_bytes(data, policy=email.policy.default)
    meta = {k.lower().replace('-', '_'): (str(msg[k]) if msg[k] is not None else None)
            for k in ('From', 'To', 'Date', 'Subject', 'Message-ID', 'Return-Path')}
    attachments = []
    for part in msg.walk():
        if part.is_multipart() or part.get_content_type() == 'message/rfc822':
            continue
        name = part.get_filename()
        if not name and part.get_content_disposition() != 'attachment':
            continue
        payload = part.get_payload(decode=True) or b''
        sha, size = hash_bytes(payload)
        attachments.append({'name': name, 'size': size, 'sha256': sha, 'content_type': part.get_content_type()})
    return {'format': 'eml', 'message': meta, 'attachments': attachments}



def msg_fixed_props(raw, header_size):
    # Read the fixed-length property records (16 bytes each) of a .msg __properties stream.
    # Returns {tag: 8 raw value bytes}; times are FILETIMEs and are converted by the caller.
    props = {}
    for pos in range(header_size, len(raw) - 15, 16):
        tag = struct.unpack_from('<I', raw, pos)[0]
        props[tag] = raw[pos + 8:pos + 16]
    return props



def msg_string(cfb, children, prop_id):
    # Read a string property stream (__substg1.0_XXXX001F Unicode, else XXXX001E 8-bit).
    # Undecodable bytes are replaced rather than dropped, and NULs are stripped.
    for suffix, codec in (('001F', 'utf-16-le'), ('001E', 'cp1252')):
        entry = children.get(f'__substg1.0_{prop_id}{suffix}')
        if entry is not None:
            return cfb_read(cfb, entry).decode(codec, 'replace').rstrip('\0')
    return None



def parse_msg_storage(cfb, index, header_size, depth, via=None):
    # Parse one message storage: its headline properties plus every attachment's bytes.
    # An attached email (method 5) is recursed into, up to three levels deep.
    children = cfb_children(cfb, index)
    meta = {field: msg_string(cfb, children, tag) for tag, field in MSG_STRING_TAGS.items()}
    headers = meta.pop('transport_headers', None)
    meta['headers'] = header_fields(headers)
    props_entry = children.get('__properties_version1.0')
    props = msg_fixed_props(cfb_read(cfb, props_entry), header_size) if props_entry else {}
    for tag, field in ((0x0E060040, 'delivery_time'), (0x00390040, 'submit_time')):
        meta[field] = filetime(struct.unpack('<Q', props[tag])[0]) if tag in props else None
    attachments = []
    for name, entry in sorted(children.items()):
        if not name.startswith('__attach_version1.0_#') or entry['type'] != 1:
            continue
        att_children = cfb_children(cfb, entry['index'])
        att_props_entry = att_children.get('__properties_version1.0')
        att_props = msg_fixed_props(cfb_read(cfb, att_props_entry), 8) if att_props_entry else {}
        method = struct.unpack('<I', att_props[0x37050003][:4])[0] if 0x37050003 in att_props else None
        att_name = next((n for n in (msg_string(cfb, att_children, t) for t in ATTACH_NAME_TAGS) if n), None)
        data_entry = att_children.get('__substg1.0_37010102')
        if data_entry is not None and data_entry['type'] == 2:
            sha, size = hash_bytes(cfb_read(cfb, data_entry))
            attachments.append({'name': att_name, 'size': size, 'sha256': sha, 'method': method,
                                'storage': name, 'via_embedded_message': via})
        embedded = att_children.get('__substg1.0_3701000D')
        if embedded is not None and embedded['type'] == 1 and depth < 3:
            inner = parse_msg_storage(cfb, embedded['index'], 24, depth + 1, via=meta.get('subject') or att_name)
            for item in inner['attachments']:
                item.setdefault('embedded_message', inner['message'])
            attachments.extend(inner['attachments'])
    return {'message': meta, 'attachments': attachments}



def parse_msg(data):
    # Parse an Outlook .msg file (an OLE compound file) into message metadata and attachments.
    # The top-level __properties stream has a 32-byte header; embedded messages use 24 bytes.
    cfb = parse_cfb(data)
    parsed = parse_msg_storage(cfb, 0, 32, 0)
    return dict(parsed, format='msg')



def message_summary(meta):
    # Reduce message metadata to the fields shown in reports, preferring SMTP header values.
    # Display names can be spoofed; the raw header From is shown next to the display name.
    headers = meta.get('headers') or {}
    return {'subject': meta.get('subject') or headers.get('subject'),
            'from': headers.get('from') or meta.get('from'),
            'sender_name': meta.get('sender_name'),
            'sender_email': meta.get('sender_smtp') or meta.get('sender_email'),
            'to': headers.get('to') or meta.get('to'),
            'date': headers.get('date') or meta.get('date'),
            'delivery_time': meta.get('delivery_time'), 'submit_time': meta.get('submit_time'),
            'message_id': headers.get('message_id') or meta.get('message_id'),
            'folder': meta.get('folder')}



def image_file_object(volume, inode):
    # Present a file inside the image as a read-only seekable object for pypff.
    # Reads go straight to the image through pytsk3, so multi-GB OSTs are never copied out.
    handle = volume['fs'].open_meta(inode=inode)
    size = int(handle.info.meta.size)
    state = {'pos': 0}

    def read(count=-1):
        # Return up to count bytes from the current position, as a normal file would.
        # Reads past the end return fewer (or zero) bytes instead of raising.
        start = state['pos']
        count = size - start if count is None or count < 0 else min(count, size - start)
        if count <= 0:
            return b''
        data = handle.read_random(start, count)
        state['pos'] = start + len(data)
        return data

    def seek(offset, whence=0):
        # Move the position like io.RawIOBase.seek (0=start, 1=current, 2=end).
        # Negative results are clamped to zero rather than wrapping around.
        base = {0: 0, 1: state['pos'], 2: size}.get(whence, 0)
        state['pos'] = max(0, base + offset)
        return state['pos']

    def tell():
        # Report the current position for libbfio's bookkeeping.
        # Nothing is cached, so position and data always come from the image.
        return state['pos']

    def get_size():
        # libbfio asks for the total size of the file it is reading.
        # This is the MFT data size of the store inside the image.
        return size
    return SimpleNamespace(read=read, seek=seek, tell=tell, get_size=get_size, close=lambda: None)



def pff_value(obj, name):
    # Read an optional pypff property; libpff raises when a property is absent.
    # Any failure becomes None so one odd message does not stop the catalogue.
    try:
        value = getattr(obj, name)
        return value() if callable(value) else value
    except Exception:
        return None



def pff_attachment_name(att, problems=None):
    # Get an attachment's filename from pypff, falling back to its MAPI record sets.
    # Long filename (0x3707) is preferred over short name (0x3704) and display name (0x3001).
    # Record sets that libpff cannot read are counted in problems['names_unreadable'] (when given): the
    # attachment is still compared by content, but a name match can then not be made for it.
    name = pff_value(att, 'name')
    if name:
        return name
    found = {}
    try:
        for rs_index in range(att.number_of_record_sets):
            record_set = att.get_record_set(rs_index)
            for e_index in range(record_set.number_of_entries):
                entry = record_set.get_entry(e_index)
                if entry.entry_type in (0x3707, 0x3704, 0x3001) and entry.entry_type not in found:
                    data = entry.data or b''
                    found[entry.entry_type] = data.decode('utf-16-le' if entry.value_type == 0x1F else 'cp1252', 'replace').rstrip('\0')
    except Exception:
        if problems is not None:
            problems['names_unreadable'] = problems.get('names_unreadable', 0) + 1
    return next((found[t] for t in (0x3707, 0x3704, 0x3001) if found.get(t)), None)



def pff_message_meta(message, folder):
    # Collect sender, subject, times and transport headers of one PST/OST message.
    # Delivery time is the time the message reached this mailbox, which is what a timeline needs.
    meta = {'subject': pff_value(message, 'subject'), 'sender_name': pff_value(message, 'sender_name'),
            'headers': header_fields(pff_value(message, 'transport_headers')), 'folder': folder}
    for field, attr in (('delivery_time', 'delivery_time'), ('submit_time', 'client_submit_time')):
        value = pff_value(message, attr)
        meta[field] = filetime(value) if value is not None else None
    return meta



def pff_count(obj, name, problems):
    # A count of libpff (sub-folders, messages, attachments). A count that cannot be read is not zero: the
    # folder or message is counted in problems['unreadable'], so the store is reported as read in part
    # instead of looking empty.
    try:
        value = getattr(obj, name)
        return int((value() if callable(value) else value) or 0)
    except Exception:
        problems['unreadable'] += 1
        return 0



def pff_catalog(pff_file, max_messages=500000, problems=None):
    # Walk every folder and message of an open PST/OST and record attachment sizes and names.
    # Locators are index paths, so a later query can reopen the store and read one attachment.
    # Folders, messages or attachments libpff cannot read are counted in problems['unreadable'] (when given).
    problems = problems if problems is not None else {}
    problems.setdefault('unreadable', 0)
    items, stack, messages = [], [((), pff_file.get_root_folder(), '')], 0
    while stack:
        index_path, folder, folder_name = stack.pop()
        for i in range(pff_count(folder, 'number_of_sub_folders', problems)):
            try:
                sub = folder.get_sub_folder(i)
            except Exception:
                problems['unreadable'] += 1
                continue
            stack.append((index_path + (i,), sub, folder_name + '/' + (pff_value(sub, 'name') or f'#{i}')))
        for m in range(pff_count(folder, 'number_of_sub_messages', problems)):
            messages += 1
            if messages > max_messages:
                return items, True
            try:
                message = folder.get_sub_message(m)
            except Exception:
                problems['unreadable'] += 1
                continue
            count = pff_count(message, 'number_of_attachments', problems)
            if not count:
                continue
            meta = pff_message_meta(message, folder_name or '/')
            for a in range(count):
                try:
                    att = message.get_attachment(a)
                    size = pff_value(att, 'size')
                except Exception:
                    problems['unreadable'] += 1
                    continue
                items.append({'locator': (index_path, m, a), 'size': size, 'name': pff_attachment_name(att, problems), 'message': meta})
    return items, False



def pff_hash_attachment(pff_file, locator):
    # Reopen one attachment by its index path and hash its bytes in 1 MB pieces.
    # Reading stops at the declared size, so a damaged length cannot loop forever.
    index_path, m, a = locator
    folder = pff_file.get_root_folder()
    for i in index_path:
        folder = folder.get_sub_folder(i)
    att = folder.get_sub_message(m).get_attachment(a)
    size = pff_value(att, 'size') or 0
    digest, done = hashlib.sha256(), 0
    try:
        att.seek_offset(0, 0)
    except Exception as exc:
        # Reading from an unknown position would hash the wrong bytes: the attachment is not compared, and
        # the caller records why (mailbox_evidence).
        raise ValueError(f'the attachment could not be read from its start: {exc}') from exc
    while done < size:
        block = att.read_buffer(min(1024 * 1024, size - done))
        if not block:
            break
        digest.update(block)
        done += len(block)
    return digest.hexdigest() if done == size else None



def open_pff(source):
    # Open a PST/OST from a host path or from an image-backed file object.
    # The caller closes it; pypff raises IOError on formats libpff cannot read.
    pff_file = pypff.file()
    if isinstance(source, str):
        pff_file.open(source)
    else:
        pff_file.open_file_object(source)
    return pff_file



def add_message_file(index, store, data):
    # Parse one .msg/.eml payload and add every attachment to the content index.
    # Parsing errors are returned to the caller, which records them per store.
    parsed = parse_msg(data) if store['format'] == 'msg' else parse_eml(data)
    summary = message_summary(parsed['message'])
    for position, att in enumerate(parsed['attachments']):
        # 'index' is the attachment's position in the message as it was parsed: two attachments of one
        # message can bear the same name, and then only the position tells them apart.
        hit = {'store': store, 'message': message_summary(att['embedded_message']) if att.get('embedded_message') else summary,
               'attachment': dict({k: att.get(k) for k in ('name', 'size', 'sha256', 'content_type', 'method', 'via_embedded_message')},
                                  index=position)}
        index['by_sha'].setdefault(att['sha256'], []).append(hit)
        if att.get('name'):
            index['by_name'].setdefault(att['name'].casefold(), []).append(hit)
    return len(parsed['attachments'])



def add_pff_store(index, store, opener, volume):
    # Catalogue a PST/OST by attachment size (no hashing yet) and remember how to reopen it.
    # libpff may not support every OST build; the failure is recorded, never silently ignored.
    pff_file = open_pff(opener())
    problems = {}
    try:
        items, truncated = pff_catalog(pff_file, problems=problems)
    finally:
        pff_file.close()
    if problems.get('unreadable'):
        store['unreadable_items'] = problems['unreadable']
        warn(volume, f"{store['path']}: {problems['unreadable']} folder(s), message(s) or attachment(s) could not be read.")
    if problems.get('names_unreadable'):
        store['attachment_names_unreadable'] = problems['names_unreadable']
        warn(volume, f"{store['path']}: the name of {problems['names_unreadable']} attachment(s) could not be read; they are "
                     'compared by content only.')
    if truncated:
        warn(volume, f"{store['path']}: message cap reached; later messages not catalogued.")
        store['truncated'] = True
    entry = {'store': store, 'opener': opener, 'by_size': {}}
    for item in items:
        entry['by_size'].setdefault(item['size'], []).append(item)
        if item.get('name'):
            index['by_name'].setdefault(item['name'].casefold(), []).append(
                {'store': store, 'message': message_summary(item['message']),
                 'attachment': {'name': item['name'], 'size': item['size'], 'sha256': None}})
    index['pff'].append(entry)
    return len(items)



def build_mailbox_index(volume, external_paths=(), max_message_files=5000, max_message_bytes=64 * 1024 * 1024):
    # Find mail stores in the image (and any the analyst exported), then index their attachments.
    # Cached on the volume so each lineage hop reuses the same index.
    cached = volume.get('_mailbox_index')
    if cached is not None:
        return cached
    index = {'stores': [], 'by_sha': {}, 'by_name': {}, 'pff': [], '_pff_hashes': {}}
    candidates = []
    for inode, rec in volume['records'].items():
        if not rec.get('allocated') or rec.get('directory'):
            continue
        names = [n.get('name') or '' for n in rec.get('names', [])]
        ext = next((Path(n).suffix.lower() for n in names if Path(n).suffix.lower() in MESSAGE_EXTS + STORE_EXTS), None)
        if ext:
            candidates.append((inode, rec, ext))
    candidates.sort(key=lambda c: c[0])
    every_message_file = [c for c in candidates if c[2] in MESSAGE_EXTS]
    message_files = every_message_file[:max_message_files]
    index['message_files_not_examined'] = len(every_message_file) - len(message_files)
    stores = [c for c in candidates if c[2] in STORE_EXTS]
    if len(message_files) + len(stores) or external_paths:
        progress(f'Indexing mail attachments: {len(stores)} PST/OST, {len(message_files)} .msg/.eml in image, '
                 f'{len(external_paths)} supplied ...')
    for inode, rec, ext in message_files:
        path = (volume['paths'].get(inode) or ['?'])[0]
        store = {'path': path, 'source': 'image', 'format': ext[1:], 'mft_reference': rec['reference'], 'volume_offset': volume.get('offset')}
        try:
            if rec.get('size') and rec['size'] > max_message_bytes:
                raise ValueError('larger than the message-file cap')
            store['attachments'] = add_message_file(index, store, read_artifact(volume, inode, max_size=max_message_bytes))
            store['status'] = 'parsed'
        except Exception as exc:
            store.update(status='error', error=str(exc))
        index['stores'].append(store)
    for inode, rec, ext in stores:
        path = (volume['paths'].get(inode) or ['?'])[0]
        store = {'path': path, 'source': 'image', 'format': ext[1:], 'mft_reference': rec['reference'], 'size': rec.get('size'),
                 'volume_offset': volume.get('offset')}
        index['stores'].append(store)
        if pypff is None:
            store['status'] = 'skipped: libpff-python (pypff) not installed'
            continue
        try:
            store['attachments'] = add_pff_store(index, store, lambda i=inode: image_file_object(volume, i), volume)
            store['status'] = 'catalogued'
        except Exception as exc:
            store.update(status='error', error=str(exc))
            warn(volume, f'Mail store unreadable by libpff: {path}: {exc}. Export it to PST/.msg and pass --mailbox.')
    for host_path in external_paths:
        ext = Path(host_path).suffix.lower()
        # A store the analyst supplied is named by its tag ('file:<name>'), never by where it lies on the
        # examiner's machine; evidence.external holds its SHA-256.
        tag = (volume.get('_evidence_items') or {}).get(str(host_path)) or f'file:{Path(host_path).name}'
        store = {'path': tag, 'source': 'analyst-supplied', 'format': ext[1:], 'evidence_item': tag}
        index['stores'].append(store)
        try:
            if ext in MESSAGE_EXTS:
                store['attachments'] = add_message_file(index, store, Path(host_path).read_bytes())
                store['status'] = 'parsed'
            elif ext in STORE_EXTS and pypff is not None:
                store['attachments'] = add_pff_store(index, store, lambda p=str(host_path): p, volume)
                store['status'] = 'catalogued'
            else:
                store['status'] = 'skipped: unsupported type or pypff missing'
        except Exception as exc:
            store.update(status='error', error=str(exc))
    if stores and pypff is None:
        warn(volume, 'PST/OST present but libpff-python is not installed; mailbox content was not matched.')
    report_mail_stores(volume, index)
    volume['_mailbox_index'] = index
    return index



def report_mail_stores(volume, index):
    # Record what the mail-store search covered as one artifact state, and name every store that could
    # not be read (a gap), so "no matching email" is never read as "no email was stored here".
    stores = index['stores']
    failed = [s for s in stores if s.get('status') == 'error']
    unsupported = [s for s in stores if str(s.get('status', '')).startswith('skipped')]
    truncated = [s for s in stores if s.get('truncated') or s.get('unreadable_items')]
    read = [s for s in stores if s.get('status') in ('parsed', 'catalogued')]
    attachments = sum(s.get('attachments') or 0 for s in read)
    skipped = index.get('message_files_not_examined', 0)
    detail = (f'{len(read)} mail store(s) or message file(s) read ({attachments} attachment(s) indexed), '
              f'{len(failed)} unreadable, {len(unsupported)} in a format this build cannot read')
    if skipped:
        detail += f'; {skipped} further .msg/.eml file(s) were not examined (limit reached)'
        warn(volume, f'{skipped} .msg/.eml file(s) were not indexed (limit reached); a matching message among them '
                     'would not be found.')
    if truncated:
        detail += (f'; {len(truncated)} PST/OST store(s) were catalogued only in part (message limit reached, or '
                   f"{sum(s.get('unreadable_items') or 0 for s in truncated)} item(s) unreadable)")
    gaps = [{'path': s['path'], 'reason': s.get('error') or s.get('status')} for s in failed + unsupported][:100]
    if not stores:
        state, detail = 'absent', 'no PST, OST, .msg or .eml file on this volume and none supplied'
    elif failed or unsupported or truncated or skipped:
        state = 'incomplete'
    else:
        state = 'analysed' if attachments else 'analysed_no_results'
    record_status(volume, 'Mail stores (PST/OST/.msg/.eml)', state, detail, unexamined=gaps or None,
                  unexamined_total=(len(failed) + len(unsupported) + skipped) or None)



def attachment_key(hit):
    # What identifies one attachment among all that were indexed: its store, its message (the position in
    # a PST/OST, else the Message-ID or the subject) and its position in that message.
    message = hit.get('message') or {}
    return (hit['store']['path'], hit.get('message_position') or message.get('message_id') or message.get('subject'),
            hit['attachment'].get('index'), hit['attachment'].get('name'))



def hash_store_attachment(volume, entry, item, size):
    # The SHA-256 of one attachment of a PST/OST (mailbox_evidence), or None when it could not be read or ended before its
    # declared size; either is recorded as the state of the attachment, with its size.
    try:
        pff_file = open_pff(entry['opener']())
        try:
            digest = pff_hash_attachment(pff_file, item['locator'])
        finally:
            pff_file.close()
    except Exception as exc:
        warn(volume, f"Could not read attachment in {entry['store']['path']}: {exc}")
        # The size goes with the state: it is a gap of a step about a file of that size only (3.6).
        record_status(volume, 'Mail store attachment', 'access_failed',
                      f"attachment '{item.get('name')}' has the size of the examined file but could "
                      f'not be read for comparison: {exc}', source=entry['store']['path'], size=size)
        return None
    if digest is None:
        # Fewer bytes than declared: not compared - said, not passed over (review of the 3.6 gaps).
        record_status(volume, 'Mail store attachment', 'incomplete',
                      f"attachment '{item.get('name')}' has the size of the examined file but ended "
                      'before its declared size and was not compared', source=entry['store']['path'],
                      size=size)
    return digest



def mailbox_evidence(volume, index, sha256, size, basenames):
    # Return attachments whose bytes equal the target (exact) and same-name attachments (candidates).
    # PST/OST attachments of the same size are hashed on demand and the result is cached.
    # Empty content never matches; under 64 bytes the attachment name must also agree,
    # because identical tiny payloads (a blank line, a signature stub) are common.
    names = {b.casefold() for b in basenames}
    exact = []
    if sha256 and size:
        exact = [h for h in index['by_sha'].get(sha256, [])
                 if size >= 64 or (h.get('attachment', {}).get('name') or '').casefold() in names]
    if sha256 and size:
        for entry in index['pff']:
            for item in entry['by_size'].get(size, []):
                key = (entry['store']['path'], item['locator'])
                # Hashed once per run; the notes of a failure are left again by every later trace of a batch (3.7).
                digest = kept_value(index['_pff_hashes'], index.setdefault('_pff_notes', {}), key,
                                    lambda: hash_store_attachment(volume, entry, item, size))
                if digest == sha256 and (size >= 64 or (item['name'] or '').casefold() in names):
                    folders, number, position = item['locator']
                    exact.append({'store': entry['store'], 'message': message_summary(item['message']),
                                  'message_position': '.'.join(str(step) for step in folders) + f'/{number}',
                                  'attachment': {'name': item['name'], 'size': item['size'], 'sha256': sha256, 'index': position}})
    # An attachment is the same one only when store, message and position agree: a second attachment of
    # the same name (in the same message or another) is still listed as a candidate of its own.
    exact_keys = {attachment_key(h) for h in exact}
    candidates = []
    for name in {b.casefold() for b in basenames}:
        for hit in index['by_name'].get(name, []):
            if attachment_key(hit) not in exact_keys:
                candidates.append(hit)
    return {'exact': exact, 'candidates': candidates}
