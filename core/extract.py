"""Read-only stream access, hashing and safe copy-out of artifacts from the image."""
from __future__ import annotations

import hashlib
from core.constants import CHUNK

NTFS_DATA = 0x80


def list_data_streams(volume, inode):
    # List every $DATA stream of one MFT record: '' is the main content, others are ADS.
    # Names are decoded once here so callers never confuse the main stream with an ADS.
    f = volume['fs'].open_meta(inode=inode)
    streams = []
    for attr in f:
        info = attr.info
        if int(info.type) != NTFS_DATA:
            continue
        name = info.name
        name = name.decode('utf-8', 'replace').rstrip('\0') if isinstance(name, bytes) else ''
        streams.append({'name': name, 'type': int(info.type), 'id': int(info.id), 'size': int(info.size)})
    return f, streams



def read_named_stream(volume, inode, name, max_size=64 * 1024):
    # Return the bytes of one named $DATA stream (for example Zone.Identifier), or None if absent.
    # The requested name is never overwritten: an earlier version reused the variable inside the
    # loop and returned the file's own content when the file had no alternate data stream.
    f, streams = list_data_streams(volume, inode)
    wanted = (name or '').casefold()
    for stream in streams:
        if not stream['name'] or stream['name'].casefold() != wanted:
            continue
        if stream['size'] < 0 or stream['size'] > max_size:
            raise ValueError(f"Stream {name} size {stream['size']} exceeds limit {max_size}")
        if stream['size'] == 0:
            return b''
        data = f.read_random(0, stream['size'], stream['type'], stream['id'])
        if len(data) != stream['size']:
            raise OSError(f'Incomplete read of stream {name}')
        return data
    return None



def iter_default_stream(volume, inode):
    # Yield the main ($DATA, unnamed) content of a record in fixed-size chunks.
    # A short read raises instead of silently hashing partial content.
    f = volume['fs'].open_meta(inode=inode)
    size = int(f.info.meta.size)
    for start in range(0, size, CHUNK):
        wanted = min(CHUNK, size - start)
        block = f.read_random(start, wanted)
        if len(block) != wanted:
            raise OSError(f'Short read at byte {start} of inode {inode}')
        yield block



def sha256_inode(volume, inode):
    # Hash the file content inside the image so identity does not rest on its name.
    # Return size too; a size match alone is weak but useful for corroboration.
    digest, size = hashlib.sha256(), 0
    for block in iter_default_stream(volume, inode):
        digest.update(block)
        size += len(block)
    return {'sha256': digest.hexdigest(), 'size': size}



def copy_out(volume, inode, destination):
    # Copy an artifact into the analyst's working folder (never back into the image).
    # Mode 'xb' refuses to overwrite, and the hash documents exactly what was analysed.
    digest, size = hashlib.sha256(), 0
    with open(destination, 'xb') as out:
        for block in iter_default_stream(volume, inode):
            out.write(block)
            digest.update(block)
            size += len(block)
    return {'path': str(destination), 'sha256': digest.hexdigest(), 'size': size}



def sha256_image(image_path):
    # Hash the whole evidence image before analysis, as promised in the proposal.
    # Read in chunks; the image is opened read-only and never written.
    digest = hashlib.sha256()
    with open(image_path, 'rb') as image:
        for block in iter(lambda: image.read(16 * CHUNK), b''):
            digest.update(block)
    return digest.hexdigest()
