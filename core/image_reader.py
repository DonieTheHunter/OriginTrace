"""Read-only image access, partition discovery and artifact reads."""
from __future__ import annotations

from pathlib import Path
from core.constants import CHUNK
try:
    import pytsk3
except ImportError:
    pytsk3 = None


def discover_volumes(image_path, offset=None):
    # A disk can hold several partitions; Windows might not be the first one.
    # Try the readable partitions and keep their byte offsets so evidence stays tied to its volume.
    if pytsk3 is None:
        raise RuntimeError('pytsk3 is missing. Run: python -m pip install pytsk3 regipy LnkParse3')
    if Path(image_path).suffix.lower() in {'.vmdk', '.e01', '.vhd', '.vhdx', '.qcow2'}:
        raise RuntimeError('Convert this container to raw/dd first; changing its extension is not conversion.')
    img = pytsk3.Img_Info(str(image_path))
    offsets = {int(offset): 'Explicit byte offset'} if offset is not None else {0: 'Whole image'}
    if offset is None:
        try:
            table = pytsk3.Volume_Info(img)
            for part in table:
                if not part.flags & pytsk3.TSK_VS_PART_FLAG_ALLOC:
                    continue
                label = part.desc.decode('utf-8', 'replace') if isinstance(part.desc, bytes) else str(part.desc)
                offsets[int(part.start) * int(table.info.block_size)] = label
        except Exception:
            # A single-volume raw image has no partition table.
            pass
    volumes = []
    for start, label in sorted(offsets.items()):
        try:
            fs = pytsk3.FS_Info(img, offset=start)
        except Exception:
            continue
        ntfs = bool(int(fs.info.ftype) & int(pytsk3.TSK_FS_TYPE_NTFS))
        volumes.append({'img': img, 'fs': fs, 'offset': start, 'label': label,
                        'ntfs': ntfs, 'warnings': [], 'records': {}, 'paths': {},
                        'path_index': {}, 'mft_stats': {}})
    if not volumes:
        raise RuntimeError('No readable filesystem found. Check raw format, conversion, encryption, or --offset (bytes).')
    return volumes



def read_artifact(volume, inode, max_size=16 * CHUNK):
    # Read a small artifact from the image, never from your live Windows folders.
    # A size limit keeps a corrupt shortcut from making us allocate gigabytes.
    f = volume['fs'].open_meta(inode=inode)
    size = int(f.info.meta.size)
    if size < 0 or size > max_size:
        raise ValueError(f'Artifact size {size} exceeds limit {max_size}')
    data = f.read_random(0, size)
    if len(data) != size:
        raise OSError('Incomplete artifact read')
    return data
