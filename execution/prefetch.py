"""Windows Prefetch files (C:\\Windows\\Prefetch\\*.pf).

A Prefetch file records that an executable with a given name and path hash started: up to eight of
its most recent start times, a run count, the volume(s) it ran from and the files it loaded or read
in the first seconds of a run. See core.capability for what this can and cannot show.

Two readers are provided. libscca (pyscca) is used when it is installed; otherwise a reader written
for this tool is used, including the LZXPRESS-Huffman decompression that Windows 10 and 11 apply to
these files. The two readers are compared with each other in the validation suite.
"""
from __future__ import annotations

import re
import struct
import tempfile
from pathlib import Path
from core.image_reader import read_artifact
from core.sources import file_source
from core.status import record_status
from core.utils import filetime, normalize_path, warn
try:
    import pyscca
except ImportError:
    pyscca = None

PREFETCH_FOLDER = '/windows/prefetch/'
MAX_PREFETCH_BYTES = 32 * 1024 * 1024
MAX_UNCOMPRESSED = 64 * 1024 * 1024
SUPPORTED_VERSIONS = (17, 23, 26, 30, 31)
DEVICE_PREFIX = re.compile(r'^\\(?:VOLUME\{[0-9A-F-]+\}|DEVICE\\HARDDISKVOLUME\d+)', re.I)


def huffman_table(lengths):
    # Build the 15-bit lookup table of a canonical Huffman code from 512 code lengths:
    # table[next 15 bits] = (symbol, length). Symbols are ordered by (length, symbol number), as the
    # LZXPRESS-Huffman format defines. A set of lengths that does not form a valid code is rejected.
    table, position = [None] * 32768, 0
    for length in range(1, 16):
        span = 1 << (15 - length)
        for symbol in range(512):
            if lengths[symbol] == length:
                if position + span > 32768:
                    raise ValueError('invalid Huffman table in compressed Prefetch data')
                table[position:position + span] = [(symbol, length)] * span
                position += span
    if position == 0:
        raise ValueError('empty Huffman table in compressed Prefetch data')
    return table



def xpress_huffman_decompress(data, size):
    # Decompress an LZXPRESS-Huffman stream ([MS-XCA] section 2.2) to exactly 'size' bytes.
    # The stream is a series of blocks of up to 65536 output bytes; each starts with a 256-byte table
    # of 4-bit code lengths for 512 symbols (0-255 literals, 256-511 matches: length and offset bits).
    if size > MAX_UNCOMPRESSED:
        raise ValueError(f'declared uncompressed size {size} is not plausible')
    out, pos = bytearray(), 0
    while len(out) < size:
        if pos + 256 + 4 > len(data):
            raise ValueError('compressed Prefetch data ends inside a block')
        lengths = []
        for byte in data[pos:pos + 256]:
            lengths += [byte & 15, byte >> 4]
        table = huffman_table(lengths)
        pos += 256
        bits = (int.from_bytes(data[pos:pos + 2], 'little') << 16) | int.from_bytes(data[pos + 2:pos + 4], 'little')
        pos, spare = pos + 4, 16
        block_end = min(len(out) + 65536, size)
        while len(out) < block_end:
            entry = table[bits >> 17]
            if entry is None:
                raise ValueError('undecodable bit pattern in compressed Prefetch data')
            symbol, length = entry
            bits, spare = (bits << length) & 0xFFFFFFFF, spare - length
            if spare < 0:
                bits |= int.from_bytes(data[pos:pos + 2], 'little') << -spare
                pos, spare = pos + 2, spare + 16
            if pos > len(data) + 4:
                # A decoder reads at most two words ahead of the bits it uses. Needing more than that
                # means the stream stops before the declared size is reached: the file is cut short.
                raise ValueError('compressed Prefetch data ends before the declared size is reached')
            if symbol < 256:
                out.append(symbol)
                continue
            symbol -= 256
            match_length, offset_bits = symbol & 15, symbol >> 4
            if match_length == 15:
                if pos >= len(data):
                    raise ValueError('compressed Prefetch data ends inside a match length')
                match_length = data[pos]
                pos += 1
                if match_length == 255:
                    if pos + 2 > len(data):
                        raise ValueError('compressed Prefetch data ends inside a match length')
                    match_length = int.from_bytes(data[pos:pos + 2], 'little')
                    pos += 2
                    if match_length < 15:
                        raise ValueError('invalid match length in compressed Prefetch data')
                    match_length -= 15
                match_length += 15
            match_length += 3
            offset = ((bits >> (32 - offset_bits)) if offset_bits else 0) + (1 << offset_bits)
            bits, spare = (bits << offset_bits) & 0xFFFFFFFF, spare - offset_bits
            if spare < 0:
                bits |= int.from_bytes(data[pos:pos + 2], 'little') << -spare
                pos, spare = pos + 2, spare + 16
            if offset > len(out):
                raise ValueError('match points before the start of the output in compressed Prefetch data')
            for _ in range(min(match_length, size - len(out))):
                out.append(out[-offset])
    return bytes(out)



def uncompressed_image(data):
    # Return (SCCA bytes, was_compressed). Windows 10 and 11 store Prefetch files as 'MAM' + a format
    # byte + the uncompressed size + LZXPRESS-Huffman data (with a 4-byte checksum first when the
    # format byte's high bit is set); older versions store the SCCA structure directly.
    if data[:3] != b'MAM':
        return data, False
    if len(data) < 8 or data[3] & 0x0F != 4:
        raise ValueError(f'unsupported Prefetch compression (format byte 0x{data[3]:02x})' if len(data) > 3 else 'file too short')
    size = struct.unpack_from('<I', data, 4)[0]
    start = 12 if data[3] & 0x80 else 8
    return xpress_huffman_decompress(data[start:], size), True



def read_utf16(data, offset, characters):
    # Read a UTF-16LE string of a known length in characters, refusing ranges outside the data.
    # Undecodable units are replaced so one damaged name does not lose the rest of the file.
    end = offset + characters * 2
    if offset < 0 or end > len(data):
        raise ValueError('string lies outside the Prefetch file')
    return data[offset:end].decode('utf-16-le', 'replace')



def parse_scca(image):
    # Parse an uncompressed SCCA structure (versions 17, 23, 26, 30, 31) into plain values:
    # executable name, path hash, run count, last run times (FILETIME integers, newest first),
    # volumes and the file list with NTFS file references where the version stores them.
    if len(image) < 84 + 68 or image[4:8] != b'SCCA':
        raise ValueError('not a Prefetch file (SCCA signature missing)')
    version = struct.unpack_from('<I', image, 0)[0]
    if version not in SUPPORTED_VERSIONS:
        raise ValueError(f'Prefetch format version {version} is not supported')
    name = image[16:76].decode('utf-16-le', 'replace').split('\0', 1)[0]
    path_hash = struct.unpack_from('<I', image, 76)[0]
    (metrics_offset, metrics_count, _trace_offset, _trace_count, names_offset, names_size, volumes_offset,
     volumes_count, _volumes_size) = struct.unpack_from('<9I', image, 84)
    if version == 17:
        times, count_offset, metric_size, volume_size = list(struct.unpack_from('<Q', image, 120)), 144, 20, 40
    elif version == 23:
        times, count_offset, metric_size, volume_size = list(struct.unpack_from('<Q', image, 128)), 152, 32, 104
    else:
        times = list(struct.unpack_from('<8Q', image, 128))
        # Windows 10 files exist in two layouts; the one with the shorter information block (metrics
        # array at offset 296) holds the run count 8 bytes earlier. Version 31 uses that layout too.
        count_offset = 200 if (version >= 30 and metrics_offset == 296) else 208
        metric_size, volume_size = 32, (104 if version == 26 else 96)
    run_count = struct.unpack_from('<I', image, count_offset)[0]
    if metrics_offset + metrics_count * metric_size > len(image) or names_offset + names_size > len(image):
        raise ValueError('Prefetch tables lie outside the file')
    files = []
    for index in range(metrics_count):
        base = metrics_offset + index * metric_size
        if version == 17:
            name_offset, name_chars = struct.unpack_from('<II', image, base + 8)
            reference = None
        else:
            name_offset, name_chars = struct.unpack_from('<II', image, base + 12)
            reference = struct.unpack_from('<Q', image, base + 24)[0]
        if name_offset + name_chars * 2 > names_size:
            raise ValueError('Prefetch file name lies outside the name table')
        files.append({'path': read_utf16(image, names_offset + name_offset, name_chars), 'file_reference': reference})
    volumes = []
    for index in range(volumes_count):
        base = volumes_offset + index * volume_size
        if base + 36 > len(image):
            raise ValueError('Prefetch volume table lies outside the file')
        path_offset, path_chars, created, serial = struct.unpack_from('<IIQI', image, base)
        volumes.append({'device_path': read_utf16(image, volumes_offset + path_offset, path_chars),
                        'created': created, 'serial': serial})
    return {'version': version, 'executable': name, 'prefetch_hash': path_hash, 'run_count': run_count,
            'last_run_times': [t for t in times if t], 'files': files, 'volumes': volumes}



def parse_builtin(data):
    # Read a Prefetch file with this tool's own reader (decompressing it first when needed).
    # Returns the same shape as parse_with_libscca so the two can be compared field by field.
    image, compressed = uncompressed_image(data)
    parsed = parse_scca(image)
    return dict(parsed, compressed=compressed, backend='built-in reader')



def parse_with_libscca(data):
    # Read a Prefetch file with libscca. The library opens files by path, so the bytes are written
    # to a private temporary file first; nothing is written to the evidence.
    with tempfile.TemporaryDirectory(prefix='origintrace_pf_') as folder:
        path = Path(folder) / 'file.pf'
        path.write_bytes(data)
        handle = pyscca.file()
        handle.open(str(path))
        try:
            times = []
            for index in range(8):
                try:
                    value = handle.get_last_run_time_as_integer(index)
                except Exception:
                    break
                if value:
                    times.append(value)
            files = []
            for index in range(handle.number_of_file_metrics_entries):
                item = handle.get_file_metrics_entry(index)
                files.append({'path': item.filename, 'file_reference': item.file_reference})
            volumes = []
            for index in range(handle.number_of_volumes):
                item = handle.get_volume_information(index)
                volumes.append({'device_path': item.device_path, 'created': item.get_creation_time_as_integer(),
                                'serial': item.serial_number})
            return {'version': handle.format_version, 'executable': handle.executable_filename,
                    'prefetch_hash': handle.prefetch_hash, 'run_count': handle.run_count, 'last_run_times': times,
                    'files': files, 'volumes': volumes, 'compressed': data[:3] == b'MAM', 'backend': 'libscca (pyscca)'}
        finally:
            handle.close()



def parse_prefetch(data, backend=None):
    # Read one Prefetch file with the preferred reader: libscca when installed, else the built-in one.
    # 'backend' forces a reader ('libscca' or 'builtin'), which the validation suite uses to compare them.
    if backend == 'libscca' or (backend is None and pyscca is not None):
        if pyscca is None:
            raise RuntimeError('libscca (pyscca) is not installed')
        return parse_with_libscca(data)
    return parse_builtin(data)



def image_path(stored):
    # Turn a path as Prefetch stores it ('\VOLUME{...}\USERS\SAM\X.EXE' or '\DEVICE\HARDDISKVOLUME2\...')
    # into an image path ('/USERS/SAM/X.EXE'). The stored form is upper-case; the tool compares paths
    # without regard to case. Returns None for anything that does not start with a volume prefix.
    match = DEVICE_PREFIX.match(stored or '')
    if not match:
        return None
    return normalize_path(stored[match.end():]) if stored[match.end():] else '/'



def volume_serial(volume):
    # The 32-bit serial number of the analysed NTFS volume (low half of the 64-bit serial in the boot
    # sector), which Prefetch stores for the volume a program ran from. None when it cannot be read.
    try:
        boot = volume['img'].read(volume['offset'], 512)
        return struct.unpack_from('<I', boot, 0x48)[0] if boot[3:7] == b'NTFS' else None
    except Exception:
        return None



def stored_serial(path):
    # The volume serial number inside a path as Prefetch stores it ('\\VOLUME{<created>-<serial>}\\..'),
    # as eight lower-case hexadecimal digits, or None. It tells which volume a listed file was on.
    match = re.match(r'\\VOLUME\{[0-9a-f]+-([0-9a-f]{1,8})\}', path or '', re.I)
    return match.group(1).lower().rjust(8, '0') if match else None



def entry_serial(path, volumes):
    # The serial number of the volume a listed file lay on, as eight lower-case hexadecimal digits: from
    # the path itself where it carries one ('\\VOLUME{created-serial}'), otherwise from the Prefetch file's
    # own table of volumes, which names each device path ('\\DEVICE\\HARDDISKVOLUME2') with its serial.
    # None when neither says - such an entry cannot be tied to a volume (execution.evidence.link_signals).
    found = stored_serial(path)
    if found:
        return found
    upper = (path or '').upper()
    for volume in volumes or []:
        device = (volume.get('device_path') or '').upper().rstrip('\\')
        if device and volume.get('serial') is not None and (upper == device or upper.startswith(device + '\\')):
            return f"{int(volume['serial']):08x}"
    return None



def describe(parsed, pf_path, pf_reference, serial):
    # Turn one parsed Prefetch file into the record the correlation engine uses: the program, where
    # it ran from, each recorded start, and the files it loaded - with a source reference per start.
    name = parsed['executable'].casefold()
    base_names = [(f, f['path'].replace('/', '\\').rsplit('\\', 1)[-1].casefold()) for f in parsed['files']]
    own = [f for f, base in base_names if base == name]
    if not own and len(name) >= 29:
        # The header keeps at most 29 characters of the executable's name; match the cut-off form.
        own = [f for f, base in base_names if base.startswith(name)]
    program = image_path(own[0]['path']) if own else None
    serials = [v['serial'] for v in parsed['volumes']]
    runs = []
    for index, value in enumerate(parsed['last_run_times']):
        runs.append({'time_utc': filetime(value),
                     'ref': file_source('prefetch', pf_path, pf_reference, offset=index, executable=parsed['executable'],
                                        prefetch_hash=f"{parsed['prefetch_hash']:08X}", run_count=parsed['run_count'],
                                        timestamp_utc=filetime(value), format_version=parsed['version'])})
    return {'prefetch_path': pf_path, 'prefetch_reference': pf_reference, 'executable': parsed['executable'],
            'prefetch_hash': f"{parsed['prefetch_hash']:08X}", 'run_count': parsed['run_count'], 'runs': runs,
            'program_path': program, 'program_path_stored': own[0]['path'] if own else None,
            'program_file_reference': (own[0]['file_reference'] or None) if own else None,
            'program_volume_serial': stored_serial(own[0]['path']) if own else None,
            'on_this_volume': None if serial is None or not serials else serial in serials,
            'volumes': [{'device_path': v['device_path'], 'serial': f"{v['serial']:08X}", 'created_utc': filetime(v['created'])}
                        for v in parsed['volumes']],
            'files': [{'path': image_path(f['path']) or f['path'], 'file_reference': f['file_reference'] or None,
                       'volume_serial': entry_serial(f['path'], parsed['volumes'])} for f in parsed['files']],
            'format_version': parsed['version'], 'compressed': parsed['compressed'], 'reader': parsed['backend']}



def collect_prefetch(volume):
    # Read every allocated Prefetch file on the volume once and record the outcome as an artifact
    # state: the folder is absent, empty, or N files were read and M could not be. A missing folder is
    # a gap (Prefetch off, cleaned, or never created), never a statement that no program ran.
    cached = volume.get('_prefetch')
    if cached is not None:
        return cached
    artifact, source = 'Prefetch files', 'image:/Windows/Prefetch'
    found = []
    for path, inodes in volume['path_index'].items():
        if path.startswith(PREFETCH_FOLDER) and path.endswith('.pf') and path.count('/') == 3:
            found += [inode for inode in inodes if volume['records'][inode].get('allocated') and not volume['records'][inode].get('directory')]
    result = {'status': 'unavailable', 'entries': [], 'errors': [], 'reader': None}
    if not found:
        folder = volume['path_index'].get(PREFETCH_FOLDER.rstrip('/'), [])
        detail = ('the Prefetch folder holds no .pf files (Prefetch may be disabled, or the files were removed)' if folder
                  else 'no Windows\\Prefetch folder on this volume')
        record_status(volume, artifact, 'absent', detail, source=source)
        volume['_prefetch'] = result
        return result
    serial = volume_serial(volume)
    for inode in sorted(found):
        rec, pf_path = volume['records'][inode], volume['paths'][inode][0]
        try:
            parsed = parse_prefetch(read_artifact(volume, inode, max_size=MAX_PREFETCH_BYTES))
        except Exception as exc:
            result['errors'].append({'path': pf_path, 'error': str(exc)})
            continue
        result['entries'].append(describe(parsed, pf_path, rec['reference'], serial))
        result['reader'] = parsed['backend']
    detail = f"{len(result['entries'])} Prefetch file(s) read with the {result['reader'] or 'reader'}"
    if result['errors']:
        examples = '; '.join(f"{e['path'].rsplit('/', 1)[-1]}: {e['error']}" for e in result['errors'][:3])
        detail += f"; {len(result['errors'])} could not be read ({examples})"
        warn(volume, f"{len(result['errors'])} Prefetch file(s) could not be read; programs recorded only there are missing.")
        record_status(volume, artifact, 'incomplete' if result['entries'] else 'parse_failed', detail, source=source)
    else:
        record_status(volume, artifact, 'analysed', detail, source=source)
    result['status'] = 'parsed' if result['entries'] else 'unavailable'
    volume['_prefetch'] = result
    return result
