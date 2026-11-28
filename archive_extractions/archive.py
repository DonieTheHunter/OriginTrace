"""Archive-extraction evidence: extractor processes, member-hash matching, archive lookup."""
from __future__ import annotations

import bz2
from collections import Counter
import gzip
import hashlib
import json
import lzma
import os
import queue
import re
import struct
import subprocess
import threading
import sys
import tarfile
import tempfile
import time
import zipfile
import zlib
from pathlib import Path
from core.constants import ARCHIVE_EXTENSIONS, CHUNK
from core.effects import HANDLERS, current_trace, first_use, kept, note, recording, replay
from core.extract import copy_out
from core.mft import find_records
from core.status import record_status
from core.utils import normalize_path, progress, rate_text, readable, ticker, warn
from network_downloads.zone_identifier import read_zone

try:
    import py7zr
    import py7zr.io
except ImportError:
    py7zr = None

# Programs that extract archives. Explorer is flagged ambiguous: it also copies and moves
# files, so on its own it never proves an extraction.
EXTRACTORS = {
    'explorer.exe': 'Windows Explorer', '7zg.exe': '7-Zip', '7zfm.exe': '7-Zip', '7z.exe': '7-Zip',
    '7za.exe': '7-Zip', '7zr.exe': '7-Zip', 'nanazipg.exe': 'NanaZip', 'nanazip.exe': 'NanaZip', 'winrar.exe': 'WinRAR',
    'rar.exe': 'WinRAR', 'unrar.exe': 'WinRAR', 'tar.exe': 'tar (bsdtar)', 'peazip.exe': 'PeaZip',
    'bandizip.exe': 'Bandizip', 'bz.exe': 'Bandizip', 'winzip64.exe': 'WinZip', 'winzip32.exe': 'WinZip',
    'wzunzip.exe': 'WinZip', 'powershell.exe': 'PowerShell Expand-Archive', 'pwsh.exe': 'PowerShell Expand-Archive',
}
# Programs that copy and move files as well as extract them (lower case): their write is cited with an extraction but not
# counted towards its label, unless the command line names the archive (3.6; review of the 3.6 labels: 7-Zip's file manager
# was counted where Explorer was not).
FILE_MANAGERS = ('explorer.exe', '7zfm.exe', 'nanazip.exe', 'peazip.exe')
TOKEN = re.compile(r'"([^"]*)"|\'([^\']*)\'|(\S+)')
MIN_UNNAMED_MATCH_SIZE = 64
# Formats whose members can be listed and hashed. ZIP is read through its central directory
# (a few kilobytes per archive), so there is no limit on how many ZIP files are examined.
ZIP_SUFFIXES = ('.zip',)
STREAM_SUFFIXES = {'.gz': gzip.open, '.bz2': bz2.open, '.xz': lzma.open}
TAR_SUFFIXES = ('.tar', '.tgz', '.tar.gz', '.tbz2', '.tar.bz2', '.txz', '.tar.xz')
UNREADABLE_SUFFIXES = ('.rar', '.cab')
# The kinds of the archives that are copied out and read whole, as the archive search's breakdown names them (3.7, second
# skeptic, SK2): a compressed tar under its double suffix, before the plain compressed stream.
COPIED_KINDS = ('.tar.gz', '.tgz', '.tar.bz2', '.tbz2', '.tar.xz', '.txz', '.tar', '.7z', '.gz', '.bz2', '.xz')
# The clock of the archive search's breakdown (3.7): the limits keep time.monotonic, and tests give the breakdown a clock of
# their own, so that every second it reports can be checked (check of the breakdown, F5).
CLOCK = time.monotonic
MAX_CENTRAL_DIRECTORY = 256 * 1024 * 1024
DEFAULT_ARCHIVE_BUDGET = 2 * 1024 * 1024 * 1024
MAX_COPIED_ARCHIVE = 512 * 1024 * 1024
# Limits on what hashing archive members may decompress. An image can hold archives built to exhaust a
# tool (a few kilobytes that expand to terabytes); a member that would cross a limit is not hashed and is
# reported as "not examined", never silently skipped.
#   DEFAULT_DECOMPRESS_BUDGET - bytes decompressed for hashing on one volume (--archive-decompress-budget-mb)
#   MAX_DEFLATE_RATIO         - deflate cannot expand more than about 1032:1; a ZIP member that declares more
#                               is damaged or built to exhaust, and is not decompressed at all
#   ARCHIVE_TIME_LIMIT        - seconds spent on one archive (or on one member read straight from the image)
#   ARCHIVE_WORKER_MEMORY_MB  - memory the separate reader process may use (see read_members_isolated)
#   WORKER_GRACE              - seconds the reader process gets beyond ARCHIVE_TIME_LIMIT before it is stopped
#   MAX_ARCHIVE_MEMBERS       - entries of one archive that are listed; an archive that claims more is not
#                               examined (a directory of millions of entries is a way to exhaust memory)
#   MAX_REPLY_BYTES           - bytes the reader process may send back; beyond that it is stopped (3.4: until
#                               then everything it printed was collected in memory, without a bound)
#   MAX_ERROR_BYTES           - bytes of the reader's error output that are kept (the end of it)
#   BATCH_ARCHIVES, BATCH_BYTES - archives (and their bytes) read by one reader process, one after the other
#                               (3.5: until then each had a process of its own - a trace of a Windows 11 image read
#                               7,318 such archives that way; how much of its 11.5 minutes that took is not known)
DEFAULT_DECOMPRESS_BUDGET = 4 * 1024 * 1024 * 1024
MAX_DEFLATE_RATIO = 1100
ARCHIVE_TIME_LIMIT = 120.0
ARCHIVE_WORKER_MEMORY_MB = 2048
WORKER_GRACE = 15.0
MAX_ARCHIVE_MEMBERS = 250000
MAX_REPLY_BYTES = 64 * 1024 * 1024
MAX_ERROR_BYTES = 64 * 1024
# The largest whole number a reader's reply may hold (a size, a position, the budget spent): no file is 2**63 bytes, and a
# larger number stopped the run when the audit gave it in MiB (3.7, third check of the archive search breakdown, N1).
WHOLE_LIMIT = 2 ** 63
# The limits a reader reports (worker.apply_limits): their names, and how much of each text the run keeps. A reply's 'limits'
# with another name, or a value that is no text, is no reply: merged into the reader record, it set the record's counts
# (N2: {"reader_processes": "x"} stopped the analysis of a volume).
READER_LIMIT_KEYS = ('memory', 'cpu', 'files')
LIMIT_TEXT = 300
BATCH_ARCHIVES = 64
BATCH_BYTES = 256 * 1024 * 1024
WORKER = Path(__file__).resolve().with_name('worker.py')
# Set in the environment of a reader this process starts: the reader then ends when its standard input closes.
LIFELINE = 'ORIGINTRACE_READER_LIFELINE'
# What read_seven_zip does with a MemoryError: pass it on (a batch reader, which then ends and the archive is read again
# alone) or record 'text' as the reason the members not hashed were not hashed. Set by the reader process
# (worker.read_one, with the limit it was given); in the main process (--archive-reader-in-process) it stays as here.
SEVEN_ZIP_MEMORY = {'pass_on': False, 'text': 'the archive needs more memory than this process could obtain'}
# The error a limit raises. It is a ValueError, which every caller already treats as "this archive or
# member could not be examined"; the message says which limit was reached.
ArchiveLimit = type('ArchiveLimit', (ValueError,), {'__doc__': 'A decompression limit was reached.'})


def _quoted(flag, command_line):
    # Pull a flag's value from a command line, honouring single/double quotes.
    # Returns None when the flag is absent so the caller can try other forms.
    match = re.search(flag + r'\s+(?:"([^"]+)"|\'([^\']+)\'|(\S+))', command_line, re.IGNORECASE)
    if not match:
        return None
    return next(g for g in match.groups() if g is not None).strip('"\'')



def tokens(command_line):
    # Split a Windows command line into arguments, keeping quoted paths with spaces whole.
    # Quotes are removed from each argument; -o"C:\dir\" style values stay one token.
    out = []
    for groups in TOKEN.findall(command_line or ''):
        value = next((g for g in groups if g), '')
        out.append(value.replace('"', '').replace("'", ''))
    return out



def first_archive_argument(args):
    # The first argument that names an archive file (by extension).
    # Switches (starting with '-' or '/') are never treated as archive paths.
    for arg in args:
        if arg[:1] not in ('-', '/') and arg.casefold().endswith(ARCHIVE_EXTENSIONS):
            return arg
    return None



def powershell_archive(command_line):
    # Parse Expand-Archive -Path/-LiteralPath/-DestinationPath, named or positional.
    # Conservative: PowerShell must actually invoke Expand-Archive, not merely mention a zip.
    cl = command_line or ''
    if 'expand-archive' not in cl.casefold():
        return None
    archive = _quoted(r'-LiteralPath', cl) or _quoted(r'-Path', cl)
    destination = _quoted(r'-DestinationPath', cl)
    if archive is None:
        match = re.search(r'Expand-Archive\s+(?:"([^"]+)"|\'([^\']+)\'|(\S+))'
                          r'(?:\s+(?:"([^"]+)"|\'([^\']+)\'|(\S+)))?', cl, re.IGNORECASE)
        if match:
            groups = [g.strip('"\'') if g else g for g in match.groups()]
            archive = next((g for g in groups[0:3] if g), None)
            destination = destination or next((g for g in groups[3:6] if g), None)
    return {'archive': archive, 'destination': destination} if archive else None



def extractor_info(image, command_line):
    # Decide whether a process is an archive extractor and, if possible, which archive it read.
    # 7-Zip's Explorer menu passes archives through shared memory (-ai#7zMap...), so 'archive'
    # can legitimately be None; the member-hash index or Zone.Identifier then names the archive.
    name = (image or '').replace('/', '\\').rsplit('\\', 1)[-1].casefold()
    tool = EXTRACTORS.get(name)
    if tool is None:
        return None
    cl = command_line or ''
    info = {'tool': tool, 'image': image, 'archive': None, 'destination': None,
            'ambiguous': name in FILE_MANAGERS, 'command_line': command_line}
    if tool.startswith('PowerShell'):
        parsed = powershell_archive(cl)
        if parsed is None:
            return None
        info.update(parsed)
        return info
    args = tokens(cl)[1:]
    info['archive'] = first_archive_argument(args)
    if info['archive'] and name != 'explorer.exe':
        # A file manager started on a named archive: what it writes then comes from that archive.
        info['ambiguous'] = False
    if tool in ('7-Zip', 'NanaZip'):
        info['destination'] = next((a[2:] for a in args if a.lower().startswith('-o') and len(a) > 2), None)
    elif tool == 'tar (bsdtar)':
        info['archive'] = _quoted(r'-[a-z]*f', cl) or info['archive']
        info['destination'] = _quoted(r'-C', cl)
    if info['destination']:
        info['destination'] = info['destination'].rstrip('\\/')
    return info



def is_archive_name(name):
    # Extension test used to choose archive candidates for the member-hash index.
    # A renamed archive is a known limitation and is reported, not silently assumed absent.
    return (name or '').casefold().endswith(ARCHIVE_EXTENSIONS)



def is_recycle_index(path):
    # True for a Recycle Bin index record ('$I' + id + the deleted file's extension, directly inside a
    # user's bin folder). It keeps the extension of the file it describes, so the index record of a
    # recycled zip would otherwise be taken for a damaged archive.
    parts = normalize_path(path).casefold().split('/')
    return len(parts) == 4 and parts[1] == '$recycle.bin' and parts[3].startswith('$i')



def new_limits(budget=None, seconds=ARCHIVE_TIME_LIMIT):
    # The limits for one piece of work: bytes that may still be decompressed and the time it must end by.
    # The byte count is shared (a volume passes the same dictionary to every archive it hashes).
    return {'remaining': DEFAULT_DECOMPRESS_BUDGET if budget is None else int(budget), 'deadline': time.monotonic() + seconds}



def volume_limits(volume):
    # The decompression budget of one volume, shared by all its archives, with a fresh time limit for the
    # next archive. The budget comes from --archive-decompress-budget-mb (main.read_volume).
    shared = volume.setdefault('_archive_limits', new_limits(volume.get('archive_decompress_budget_bytes', DEFAULT_DECOMPRESS_BUDGET)))
    shared['deadline'] = time.monotonic() + ARCHIVE_TIME_LIMIT
    return shared



def spend(limits, count, what):
    # Count decompressed bytes against the budget and check the time; raise ArchiveLimit when either is
    # exhausted. 'what' names the member in the message. Without limits nothing is checked.
    if limits is None:
        return
    limits['remaining'] -= count
    if limits['remaining'] < 0:
        raise ArchiveLimit(f'{what}: the decompression budget is used up (--archive-decompress-budget-mb)')
    if time.monotonic() > limits['deadline']:
        raise ArchiveLimit(f'{what}: the time limit of {ARCHIVE_TIME_LIMIT:.0f} s for one archive was reached')



def precheck(limits, declared, what, compressed=None, deflate=False):
    # Refuse a member before decompressing it: when its declared size exceeds what the budget still allows,
    # or - for deflate - when it claims to expand more than deflate can.
    if deflate and compressed and declared > compressed * MAX_DEFLATE_RATIO:
        raise ArchiveLimit(f'{what}: declares {declared} bytes from {compressed} compressed bytes, more than deflate can expand '
                           f'({MAX_DEFLATE_RATIO}:1); damaged or built to exhaust the reader')
    if limits is not None and declared is not None and declared > limits['remaining']:
        raise ArchiveLimit(f'{what}: {declared} bytes would exceed the decompression budget that is left (--archive-decompress-budget-mb)')



def hash_stream(read, limits, what, declared=None):
    # SHA-256 and size of a stream read block by block, within the limits; never more than one block in
    # memory. A stream that goes on beyond its declared size is damaged: ArchiveLimit.
    digest, size = hashlib.sha256(), 0
    for block in iter(lambda: read(CHUNK), b''):
        size += len(block)
        if declared is not None and size > declared:
            raise ArchiveLimit(f'{what}: expands beyond its declared size of {declared} bytes')
        spend(limits, len(block), what)
        digest.update(block)
    return digest.hexdigest(), size



def seven_zip_factory(limits, declared):
    # A py7zr WriterFactory whose writers hash each member while it is decompressed, block by block, within
    # the limits (py7zr 1.x hands every member to a writer; the readall() of earlier versions is gone).
    # The classes are made with type(): the project writes no class statements.
    def writer_init(self, filename):
        # One member: its name, running hash and size.
        # The declared size (from the archive's own listing) bounds what the member may expand to.
        self.filename, self.digest, self.count, self.failed = filename, hashlib.sha256(), 0, False

    def writer_write(self, data):
        # Hash one decompressed block; stop the extraction when a limit is reached.
        # py7zr passes the error on, and the member is reported as not examined.
        self.count += len(data)
        expected = declared.get(self.filename)
        try:
            if expected is not None and self.count > expected:
                raise ArchiveLimit(f'{self.filename}: expands beyond its declared size of {expected} bytes')
            spend(limits, len(data), self.filename)
        except ArchiveLimit:
            self.failed = True
            raise
        self.digest.update(data)
        return len(data)

    def writer_read(self, size=None):
        # Nothing is kept to read back: the member only passes through the hash.
        # py7zr does not read members back during extraction.
        return b''

    def writer_seek(self, offset, whence=0):
        # Writing is strictly sequential; a seek changes nothing.
        # The position returned is what py7zr expects from a stream that is only appended to.
        return self.count

    def writer_flush(self):
        # Nothing is buffered.
        # Kept because py7zr's writer interface requires it.
        return None

    def writer_size(self):
        # Bytes hashed so far.
        # py7zr asks for it after a member is complete.
        return self.count

    writer = type('MemberHasher', (py7zr.io.Py7zIO,), {'__init__': writer_init, 'write': writer_write, 'read': writer_read,
                                                        'seek': writer_seek, 'flush': writer_flush, 'size': writer_size})

    def factory_create(self, filename):
        # A new hashing writer for each member; py7zr asks once per member, in the order of the archive.
        # The writers are kept - a list per name, because two members may bear the same name.
        product = writer(filename)
        self.products.setdefault(filename, []).append(product)
        return product

    def factory_init(self):
        # The writers made so far: member name -> writers in the order py7zr asked for them.
        # Read by read_seven_zip once the extraction has ended.
        self.products = {}

    factory = type('MemberHashFactory', (py7zr.io.WriterFactory,), {'__init__': factory_init, 'create': factory_create})
    return factory()



def read_seven_zip(path, limits, problems):
    # Hash the members of a 7z archive with py7zr 1.x: each member passes through a hashing writer and is
    # never held in memory. Members of a 7z archive are usually compressed together in one stream, so they
    # can only be decompressed in order: a member that crosses a limit (its declared size, the budget, the
    # time) ends the extraction, and it and the members not reached are listed in 'problems' and returned
    # without a hash. The members before it keep theirs.
    members = []
    with py7zr.SevenZipFile(path) as archive:
        listed = [(index, info) for index, info in enumerate(archive.list()) if not info.is_directory]
        if len(listed) > MAX_ARCHIVE_MEMBERS:
            raise ArchiveLimit(f'the archive holds more than {MAX_ARCHIVE_MEMBERS} members; it was not examined')
        declared = {}
        for _, info in listed:
            # Members of the same name: the largest declared size bounds each of them.
            declared[info.filename] = max(declared.get(info.filename, 0), info.uncompressed)
        factory = seven_zip_factory(limits, declared)
        memory = False
        try:
            archive.extract(factory=factory)
            failure = None
        except MemoryError:
            # Until 3.5 it was taken for the end of the stream - its text is empty - and the members not hashed were
            # 'not decompressed in full'. Read alone, the members hashed before it (py7zr decodes the folders of a 7z
            # in threads of their own) keep their hashes and the rest are listed with the reason. In a batch reader it
            # is passed on (worker.batch): the archive is read again alone, where earlier archives cannot have used
            # the memory (second review of 3.5: passed on always, it lost the hashes 3.4.1 kept).
            if SEVEN_ZIP_MEMORY['pass_on']:
                raise
            failure, memory = SEVEN_ZIP_MEMORY['text'], True
        except Exception as exc:          # the limit error, or py7zr's own report of a damaged stream
            failure = str(exc)
    for index, info in listed:
        waiting = factory.products.get(info.filename) or []
        product = waiting.pop(0) if waiting else None
        complete = product is not None and not product.failed and product.count == info.uncompressed
        # The member's name as UTF-8 can hold it (readable; 3.7, fourth check of the breakdown, V7).
        name = readable(info.filename)
        if complete:
            members.append((name, info.uncompressed, product.digest.hexdigest(), None, index))
        else:
            members.append((name, info.uncompressed, None, None, index))
            # A member whose folder could not get its memory was reached - each folder has a decoding thread of its
            # own - and is listed with that reason itself.
            reason = (failure if memory or (product is not None and product.failed) else
                      f'not reached: the extraction stopped before it ({failure})' if failure else 'not decompressed in full')
            problems.append((name, info.uncompressed, readable(reason), index))
    return members



def read_members(path, limits=None, problems=None, only=None):
    # Hash every regular member of a ZIP, TAR(.gz/.bz2/.xz) or (if py7zr is installed) 7z archive.
    # Returns [(member_name, size, sha256, modified, index)] or None when the format is unreadable. 'index'
    # is the member's position among all entries of the archive, in the archive's own order: two members
    # may bear the same name, so the name alone does not identify one (review of 3.2.0). With 'limits'
    # (see new_limits) a member that would cross a limit is returned with sha256 None and named in
    # 'problems' as (member_name, size, reason, index); the other members are still hashed where possible.
    # 'only' (ZIP) hashes just the member at that position.
    # An archive with more than MAX_ARCHIVE_MEMBERS regular members is not examined at all (ArchiveLimit).
    problems = [] if problems is None else problems
    members = []

    def hashed(name, size, modified, read, index, declared=None, compressed=None, deflate=False):
        # Hash one member within the limits, or record why it was not hashed.
        # Returns the member tuple either way. The members are counted here, before the next is read. The name is made one
        # UTF-8 can hold first, so that the reasons that name it can be written too (3.7, fourth check of the breakdown, V7).
        name = readable(name)
        if len(members) >= MAX_ARCHIVE_MEMBERS:
            raise ArchiveLimit(f'the archive holds more than {MAX_ARCHIVE_MEMBERS} members; it was not examined')
        try:
            precheck(limits, declared, name, compressed, deflate)
            digest, size_read = hash_stream(read, limits, name, declared)
            return (name, size if size is not None else size_read, digest, modified, index)
        except ArchiveLimit as exc:
            problems.append((name, size, str(exc), index))
            return (name, size, None, modified, index)

    if zipfile.is_zipfile(path):
        with zipfile.ZipFile(path) as archive:
            for index, info in enumerate(archive.infolist()):
                if info.is_dir() or (only is not None and index != only):
                    continue
                modified = '%04d-%02d-%02d %02d:%02d:%02d' % info.date_time
                # Opened by its directory entry, never by name: a name can occur twice.
                with archive.open(info) as member:
                    members.append(hashed(info.filename, info.file_size, modified, member.read, index, info.file_size,
                                          info.compress_size, info.compress_type == zipfile.ZIP_DEFLATED))
        return members
    if tarfile.is_tarfile(path):
        with tarfile.open(path) as archive:
            for index, info in enumerate(archive):
                if not info.isfile():
                    continue
                members.append(hashed(info.name, info.size, None, archive.extractfile(info).read, index, info.size))
        return members
    if py7zr is not None and py7zr.is_7zfile(path):
        return read_seven_zip(path, limits, problems)
    opener = STREAM_SUFFIXES.get(Path(str(path)).suffix.casefold())
    if opener is not None:
        # A plain .gz/.bz2/.xz file holds one compressed stream; decompressing it is an extraction too.
        # The member is named after the archive without its compression suffix (how gunzip names it).
        # Its size is not known before it is decompressed: the budget and the time limit bound it.
        with opener(path, 'rb') as handle:
            return [hashed(Path(str(path)).stem, None, None, handle.read, 0)]
    return None



def reader_environment():
    # The environment of a reader process: this process's own, with the reader told to watch its standard input -
    # the pipe it is given - and to end when that closes (worker.watch_caller). Only a reader started here is
    # told so: one started by hand, its input at its end from the start, would end before it read anything.
    # MALLOC_ARENA_MAX=1: the thread that watches the input would make glibc reserve a malloc arena of 64 MiB, counted
    # against the reader's address-space limit (second review of 3.5: an archive near the limit that 3.4.1 read was then
    # "needing more memory"); other C libraries ignore it.
    return dict(os.environ, **{LIFELINE: '1', 'MALLOC_ARENA_MAX': '1'})



def run_worker(arguments, seconds):
    # Run the archive reader (archive_extractions/worker.py) as a process of its own and return what it
    # reports. The process is stopped when it has not ended after 'seconds' - whatever it is doing, also
    # inside a decoder of a third-party library that never returns - and a reader that ends without a
    # result (it crashed, or the operating system ended it at its memory limit) is an error here, not
    # the end of the examination. OSError is passed on when the process cannot be started at all.
    # What the reader prints is not trusted either (review of 3.3.0, finding C): at most MAX_REPLY_BYTES of
    # its output and the last MAX_ERROR_BYTES of its error output are kept, and a reader that sends more
    # output than that is stopped. Until 3.4 all of it was collected in memory before it was looked at.
    command = [sys.executable, str(WORKER)] + [str(argument) for argument in arguments]
    # The reader's standard input is a pipe this process never writes to: when this process ends, however it ends,
    # the pipe closes and the reader ends with it (worker.watch_caller, 3.5).
    process = subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.PIPE, stdin=subprocess.PIPE, env=reader_environment())
    # A reader of its own that started is counted, as a batch reader is (3.7, fifth check of the archive search breakdown, X2:
    # only batch readers were, and when readers of their own had read archives before a later start failed, the record said
    # that no separate process could be started).
    ISOLATION['own_reader_processes'] = ISOLATION.get('own_reader_processes', 0) + 1
    kept = {'output': bytearray(), 'errors': bytearray(), 'too_much': False}

    def drain(stream, name, limit):
        # Read one stream of the reader to its end, so that the reader never waits for room in a pipe.
        # Output beyond the limit stops the reader; of the error output only the end is kept.
        while True:
            piece = stream.read(65536)
            if not piece:
                return
            if name == 'errors':
                kept[name] = (kept[name] + piece)[-limit:]
            elif len(kept[name]) + len(piece) > limit:
                kept['too_much'] = True
                try:
                    process.kill()
                except OSError:
                    pass
            else:
                kept[name] += piece

    readers = [threading.Thread(target=drain, args=(process.stdout, 'output', MAX_REPLY_BYTES), daemon=True),
               threading.Thread(target=drain, args=(process.stderr, 'errors', MAX_ERROR_BYTES), daemon=True)]
    for reader in readers:
        reader.start()
    overdue = False
    try:
        process.wait(timeout=seconds)
    except subprocess.TimeoutExpired:
        overdue = True
        process.kill()
        process.wait()
    for reader in readers:
        reader.join(timeout=30)
    for stream in (process.stdout, process.stderr, process.stdin):
        stream.close()
    if kept['too_much']:
        raise ArchiveLimit(f'the archive reader sent back more than {MAX_REPLY_BYTES // CHUNK} MiB and was stopped')
    if overdue:
        raise ArchiveLimit(f'the archive reader did not end within {seconds:.0f} s and was stopped')
    return worker_reply(bytes(kept['output']), bytes(kept['errors']), process.returncode)



def worker_reply(output, errors=b'', status=0):
    # What the reader process reported: the last line of its output, which must be one JSON object of
    # the agreed shape (worker.main). No output, a damaged line or another shape all mean the same -
    # the reader ended without a result - and none of them may be passed on as if it were one.
    # 3.7 (check of the archive search's breakdown, F4): every field is checked, not only the shape - a size '12x', NaN or
    # a list, or a budget spent of NaN, stopped the analysis of a volume. Third check (N1, N2): a number's range too (below
    # WHOLE_LIMIT), and the limits a reader reports (sound_limits).
    lines = [line for line in output.decode('utf-8', 'replace').splitlines() if line.strip()]
    try:
        reply = json.loads(lines[-1])
        members, problems = reply.get('members'), reply.get('problems') or []
        sound = (sound_limits(reply.get('limits')) and whole(reply.get('spent') or 0)
                 and isinstance(reply.get('error') or '', str)
                 and (members is None or (isinstance(members, list) and all(sound_member(member) for member in members)))
                 and isinstance(problems, list) and all(sound_problem(problem) for problem in problems))
    except (IndexError, ValueError, AttributeError, TypeError, RecursionError):
        sound = False
    if not sound:
        tail = ' '.join(errors.decode('utf-8', 'replace').split())[-200:]
        raise ValueError(f'the archive reader ended without a result (exit status {status})' + (f': {tail}' if tail else ''))
    if len(reply.get('members') or []) > MAX_ARCHIVE_MEMBERS or len(reply.get('problems') or []) > MAX_ARCHIVE_MEMBERS:
        raise ArchiveLimit(f'the archive reader listed more than {MAX_ARCHIVE_MEMBERS} entries; the archive was not examined')
    return settled(reply)



def settled(reply):
    # A sound reply of a reader as the run takes it: a member's or a problem's size of WHOLE_LIMIT or more - what an archive's
    # own header may declare (a 7z UINT64, a tar base-256 field) - is a size not known (None), and every text is one UTF-8 can
    # hold (readable). 3.7, fourth check of the archive search breakdown: V3 - such a size made the genuine reply no reply, its
    # hashed members were lost and its reason was given falsely; V7 - a name that is not UTF-8 stopped every report.
    # Fifth check (X3): a member's hash and time, and the limits the reader reports, too - they were taken as they were.
    for entry in (reply.get('members') or []) + (reply.get('problems') or []):
        entry[0] = readable(entry[0])
        if entry[1] is not None and entry[1] >= WHOLE_LIMIT:
            entry[1] = None
    for entry in reply.get('members') or []:
        entry[2], entry[3] = readable(entry[2]), readable(entry[3])
    for entry in reply.get('problems') or []:
        entry[2] = readable(entry[2])
    if reply.get('error'):
        reply['error'] = readable(reply['error'])
    if reply.get('limits'):
        reply['limits'] = {key: readable(value) for key, value in reply['limits'].items()}
    return reply



def read_members_isolated(path, limits=None, problems=None, only=None):
    # read_members in a process of its own (review of 3.2.0, finding 5). The limits inside read_members
    # are checked between pieces of output; a decoder that never produces a piece, or that allocates
    # memory without bound before it produces one, is not stopped by them. The reader process is: it has
    # a memory limit of its own and is ended from outside when it runs over time, and the examination
    # goes on with the archive listed as not examined. Tar, gzip, bzip2, xz, 7z and ZIP members of
    # unusual methods are read this way; stored and deflated ZIP members are read in this process,
    # piece by piece, from the image (hash_zip_member).
    # When no process can be started, the archive is NOT read (review of 3.3.0, finding B): it is listed as not
    # examined and the archive search is incomplete. Until 3.4 it was then read in this process, which is
    # exactly the reading the separate process exists to avoid - and a system on which processes cannot be
    # started is the place where that goes unnoticed. The analyst can ask for the reading in this process
    # (--archive-reader-in-process, allow_in_process); the report then says that it was allowed and whether
    # it happened.
    problems = [] if problems is None else problems
    arguments = [path, worker_budget(limits), ARCHIVE_TIME_LIMIT, ARCHIVE_WORKER_MEMORY_MB] + ([only] if only is not None else [])
    try:
        result = run_worker(arguments, ARCHIVE_TIME_LIMIT + WORKER_GRACE)
    except OSError as exc:
        ISOLATION['unavailable'] = f'{type(exc).__name__}: {exc}'
        # A start tried and failed, which the archive search's breakdown counts (3.7, third check of the breakdown, N3).
        ISOLATION['reader_starts_failed'] = ISOLATION.get('reader_starts_failed', 0) + 1
        if not IN_PROCESS['allowed']:
            ISOLATION['archives_not_examined'] = ISOLATION.get('archives_not_examined', 0) + 1
            raise ArchiveLimit('the separate reader process could not be started (' + ISOLATION['unavailable'] + '); the archive was '
                               'not examined (--archive-reader-in-process reads such archives inside the main process)') from None
        ISOLATION['archives_read_in_process'] = ISOLATION.get('archives_read_in_process', 0) + 1
        return read_members(path, limits, problems, only)
    if limits is not None:
        limits['remaining'] -= int(result.get('spent') or 0)
    merge_limits(result.get('limits'))
    if result.get('error'):
        raise ValueError(result['error'])
    problems += [tuple(problem) for problem in result.get('problems') or []]
    members = result.get('members')
    return None if members is None else [tuple(member) for member in members]



def set_batch_size(count):
    # How many archives one reader process reads (--archive-batch; 1 gives every archive a process of its own,
    # as before 3.5). Results do not depend on it; it is recorded in the audit section, not in the findings.
    global BATCH_ARCHIVES
    BATCH_ARCHIVES = max(int(count), 1)



def worker_budget(limits):
    # The decompression budget handed to a reader process: what is left of the volume's budget, never less than 0.
    # -1 means "no limits" to the reader. Until 3.5 a budget that the last archive had overdrawn (a stream without
    # a declared size is stopped one block past it) was handed on as it was - negative - and every archive after it
    # was read without a budget and without a time limit in the reader.
    return -1 if limits is None else max(int(limits['remaining']), 0)



def reply_outcome(reply, limits, merge=True):
    # What the reply of the reader for one archive means, exactly as read_members_isolated takes it: the budget it
    # spent, the limits it applied, then its error or its members. Returns (members or None, problems, failure),
    # 'failure' being the text the catalogue records for an archive that could not be examined. 'merge' is False for the
    # replies of a batch reader after its first: it repeats in each the limits it applied once (3.7, fourth check of the
    # archive search breakdown, V5: a reader that applied no memory limit was counted once per archive it read).
    if limits is not None:
        limits['remaining'] -= int(reply.get('spent') or 0)
    if merge:
        merge_limits(reply.get('limits'))
    if reply.get('error'):
        return None, [], reply['error']
    problems = [tuple(problem) for problem in reply.get('problems') or []]
    members = reply.get('members')
    if members is None:
        return None, problems, 'not a readable archive container'
    return [tuple(member) for member in members], problems, None



def whole(value, none=False):
    # Whether a value of a reader's reply is a whole number of zero or more and below WHOLE_LIMIT (not a truth value), or None
    # where 'none' allows it: sizes, positions and the budget spent are such numbers (3.7, third check of the archive search
    # breakdown, N1: a size of 10**400 was taken, and giving it in MiB stopped the run before any report was written).
    return (none and value is None) or (isinstance(value, int) and not isinstance(value, bool) and 0 <= value < WHOLE_LIMIT)



def sound_limits(limits):
    # Whether the limits of a reader's reply are what a reader reports (worker.apply_limits): none, or a dict whose names are
    # READER_LIMIT_KEYS and whose values are texts. Anything else is no reply (3.7, third check of the archive search
    # breakdown, N2: merged into the reader record, a reply's {"reader_processes": "x"} stopped the analysis of a volume).
    return limits is None or (isinstance(limits, dict) and all(key in READER_LIMIT_KEYS and isinstance(value, str)
                                                               for key, value in limits.items()))


def sound_size(value):
    # Whether a size in a reader's reply is a whole number of zero or more, however large, or none: an archive's header may
    # declare any size, and a genuine reader reports it; settled() makes one of WHOLE_LIMIT or more a size not known (3.7,
    # fourth check of the archive search breakdown, V3: such a size made the genuine reply no reply).
    return value is None or (isinstance(value, int) and not isinstance(value, bool) and value >= 0)


def sound_member(member):
    # Whether a member of a reader's reply has the agreed shape [name, size, hash, time, position]: a text, a size in bytes
    # (or none), a hash as text (or none), a time as text (or none) and a position. A reader that read a hostile archive
    # may send anything (3.7, check of the archive search's breakdown, F4).
    if not (isinstance(member, list) and len(member) == 5):
        return False
    name, size, digest, modified, index = member
    return (isinstance(name, str) and sound_size(size) and (digest is None or isinstance(digest, str))
            and (modified is None or isinstance(modified, str)) and whole(index))


def sound_problem(problem):
    # Whether a member the reader could not hash is given in the agreed shape [name, size, reason, position].
    # The same reader sends it; it is checked as a member is.
    return (isinstance(problem, list) and len(problem) == 4 and isinstance(problem[0], str) and sound_size(problem[1])
            and isinstance(problem[2], str) and whole(problem[3]))


def reply_seconds(reply, interval=None):
    # The seconds a batch reader says it spent on one archive (its reply's 'seconds', 3.7), or None when it says nothing
    # usable: no number of seconds, or more than this process saw the reader take for it ('interval': the time from the
    # reader's start to this reply, less the figures believed for the archives before it; check of the archive search's
    # breakdown, F6, and its third check, N5). Only the breakdown reads it.
    value = reply.get('seconds') if isinstance(reply, dict) else None
    if isinstance(value, bool) or not isinstance(value, (int, float)) or not 0 <= value < 10 ** 7:
        return None
    if interval is not None and value > interval + 0.001:
        return None
    return float(value)


def batch_fields(count):
    # The bytes a batch reader adds to the reply a reader of its own sends - its 'index' and its 'seconds' - which do not
    # count against MAX_REPLY_BYTES (3.7, check of the archive search's breakdown, F7: the seconds did, and a reply a reader
    # of its own may send was refused from a batch reader). A number of seconds as the reader writes it is at most 24 bytes.
    return len(f', "index": {count}') + len(', "seconds": ') + 24



def isolated_outcome(path, limits):
    # One archive read by a reader process of its own (read_members_isolated), in the shape read_members_batch
    # returns: (members or None, problems, failure). Used for an archive a batch could not report on. The archive
    # has a time limit of its own: a batch sets the volume's time limit once (read_batch), and an archive read in
    # this process (--archive-reader-in-process) was cut off when the batch's reading had taken that long in total.
    if limits is not None:
        limits['deadline'] = time.monotonic() + ARCHIVE_TIME_LIMIT
    problems = []
    try:
        members = read_members_isolated(path, limits, problems)
    except MemoryError:
        # Read in this process (--archive-reader-in-process): the text of a MemoryError is empty, and the reason was
        # empty with it (second review of 3.5).
        return None, problems, SEVEN_ZIP_MEMORY['text']
    except Exception as exc:
        # The text of the error may name a member that is not UTF-8 (3.7, fourth check of the breakdown, V7).
        return None, problems, readable(str(exc))
    return members, problems, (None if members is not None else 'not a readable archive container')



def run_batch_worker(paths, limits, timing=None):
    # Run ONE reader process for several archive copies (worker.py --batch) and collect the reply of each archive
    # as it comes: one line of JSON per archive, in order, each checked like the reply of a reader of its own
    # (worker_reply) and bounded by MAX_REPLY_BYTES. An archive must be reported within the time one archive may
    # take (ARCHIVE_TIME_LIMIT + WORKER_GRACE), counted from the report of the one before; otherwise the reader is
    # stopped. Returns (replies, failure): failure is None when every archive was reported, ('overdue', text) when
    # the next archive took too long, or ('ended', text) when the reader stopped reporting for another reason.
    # OSError is passed on when no process can be started. 'timing', when given, receives by CLOCK when the reader was
    # started ('started'), when each reply came ('arrivals') and when the failure was seen ('failed'): the archive search's
    # breakdown gives an archive the time the reader spent on it, a failed one's too (3.7, check of the breakdown, F1).
    seconds = ARCHIVE_TIME_LIMIT + WORKER_GRACE
    handle, list_path = tempfile.mkstemp(prefix='origintrace_batch_', suffix='.json')
    try:
        with os.fdopen(handle, 'w', encoding='utf-8') as out:
            json.dump([str(path) for path in paths], out)
        command = [sys.executable, str(WORKER), '--batch', list_path, str(worker_budget(limits)), str(ARCHIVE_TIME_LIMIT),
                   str(ARCHIVE_WORKER_MEMORY_MB)]
        marks = timing if timing is not None else {}
        marks.update(started=CLOCK(), arrivals=[], failed=None)
        # stdin is a pipe that is never written to: the reader ends when this process does (worker.watch_caller).
        process = subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.PIPE, stdin=subprocess.PIPE,
                                   env=reader_environment())
        ISOLATION['reader_processes'] = ISOLATION.get('reader_processes', 0) + 1
        lines, kept = queue.Queue(), {'errors': bytearray(), 'too_much': False}

        def drain_lines():
            # Hand every complete line of the reader's output on as it comes. The reader is stopped by a line longer
            # than the reply of a reader of its own may be (MAX_REPLY_BYTES, its 'index' field aside), by an
            # unfinished line that is already longer, and by any line after the last reply it owes (review of 3.5:
            # until then every line was kept, and lines were taken up to 64 KiB over the bound). The end of the
            # output is marked with None.
            pending, count = bytearray(), 0
            while not kept['too_much']:
                piece = process.stdout.read1(65536)
                if not piece:
                    break
                pending += piece
                while b'\n' in pending and not kept['too_much']:
                    line, _, rest = bytes(pending).partition(b'\n')
                    pending = bytearray(rest)
                    if count >= len(paths) or len(line) + 1 - batch_fields(count) > MAX_REPLY_BYTES:
                        kept['too_much'] = True
                    else:
                        lines.put(line)
                        count += 1
                if len(pending) + 1 - batch_fields(len(paths)) > MAX_REPLY_BYTES:
                    kept['too_much'] = True
            if kept['too_much']:
                try:
                    process.kill()
                except OSError:
                    pass
            lines.put(None)

        def drain_errors():
            # Keep only the end of the reader's error output, so that the reader never waits for room in a pipe.
            # Nothing of it is trusted; it is shown with a failure.
            while True:
                piece = process.stderr.read(65536)
                if not piece:
                    return
                kept['errors'] = (kept['errors'] + piece)[-MAX_ERROR_BYTES:]

        readers = [threading.Thread(target=drain_lines, daemon=True), threading.Thread(target=drain_errors, daemon=True)]
        for reader in readers:
            reader.start()
        replies, failure, deadline = [], None, time.monotonic() + seconds
        while len(replies) < len(paths):
            try:
                line = lines.get(timeout=max(deadline - time.monotonic(), 0))
            except queue.Empty:
                failure = ('overdue', f'the archive reader did not end within {seconds:.0f} s and was stopped')
                break
            arrived = CLOCK()
            if line is None:
                try:
                    status = process.wait(timeout=max(deadline - time.monotonic(), 5.0))
                except subprocess.TimeoutExpired:
                    # Its output is closed but the reader goes on (review of 3.5: until then this waited for as long as
                    # the reader lived).
                    failure = ('overdue', f'the archive reader did not end within {seconds:.0f} s and was stopped')
                    break
                for reader in readers:
                    reader.join(timeout=30)
                tail = ' '.join(bytes(kept['errors']).decode('utf-8', 'replace').split())[-200:]
                failure = ('ended', f'the archive reader sent back more than {MAX_REPLY_BYTES // CHUNK} MiB and was stopped'
                           if kept['too_much'] else f'the archive reader ended without a result (exit status {status})'
                           + (f': {tail}' if tail else ''))
                break
            try:
                reply = worker_reply(line)
                if reply.get('index') != len(replies):
                    raise ValueError('the archive reader answered for another archive than the next one')
            except ValueError as exc:
                failure = ('ended', str(exc))
                break
            replies.append(reply)
            marks['arrivals'].append(arrived)
            deadline = time.monotonic() + seconds
        if failure is not None:
            marks['failed'] = CLOCK()
            try:
                process.kill()
            except OSError:
                pass
        try:
            process.wait(timeout=30)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait()
        for reader in readers:
            reader.join(timeout=30)
        if failure is None and kept['too_much'] and replies:
            # It sent more after its last reply, which it did not owe. A reader of its own that does so is not
            # believed either (run_worker takes its last line): that archive is read again alone.
            replies.pop()
            marks['failed'] = marks['arrivals'].pop()
            failure = ('ended', 'the archive reader sent more than its replies and was stopped')
        for stream in (process.stdout, process.stderr, process.stdin):
            stream.close()
        return replies, failure
    finally:
        try:
            os.remove(list_path)
        except OSError:
            pass



def read_members_batch(paths, limits=None, seconds=None, ways=None, main=None):
    # read_members_isolated for several archive copies with one reader process for all of them (3.5). What each
    # archive gives is what it would give in a process of its own: the same limits per archive, the same shared
    # budget spent in the same order, the same texts for what could not be examined. An archive that is not
    # reported in time is recorded as stopped, as a reader of its own would be; when the reader stops reporting
    # for another reason (it crashed, met its memory limit - which in one process is reached sooner after earlier
    # archives - or sent what may not be trusted), that archive is read again by a process of its own and the rest
    # go on in a new reader. Returns one (members or None, problems, failure) per path, in order. For the archive search's
    # breakdown (3.7, SK2; check of the breakdown, F1, F3), 'seconds' and 'ways', when given, are lists that receive per
    # archive the seconds a reader spent on it - as its batch reader measured them (None when not believable), or as this
    # process saw a failed reader and a reader of its own take them - and how it was read: 'batch', 'stopped' (over time),
    # 'alone' (by a reader of its own after its batch's reader failed, or when no batch reader could start), 'main' (in this
    # process: no reader process could be started, --archive-reader-in-process) or 'not read' (no reader process could be
    # started). 'main', when given, receives per archive the seconds it was read in this process (0.0 for any other): they are
    # no reader process's (3.7, fourth check of the archive search breakdown, V2).
    results, pending = [None] * len(paths), list(range(len(paths)))
    timed = seconds if seconds is not None else []
    timed[:] = [None] * len(paths)
    how = ways if ways is not None else []
    how[:] = [None] * len(paths)
    here = main if main is not None else []
    here[:] = [0.0] * len(paths)

    def alone(index, before=0.0):
        # One archive by a process of its own (isolated_outcome), timed from here, with the time 'before' a batch reader
        # spent on it before it failed; how it was read is told by what isolated_outcome counted in ISOLATION - counts a
        # reply cannot change (merge_limits takes only the limits a reader reports; third check of the breakdown, N2).
        began, counts = CLOCK(), (ISOLATION.get('archives_read_in_process', 0), ISOLATION.get('archives_not_examined', 0))
        results[index] = isolated_outcome(paths[index], limits)
        own = CLOCK() - began
        timed[index] = before + own
        how[index] = ('main' if ISOLATION.get('archives_read_in_process', 0) > counts[0]
                      else 'not read' if ISOLATION.get('archives_not_examined', 0) > counts[1] else 'alone')
        if how[index] == 'main':
            # Read in this process, the reader start tried for it included (V2).
            here[index] = own

    while pending:
        marks = {}
        try:
            replies, failure = run_batch_worker([paths[index] for index in pending], limits, marks)
        except OSError:
            # No process can be started at all: every archive takes the way of read_members_isolated, which
            # records it (and reads in this process only with the analyst's permission). The start that failed is counted
            # (3.7, third check of the archive search breakdown, N3).
            ISOLATION['reader_starts_failed'] = ISOLATION.get('reader_starts_failed', 0) + 1
            for index in pending:
                alone(index)
            return results
        previous, believed = marks.get('started'), 0.0
        for position, (index, reply, arrived) in enumerate(zip(pending, replies, marks.get('arrivals') or [None] * len(replies))):
            # The limits a batch reader applied are taken from its first reply only: it repeats them in every reply (3.7,
            # fourth check of the archive search breakdown, V5).
            results[index] = reply_outcome(reply, limits, position == 0)
            # A reader's figure is believed while the figures believed so far, with it, fit in the time from the reader's start
            # to this reply (3.7, third check of the archive search breakdown, N5: compared with the time since the reply
            # before, the figures of replies that waited behind a large one were refused).
            seen = arrived - marks['started'] - believed if arrived is not None and marks.get('started') is not None else None
            timed[index] = reply_seconds(reply, seen)
            believed += timed[index] or 0.0
            how[index], previous = 'batch', arrived
        pending = pending[len(replies):]
        if failure is None or not pending:
            break
        index = pending.pop(0)
        # The time the failed reader spent on this archive, from the reply before (or its start) to the failure.
        held = marks['failed'] - previous if marks.get('failed') is not None and previous is not None else 0.0
        if failure[0] == 'overdue':
            results[index] = (None, [], failure[1])
            timed[index], how[index] = held, 'stopped'
        else:
            alone(index, held)
            if how[index] == 'alone':
                # Read again by a reader of its own only when one was started (3.7, third check of the archive search
                # breakdown, N7: counted before it was tried, also when no process could be started).
                ISOLATION['read_again_alone'] = ISOLATION.get('read_again_alone', 0) + 1
    return results



# What is known about the separate reader process in this run: which of its limits could be applied on
# this system ('memory', 'cpu', 'files'), 'unavailable' when no process could be started, and how many
# archives were then left unexamined or - with the analyst's permission - read in the main process.
ISOLATION = {}
# Whether an archive may be read inside the main process when the reader process cannot be started.
# Off unless the analyst asks for it; set once per run by allow_in_process.
IN_PROCESS = {'allowed': False}


def merge_limits(applied):
    # The limits one reader process reports, merged into what the run reports (ISOLATION): a limit any reader could not apply
    # stays reported as not applied, with how many readers that was - a later reader that applied it does not hide it (3.7,
    # audit of the team's 3.6.1 reports, AU12: the audit line was that of the last of 115 readers). Only the limits a reader
    # reports are taken, as texts of at most LIMIT_TEXT characters: a reply never sets a count of the record (3.7, third check
    # of the archive search breakdown, N2: {"reader_processes": "x"} stopped the analysis of a volume).
    for key, value in (applied if isinstance(applied, dict) else {}).items():
        if key not in READER_LIMIT_KEYS or not isinstance(value, str):
            continue
        value = value[:LIMIT_TEXT]
        if 'not limited' in str(value):
            ISOLATION[f'{key}_not_limited_readers'] = ISOLATION.get(f'{key}_not_limited_readers', 0) + 1
            ISOLATION[key] = value
        elif 'not limited' not in str(ISOLATION.get(key, '')):
            ISOLATION[key] = value



def allow_in_process(allowed):
    # Called at the start of a run with the analyst's choice (--archive-reader-in-process). What an
    # earlier run in the same process learned about the reader is forgotten: a report describes its own run.
    IN_PROCESS['allowed'] = bool(allowed)
    ISOLATION.clear()



def new_reader_record():
    # Begin the reader record of the next file of a batch (main.run_batch): the readers of the files before it are not this
    # file's (3.7, check of batch mode, DB4: each file's audit gave the reader processes of the whole batch so far). The
    # readers that made a kept archive search are entered again when a file uses it (enter_reader_record).
    ISOLATION.clear()



def reader_delta(before):
    # What the reader record gained while a kept result was made (build_archive_catalogue): the counts it added and the
    # values it set - so that a later file of a batch that uses the result can be given them, as a run of its own has them.
    delta = {}
    for key, value in ISOLATION.items():
        old = before.get(key)
        if isinstance(value, int) and not isinstance(value, bool):
            if value != (old or 0):
                delta[key] = value - (old or 0)
        elif value != old:
            delta[key] = value
    return delta



def enter_reader_record(holder, delta, trace):
    # Leave again the reader record of a kept archive search (the 'reader' note of core.effects, left by a later file of a
    # batch that uses the search): its counts are added, a limit a reader could not apply stays so (as merge_limits keeps
    # it), and the record says during which file of the batch those readers ran ('archive_search_file', 1 for the first).
    for key, value in delta.items():
        if isinstance(value, int) and not isinstance(value, bool):
            ISOLATION[key] = ISOLATION.get(key, 0) + value
        elif 'not limited' in str(value) or 'not limited' not in str(ISOLATION.get(key, '')):
            ISOLATION[key] = value
    ISOLATION['archive_search_file'] = min(ISOLATION.get('archive_search_file') or trace + 1, trace + 1)


HANDLERS['reader'] = enter_reader_record



def reader_state():
    # The separate reader process as the audit section of a report describes it: whether one was used in
    # this run, how long it may run, how much it may send back and which limits the operating system
    # applied to it. It is run metadata, not a finding: the same evidence gives the same findings on a
    # system that limits less. A reader that could not be started is the exception - the archives it would
    # have read are then missing from the findings, and the archive search says so.
    # 3.7 (fourth check of the archive search breakdown, V1): reader processes that ran before a later start failed were
    # used; the record said none could be started, and its line hid them. Fifth check (X2): readers of their own count as
    # readers that ran, as batch readers do; (X6) the failure's text follows the words that a start failed, not the note
    # after them; (X5) the memory note is given whenever a reader reported that it ran without the limit - a reader's reply
    # is the only source of that text - also when only readers of their own ran.
    state = {'in_process_allowed': IN_PROCESS['allowed']}
    if not ISOLATION:
        return dict(state, used=False, note='no archive needed the separate reader in this run')
    ran = bool(ISOLATION.get('reader_processes') or ISOLATION.get('own_reader_processes'))
    state.update(used='unavailable' not in ISOLATION or ran, stopped_after_seconds=ARCHIVE_TIME_LIMIT + WORKER_GRACE,
                 reply_limit_bytes=MAX_REPLY_BYTES, entries_limit=MAX_ARCHIVE_MEMBERS, batch_archives=BATCH_ARCHIVES)
    state.update(ISOLATION)
    notes = []
    if 'unavailable' in ISOLATION:
        start = (('a later reader process could not be started' if ran else 'no separate process could be started')
                 + f" ({ISOLATION['unavailable']})")
        if ISOLATION.get('archives_read_in_process'):
            notes.append(f"{start}: {ISOLATION['archives_read_in_process']} archive(s) were read in the main process at the "
                         'analyst\'s request (--archive-reader-in-process), without the memory limit and the outside time limit '
                         'of the reader process')
        if ISOLATION.get('archives_not_examined') or not ISOLATION.get('archives_read_in_process'):
            notes.append(f"{start}: {ISOLATION.get('archives_not_examined', 0)} archive(s) were NOT examined and are listed under "
                         'the archive search')
    if 'not limited' in str(ISOLATION.get('memory')):
        notes.append('the reader process ran without a memory limit on this system; it was still stopped from outside when over '
                     'time')
    if notes:
        state['note'] = '; '.join(notes)
    return state


def copy_name(name):
    # The file name a temporary copy of an archive gets: the archive's own name, made safe for the host's
    # file system. A single compressed stream (.gz/.bz2/.xz) names its member after it, so the copy must
    # keep the name (a copy called 'archive.gz' made every such member 'archive').
    cleaned = re.sub(r'[^\w.\- ]', '_', (name or '').replace('\\', '/').rsplit('/', 1)[-1]).strip(' .')
    return cleaned[-200:] or 'archive.bin'



def record_names(volume, inode, rec):
    # File names of a record: its $FILE_NAME entries, or the last part of its reconstructed paths.
    # Both describe the same record; the fallback covers records built without name entries.
    names = [n.get('name') for n in rec.get('names', []) if n.get('name')]
    return names or [p.rsplit('/', 1)[-1] for p in volume['paths'].get(inode, [])]



def record_reader(volume, inode):
    # Random-access reader over a record's main data stream inside the image: (read_at, size).
    # Lets the ZIP directory be read without copying the whole archive out of the image.
    handle = volume['fs'].open_meta(inode=inode)
    return (lambda offset, count: handle.read_random(offset, count)), int(handle.info.meta.size)



def dos_datetime(date, time):
    # ZIP stores member times as MS-DOS local date and time (2-second resolution, no time zone).
    # Rendered as text exactly as stored; it is never converted to UTC because the zone is unknown.
    return '%04d-%02d-%02d %02d:%02d:%02d' % (1980 + (date >> 9), (date >> 5) & 15, date & 31,
                                              time >> 11, (time >> 5) & 63, (time & 31) * 2)



def zip_central_directory(read_at, size):
    # List the members of a ZIP archive from its central directory using a few ranged reads.
    # Returns [{'name', 'index', 'size', 'compressed_size', 'crc32', 'method', 'encrypted', 'modified',
    # 'header_offset'}]; raises ValueError when the end record or the directory is missing or broken.
    if size < 22:
        raise ValueError('too small to be a ZIP archive')
    tail_length = min(size, 65536 + 22 + 20)
    tail = read_at(size - tail_length, tail_length)
    position = tail.rfind(b'PK\x05\x06')
    if position < 0 or position + 22 > len(tail):
        raise ValueError('no end-of-central-directory record (not a ZIP archive, or truncated)')
    _, _, _, total, directory_size, directory_offset, _ = struct.unpack_from('<HHHHIIH', tail, position + 4)
    directory_end = size - tail_length + position
    if total == 0xFFFF or directory_size == 0xFFFFFFFF or directory_offset == 0xFFFFFFFF:
        locator = position - 20
        if locator < 0 or tail[locator:locator + 4] != b'PK\x06\x07':
            raise ValueError('ZIP64 locator missing')
        record_offset = struct.unpack_from('<Q', tail, locator + 8)[0]
        record = read_at(record_offset, 56)
        if len(record) < 56 or record[:4] != b'PK\x06\x06':
            raise ValueError('ZIP64 end record missing')
        total, directory_size, directory_offset = struct.unpack_from('<QQQ', record, 32)
        directory_end = record_offset
    start = directory_end - directory_size
    if start < 0 or directory_size > MAX_CENTRAL_DIRECTORY:
        raise ValueError('central directory size is not plausible')
    if total > MAX_ARCHIVE_MEMBERS:
        raise ArchiveLimit(f'the ZIP directory states {total} entries, more than {MAX_ARCHIVE_MEMBERS}; the archive was not examined')
    # Data placed in front of the archive (a self-extractor stub) shifts every stored offset.
    shift = start - directory_offset
    data = read_at(start, directory_size) if directory_size else b''
    if len(data) != directory_size:
        raise ValueError('central directory could not be read completely')
    members, pos, number = [], 0, 0
    while pos + 46 <= len(data) and data[pos:pos + 4] == b'PK\x01\x02':
        (flags, method, mtime, mdate, crc, packed, unpacked, name_length, extra_length, comment_length,
         _, _, _, header_offset) = struct.unpack_from('<HHHHIIIHHHHHII', data, pos + 8)
        name_bytes = data[pos + 46:pos + 46 + name_length]
        extra = data[pos + 46 + name_length:pos + 46 + name_length + extra_length]
        cursor = 0
        while cursor + 4 <= len(extra):
            tag, length = struct.unpack_from('<HH', extra, cursor)
            if tag == 1:
                # ZIP64 extra field: 8-byte values, present only for the fields that overflowed.
                fields, at = extra[cursor + 4:cursor + 4 + length], 0
                if unpacked == 0xFFFFFFFF and at + 8 <= len(fields):
                    unpacked, at = struct.unpack_from('<Q', fields, at)[0], at + 8
                if packed == 0xFFFFFFFF and at + 8 <= len(fields):
                    packed, at = struct.unpack_from('<Q', fields, at)[0], at + 8
                if header_offset == 0xFFFFFFFF and at + 8 <= len(fields):
                    header_offset = struct.unpack_from('<Q', fields, at)[0]
            cursor += 4 + length
        name = name_bytes.decode('utf-8' if flags & 0x800 else 'cp437', 'replace')
        if not name.endswith('/'):
            # 'index' is the entry's position in the directory (folders counted): the name can occur twice.
            members.append({'name': name, 'index': number, 'size': unpacked, 'compressed_size': packed, 'crc32': crc,
                            'method': method, 'encrypted': bool(flags & 1), 'modified': dos_datetime(mdate, mtime),
                            'header_offset': header_offset + shift, 'sha256': None})
        number += 1
        if number > MAX_ARCHIVE_MEMBERS:
            # The count in the end record can be false; the entries are counted as they are read.
            raise ArchiveLimit(f'the ZIP directory holds more than {MAX_ARCHIVE_MEMBERS} entries; the archive was not examined')
        pos += 46 + name_length + extra_length + comment_length
    if len(members) == 0 and total:
        raise ValueError('central directory entries are not readable')
    return members



def hash_zip_member(read_at, member, limits=None):
    # SHA-256 of one ZIP member's content, decompressed straight from the image (stored or deflate).
    # Returns None for encrypted members, other compression methods and damaged content: the stored
    # CRC-32 and size are checked so a damaged member is never reported as a match. Decompression is
    # bounded: at most one block of output at a time, never more than the declared size, and within
    # 'limits' (budget and time, see new_limits); a member that claims more than deflate can expand is
    # not decompressed at all. A limit raises ArchiveLimit, which says which one.
    if member['encrypted'] or member['method'] not in (0, 8):
        return None
    what, declared = member.get('name') or 'member', member['size']
    precheck(limits, declared, what, member['compressed_size'], member['method'] == 8)
    header = read_at(member['header_offset'], 30)
    if len(header) < 30 or header[:4] != b'PK\x03\x04':
        return None
    name_length, extra_length = struct.unpack_from('<HH', header, 26)
    position, remaining = member['header_offset'] + 30 + name_length + extra_length, member['compressed_size']
    inflater = zlib.decompressobj(-15) if member['method'] == 8 else None
    digest, crc, size = hashlib.sha256(), 0, 0

    def take(plain):
        # Add one piece of output; False when it goes beyond the declared size (the member is damaged).
        # The budget and the time are checked for every piece.
        nonlocal crc, size
        size += len(plain)
        if size > declared:
            return False
        spend(limits, len(plain), what)
        digest.update(plain)
        crc = zlib.crc32(plain, crc)
        return True

    while remaining > 0:
        block = read_at(position, min(CHUNK, remaining))
        if not block:
            return None
        position, remaining = position + len(block), remaining - len(block)
        if inflater is None:
            if not take(block):
                return None
            continue
        pending = block
        while pending:
            # max_length bounds the output of one call; the rest of the input waits in unconsumed_tail.
            plain = inflater.decompress(pending, CHUNK)
            if not take(plain):
                return None
            pending = inflater.unconsumed_tail
            if not plain and pending:
                return None                       # no progress on the remaining input: damaged stream
    if inflater:
        if not take(inflater.flush()):
            return None
    if size != declared or crc != member['crc32']:
        return None
    return digest.hexdigest()



def new_breakdown():
    # An archive search's breakdown before anything was measured (make_archive_catalogue fills it; read_batch adds each
    # batch): the ZIP directories read and those that could not be, the other archives by kind (kind_row), the seconds of
    # copying them out, of removing the copies and of the reader processes, the processes started, the starts that failed and
    # the archives not copied (3.7, second skeptic, SK2; check of the breakdown, F1-F3, F8, F10; its third check, N3).
    return {'zip_directories': 0, 'zip_seconds': 0.0, 'zip_unreadable': 0, 'zip_unreadable_seconds': 0.0, 'kinds': {},
            'copy_seconds': 0.0, 'remove_seconds': 0.0, 'reader_seconds': 0.0, 'main_seconds': 0.0, 'reader_processes': 0,
            'reader_starts_failed': 0, 'not_copied': 0}


def kind_row(breakdown, kind):
    # The breakdown's row of one kind of archive, made on first use: the archives copied out and their bytes, members and
    # seconds, the archives that could not be copied out, and how many were stopped over time, read again by a reader of
    # their own, read in this process or not read.
    return breakdown['kinds'].setdefault(kind, {'archives': 0, 'bytes': 0, 'members': 0, 'member_bytes': 0, 'copy_seconds': 0.0,
                                                'copy_failed': 0, 'read_seconds': 0.0, 'stopped': 0, 'read_alone': 0,
                                                'read_in_process': 0, 'not_read': 0})


# The key of a kind's row that counts the archives read in each way read_members_batch names but by a batch reader.
WAY_KEYS = {'stopped': 'stopped', 'alone': 'read_alone', 'main': 'read_in_process', 'not read': 'not_read'}


def copied_kind(names):
    # The kind of a copied archive by its suffix (COPIED_KINDS: '.tar.gz', '.7z' ...; 'other' for none of them), as the
    # archive search's breakdown counts it (3.7, SK2).
    lowered = [name.casefold() for name in names]
    return next((suffix for suffix in COPIED_KINDS if any(name.endswith(suffix) for name in lowered)), 'other')



def archive_kind(names):
    # Decide how an archive-named record is read, from its extension(s):
    # 'zip' (directory only), 'copy' (copied out and fully hashed) or 'unreadable' (RAR, CAB).
    lowered = [n.casefold() for n in names]
    if any(n.endswith(ZIP_SUFFIXES) for n in lowered):
        return 'zip'
    if any(n.endswith(UNREADABLE_SUFFIXES) for n in lowered):
        return 'unreadable'
    return 'copy'



def copied_archive_order(volume, items):
    # Order in which non-ZIP archives are hashed when a byte budget applies: live files first,
    # then files under user profiles, then smaller files. Deterministic, so two runs agree.
    return sorted(items, key=lambda item: (not item[1].get('allocated'),
                                           not any(p.casefold().startswith('/users/') for p in volume['paths'].get(item[0], [])),
                                           item[1].get('size') or 0, item[0]))



def catalogue_entry(volume, inode, rec, kind):
    # Common description of one archive in the catalogue (identity, paths, Mark-of-the-Web).
    # Members are filled in by the format-specific reader.
    motw = read_zone(volume, rec) if 'fs' in volume else {'motw': {'kind': 'none'}}
    return {'archive_inode': inode, 'archive_reference': rec['reference'], 'archive_paths': volume['paths'].get(inode, []),
            'archive_allocated': bool(rec.get('allocated')), 'archive_size': rec.get('size'), 'kind': kind, 'members': [],
            'archive_motw': motw.get('motw', {}).get('kind'),
            'archive_downloaded': motw.get('motw', {}).get('kind') == 'web_download'}



def build_archive_catalogue(volume):
    # List the members of every archive on the volume once and cache the result.
    # ZIP archives are read through their central directory only (no count or size limit); other
    # formats are copied out and hashed within a byte budget. Everything that could not be examined
    # is recorded with its reason, so an incomplete search is never mistaken for "no archive matches".
    # 3.7: the catalogue is the same for every file traced, whichever asks for it first (main --batch traces several in
    # one run): it is made with a decompression budget of its own, and the notes it leaves on the case (the state of the
    # archive search, caveats) are kept and left again by every later trace that uses it (core.effects). What it used of
    # the budget is charged to the trace that uses it, as if that trace had made it.
    # The reader processes that read the catalogue's archives are kept with it too (a 'reader' note, DB4), and so are the
    # file of the batch that made it and how long that took, which the batch reports (DB5).
    cached = volume.get('_archive_catalogue')
    if cached is not None:
        if first_use(cached['made']):
            enter_catalogue(volume, cached)
        return cached
    before, began = dict(ISOLATION), time.monotonic()
    with recording() as log:
        catalogue = make_archive_catalogue(volume)
        readers = reader_delta(before)
        if readers:
            note('reader', None, readers, current_trace())
    catalogue['made'] = kept(log)
    catalogue['made_unexamined'] = list(catalogue['unexamined'])
    catalogue['made_in_trace'], catalogue['made_seconds'] = current_trace(), round(time.monotonic() - began, 1)
    volume['_archive_catalogue'] = catalogue
    volume_limits(volume)['remaining'] -= catalogue['spent']
    return catalogue



def kept_catalogue(volume):
    # The archive catalogue of a volume as the running trace sees it, without making one: None when none was made. One that
    # an earlier file of a batch made is entered first, as build_archive_catalogue enters it (3.7, check of batch mode, DB7:
    # a direct read saw what an earlier file had added to the list of archives not examined).
    # A catalogue given by a caller without the record of its making (no 'made') is used as it is.
    cached = volume.get('_archive_catalogue') if isinstance(volume, dict) else None
    if cached is not None and first_use(cached.get('made')):
        enter_catalogue(volume, cached)
    return cached



def enter_catalogue(volume, catalogue):
    # A later trace of a batch begins to use the catalogue another trace made: it sees the catalogue as it was made (what
    # the earlier trace added to the list of what was not examined is not its), the notes the making left, and the budget
    # the making used.
    catalogue['unexamined'] = list(catalogue['made_unexamined'])
    replay(catalogue['made'])
    volume_limits(volume)['remaining'] -= catalogue['spent']



def make_archive_catalogue(volume):
    # The catalogue itself (build_archive_catalogue): every archive of the volume, read as described there, with the
    # decompression budget it used ('spent').
    limits = new_limits(volume.get('archive_decompress_budget_bytes', DEFAULT_DECOMPRESS_BUDGET))
    initial = limits['remaining']
    catalogue = {'archives': {}, 'by_size': {}, 'unexamined': [], 'stats': Counter()}
    stats, copied = catalogue['stats'], []
    # What the search's time is made of (3.7, second skeptic, SK2: on the team's image every trace spent 97-101 s on
    # 7,319 non-ZIP archives, and nothing said whether copying them out of the image, reading them or starting the readers
    # took it). Measured, never part of the findings: the audit section reports it (main.archive_searches).
    breakdown = new_breakdown()
    started = CLOCK()
    for inode in sorted(volume['records']):
        rec = volume['records'][inode]
        names = record_names(volume, inode, rec)
        if rec.get('directory') or not any(is_archive_name(n) for n in names) or not rec.get('size'):
            continue
        kind = archive_kind(names)
        path = (volume['paths'].get(inode) or names)[0]
        if is_recycle_index(path):
            # '$I<id>.zip' is the Recycle Bin's index record for a recycled zip, not an archive.
            stats['recycle_index_records_skipped'] += 1
            continue
        if kind == 'unreadable':
            stats['unsupported_format'] += 1
            catalogue['unexamined'].append({'path': path, 'size': rec.get('size'), 'allocated': bool(rec.get('allocated')),
                                            'reason': 'format not readable by this build (RAR/CAB)'})
        elif kind == 'copy':
            copied.append((inode, rec))
        else:
            entry = catalogue_entry(volume, inode, rec, 'zip')
            began = CLOCK()
            try:
                read_at, size = record_reader(volume, inode)
                entry['members'] = zip_central_directory(read_at, size)
            except Exception as exc:
                # Counted apart, with its time (check of the breakdown, F8: it was given as the time of directories read).
                breakdown['zip_unreadable'] += 1
                breakdown['zip_unreadable_seconds'] += CLOCK() - began
                stats['zip_unreadable_live' if rec.get('allocated') else 'zip_unreadable_deleted'] += 1
                catalogue['unexamined'].append({'path': path, 'size': rec.get('size'), 'allocated': bool(rec.get('allocated')),
                                                'reason': f'ZIP directory unreadable: {exc}'})
                continue
            breakdown['zip_seconds'] += CLOCK() - began
            breakdown['zip_directories'] += 1
            stats['zip_directories_read'] += 1
            catalogue['archives'][inode] = entry
    budget = int(volume.get('archive_budget_bytes', DEFAULT_ARCHIVE_BUDGET))
    if copied:
        progress(f'Hashing members of {len(copied)} non-ZIP archive(s) ...')
    due, began = ticker(), time.monotonic()
    # Which archives are copied is decided by their sizes alone, in a fixed order, before any is read (the byte
    # budget of the copies); those within it are then read in batches, one reader process per batch (3.5).
    chosen = []
    for inode, rec in copied_archive_order(volume, copied):
        size, path = rec.get('size') or 0, (volume['paths'].get(inode) or record_names(volume, inode, rec))[0]
        if size > MAX_COPIED_ARCHIVE or size > budget:
            stats['over_budget'] += 1
            breakdown['not_copied'] += 1
            reason = ('larger than the per-archive limit' if size > MAX_COPIED_ARCHIVE
                      else 'archive byte budget used up (--archive-budget-mb)')
            catalogue['unexamined'].append({'path': path, 'size': size, 'allocated': bool(rec.get('allocated')), 'reason': reason})
            continue
        budget -= size
        chosen.append((inode, rec, size, path))
    done = 0
    for batch in archive_batches(chosen):
        if due():
            progress(f'  non-ZIP archives: {rate_text(done, time.monotonic() - began, len(chosen), "archives")}', step=False)
        done += len(batch)
        for inode, rec, members, problems, failure in read_batch(volume, batch, limits, breakdown):
            record_copied_archive(volume, catalogue, inode, rec, members, problems, failure)
    for inode, entry in catalogue['archives'].items():
        for position, member in enumerate(entry['members']):
            if member['size']:
                catalogue['by_size'].setdefault(member['size'], []).append((inode, position))
    catalogue['spent'] = initial - limits['remaining']
    report_archive_search(volume, catalogue)
    catalogue['breakdown'] = rounded_breakdown(breakdown, CLOCK() - started)
    if copied:
        # The step announced above ends with the catalogue: what follows is the rest of the walk that asked for it. Until
        # 3.6.1 the step's time ran on to the next step announced, so the team's reports gave the rest of the walk as the
        # time of the archive search (the verification of the review of their 3.6.0 reports).
        # ZIP members are hashed as they are needed, later in the walk, so their time is the walk's (review of the 3.6.1
        # change: the step's name said the archive search had ended).
        progress('Walking the lineage (continued; ZIP archive members are hashed within it as needed) ...')
    return catalogue



def rounded_breakdown(breakdown, seconds):
    # The archive search's breakdown as the audit gives it: seconds to a thousandth, and the time no part accounts for
    # (finding the archives among the records, reading their Zone.Identifier streams, indexing the members by size) as
    # 'other_seconds'. The reports print tenths.
    timed = ('zip_seconds', 'zip_unreadable_seconds', 'copy_seconds', 'remove_seconds', 'reader_seconds', 'main_seconds')
    kinds = {kind: dict(row, copy_seconds=round(row['copy_seconds'], 3), read_seconds=round(row['read_seconds'], 3))
             for kind, row in sorted(breakdown['kinds'].items())}
    return dict(breakdown, kinds=kinds, seconds=round(seconds, 3),
                other_seconds=round(max(seconds - sum(breakdown[key] for key in timed), 0.0), 3),
                **{key: round(breakdown[key], 3) for key in timed})



def archive_batches(chosen):
    # The archives to read, in their order, cut into batches of at most BATCH_ARCHIVES archives and BATCH_BYTES
    # bytes (an archive larger than that is a batch of its own). The order is kept: the shared decompression
    # budget is spent archive after archive, as before.
    batch, size = [], 0
    for item in chosen:
        if batch and (len(batch) >= BATCH_ARCHIVES or size + item[2] > BATCH_BYTES):
            yield batch
            batch, size = [], 0
        batch.append(item)
        size += item[2]
    if batch:
        yield batch



def read_batch(volume, batch, limits, breakdown=None):
    # Copy one batch of archives out of the image into a private folder and read them with one reader process.
    # An archive that cannot be copied is reported with the reason and not read. Yields, in the order of the
    # batch, (inode, record, members or None, problems, failure); the folder is removed afterwards. 'limits' is the
    # catalogue's own budget (make_archive_catalogue); every batch gets a fresh time limit, as volume_limits gave it.
    # 'breakdown' (make_archive_catalogue) adds up, by kind of archive, the archives copied out with their bytes, members
    # and seconds and those that could not be, the seconds of copying them out, of removing the copies and of the reader
    # processes, the processes started, and how each archive was read (3.7, SK2; check of the breakdown, F1-F3, F10). The
    # batch is read whole and its copies removed before its first result is given, so that the removal is timed.
    timing = breakdown if breakdown is not None else new_breakdown()
    folder = tempfile.TemporaryDirectory(prefix='origintrace_aidx_')
    outcome, rows = {}, {}
    try:
        copies = []
        for position, (inode, rec, size, path) in enumerate(batch):
            names = record_names(volume, inode, rec)
            rows[position] = row = kind_row(timing, copied_kind(names))
            out = Path(folder.name) / str(position) / copy_name(next((n for n in names if '.' in n), path))
            began = CLOCK()
            try:
                out.parent.mkdir()
                copied = copy_out(volume, inode, out)
            except Exception as exc:
                outcome[position] = (None, [], str(exc))
                row['copy_failed'] += 1
            else:
                copies.append((position, out))
                row['archives'] += 1
                row['bytes'] += int(copied.get('size') or 0) if isinstance(copied, dict) else size
            spent = CLOCK() - began
            row['copy_seconds'] += spent
            timing['copy_seconds'] += spent
        limits['deadline'] = time.monotonic() + ARCHIVE_TIME_LIMIT
        if copies:
            started, before, seconds, ways, here = CLOCK(), ISOLATION.get('reader_processes', 0), [], [], []
            tried = ISOLATION.get('reader_starts_failed', 0)
            read = read_members_batch([out for _, out in copies], limits, seconds, ways, here)
            # The seconds of reading in this process are no reader process's (3.7, fourth check of the breakdown, V2).
            timing['main_seconds'] += sum(here)
            timing['reader_seconds'] += CLOCK() - started - sum(here)
            timing['reader_processes'] += ISOLATION.get('reader_processes', 0) - before + ways.count('alone')
            # The starts that failed: a line may say that no reader could be started only when one was tried (third check of
            # the breakdown, N3: said so when no archive could be copied out and none was tried).
            timing['reader_starts_failed'] += ISOLATION.get('reader_starts_failed', 0) - tried
            for (position, _), result, spent, way in zip(copies, read, seconds, ways):
                outcome[position] = result
                row = rows[position]
                row['read_seconds'] += spent or 0.0
                if way in WAY_KEYS:
                    row[WAY_KEYS[way]] += 1
                row['members'] += len(result[0] or [])
                row['member_bytes'] += sum(member[1] for member in result[0] or [] if whole(member[1]))
    finally:
        began = CLOCK()
        folder.cleanup()
        timing['remove_seconds'] += CLOCK() - began
    for position, (inode, rec, size, path) in enumerate(batch):
        members, problems, failure = outcome[position]
        yield inode, rec, members, problems, failure



def record_copied_archive(volume, catalogue, inode, rec, members, problems, failure):
    # Enter one copied archive into the catalogue: its members with their hashes, or - when it could not be read -
    # the reason it was not examined. A member that could not be hashed within the limits keeps sha256 False and is
    # listed among what was not examined.
    stats = catalogue['stats']
    size, path = rec.get('size') or 0, (volume['paths'].get(inode) or record_names(volume, inode, rec))[0]
    if members is None:
        stats['copy_unreadable_live' if rec.get('allocated') else 'copy_unreadable_deleted'] += 1
        catalogue['unexamined'].append({'path': path, 'size': size, 'allocated': bool(rec.get('allocated')),
                                        'reason': f'archive unreadable: {failure}'})
        return
    entry = catalogue_entry(volume, inode, rec, 'copy')
    reasons = {index: reason for _, _, reason, index in problems}
    entry['members'] = [dict({'name': name, 'index': index, 'size': member_size, 'compressed_size': None, 'crc32': None,
                              'method': None, 'encrypted': False, 'modified': modified, 'header_offset': None,
                              'sha256': digest if digest else False},
                             **({'hash_problem': reasons[index]} if index in reasons else {}))
                        for name, member_size, digest, modified, index in members]
    for name, member_size, reason, _ in problems:
        catalogue['unexamined'].append({'path': f'{path} :: {name}', 'size': member_size, 'allocated': bool(rec.get('allocated')),
                                        'reason': f'member not hashed: {reason}'})
    stats['copied_archives_hashed'] += 1
    catalogue['archives'][inode] = entry



def report_archive_search(volume, catalogue):
    # Record what the archive search covered. Live archives that could not be examined make the
    # search 'incomplete'; deleted archives whose content is gone are counted as a known limit.
    # Archives and members are counted apart (review of the 3.6 archive search: a member that could not be hashed was
    # counted as an archive not examined, so an archive read in full could reappear as several archives not examined).
    stats = catalogue['stats']
    archive_of = lambda item: item['path'].split(' :: ', 1)[0]
    whole = [u for u in catalogue['unexamined'] if ' :: ' not in u['path']]
    members = [u for u in catalogue['unexamined'] if ' :: ' in u['path']]
    live_gaps = [u for u in catalogue['unexamined'] if u['allocated']]
    # One per archive record: two records at one path (an archive downloaded and deleted twice) are two archives not
    # examined, as the list shows them (review of the 3.6 fixes: they were counted once, by path).
    live_archives = [u for u in whole if u['allocated']]
    dead_archives = [u for u in whole if not u['allocated']]
    live_members = [u for u in members if u['allocated']]
    examined = stats['zip_directories_read'] + stats['copied_archives_hashed']
    # 3.7 (audit of the team's 3.6.1 reports, AU19): what 'by directory' and 'by full hash' meant, in plain words.
    detail = (f"{examined} archive(s) examined ({stats['zip_directories_read']} ZIP archive(s) read through their central "
              f"directory, {stats['copied_archives_hashed']} other archive(s) decompressed and every member hashed); "
              f"{len(live_archives)} live and {len(dead_archives)} deleted archive(s) not examined")
    if members:
        detail += (f"; {len(live_members)} member(s) of {len({archive_of(u) for u in live_members})} examined live archive(s) not "
                   'hashed' + (f" (and {len(members) - len(live_members)} of deleted ones)" if len(members) > len(live_members) else ''))
    if live_gaps:
        # 3.6: why, in the detail every report prints - until then only the JSON report kept the reasons, and the
        # review of the team's report could only guess at them (35 live archives not examined).
        reasons = Counter(u['reason'].split(':')[0] for u in live_gaps)
        detail += ' - live, by reason: ' + '; '.join(f'{count} {reason}' for reason, count in
                                                      sorted(reasons.items(), key=lambda item: (-item[1], item[0])))
    dead_gaps = [u for u in catalogue['unexamined'] if not u['allocated']]
    if dead_gaps:
        # 3.7 (AU19): the deleted archives not examined, by reason, as the live ones - until then only the JSON kept them.
        reasons = Counter(u['reason'].split(':')[0] for u in dead_gaps)
        detail += ' - deleted, by reason: ' + '; '.join(f'{count} {reason}' for reason, count in
                                                         sorted(reasons.items(), key=lambda item: (-item[1], item[0])))
    # Live entries first (those under /Users before the others), then the deleted ones: the list says what the counts say,
    # and 'and N more' counts the rest of the same list (until 3.6 the deleted archives were counted and never listed).
    listed = (sorted(live_gaps, key=lambda u: (not u['path'].casefold().startswith('/users/'), u['path']))
              + sorted((u for u in catalogue['unexamined'] if not u['allocated']), key=lambda u: u['path']))[:200]
    if live_gaps:
        state = 'incomplete'
        warn(volume, f'Archive search incomplete: {len(live_archives)} live archive(s) were not examined'
                     + (f' and {len(live_members)} member(s) of examined ones not hashed' if live_members else '')
                     + (f', nor {len(dead_archives)} deleted one(s)' if dead_archives else '')
                     + ' (see the artifact status list); a source archive among them would not be found.')
    else:
        state = 'analysed' if examined else 'analysed_no_results'
    record_status(volume, 'Archive member search', state, detail, unexamined=listed or None,
                  unexamined_total=len(catalogue['unexamined']) or None,
                  unexamined_by_reason=dict(Counter(u['reason'].split(':')[0] for u in catalogue['unexamined'])) or None)



def member_digest(volume, entry, member):
    # SHA-256 of a catalogue member, computed on first need and then cached on the member.
    # ZIP members are read straight from the image; unusual compression methods fall back to a
    # copy of the archive opened with the zipfile module. False marks "could not be hashed".
    # 3.7: a ZIP member is hashed as a trace needs it, so its hash belongs to that trace (main --batch traces several
    # files in one run): a later trace that needs it again is charged the budget the hashing used, and gets the hash
    # only when its budget allows that much, as hashing it again would; otherwise it is hashed again (and stopped by
    # the budget, with the notes that leaves). A member that could not be hashed is tried again in a later trace.
    if entry.get('kind') == 'zip' and member.get('trace') != current_trace():
        member['trace'] = current_trace()
        member['sha256'] = None
        member.pop('hash_problem', None)
        earlier = member.get('hashed')
        limits = volume_limits(volume)
        if earlier and limits['remaining'] >= max(earlier['declared'], earlier['spent']):
            limits['remaining'] -= earlier['spent']
            member['sha256'] = earlier['sha256']
    if member['sha256'] is None:
        digest = None
        limits = volume_limits(volume)
        before = limits['remaining']
        try:
            read_at, _ = record_reader(volume, entry['archive_inode'])
            digest = hash_zip_member(read_at, member, limits)
            if digest is None and not member['encrypted'] and (entry['archive_size'] or 0) <= MAX_COPIED_ARCHIVE:
                with tempfile.TemporaryDirectory(prefix='origintrace_arc_') as workdir:
                    out = Path(workdir) / 'archive.zip'
                    copy_out(volume, entry['archive_inode'], out)
                    # The entry at the member's position in the directory - not the entry of that name, of
                    # which there can be two (3.2.0 asked by name and was given the last of them).
                    problems = []
                    read = read_members_isolated(out, limits, problems, only=member['index']) or []
                    if problems:
                        raise ArchiveLimit(problems[0][2])
                    if len(read) != 1 or read[0][0] != member['name'] or read[0][4] != member['index']:
                        raise ValueError('the entry was not found at its position when the archive was read again')
                    digest = read[0][2]
        except ArchiveLimit as exc:
            digest = None
            member['hash_problem'] = str(exc)
            not_examined(volume, entry, member, str(exc))
        except Exception as exc:
            digest = None
            member['hash_problem'] = str(exc)
        if digest is None:
            # Only members whose size equals the file under examination reach this point, so a member
            # that cannot be hashed is a possible source that could not be checked: say so.
            reason = ('member is encrypted' if member['encrypted'] else
                      member.get('hash_problem') or 'member content is damaged or uses an unreadable compression method')
            where = (entry['archive_paths'] or ['?'])[0]
            warn(volume, f"Archive member '{member['name']}' in {where} has the same size as the examined file but "
                         f'could not be compared ({reason}).')
        elif entry.get('kind') == 'zip':
            member['hashed'] = {'sha256': digest, 'spent': before - limits['remaining'], 'declared': member['size']}
        member['sha256'] = digest or False
    return member['sha256'] or None



def not_examined(volume, entry, member, reason):
    # A member that may be the source could not be hashed because a decompression limit was reached: it is
    # added to the catalogue's list of what was not examined, and the archive search is reported again
    # (it becomes 'incomplete' when the archive still exists).
    catalogue = volume.get('_archive_catalogue')
    if catalogue is None:
        return
    where = (entry.get('archive_paths') or ['?'])[0]
    catalogue['unexamined'].append({'path': f"{where} :: {member.get('name')}", 'size': member.get('size'),
                                    'allocated': bool(entry.get('archive_allocated')), 'reason': f'member not hashed: {reason}'})
    report_archive_search(volume, catalogue)



def build_archive_index(volume, max_archive_bytes=None, max_total_bytes=None, max_count=None):
    # Earlier API: a map of member SHA-256 -> archive entries for every member on the volume.
    # It hashes every member, so it is only for small volumes and tests; the lineage walk uses
    # find_source_archives, which hashes just the members whose size matches the file.
    cached = volume.get('_archive_member_index')
    if cached is not None:
        return cached
    catalogue, index = build_archive_catalogue(volume), {}
    for inode, entry in catalogue['archives'].items():
        for member in entry['members']:
            digest = member_digest(volume, entry, member) if member['size'] else None
            if digest:
                index.setdefault(digest, []).append(candidate_from(entry, member))
    volume['_archive_member_index'] = index
    return index


build_zip_index = build_archive_index   # name used by earlier versions



def candidate_from(entry, member):
    # One "this file equals that archive member" candidate, in the shape the lineage walk uses.
    # The member's stored metadata is carried along for the evidence reference.
    return {'archive_inode': entry['archive_inode'], 'archive_reference': entry['archive_reference'],
            'archive_paths': entry['archive_paths'], 'archive_allocated': entry['archive_allocated'],
            'member': member['name'], 'member_index': member.get('index'), 'member_size': member['size'],
            'member_modified': member['modified'],
            'member_crc32': member['crc32'], 'archive_motw': entry['archive_motw'],
            'archive_downloaded': entry['archive_downloaded']}



def find_source_archives(volume, sha256, size, file_names=()):
    # Archives holding a member whose content equals the file (SHA-256), in a stable basic order.
    # Only members with the same uncompressed size are hashed. Empty files never match; very small
    # files must also match by member name, because identical tiny content (a blank line, a licence
    # stub) is common across unrelated archives. Which archive was actually the source is decided
    # later from timing and location (see provenance.rank_archive_candidates), not here.
    if not sha256 or not size:
        return []
    names = {n.casefold() for n in file_names}
    ranked = []
    supplied = volume.get('_archive_member_index')
    if supplied is not None and volume.get('_archive_catalogue') is None:
        # A member index supplied by the caller (earlier API): same guards, no reading of the image.
        for hit in supplied.get(sha256, []):
            name_match = hit['member'].replace('\\', '/').rsplit('/', 1)[-1].casefold() in names
            if size >= MIN_UNNAMED_MATCH_SIZE or name_match:
                ranked.append(dict(hit, name_match=name_match))
    else:
        catalogue = build_archive_catalogue(volume)
        for inode, position in catalogue['by_size'].get(size, []):
            entry = catalogue['archives'][inode]
            member = entry['members'][position]
            name_match = member['name'].replace('\\', '/').rsplit('/', 1)[-1].casefold() in names
            if size < MIN_UNNAMED_MATCH_SIZE and not name_match:
                continue
            if member_digest(volume, entry, member) != sha256:
                continue
            ranked.append(dict(candidate_from(entry, member), name_match=name_match))
    ranked.sort(key=lambda h: (not h['name_match'], not h['archive_downloaded'], not h['archive_allocated'],
                               h.get('archive_inode', 0)))
    return ranked



def find_source_archive(volume, extracted_sha256, size=None, file_names=()):
    # Best single archive for an extracted file (kept for callers of the earlier API).
    # Without a size every member is hashed, which is acceptable only for small volumes.
    if size is not None:
        ranked = find_source_archives(volume, extracted_sha256, size, file_names)
        return ranked[0] if ranked else None
    hits = build_archive_index(volume).get(extracted_sha256, [])
    return dict(hits[0], name_match=False) if hits else None



def archive_records_by_path(volume, archive_path):
    # MFT records (allocated first, then deleted) at an archive path named by evidence.
    # Exact path only: a same-name archive elsewhere is not assumed to be the source.
    recs, mode = find_records(volume, archive_path)
    if mode != 'exact path':
        return []
    return sorted(recs, key=lambda r: not r.get('allocated', True))



def match_member_in_zip(zip_path, candidates, extracted_sha256):
    # Earlier API kept for callers and tests: hash each plausibly named member of a ZIP on the host.
    # The hash is the proof of the link; a name match without it is only 'member_found'. Members with
    # other names are not considered, exactly as before (find_source_archives covers renamed members).
    wanted = {c.replace('\\', '/').casefold() for c in candidates}
    basenames = {c.replace('\\', '/').rsplit('/', 1)[-1].casefold() for c in candidates}
    found = None
    with zipfile.ZipFile(zip_path) as archive:
        for info in archive.infolist():
            if info.is_dir():
                continue
            name = info.filename.replace('\\', '/')
            if name.casefold() not in wanted and name.rsplit('/', 1)[-1].casefold() not in basenames:
                continue
            found = name
            digest = hashlib.sha256()
            with archive.open(info) as member:
                for block in iter(lambda: member.read(1024 * 1024), b''):
                    digest.update(block)
            if extracted_sha256 and digest.hexdigest() == extracted_sha256:
                return {'status': 'member_hash_match', 'member': name, 'member_sha256': digest.hexdigest()}
    if found is not None:
        return {'status': 'member_found', 'member': found}
    return {'status': 'member_absent'}



def verify_member_record(volume, rec, archive_path, extracted_paths, extracted_sha256):
    # Hash-match the members of one specific archive record (found by path, possibly a deleted record).
    # A missing or unreadable archive is 'archive_unavailable' - never matched by name alone.
    wanted = {normalize_path(p).rsplit('/', 1)[-1].casefold() for p in extracted_paths}
    problems = []
    with tempfile.TemporaryDirectory(prefix='origintrace_arc_') as workdir:
        out = Path(workdir) / copy_name(archive_path)
        try:
            if (rec.get('size') or 0) > MAX_COPIED_ARCHIVE:
                raise ArchiveLimit(f'{archive_path}: larger than the per-archive limit of {MAX_COPIED_ARCHIVE // CHUNK} MiB')
            copy_out(volume, rec['inode'], out)
            members = read_members_isolated(out, volume_limits(volume), problems)
        except Exception as exc:
            warn(volume, f'Archive member check failed for {archive_path}: {exc}')
            record_status(volume, 'Archive named by the evidence', 'parse_failed', str(exc),
                          source=f"MFT {rec['reference']} ({archive_path})")
            members = None
    result = {'archive': archive_path, 'archive_mft_reference': rec['reference'], 'archive_inode': rec['inode'],
              'archive_reference': rec['reference'],
              'archive_paths': volume['paths'].get(rec['inode'], []), 'archive_allocated': bool(rec.get('allocated'))}
    if members is None:
        return dict(result, status='archive_unavailable', reason='archive content not readable')
    named = [m for m in members if m[0].replace('\\', '/').rsplit('/', 1)[-1].casefold() in wanted]
    for name, size, reason, _ in problems:
        warn(volume, f"Archive member '{name}' in {archive_path} could not be compared: {reason}")
    for name, size, digest, modified, index in members:
        if extracted_sha256 and digest == extracted_sha256 and size:
            return dict(result, status='member_hash_match', member=name, member_index=index, member_sha256=digest,
                        member_size=size, member_modified=modified)
    if named:
        return dict(result, status='member_found', member=named[0][0])
    return dict(result, status='member_absent')



def verify_member(volume, archive_path, extracted_paths, extracted_sha256, destination=None):
    # Find the archive in the image by its current path (even a deleted record), then hash-match its members.
    # A missing or unreadable archive is 'archive_unavailable' - never matched by name alone.
    recs = archive_records_by_path(volume, archive_path)
    if not recs:
        return {'status': 'archive_unavailable', 'archive': archive_path}
    return verify_member_record(volume, recs[0], archive_path, extracted_paths, extracted_sha256)
