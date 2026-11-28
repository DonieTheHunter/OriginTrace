"""The archive reader as a process of its own (started by archive.read_members_isolated).

usage (internal):  python worker.py ARCHIVE_COPY BUDGET_BYTES SECONDS MEMORY_MB [ONLY_INDEX]
                   python worker.py --batch LIST_FILE BUDGET_BYTES SECONDS MEMORY_MB

The decompression limits of archive.py are checked between pieces of output. A decoder that hangs inside a
library, or allocates without bound before it returns anything, is not stopped by such a check. This
process is what gets stopped instead:

  * the caller ends it when it has not finished in time (on every system);
  * its memory is limited: RLIMIT_AS on Linux and macOS; on Windows a Job Object with a process-memory
    limit. The Windows branch has not been executed in the project's validation, which ran on Linux: if it
    cannot be applied, the reader runs without a memory limit and reports that;
  * on POSIX its processor time and the size of any file it writes are limited as well.

It reads one file - a copy of an archive that the tool made in its work folder - and writes one line of
JSON to standard output: the members with their hashes, the members that were not hashed and why, the bytes
decompressed, and which limits were applied. It writes nothing else and changes nothing.
With --batch (3.5) it reads the copies named in LIST_FILE (a JSON list) one after the other, each within the
limits of one archive, and writes one such line per archive as soon as it is done, with the archive's position
in the list ('index'). The decompression budget is shared: what one archive decompresses is gone for the next,
as when the caller hands what is left from one process to the next (archive.read_members_batch). Memory an
archive leaves behind is collected before the next one; an archive that still meets the memory limit gets no line:
the process ends, and the caller reads that archive again with a process of its own.
The caller does not trust this process: it keeps a bounded amount of what is printed here, stops the
process when it prints more, and checks the shape and the number of entries of the reply (archive.run_worker,
archive.worker_reply).
"""
import gc
import json
import os
import sys
import threading
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from archive_extractions import archive  # noqa: E402

FILE_LIMIT = 16 * 1024 * 1024


def posix_limits(memory_mb, seconds):
    # Address space, processor time and written-file size of this process, where the 'resource' module
    # exists. Each limit is reported as applied or, with the reason, as not applied.
    import resource
    applied = {}
    wanted = (('memory', resource.RLIMIT_AS, memory_mb * 1024 * 1024, f'address space limited to {memory_mb} MiB'),
              ('cpu', resource.RLIMIT_CPU, int(seconds) + 30, f'processor time limited to {int(seconds) + 30} s'),
              ('files', resource.RLIMIT_FSIZE, FILE_LIMIT, f'written files limited to {FILE_LIMIT // (1024 * 1024)} MiB'))
    for name, which, value, text in wanted:
        try:
            _, hard = resource.getrlimit(which)
            resource.setrlimit(which, (value if hard == resource.RLIM_INFINITY else min(value, hard), hard))
            applied[name] = text
        except (ValueError, OSError) as exc:
            applied[name] = f'not limited: {exc}'
    return applied



def windows_limits(memory_mb):
    # A Job Object that limits the memory this process may commit (JOB_OBJECT_LIMIT_PROCESS_MEMORY).
    # Not executed by the project's own validation, which runs on Linux; the team's runs on Windows 11 report it applied
    # (3.4.1 to 3.6.1). Any failure leaves the process unlimited and is reported in the result, so the caller can say so.
    import ctypes
    from ctypes import wintypes
    kernel32 = ctypes.WinDLL('kernel32', use_last_error=True)
    counters = type('IO_COUNTERS', (ctypes.Structure,), {'_fields_': [(name, ctypes.c_ulonglong) for name in (
        'ReadOperationCount', 'WriteOperationCount', 'OtherOperationCount', 'ReadTransferCount', 'WriteTransferCount',
        'OtherTransferCount')]})
    basic = type('JOBOBJECT_BASIC_LIMIT_INFORMATION', (ctypes.Structure,), {'_fields_': [
        ('PerProcessUserTimeLimit', ctypes.c_longlong), ('PerJobUserTimeLimit', ctypes.c_longlong), ('LimitFlags', wintypes.DWORD),
        ('MinimumWorkingSetSize', ctypes.c_size_t), ('MaximumWorkingSetSize', ctypes.c_size_t), ('ActiveProcessLimit', wintypes.DWORD),
        ('Affinity', ctypes.c_size_t), ('PriorityClass', wintypes.DWORD), ('SchedulingClass', wintypes.DWORD)]})
    extended = type('JOBOBJECT_EXTENDED_LIMIT_INFORMATION', (ctypes.Structure,), {'_fields_': [
        ('BasicLimitInformation', basic), ('IoInfo', counters), ('ProcessMemoryLimit', ctypes.c_size_t),
        ('JobMemoryLimit', ctypes.c_size_t), ('PeakProcessMemoryUsed', ctypes.c_size_t), ('PeakJobMemoryUsed', ctypes.c_size_t)]})
    kernel32.CreateJobObjectW.restype = wintypes.HANDLE
    kernel32.CreateJobObjectW.argtypes = [ctypes.c_void_p, wintypes.LPCWSTR]
    kernel32.SetInformationJobObject.argtypes = [wintypes.HANDLE, ctypes.c_int, ctypes.c_void_p, wintypes.DWORD]
    kernel32.GetCurrentProcess.restype = wintypes.HANDLE
    kernel32.AssignProcessToJobObject.argtypes = [wintypes.HANDLE, wintypes.HANDLE]
    job = kernel32.CreateJobObjectW(None, None)
    if not job:
        return {'memory': f'not limited: CreateJobObject failed (error {ctypes.get_last_error()})'}
    info = extended()
    info.BasicLimitInformation.LimitFlags = 0x00000100              # JOB_OBJECT_LIMIT_PROCESS_MEMORY
    info.ProcessMemoryLimit = memory_mb * 1024 * 1024
    if not kernel32.SetInformationJobObject(job, 9, ctypes.byref(info), ctypes.sizeof(info)):      # 9 = extended limit information
        return {'memory': f'not limited: SetInformationJobObject failed (error {ctypes.get_last_error()})'}
    if not kernel32.AssignProcessToJobObject(job, kernel32.GetCurrentProcess()):
        return {'memory': f'not limited: AssignProcessToJobObject failed (error {ctypes.get_last_error()})'}
    return {'memory': f'committed memory limited to {memory_mb} MiB (Job Object)'}



def apply_limits(memory_mb, seconds):
    # Limit this process as far as the operating system allows and say what was done.
    # A system on which nothing can be limited still has the caller's time limit.
    try:
        if sys.platform == 'win32':
            return windows_limits(memory_mb)
        return posix_limits(memory_mb, seconds)
    except Exception as exc:
        return {'memory': f'not limited: {type(exc).__name__}: {exc}'}



def watch_caller():
    # End this process at once when the process that started it is gone: the caller's end of this process's
    # standard input then closes, whatever ended the caller. Without it a reader of a run cancelled in the front
    # end went on reading for up to minutes, as a process of its own (3.5). The file descriptor is read directly:
    # a thread waiting in sys.stdin holds the lock of that stream, and at the normal end of the process Python
    # waited one second for it and then aborted ('could not acquire lock ... at interpreter shutdown').
    try:
        while os.read(0, 65536):
            pass
    except Exception:
        pass
    os._exit(3)



def main(arguments):
    # Read one archive within the limits and print the result as one line of JSON (with --batch: many,
    # see batch). Every failure of the reading itself is part of the result ('error'); only a process that
    # is ended from outside, or dies, prints nothing.
    if os.environ.get(archive.LIFELINE) == '1':
        # A small stack for a thread that only waits: the default (8 MiB on Linux) is counted against the reader's
        # address-space limit like the memory of an archive (second review of 3.5). Later threads get the default again.
        threading.stack_size(256 * 1024)
        threading.Thread(target=watch_caller, daemon=True).start()
        threading.stack_size(0)
    if arguments and arguments[0] == '--batch':
        return batch(arguments[1:])
    path, budget, seconds, memory_mb = arguments[0], int(arguments[1]), float(arguments[2]), int(arguments[3])
    only = int(arguments[4]) if len(arguments) > 4 else None
    sys.stdout.write(json.dumps(read_one(path, budget, seconds, memory_mb, only, apply_limits(memory_mb, seconds))) + '\n')
    return 0



def batch(arguments):
    # Read every archive copy named in the list file, one after the other, and print one line of JSON per archive
    # as soon as it is done, with its position in the list. Each archive has the limits a reader of its own has:
    # its own time limit (and the caller stops the process when one archive is not reported in time), the same
    # processor time (archive_cpu_limit) and the same memory, as far as one process can give it (review of 3.5):
    # what an archive leaves behind is collected before the next - py7zr's objects hold each folder's decoder,
    # dictionary and all, in reference cycles, and until then 64 small 7z archives with a 64 MiB dictionary ran a
    # batch into the 2048 MiB limit - and an archive that meets the limit all the same gets no reply: the process
    # ends and the caller reads that archive again alone (archive.read_members_batch). The budget left is handed
    # from archive to archive.
    list_path, budget, seconds, memory_mb = arguments[0], int(arguments[1]), float(arguments[2]), int(arguments[3])
    with open(list_path, encoding='utf-8') as handle:
        paths = json.load(handle)
    applied = apply_limits(memory_mb, seconds)
    # What the reader has made so far (the modules it imported) is never garbage: frozen, it is not walked by every
    # collection after an archive (second review of 3.5: that walk made a batch of small archives three times slower).
    gc.freeze()
    for index, path in enumerate(paths):
        cpu = archive_cpu_limit(seconds)
        if cpu is not None:
            applied = dict(applied, cpu=cpu)
        began = time.monotonic()
        try:
            result = read_one(path, budget, seconds, memory_mb, None, applied, alone=False)
        except MemoryError:
            sys.stdout.flush()
            os._exit(4)
        result['index'] = index
        # How long this archive took (3.7, second skeptic, SK2): the archive search's breakdown in the audit section.
        # Not rounded to whole milliseconds: many small archives would add up to nothing (check of the breakdown, F9).
        result['seconds'] = round(time.monotonic() - began, 6)
        if budget >= 0:
            budget = max(budget - result['spent'], 0)
        sys.stdout.write(json.dumps(result) + '\n')
        sys.stdout.flush()
        result = None
        gc.collect()
    return 0



def archive_cpu_limit(seconds):
    # Give the next archive of a batch the processor time a reader of its own has (SECONDS + 30), counted from
    # what this process has used so far: the soft RLIMIT_CPU is raised to that point (review of 3.5; until then a
    # batch had one limit for all its archives, and the report named the limit of one). Returns the text for the
    # reply, or None where the system has no such limit (Windows).
    try:
        import resource
    except ImportError:
        return None
    try:
        usage = resource.getrusage(resource.RUSAGE_SELF)
        value = int(usage.ru_utime + usage.ru_stime) + 1 + int(seconds) + 30
        _, hard = resource.getrlimit(resource.RLIMIT_CPU)
        resource.setrlimit(resource.RLIMIT_CPU, (value if hard == resource.RLIM_INFINITY else min(value, hard), hard))
        return f'processor time limited to {int(seconds) + 30} s'
    except (ValueError, OSError) as exc:
        return f'not limited: {exc}'



def read_one(path, budget, seconds, memory_mb, only, applied, alone=True):
    # Read one archive within its limits and return the reply: the members with their hashes, the members not
    # hashed and why, the bytes decompressed, the limits applied to the process, or the error. A negative
    # budget means "no limits" (the caller asked for none); a budget of 0 refuses every member. In a batch
    # ('alone' False) running out of memory is not the archive's reply: MemoryError is passed on (batch).
    result = {'limits': applied, 'members': None, 'problems': [], 'spent': 0, 'error': None}
    limits = archive.new_limits(budget=budget, seconds=seconds) if budget >= 0 else None
    archive.SEVEN_ZIP_MEMORY.update(pass_on=not alone, text=f'the archive needs more memory than the reader process may use ({memory_mb} MiB)')
    try:
        result['members'] = archive.read_members(path, limits, result['problems'], only)
    except MemoryError:
        if not alone:
            raise
        result['error'] = archive.SEVEN_ZIP_MEMORY['text']
    except Exception as exc:
        result['error'] = f'{type(exc).__name__}: {exc}'
    if limits is not None:
        result['spent'] = max(budget - limits['remaining'], 0)
    if len(result['members'] or []) > archive.MAX_ARCHIVE_MEMBERS:
        # The caller would refuse such a reply; saying so here keeps the reply small.
        result['error'] = f"the archive lists {len(result['members'])} entries, more than {archive.MAX_ARCHIVE_MEMBERS}; it was not examined"
        result['members'], result['problems'] = None, []
    return result


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
