"""Folders of the examiner's own machine, for the dialogs of the graphical front end.

A page in a browser cannot hand a program the path of a file on the machine (browsers hide it). The
front end therefore has its own small dialog: the server lists the folders of the machine it runs on -
names, sizes and dates only - and the examiner picks the evidence image, a case folder or a log file in
it. Nothing is opened or read here; that happens only once the examiner has chosen.
"""
from __future__ import annotations

import os
import string
from datetime import datetime, timezone
from pathlib import Path

# File name endings that evidence images usually have; such files are marked in the dialog (any file
# can still be chosen - the tool decides by the content, not by the name).
IMAGE_ENDINGS = ('.dd', '.raw', '.img', '.e01', '.ex01', '.001', '.bin', '.dmg', '.ntfs')
MAX_LISTED = 5000


def places(windows=None):
    # Where the dialog can start: the drives of a Windows machine, or the root folder elsewhere, and
    # the home folder of the user with the folders that usually hold evidence or documents.
    # 'windows' is for tests (the Windows branch on another system); None asks the system.
    found = []
    if (os.name == 'nt') if windows is None else windows:
        drives = getattr(os, 'listdrives', None)
        letters = drives() if drives else [f'{letter}:\\' for letter in string.ascii_uppercase if os.path.exists(f'{letter}:\\')]
        found += [{'name': letter, 'path': letter} for letter in letters]
    else:
        found.append({'name': '/', 'path': '/'})
    home = Path.home()
    found.append({'name': f'Home ({home.name})', 'path': str(home)})
    for name in ('Desktop', 'Documents', 'Downloads'):
        if (home / name).is_dir():
            found.append({'name': name, 'path': str(home / name)})
    return found



def list_folder(path):
    # The folders and files of one folder of this machine, folders first, then by name:
    # {'path', 'parent', 'entries': [{'name', 'path', 'kind', 'size', 'modified', 'image'}], 'cut', 'error'}.
    # A folder that cannot be read is returned with the reason and no entries.
    folder = Path(path).expanduser() if path else Path.home()
    try:
        folder = folder.resolve()
    except OSError:
        pass
    result = {'path': str(folder), 'parent': None if folder.parent == folder else str(folder.parent), 'entries': [],
              'cut': False, 'error': None}
    try:
        names = sorted(os.scandir(folder), key=lambda entry: entry.name.casefold())
    except OSError as exc:
        result['error'] = f'{type(exc).__name__}: {exc.strerror or exc}'
        return result
    for entry in names:
        if len(result['entries']) >= MAX_LISTED:
            result['cut'] = True
            break
        try:
            is_folder = entry.is_dir()
            details = entry.stat()
            size, modified = (None if is_folder else details.st_size), details.st_mtime
        except OSError:
            is_folder, size, modified = False, None, None
        when = datetime.fromtimestamp(modified, tz=timezone.utc).strftime('%Y-%m-%d %H:%M') if modified else None
        result['entries'].append({'name': entry.name, 'path': str(folder / entry.name), 'kind': 'folder' if is_folder else 'file',
                                  'size': size, 'modified': when,
                                  'image': (not is_folder) and entry.name.casefold().endswith(IMAGE_ENDINGS)})
    result['entries'].sort(key=lambda item: (item['kind'] != 'folder', item['name'].casefold()))
    return result



def suggested_case_folder(image_path):
    # Where the reports of a case could be kept, as a first suggestion: a folder named after the image
    # under "OriginTrace cases" in the user's Documents (or home) folder - never beside the evidence.
    home = Path.home()
    base = home / 'Documents' if (home / 'Documents').is_dir() else home
    name = ''.join(char if char.isalnum() or char in '-_. ' else '_' for char in Path(image_path).stem).strip(' .') or 'case'
    return str(base / 'OriginTrace cases' / name)



def case_folder_problem(case_folder, image_path):
    # Why a folder cannot be used as the case folder, or None when it can: it must not be the folder
    # that holds the evidence image (nothing is written beside the evidence), and it must be a folder
    # that can be created and written to.
    folder = Path(case_folder).expanduser()
    try:
        if folder.resolve() == Path(image_path).resolve().parent:
            return 'the case folder must not be the folder that holds the evidence image'
        folder.mkdir(parents=True, exist_ok=True)
        probe = folder / '.origintrace_write_test'
        with open(probe, 'w', encoding='utf-8') as handle:
            handle.write('ok')
        probe.unlink()
    except OSError as exc:
        return f'{folder} cannot be used: {exc.strerror or exc}'
    return None
