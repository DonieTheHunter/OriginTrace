"""Chromium (Edge/Chrome) download-history collection from the image."""
from __future__ import annotations

from pathlib import Path
import re
import sqlite3
import tempfile
from core.extract import copy_out
from core.utils import filetime, normalize_path, warn

HISTORY_PATTERN = re.compile(
    r'^/users/(?P<user>[^/]+)/appdata/local/(?P<browser>microsoft/edge|google/chrome)'
    r'/user data/(?P<profile>[^/]+)/history$')
WANTED_COLUMNS = ('id', 'guid', 'current_path', 'target_path', 'start_time', 'end_time',
                  'received_bytes', 'total_bytes', 'state', 'danger_type', 'interrupt_reason',
                  'opened', 'referrer', 'site_url', 'tab_url', 'tab_referrer_url',
                  'mime_type', 'original_mime_type', 'hash')
STATES = {0: 'in progress', 1: 'complete', 2: 'cancelled', 3: 'interrupted', 4: 'interrupted'}


def webkit_time(value):
    # Chromium stores microseconds since 1601; filetime() expects 100 ns ticks.
    # Zero means 'not set', so it stays empty rather than becoming 1601-01-01.
    if not value:
        return None
    return filetime(int(value) * 10)



def find_history_files(volume):
    # Locate every Edge/Chrome profile History database from the MFT path index.
    # Keep user, browser and profile so each row can be tied to whoever downloaded it.
    found = []
    for path, inodes in volume['path_index'].items():
        match = HISTORY_PATTERN.match(path)
        if not match:
            continue
        for inode in inodes:
            if volume['records'][inode]['allocated']:
                found.append(dict(match.groupdict(), path=volume['paths'][inode][0], inode=inode,
                                  reference=volume['records'][inode]['reference']))
    return found



def copy_history(volume, entry, workdir):
    # Copy History plus its -wal/-journal companions into a private working folder.
    # Recent downloads may exist only in the WAL, so skipping it can hide evidence.
    copies = {'main': copy_out(volume, entry['inode'], Path(workdir) / 'History')}
    for suffix in ('-wal', '-journal'):
        for inode in volume['path_index'].get((entry['path'] + suffix).casefold(), []):
            if volume['records'][inode]['allocated']:
                copies[suffix] = copy_out(volume, inode, Path(workdir) / ('History' + suffix))
                break
    return copies



def read_downloads(db_path):
    # Read the downloads table and its URL redirect chain from a copied database.
    # Columns differ between browser versions, so only the columns present are selected.
    con = sqlite3.connect(str(db_path))
    try:
        present = {row[1] for row in con.execute('PRAGMA table_info(downloads)')}
        if not present:
            return []
        columns = [c for c in WANTED_COLUMNS if c in present]
        rows = [dict(zip(columns, row)) for row in con.execute(f"SELECT {', '.join(columns)} FROM downloads")]
        chains = {}
        tables = {row[0] for row in con.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        if 'downloads_url_chains' in tables:
            for download_id, index, url in con.execute(
                    'SELECT id, chain_index, url FROM downloads_url_chains ORDER BY id, chain_index'):
                chains.setdefault(download_id, []).append(url)
    finally:
        con.close()
    for row in rows:
        # Convert times and states here so every later step sees the same normalised values.
        # The raw integers are kept alongside, so the conversion can be checked.
        row['url_chain'] = chains.get(row.get('id'), [])
        row['source_url'] = row['url_chain'][-1] if row['url_chain'] else None
        row['start_time_utc'] = webkit_time(row.get('start_time'))
        row['end_time_utc'] = webkit_time(row.get('end_time'))
        row['state_name'] = STATES.get(row.get('state'))
    return rows



def match_downloads(rows, target_paths, target_size, locator_base):
    # Keep only rows whose recorded path equals one of the selected file's MFT paths.
    # A same-basename row in another folder is a candidate only, never a direct match.
    wanted = {p.casefold() for p in target_paths}
    basenames = {p.rsplit('/', 1)[-1].casefold() for p in target_paths}
    hits = []
    for row in rows:
        recorded = [normalize_path(row[k]) for k in ('target_path', 'current_path') if row.get(k)]
        if any(p.casefold() in wanted for p in recorded):
            match = 'exact path'
        elif any(p.rsplit('/', 1)[-1].casefold() in basenames for p in recorded):
            match = 'basename candidate (path differs)'
        else:
            continue
        size_check = None
        if target_size is not None and row.get('total_bytes'):
            size_check = 'match' if int(row['total_bytes']) == int(target_size) else 'mismatch'
        hits.append({'match': match, 'size_check': size_check, 'row': row,
                     'locator': dict(locator_base, table='downloads', row_id=row.get('id'))})
    return hits



def collect_browser_downloads(volume, matches):
    # For each History database, copy it out, read downloads and match them to the target.
    # Failures are warnings per database so one corrupt profile does not hide the others.
    result = {'databases': [], 'hits': []}
    targets = [(rec, volume['paths'].get(rec['inode'], [])) for rec in matches]
    for entry in find_history_files(volume):
        with tempfile.TemporaryDirectory(prefix='origintrace_') as workdir:
            try:
                copies = copy_history(volume, entry, workdir)
                rows = read_downloads(copies['main']['path'])
            except Exception as exc:
                warn(volume, f"Browser history unreadable at {entry['path']}: {exc}")
                result['databases'].append(dict(entry, status='error', error=str(exc)))
                continue
        result['databases'].append(dict(entry, status='parsed', rows=len(rows),
                                        copies={k: {'sha256': v['sha256'], 'size': v['size']} for k, v in copies.items()}))
        for rec, paths in targets:
            base = {'artifact': f"{entry['browser']} History", 'db_path': entry['path'],
                    'db_mft_reference': entry['reference'], 'db_sha256': copies['main']['sha256'],
                    'wal_included': '-wal' in copies, 'target_mft_reference': rec['reference']}
            result['hits'].extend(match_downloads(rows, paths, rec.get('size'), base))
    return result
