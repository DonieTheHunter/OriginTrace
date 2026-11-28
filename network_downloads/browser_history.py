"""Browser download-history collection from the image (Chromium family and Firefox)."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import re
import sqlite3
import tempfile
from urllib.parse import unquote
from core.extract import copy_out
from core.status import record_status
from core.utils import filetime, normalize_path, warn

CHROMIUM_HISTORY = (
    re.compile(r'^/users/(?P<user>[^/]+)/appdata/local/(?P<browser>microsoft/edge|google/chrome|'
               r'bravesoftware/brave-browser|vivaldi)/user data/(?P<profile>[^/]+)/history$'),
    re.compile(r'^/users/(?P<user>[^/]+)/appdata/roaming/(?P<browser>opera software/opera (?:gx )?stable)'
               r'(?:/(?P<profile>[^/]+))?/history$'),
)
# New Outlook (olk.exe) embeds WebView2; its profile keeps a Chromium History database, so an
# attachment it saves to disk is recorded there like a browser download.
OLK_WEBVIEW_HISTORY = re.compile(
    r'^/users/(?P<user>[^/]+)/appdata/local/(?P<browser>microsoft/olk)/ebwebview/(?P<profile>[^/]+)/history$')
FIREFOX_PLACES = re.compile(r'^/users/(?P<user>[^/]+)/appdata/roaming/(?P<browser>mozilla/firefox)'
                            r'/profiles/(?P<profile>[^/]+)/places\.sqlite$')
BROWSER_NAMES = {'microsoft/edge': 'Microsoft Edge', 'google/chrome': 'Google Chrome',
                 'bravesoftware/brave-browser': 'Brave', 'vivaldi': 'Vivaldi',
                 'opera software/opera stable': 'Opera', 'opera software/opera gx stable': 'Opera GX',
                 'mozilla/firefox': 'Mozilla Firefox', 'microsoft/olk': 'Outlook (new) WebView2'}
WANTED_COLUMNS = ('id', 'guid', 'current_path', 'target_path', 'start_time', 'end_time',
                  'received_bytes', 'total_bytes', 'state', 'danger_type', 'interrupt_reason',
                  'opened', 'referrer', 'site_url', 'tab_url', 'tab_referrer_url',
                  'mime_type', 'original_mime_type', 'hash')
STATES = {0: 'in progress', 1: 'complete', 2: 'cancelled', 3: 'interrupted', 4: 'interrupted'}
FIREFOX_STATES = {0: 'in progress', 1: 'complete', 2: 'failed', 3: 'cancelled', 4: 'paused',
                  5: 'queued', 6: 'blocked', 7: 'scanning', 8: 'blocked'}
UNIX_EPOCH = datetime(1970, 1, 1, tzinfo=timezone.utc)


def webkit_time(value):
    # Chromium stores microseconds since 1601; filetime() expects 100 ns ticks.
    # Zero means 'not set', so it stays empty rather than becoming 1601-01-01.
    if not value:
        return None
    return filetime(int(value) * 10)



def prtime(value, unit_us=True):
    # Firefox stores PRTime (microseconds since 1970); download metaData uses milliseconds.
    # Zero or missing stays empty instead of becoming 1970-01-01.
    if not value:
        return None
    try:
        micros = int(value) if unit_us else int(value) * 1000
        return (UNIX_EPOCH + timedelta(microseconds=micros)).isoformat()
    except (TypeError, ValueError, OverflowError):
        return None



def find_history_files(volume):
    # Locate every browser history database (Chromium 'History', Firefox 'places.sqlite').
    # Keep user, browser and profile so each row can be tied to whoever downloaded it.
    found = []
    for path, inodes in volume['path_index'].items():
        match, engine = None, None
        for pattern in CHROMIUM_HISTORY + (OLK_WEBVIEW_HISTORY,):
            match = pattern.match(path)
            if match:
                engine = 'chromium'
                break
        if not match:
            match = FIREFOX_PLACES.match(path)
            engine = 'firefox' if match else None
        if not match:
            continue
        for inode in inodes:
            if volume['records'][inode]['allocated']:
                info = match.groupdict()
                found.append(dict(info, profile=info.get('profile') or 'Default', engine=engine,
                                  browser_name=BROWSER_NAMES.get(info['browser'], info['browser']),
                                  path=volume['paths'][inode][0], inode=inode,
                                  reference=volume['records'][inode]['reference']))
    return found



def copy_history(volume, entry, workdir):
    # Copy the database plus its -wal/-journal companions into a private working folder.
    # Recent downloads may exist only in the WAL, so skipping it can hide evidence.
    name = Path(entry['path']).name
    copies = {'main': copy_out(volume, entry['inode'], Path(workdir) / name)}
    for suffix in ('-wal', '-journal'):
        for inode in volume['path_index'].get((entry['path'] + suffix).casefold(), []):
            if volume['records'][inode]['allocated']:
                copies[suffix] = copy_out(volume, inode, Path(workdir) / (name + suffix))
                break
    return copies



def read_downloads(db_path):
    # Read the Chromium downloads table and its URL redirect chain from a copied database.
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
        if isinstance(row.get('hash'), bytes):
            row['hash'] = row['hash'].hex()
    return rows



def firefox_path(uri):
    # Convert Firefox's file:///C:/Users/... destination URI into a Windows path.
    # Percent-escapes (spaces, Unicode) are decoded so the path matches the MFT name.
    path = unquote(uri or '')
    if path.lower().startswith('file:///'):
        path = path[8:]
    elif path.lower().startswith('file://'):
        path = '\\\\' + path[7:]
    return path.replace('/', '\\')



def read_firefox_downloads(db_path):
    # Read Firefox downloads from places.sqlite annotations (destinationFileURI + metaData).
    # Each download is a moz_places URL with annotations; the URL is the source location.
    con = sqlite3.connect(str(db_path))
    try:
        tables = {row[0] for row in con.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        if not {'moz_annos', 'moz_anno_attributes', 'moz_places'} <= tables:
            return []
        grouped = {}
        query = ('SELECT a.place_id, n.name, a.content, a.dateAdded, a.lastModified, p.url '
                 'FROM moz_annos a JOIN moz_anno_attributes n ON a.anno_attribute_id = n.id '
                 'JOIN moz_places p ON p.id = a.place_id '
                 "WHERE n.name IN ('downloads/destinationFileURI', 'downloads/metaData')")
        for place_id, name, content, added, modified, url in con.execute(query):
            grouped.setdefault(place_id, {'url': url})[name] = (content, added, modified)
        referrers = {}
        if 'moz_historyvisits' in tables:
            for place_id, ref_url in con.execute(
                    'SELECT v1.place_id, p.url FROM moz_historyvisits v1 JOIN moz_historyvisits v2 '
                    'ON v1.from_visit = v2.id JOIN moz_places p ON p.id = v2.place_id'):
                referrers.setdefault(place_id, ref_url)
    finally:
        con.close()
    rows = []
    for place_id, item in grouped.items():
        dest = item.get('downloads/destinationFileURI')
        if not dest:
            continue
        meta, meta_problem = {}, None
        if item.get('downloads/metaData'):
            try:
                meta = json.loads(item['downloads/metaData'][0] or '{}')
            except ValueError as exc:
                # The row is kept without its end time, size and state; the reason travels with it.
                meta, meta_problem = {}, f'downloads/metaData is not valid JSON: {exc}'
        path = firefox_path(dest[0])
        rows.append({'id': place_id, 'target_path': path, 'current_path': path,
                     'start_time_utc': prtime(dest[1]), 'end_time_utc': prtime(meta.get('endTime'), unit_us=False),
                     'total_bytes': meta.get('fileSize'), 'received_bytes': meta.get('fileSize'),
                     'state': meta.get('state'), 'state_name': FIREFOX_STATES.get(meta.get('state')),
                     'url_chain': [item['url']], 'source_url': item['url'],
                     'referrer': referrers.get(place_id), 'deleted': meta.get('deleted'),
                     'metadata_problem': meta_problem})
    return rows



def database_failure_state(exc):
    # Sort a failure to read a browser database into an artifact state: the file could not be copied
    # out of the image, it is not (or no longer) a readable SQLite database, or the reader failed.
    if isinstance(exc, OSError):
        return 'access_failed'
    if isinstance(exc, sqlite3.DatabaseError):
        return 'damaged'
    return 'parse_failed'



def browser_rows(volume):
    # Parse every browser database on the volume once and cache all download rows.
    # Each database gets its own artifact state, so one corrupt profile neither hides the others nor
    # passes for "this browser downloaded nothing".
    cached = volume.get('_browser_rows')
    if cached is not None:
        return cached
    result = {'databases': [], 'rows': []}
    found = sorted(find_history_files(volume), key=lambda e: (e['path'].casefold(), e['inode']))
    if not found:
        record_status(volume, 'Browser history databases', 'absent',
                      'no Chromium History or Firefox places.sqlite database under any user profile on this volume')
    for entry in found:
        artifact, source = f"{entry['browser_name']} history database", 'image:' + entry['path']
        with tempfile.TemporaryDirectory(prefix='origintrace_') as workdir:
            try:
                copies = copy_history(volume, entry, workdir)
                reader = read_downloads if entry['engine'] == 'chromium' else read_firefox_downloads
                rows = reader(copies['main']['path'])
            except Exception as exc:
                warn(volume, f"Browser history unreadable at {entry['path']}: {exc}")
                result['databases'].append(dict(entry, status='error', error=str(exc)))
                record_status(volume, artifact, database_failure_state(exc), str(exc), source=source)
                continue
        result['databases'].append(dict(entry, status='parsed', rows=len(rows),
                                        copies={k: {'sha256': v['sha256'], 'size': v['size']} for k, v in copies.items()}))
        companions = [k for k in ('-wal', '-journal') if k in copies]
        record_status(volume, artifact, 'analysed' if rows else 'analysed_no_results',
                      f"{len(rows)} download row(s)" + (f"; read together with its {' and '.join(companions)} file"
                                                        if companions else ''), source=source)
        table = 'downloads' if entry['engine'] == 'chromium' else 'moz_annos'
        for row in rows:
            row['locator'] = {'artifact': f"{entry['browser_name']} history", 'browser': entry['browser_name'],
                              'db_path': entry['path'], 'db_mft_reference': entry['reference'],
                              'db_sha256': copies['main']['sha256'], 'wal_included': '-wal' in copies,
                              'profile': entry['profile'], 'user': entry['user'], 'table': table,
                              'row_id': row.get('id'), 'db_volume_offset': volume.get('offset')}
            result['rows'].append(row)
    volume['_browser_rows'] = result
    return result



def match_rows(rows, target_paths, target_size):
    # Keep rows whose recorded path equals one of the file's paths (current or historical).
    # A same-basename row in another folder is a candidate only, never a direct match.
    wanted = {normalize_path(p).casefold() for p in target_paths if p}
    basenames = {p.rsplit('/', 1)[-1] for p in wanted}
    hits = []
    for row in rows:
        recorded = [normalize_path(row[k]).casefold() for k in ('target_path', 'current_path') if row.get(k)]
        if any(p in wanted for p in recorded):
            match = 'exact path'
        elif any(p.rsplit('/', 1)[-1] in basenames for p in recorded):
            match = 'basename candidate (path differs)'
        else:
            continue
        size_check = None
        if target_size is not None and row.get('total_bytes'):
            size_check = 'match' if int(row['total_bytes']) == int(target_size) else 'mismatch'
        hits.append({'match': match, 'size_check': size_check, 'row': row, 'locator': dict(row['locator'])})
    return hits



def match_downloads(rows, target_paths, target_size, locator_base):
    # Earlier API kept for callers and tests: match rows against paths, adding a locator base.
    # Same matching rule as match_rows; the locator gets the table name and the row id.
    hits = match_rows([dict(r, locator=dict(r.get('locator') or {})) for r in rows], target_paths, target_size)
    for hit in hits:
        hit['locator'] = dict(locator_base, **{k: v for k, v in hit['locator'].items() if v is not None},
                              table='downloads', row_id=hit['row'].get('id'))
    return hits



def download_rows(volume):
    # The download rows that can concern files on this volume. In a case with several volumes these
    # are the rows of every history database of the case whose recorded path means this volume
    # (set by the caller as '_case_rows'); on its own a volume has the rows of its own databases.
    if volume.get('_case_rows') is not None:
        return volume['_case_rows']
    return browser_rows(volume)['rows']



def rows_for_url(volume, url):
    # Find download rows whose redirect chain contains a URL (for MOTW HostUrl lookups), in every
    # history database of the case. This resolves a .zip URL copied into an extracted file's mark
    # back to the archive's path, on whichever volume the browser saved it.
    wanted = (url or '').strip()
    rows = volume['_case_all_rows'] if volume.get('_case_all_rows') is not None else browser_rows(volume)['rows']
    return [row for row in rows if wanted and wanted in (row.get('url_chain') or [])]



def collect_browser_downloads(volume, matches):
    # For each candidate record, match the cached download rows against its paths.
    # Kept for the per-candidate 'browser_hits' report section.
    data = dict(browser_rows(volume), rows=download_rows(volume))
    hits = []
    for rec in matches:
        for hit in match_rows(data['rows'], volume['paths'].get(rec['inode'], []), rec.get('size')):
            hit['locator']['target_mft_reference'] = rec['reference']
            hits.append(hit)
    return {'databases': data['databases'], 'hits': hits}
