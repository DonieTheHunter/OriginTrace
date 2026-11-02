"""Read Sysmon events from the image's EVTX into plain dicts using Sysmon field names.

The dicts this produces are what network_downloads.correlation and provenance consume:
EventID, EventRecordID, plus every EventData Name=Value pair (ProcessGuid, Image,
TargetFilename, CommandLine, Hashes, Hash, Contents, ...). Read-only: the log is copied
out of the image into a temporary file and parsed there; the image is never modified.
"""
from __future__ import annotations

import tempfile
from pathlib import Path
from xml.etree import ElementTree as ET
from core.extract import copy_out
from core.utils import warn, progress
try:
    import Evtx.Evtx as evtxlib
except ImportError:
    evtxlib = None

NS = '{http://schemas.microsoft.com/win/2004/08/events/event}'
SYSMON_LOG = '/windows/system32/winevt/logs/microsoft-windows-sysmon%4operational.evtx'


def event_from_xml(xml_text):
    # Turn one EVTX record's XML into a flat dict keyed by Sysmon's own field names.
    # Return None for anything that is not a parseable event with an EventID.
    try:
        root = ET.fromstring(xml_text)
    except ET.ParseError:
        return None
    event = {}
    system = root.find(f'{NS}System')
    if system is not None:
        eid = system.find(f'{NS}EventID')
        record = system.find(f'{NS}EventRecordID')
        if eid is not None and eid.text and eid.text.isdigit():
            event['EventID'] = int(eid.text)
        if record is not None:
            event['EventRecordID'] = record.text
    data = root.find(f'{NS}EventData')
    if data is not None:
        for field in data.findall(f'{NS}Data'):
            name = field.get('Name')
            if name:
                event[name] = field.text
    return event if 'EventID' in event else None



def iter_evtx_events(path):
    # Stream events from an extracted EVTX file one record at a time.
    # A record that fails to parse is skipped rather than aborting the whole log.
    with evtxlib.Evtx(str(path)) as log:
        for record in log.records():
            try:
                xml_text = record.xml()
            except Exception:
                continue
            event = event_from_xml(xml_text)
            if event is not None:
                yield event



def collect_from_path(path, event_ids=(1, 11, 15), max_events=500000, state=None):
    # Parse an EVTX already on the analyst's disk (e.g. --sysmon-evtx), keeping wanted IDs.
    # Missing library or file is reported, not raised, so the rest of the run continues.
    if evtxlib is None:
        if state is not None:
            warn(state, 'python-evtx not installed; Sysmon events unavailable. pip install python-evtx')
        return []
    events = []
    for event in iter_evtx_events(path):
        if int(event.get('EventID', 0)) in event_ids:
            events.append(event)
            if len(events) >= max_events:
                if state is not None:
                    warn(state, 'Sysmon event cap reached; older events may be omitted.')
                break
    return events



def find_sysmon_evtx(volume):
    # Locate the Sysmon Operational log in the MFT path index for this volume.
    # Only an allocated record is used; a deleted log cannot be read reliably.
    for inode in volume['path_index'].get(SYSMON_LOG, []):
        if volume['records'][inode]['allocated']:
            return inode
    return None



def collect_sysmon(volume, event_ids=(1, 11, 15), max_events=500000):
    # Copy the Sysmon EVTX out of the image read-only and parse it into event dicts.
    # Absence is a warning, never an error: the tool still runs its other collectors.
    if evtxlib is None:
        warn(volume, 'python-evtx not installed; Sysmon events unavailable. pip install python-evtx')
        return []
    inode = find_sysmon_evtx(volume)
    if inode is None:
        warn(volume, 'Sysmon Operational EVTX not found in this volume; lineage cannot use Sysmon.')
        return []
    progress('Reading Sysmon Operational EVTX (EID 1/11/15) ...')
    with tempfile.TemporaryDirectory(prefix='origintrace_evtx_') as workdir:
        out = Path(workdir) / 'sysmon.evtx'
        try:
            copy_out(volume, inode, out)
            return collect_from_path(out, event_ids, max_events, state=volume)
        except Exception as exc:
            warn(volume, f'Sysmon EVTX parse failed: {exc}')
            return []
