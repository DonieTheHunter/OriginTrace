from __future__ import annotations
import tempfile
from pathlib import Path
from xml.etree import ElementTree as ET
from core.extract import copy_out
from core.utils import progress
import Evtx.Evtx as evtxlib

NS = '{http://schemas.microsoft.com/win/2004/08/events/event}'
SYSMON_LOG = '/windows/system32/winevt/logs/microsoft-windows-sysmon%4operational.evtx'


def event_xml(xml_text):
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

def iter_events(path):
    with evtxlib.Evtx(str(path)) as log:
        for record in log.records():
            try:
                xml_text = record.xml()
            except Exception:
                continue
            event = event_xml(xml_text)
            if event is not None:
                yield event

def collect_from_path(path, event_ids=(1, 11, 15), max_events=500000, state=None):
    if evtxlib is None:
        return []
    events = []
    for event in iter_events(path):
        if int(event.get('EventID', 0)) in event_ids:
            events.append(event)
    return events

def find_sysmon_evtx(volume):
    for inode in volume['path_index'].get(SYSMON_LOG, []):
        if volume['records'][inode]['allocated']:
            return inode
    return None

def collect_sysmon(volume, event_ids=(1, 11, 15), max_events=500000):
    if evtxlib is None:
        return []
    inode = find_sysmon_evtx(volume)
    if inode is None:
        return []
    progress('Reading Sysmon Operational EVTX (EID 1/11/15) ...')
    with tempfile.TemporaryDirectory(prefix='origintrace_evtx_') as workdir:
        out = Path(workdir) / 'sysmon.evtx'
        try:
            copy_out(volume, inode, out)
            return collect_from_path(out, event_ids, max_events, state=volume)
        except Exception as exc:
            return []
