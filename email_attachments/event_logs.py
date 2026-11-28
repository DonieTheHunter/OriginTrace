"""Non-Sysmon event logs that can show an attachment being opened from a mail client.

- Security 4688 (process creation, needs 'Audit Process Creation' + command-line logging):
  a viewer launched by OUTLOOK.EXE with the cached attachment path on its command line.
- OAlerts.evtx 300 (Microsoft Office Alerts): text of Office prompts. Treated as
  name-level context only, because the prompt text carries a filename, not a path or hash.
"""
from __future__ import annotations

from core.sources import event_origin
from core.evtx import OALERTS_LOG, collect_log, exported_events, security_events, unique_events
from email_attachments.clients import client_for_image, names_on_volume

CACHE_MARKERS = ('\\content.outlook\\', '\\olk\\attachments\\', 'microsoft.windowscommunicationsapps')


def relevant_4688(event):
    # Keep only process creations that involve a mail client or a mail attachment cache.
    # This keeps a large Security log small enough to put in the report.
    parent, image = event.get('ParentProcessName'), event.get('NewProcessName')
    command = (event.get('CommandLine') or '').casefold()
    return bool(client_for_image(parent) or client_for_image(image) or any(m in command for m in CACHE_MARKERS))



def alert_text(event):
    # Join the unnamed data fields of an Office Alerts record into one searchable string.
    # Field order differs by Office build, so the whole text is searched rather than one slot.
    parts = event.get('_Data') or [v for k, v in event.items() if not k.startswith('_') and isinstance(v, str)]
    return ' | '.join(p for p in parts if p)



def collect_email_logs(volume, extra_evtx=(), read_security=True):
    # Read OAlerts (EID 300) and Security (EID 4688) from the image, plus any exported copies supplied.
    # The Security log is read once per volume and shared with the execution collectors; exported
    # copies are routed by event ID, so one option accepts both log types.
    alerts = collect_log(volume, OALERTS_LOG, (300,), 'Office Alerts')
    security = [e for e in security_events(volume, read_security) if int(e['EventID']) == 4688]
    for event in exported_events(volume, extra_evtx):
        if int(event['EventID']) == 300:
            alerts.append(event)
        elif int(event['EventID']) == 4688:
            security.append(event)
    # An exported copy of a log that is also in the image adds no record: each record counts once.
    alerts, security = unique_events(alerts)[0], unique_events(security)[0]
    for event in alerts:
        event['_text'] = alert_text(event)
    return {'office_alerts': alerts, 'process_audit': [e for e in security if relevant_4688(e)],
            'security_read': read_security}



def process_audit_evidence(events, target_tails, basenames, letter=None, home=None, cache_tails=None):
    # Match 4688 records where a mail client launched a program on the selected file (exact),
    # or on a same-name file inside an attachment cache (candidate). With 'home' (the byte offset of the
    # file's volume) a command line must name the file on that volume: after its drive letter ('letter'),
    # or without a letter in a log that lies on that volume. Without 'home' every volume is one (as before).
    exact, candidates = [], []
    for event in events:
        parent_client = client_for_image(event.get('ParentProcessName'))
        command = (event.get('CommandLine') or '').replace('/', '\\').casefold()
        if not parent_client or not command:
            continue
        locator = dict({'artifact': 'Security 4688', 'EventRecordID': event.get('EventRecordID'),
                        'TimeCreated': event.get('_TimeCreated'), 'NewProcessName': event.get('NewProcessName'),
                        'ParentProcessName': event.get('ParentProcessName'), 'CommandLine': event.get('CommandLine')},
                       **event_origin(event))
        on_volume = home is None or event.get('_volume_offset') in (home, None)
        hits = [tail for tail in target_tails if (tail in command if home is None else names_on_volume(command, tail, letter, on_volume))]
        if hits and (cache_tails is None or any(tail in cache_tails for tail in hits)):
            exact.append(dict(locator, client=parent_client, detail='Mail client launched a program on this file'))
        elif hits:
            # On a file outside the attachment cache: opened from the client, not shown to be an attachment (3.6).
            candidates.append(dict(locator, client=parent_client,
                                   detail='Mail client launched a program on this file outside its attachment cache'))
        elif any(m in command for m in CACHE_MARKERS) and any(b.casefold() in command for b in basenames):
            candidates.append(dict(locator, client=parent_client,
                                   detail='Mail client opened a same-name file from its attachment cache'))
    return exact, candidates



def office_alert_context(alerts, basenames):
    # Report Office Alerts whose text mentions the selected file's name.
    # Context only: a filename in a dialog is not proof that this exact file was the attachment.
    found = []
    for event in alerts:
        text = event.get('_text') or ''
        if any(b and b.casefold() in text.casefold() for b in basenames):
            found.append(dict({'artifact': 'OAlerts 300', 'EventRecordID': event.get('EventRecordID'),
                               'TimeCreated': event.get('_TimeCreated'), 'text': text[:500],
                               'detail': 'An Office prompt mentioned this filename'}, **event_origin(event)))
    return found
