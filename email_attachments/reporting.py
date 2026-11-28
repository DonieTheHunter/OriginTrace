"""Console display of email-attachment evidence; the JSON report keeps every field."""
from __future__ import annotations


def print_message(prefix, message):
    # Print the identifying fields of one matched email on one or two lines.
    # Header From is shown as recorded; it can be forged and is not verified here.
    print(f"{prefix}From: {message.get('from') or message.get('sender_email') or message.get('sender_name') or '?'}"
          f" | Subject: {message.get('subject') or '?'}")
    print(f"{prefix}Delivered: {message.get('delivery_time') or message.get('date') or '?'}"
          f" | Message-ID: {message.get('message_id') or '?'} | Store: {message.get('store') or '?'}"
          f" | Attachment: {message.get('attachment_name') or '?'}")



def print_email_context(ctx):
    # Summarise what email artifacts were available on this volume before any verdicts.
    # Showing 'not read' matters: missing sources are a limit, not negative evidence.
    if not ctx:
        print('\nEMAIL ATTACHMENT EVIDENCE: not collected (--skip-email)')
        return
    print('\nEMAIL ATTACHMENT EVIDENCE')
    print(f"  Attachment caches: {len(ctx['cache_folders'])} folder(s), {len(ctx['cache_files'])} file record(s); "
          f"cache USN {ctx['cache_usn']['status']} ({len(ctx['cache_usn']['events'])} events)")
    reg = ctx['registry']
    print(f"  Office registry: {reg['status']}; {len(reg['trust_records'] or [])} TrustRecords, "
          f"{len(reg['file_mru'] or [])} File MRU, {len(reg['secure_temp_folders'] or [])} OutlookSecureTempFolder")
    print(f"  Office Alerts records: {ctx['office_alerts']}; Security 4688 mail-client records: "
          f"{len(ctx['process_audit_events']) if ctx['security_log_read'] else 'not read'}")
    if not ctx['mailbox_scanned']:
        print('  Mail stores: not scanned (--skip-mailbox-scan)')
    for store in ctx['mail_stores'][:20]:
        print(f"  Mail store: {store['path']} [{store.get('format')}] {store.get('status')}"
              + (f" ({store['attachments']} attachments)" if store.get('attachments') is not None else ''))
    if len(ctx['mail_stores']) > 20:
        print(f"  ... {len(ctx['mail_stores']) - 20} more mail stores in JSON")



def print_email_report(report):
    # Show each candidate's email verdict, its supporting records and the reconciled acquisition.
    # Name-only candidates are listed separately so they are never read as confirmed links.
    print_email_context(report.get('email_context'))
    for link in report.get('email_links', []):
        print(f"\nEmail-attachment link for MFT {link['target_mft_reference']}: {link['label'].upper()}")
        print(f"  Evidence families: {', '.join(link['families']) or 'none'}")
        for method in link['methods']:
            print(f'  Method: {method}')
        if link['clients']:
            print(f"  Client/service: {', '.join(link['clients'])}")
        for message in link['messages'][:10]:
            print_message('  ', message)
        for url in link['source_urls']:
            print(f'  Webmail attachment URL: {url}')
        for item in link['support'][:15]:
            loc = item['locator']
            where = loc.get('path') or loc.get('TargetFilename') or loc.get('store') or loc.get('CommandLine') or ''
            rid = loc.get('EventRecordID')
            print(f"  + [{item['family']}] {item['detail']}" + (f' | {where}' if where else '') + (f' | record {rid}' if rid else ''))
        for conflict in link['conflicts']:
            print(f'  CONFLICT: {conflict}')
        for cand in link['candidates'][:10]:
            print(f"  ? name-only: {cand.get('detail') or cand.get('kind')} | {cand.get('path') or cand.get('TargetFilename') or cand.get('store') or ''}")
        if len(link['candidates']) > 10:
            print(f"  ? ... {len(link['candidates']) - 10} more name-only candidates in JSON")
        for item in link['context'][:10]:
            print(f"  ~ context: {item.get('detail')} | {item.get('path') or item.get('url') or item.get('text', '')[:120]}")
    for final in report.get('acquisition_links', []):
        if final['label'] == 'indeterminate' and not final.get('families') and not final.get('conflicts'):
            print(f"\nAcquisition verdict for MFT {final['target_mft_reference']}: no download or email evidence "
                  'for this file itself (see the reverse lineage for its source)')
            continue
        print(f"\nAcquisition verdict for MFT {final['target_mft_reference']}: {final['relationship']} "
              f"-> {final['label'].upper()} (decided by: {final.get('chosen')})")
        if final.get('note'):
            print(f"  note: {final['note']}")
        for conflict in final.get('conflicts', []):
            print(f'  CONFLICT: {conflict}')
