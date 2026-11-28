"""Self-contained HTML report.

One file, no scripts, no external resources: it can be opened offline, printed and archived with a
case. Everything shown comes from the JSON report; nothing is computed here, so the two always agree.
Every value taken from the evidence (file names, URLs, command lines) is escaped before it is
written, and URLs are shown as text, never as links - a report must not invite a click on a
suspect address.

Layout (one block per candidate record of the selected file):
  summary, selected file, provenance chain, event timeline, supporting evidence, contradicting
  evidence, alternative explanations, confidence, source references - then, for the whole run, the
  state of every evidence source, the audit record, the time-stamp conventions and the limitations.
"""
from __future__ import annotations

import html

from core.capability import TIME_ONLY, lead_heading
from findings import ANOMALY_LEGEND, CONFLICT_LEGEND, UNRESOLVED_LEGEND, deciding_text, gap_line, label_overview, step_line
from core.clock import change_line
from core.integrity import HEADLINE_EARLIER
from core.limitations import LABEL_MEANINGS, WEAKEST_LABEL
from core.status import GAP_STATES, LETTER_NOT_ESTABLISHED, per_volume, coverage_place
from core.utils import member_place, parse_time, process_identity, short_time
from reporting import batch_lines, describe_source, reader_line, search_lines, sector_line, source_numbers, time_line

STYLE = """
:root { --ink:#1c2430; --soft:#55606e; --line:#d9dee5; --paper:#ffffff; --wash:#f4f6f9; --accent:#1f4e79;
        --ok:#1e6b3a; --ok-bg:#e3f3e8; --direct:#1f4e79; --direct-bg:#e2edf8; --infer:#8a5a00; --infer-bg:#fbf0d6;
        --open:#7a2330; --open-bg:#f8e3e6; }
* { box-sizing:border-box; }
body { margin:0; background:var(--wash); color:var(--ink); font:15px/1.5 "Segoe UI",system-ui,-apple-system,"Helvetica Neue",Arial,sans-serif; }
main { max-width:1120px; margin:0 auto; padding:28px 28px 60px; }
header.top { border-bottom:3px solid var(--accent); padding-bottom:14px; margin-bottom:22px; }
header.top h1 { margin:0 0 4px; font-size:26px; letter-spacing:.2px; }
header.top p { margin:2px 0; color:var(--soft); }
h2 { font-size:19px; margin:34px 0 10px; padding-bottom:5px; border-bottom:1px solid var(--line); color:var(--accent); }
h3 { font-size:15.5px; margin:22px 0 8px; }
section.card { background:var(--paper); border:1px solid var(--line); border-radius:6px; padding:18px 22px; margin:16px 0; }
.verdict { font-size:19px; font-weight:600; margin:2px 0 8px; }
.note { background:var(--wash); border-left:4px solid var(--accent); padding:9px 14px; margin:12px 0; color:var(--ink); }
.warn { border-left-color:var(--open); background:var(--open-bg); }
.alert { border:2px solid var(--open); background:var(--open-bg); color:var(--open); padding:11px 16px; margin:14px 0; font-weight:600;
         border-radius:6px; }
.alert.caution { border-color:var(--infer); background:var(--infer-bg); color:var(--infer); }
.chip { display:inline-block; padding:1px 9px; border-radius:11px; font-size:12.5px; font-weight:600; white-space:nowrap; border:1px solid; }
.chip.corroborated { color:var(--ok); background:var(--ok-bg); }
.chip.directly { color:var(--direct); background:var(--direct-bg); }
.chip.inferred { color:var(--infer); background:var(--infer-bg); }
.chip.indeterminate, .chip.gap { color:var(--open); background:var(--open-bg); }
.chip.read { color:var(--ok); background:var(--ok-bg); }
.chip.plain { color:var(--soft); background:var(--wash); }
table { border-collapse:collapse; width:100%; margin:8px 0 4px; font-size:13.5px; }
th, td { text-align:left; vertical-align:top; padding:6px 9px; border-bottom:1px solid var(--line); }
th { background:var(--wash); font-weight:600; color:var(--soft); white-space:nowrap; }
td.when, td.num { white-space:nowrap; font-variant-numeric:tabular-nums; }
code, .mono { font-family:Consolas,"SFMono-Regular",Menlo,monospace; font-size:12.5px; overflow-wrap:anywhere; }
dl.facts { display:grid; grid-template-columns:210px 1fr; gap:4px 16px; margin:6px 0; }
dl.facts dt { color:var(--soft); }
dl.facts dd { margin:0; overflow-wrap:anywhere; }
ol.chain { list-style:none; padding:0; margin:8px 0; counter-reset:step -1; }
ol.chain > li { counter-increment:step; border:1px solid var(--line); border-left:5px solid var(--accent); border-radius:5px;
                padding:10px 14px 8px 14px; margin:0 0 10px; background:var(--paper); }
ol.chain > li.stop { border-left-color:var(--open); }
ol.chain > li::before { content:"Step " counter(step); display:block; font-size:12px; font-weight:700; color:var(--soft);
                        text-transform:uppercase; letter-spacing:.6px; }
ol.chain .file { font-weight:600; overflow-wrap:anywhere; }
ul.tight { margin:4px 0 4px 18px; padding:0; }
ul.tight li { margin:2px 0; }
.small { font-size:13px; color:var(--soft); }
a.src { color:var(--accent); text-decoration:none; font-weight:600; }
details { margin:10px 0; }
summary { cursor:pointer; font-weight:600; }
footer { margin-top:34px; color:var(--soft); font-size:13px; border-top:1px solid var(--line); padding-top:10px; }
@media print { body { background:#fff; } main { max-width:none; padding:0; } section.card { border:none; padding:0; }
               tr, ol.chain > li { break-inside:avoid; } h2 { break-after:avoid; } details > *:not(summary) { display:block; } }
"""

TIME_NOTE = [
    'Every time in this report is UTC, written as year-month-day hour:minute:second.',
    'NTFS ($MFT, $UsnJrnl), the registry, Prefetch, shortcuts and event logs store times as UTC; they are shown as stored.',
    'Chromium browsers store microseconds since 1601 (UTC) and Firefox microseconds since 1970 (UTC); both are converted without rounding.',
    'Sysmon writes its own UtcTime text inside the event; that value is shown, not the time the log record was written.',
    'Times inside shell items (path components of a shortcut) are FAT times with a 2-second resolution.',
    'Member times inside archives are the local time of the computer that made the archive; they are shown as stored and are not converted.',
    'A time shown for $STANDARD_INFORMATION can be set by a program; the report says so wherever a conclusion rests on one.',
]


def esc(value):
    # Escape any value for HTML text or an attribute. Evidence content is untrusted: a file name or a
    # command line may contain markup, and must appear as the characters it is.
    return html.escape('' if value is None else str(value), quote=True)



def chip(label):
    # A confidence label as a coloured tag. The word itself is always shown, so the meaning does not
    # depend on colour.
    kind = {'corroborated': 'corroborated', 'directly recorded': 'directly', 'inferred': 'inferred'}.get(label, 'indeterminate')
    return f'<span class="chip {kind}">{esc(label or "indeterminate")}</span>'



def when(value):
    # A time for a table cell: the short UTC form, or 'undated' when the record carries no time.
    # Text that is not a time is shown unchanged rather than dropped.
    if not value:
        return '<span class="small">undated</span>'
    return esc(short_time(value) if parse_time(value) else value)



def items(values, empty=None):
    # A bullet list of plain statements; when empty, the sentence that says what "none" means.
    # An empty list with no sentence gives nothing at all.
    values = [v for v in values if v]
    if not values:
        return f'<p class="small">{esc(empty)}</p>' if empty else ''
    return '<ul class="tight">' + ''.join(f'<li>{esc(v)}</li>' for v in values) + '</ul>'



def facts(pairs):
    # A two-column list of named facts; pairs whose value is empty are left out.
    # Values are escaped here, so callers pass raw text.
    rows = ''.join(f'<dt>{esc(name)}</dt><dd>{esc(value)}</dd>' for name, value in pairs if value not in (None, '', [], {}))
    return f'<dl class="facts">{rows}</dl>' if rows else ''



def source_links(identifiers, numbers, anchor):
    # The S-numbers of some source references, each linking to its row in the source table of the
    # same candidate. Identifiers without a row are shown as text so nothing is hidden.
    parts = []
    for ident in identifiers:
        if ident in numbers:
            parts.append(f'<a class="src" href="#{anchor}-{esc(numbers[ident])}">{esc(numbers[ident])}</a>')
        elif ident:
            parts.append(f'<span class="mono">{esc(ident)}</span>')
    return ', '.join(parts) or '<span class="small">none</span>'



def program_tables(hop):
    # The programs of an association step. Those that started in the window or have a recorded tie to
    # the file are shown; those that merely have no recorded end are context and are folded away.
    header = ('<table><tr><th>Program</th><th>Process</th><th>Relation in time</th><th>Recorded by</th>'
              '<th>Tie to the file</th></tr>')

    def known(candidate):
        # Which process a row means and how that is known: the process id and GUID, then - in small print -
        # which sources carry them and which were attached by program and time only (3.4).
        how = (candidate.get('identity') or {}).get('statement')
        return esc(process_identity(candidate) or 'not recorded') + (f'<br><span class="small">{esc(how)}</span>' if how else '')

    def tie(candidate):
        # The recorded ties of a row, and apart from them the entries whose volume could not be verified:
        # those are shown so that the reader can check them, and they single no program out.
        doubts = ''.join(f'<br><span class="small">Not counted as a tie: {esc(doubt)}</span>' for doubt in candidate.get('unverified_ties') or [])
        return esc('; '.join(candidate.get('ties_to_the_file') or []) or 'none') + doubts

    def rows(candidates):
        # One table row per process: what ran and which instance it was, how it relates in time, which
        # source recorded it and any recorded tie to the file. Every value is escaped.
        return ''.join(f"<tr><td>{esc(c.get('image'))}</td><td>{known(c)}</td>"
                       f"<td>{esc(c.get('relation'))}</td><td>{esc(', '.join(c.get('recorded_by') or []))}</td>"
                       f"<td>{tie(c)}</td></tr>" for c in candidates)
    listed = hop.get('candidates') or []
    near = [c for c in listed if c.get('relation_kind') != 'running' or c.get('ties_to_the_file')]
    context = [c for c in listed if c not in near]
    out = [header + rows(near) + '</table>'] if near else []
    hidden = hop.get('candidate_count', len(listed)) - len(listed)
    if context:
        out.append(f'<details><summary>{len(context)} further program(s) were possibly running (context only, not a lead)</summary>'
                   + header + rows(context) + '</table></details>')
    if hidden > 0:
        out.append(f'<p class="small">{hidden} more program(s) are listed in the JSON report.</p>')
    return ''.join(out)



def archive_table(hop):
    # Every archive that holds the same content as the extracted file, with the recorded fact that
    # selected it, ranked it lower or excluded it. A matching hash alone is never shown as a reason.
    candidates = hop.get('candidates') or []
    alternatives = hop.get('unresolved_alternatives') or []
    if len(candidates) < 2 and not alternatives and not any(c.get('excluded') for c in candidates):
        return ''
    open_question = {a.get('archive_reference'): a for a in alternatives}
    rows = []
    for cand in candidates:
        where = (cand.get('archive_paths') or ['?'])[0]
        then = (cand.get('paths_at_extraction') or [None])[0]
        if cand.get('archive_reference') in open_question:
            option = open_question[cand['archive_reference']]
            state, reason = 'possible source', f"its own origin: {option.get('verdict')} [{option.get('label')}]"
        elif cand.get('selected'):
            state, reason = 'selected', cand.get('decided_by') or 'the only copy not ruled out'
        elif cand.get('excluded'):
            state, reason = 'excluded', cand['excluded']
        else:
            state, reason = 'not used', cand.get('not_selected_because')
        # 3.7 (AU21): the path at the extraction is said, or that it is the same as now, or that it is not known.
        at_extraction = then if then and then != where else 'same as now' if then else 'not known'
        rows.append(f'<tr><td>{esc(where)}</td><td>{esc(at_extraction)}</td>'
                    f'<td><span class="chip {"read" if state == "selected" else "plain"}">{esc(state)}</span></td><td>{esc(reason)}</td></tr>')
    title = ('The source archive is unresolved: these archives hold identical content and the records do not tell them apart'
             if alternatives else 'Archives holding identical content')
    return (f'<div class="small" style="margin-top:6px"><strong>{esc(title)}</strong></div><table><tr><th>Archive (path now)</th>'
            '<th>Path at the time of extraction</th><th>Status</th><th>Recorded reason</th></tr>' + ''.join(rows) + '</table>')



def chain_block(origin, numbers, anchor):
    # The provenance chain: one box per step with the file, what was concluded about it, the label
    # and the reason for the label, and the facts specific to that kind of step.
    out = ['<ol class="chain">']
    for hop in origin.get('chain') or []:
        stop = hop.get('kind') == 'stop'
        path = (hop.get('node') or ['(no further file)'])[0]
        state = ' <span class="chip plain">deleted record</span>' if hop.get('record_allocated') is False else ''
        volume = hop.get('volume') or {}
        place = (f'<span class="chip plain">{esc(volume["drive_letter"])}:</span> ' if volume.get('drive_letter') else
                 f'<span class="chip plain">volume at byte {esc(volume.get("offset"))}</span> ' if volume.get('offset') is not None else '')
        out.append(f'<li class="{"stop" if stop else ""}"><div class="file">{place}{esc(path)}{state}</div>')
        statement = hop.get('statement') if hop.get('kind') == 'association' else (hop.get('relationship') or hop.get('reason') or hop.get('kind'))
        out.append(f'<div>{esc(statement)} {chip(hop.get("label"))}</div>')
        if hop.get('label_basis'):
            out.append(f'<div class="small">Why this label: {esc(hop["label_basis"])}</div>')
        detail = []
        if hop.get('kind') == 'acquisition':
            detail += [('Browser', ', '.join(hop.get('browsers') or [])), ('Source URL', ' | '.join(hop.get('source_urls') or []))]
        if hop.get('kind') == 'archive':
            detail += [('Archive', hop.get('extracted_from') or 'unresolved - see alternative explanations'),
                       ('Archive path at the time of extraction', hop.get('archive_path_at_extraction')),
                       ('Member', (hop.get('member') or '') + member_place(hop.get('member_index')) or None), ('Member hash', 'identical SHA-256' if hop.get('member_hash') == 'match' else 'not confirmed'),
                       ('Archive found by', hop.get('archive_found_by')), ('Chosen because', hop.get('selected_because')),
                       ('Extracting program', hop.get('extractor_image'))]
        if hop.get('kind') == 'email':
            detail += [('Mail client or service', ', '.join(hop.get('clients') or [])), ('How', hop.get('how')),
                       ('Attachment cache copy', ' | '.join(hop.get('cache_paths') or [])),
                       ('Webmail attachment URL', ' | '.join(hop.get('webmail_urls') or []))]
            for message in (hop.get('messages') or [])[:5]:
                detail.append(('Stored message', f"from {message.get('from') or message.get('sender_smtp') or '?'}; subject "
                                                 f"'{message.get('subject') or '?'}'; delivered {message.get('delivery_time') or message.get('date') or '?'}"))
        if hop.get('kind') == 'creator':
            # 'Written by' when the journal shows the process did not create the file, or its creation is not established.
            verb = 'Written' if hop.get('overwrite') or hop.get('creation_unconfirmed') else 'Created'
            detail += [(f'{verb} by process', hop.get('creator_image')), ('Command line', hop.get('command_line')),
                       ('Parent process', hop.get('parent_image'))]
        if hop.get('kind') == 'copy':
            state = ' (deleted record)' if hop.get('source_allocated') is False else ''
            detail += [('Copied from (inferred)', f"{hop.get('copied_from')}{state}"), ('Source now at', hop.get('copied_from_now')),
                       ('Source created', hop.get('source_created_utc')),
                       ('Source content written (later than its creation)', hop.get('source_content_written_utc')),
                       ('Last-write time of both', hop.get('modified_utc')), ('Written by process', hop.get('creator_image')),
                       ('Command line', hop.get('command_line')), ('Parent process', hop.get('parent_image'))]
        if hop.get('kind') == 'association':
            detail += [('File created', f"{short_time(hop.get('creation_time_utc'))} UTC - {hop.get('creation_basis')}"),
                       ('Programs looked for', f"up to {hop.get('window_seconds')} s before that time"),
                       ('Listed as potentially related because' if hop.get('association_basis') == TIME_ONLY
                        else 'Singled out because', hop.get('chosen_because'))]
            meant = hop.get('associated_run') or {}
            if process_identity(meant):
                detail.append(('The process meant', f"{process_identity(meant)}, started {short_time(meant.get('start_utc'))} UTC"))
            if (meant.get('identity') or {}).get('statement'):
                detail.append(('How that process is known', meant['identity']['statement']))
        if hop.get('historical_paths'):
            detail.append(('Earlier paths of this file', ' | '.join(hop['historical_paths'])))
        if hop.get('sha256'):
            detail.append(('SHA-256', hop['sha256']))
        if hop.get('content_note'):
            detail.append(('Content', hop['content_note']))
        out.append(facts(detail))
        if hop.get('kind') == 'association' and hop.get('candidates'):
            out.append(program_tables(hop))
        if hop.get('kind') == 'archive':
            out.append(archive_table(hop))
        if hop.get('claims'):
            # 3.6: what each part of the step rests on, with its own label (review of the 3.5.0 report: one label for a
            # step that states several things).
            out.append('<div class="small">What this step claims, part by part:</div><ul class="tight">'
                       + ''.join(f'<li>{chip(c.get("label"))} {esc(c.get("claim"))} <span class="small">({esc(c.get("basis"))})</span></li>'
                                 for c in hop['claims']) + '</ul>')
        if not stop:
            out.append(f'<div class="small">Evidence: {source_links(hop.get("evidence_refs") or [], numbers, anchor)}</div>')
        if hop.get('not_established'):
            # 3.7: hashes whose meaning is not established, with their step and apart from the notes (point B).
            out.append('<div class="small"><strong>Not established</strong> (counted neither for nor against this step):</div>'
                       + items([item.get('statement') for item in hop['not_established']]))
        out.append(items(hop.get('notes') or []))
        out.extend(interaction_html(hop))
        out.append('</li>')
    out.append('</ol>')
    return ''.join(out)



def timeline_block(origin, numbers, anchor):
    # The chain of events: every observed record in time order, with the step it belongs to and a
    # link to the source reference that finds it again. These rows are the observations of the finding.
    rows = []
    for line in origin.get('timeline') or []:
        ident = (line.get('source_ref') or {}).get('id')
        flag = f' <span class="chip plain">{esc(line["flag"])}</span>' if line.get('flag') else ''
        rows.append(f'<tr><td class="when">{when(line.get("time_utc"))}</td><td class="num">{esc(line.get("hop"))}</td>'
                    f'<td>{esc(line.get("source"))}</td><td>{esc(line.get("event"))}{flag}</td>'
                    f'<td class="num">{source_links([ident], numbers, anchor)}</td></tr>')
    if not rows:
        return '<p class="small">No dated or undated record was collected for this candidate.</p>'
    return ('<table><tr><th>Time (UTC)</th><th>Step</th><th>Recorded in</th><th>What the record says</th><th>Source</th></tr>'
            + ''.join(rows) + '</table>')



def finding_blocks(origin, numbers, anchor):
    # Supporting evidence, contradicting evidence, alternative explanations, limitations and
    # confidence of one candidate, from its finding (see findings.py).
    finding = origin.get('finding') or {}
    out = ['<h3>Supporting evidence</h3>']
    rows = []
    for step in finding.get('supporting_evidence') or []:
        shows = '; '.join(f'{kind}: {", ".join(keys)}' for kind, keys in (step.get('what_this_evidence_can_show') or {}).items())
        rows.append(f'<tr><td class="num">{esc(step.get("step"))}</td><td>{esc(step.get("file"))}</td>'
                    f'<td>{esc(", ".join(step.get("kinds_of_evidence") or []) or "none")}</td><td>{esc(shows)}</td>'
                    f'<td>{source_links(step.get("source_ids") or [], numbers, anchor)}</td></tr>')
    out.append('<table><tr><th>Step</th><th>File</th><th>Kinds of evidence</th><th>What this evidence can show</th><th>Sources</th></tr>'
               + ''.join(rows) + '</table>')
    # 3.7: conflicts and anomalies in sections of their own (review of the team's 3.6.1 reports, point C).
    out.append('<h3>Contradicting evidence</h3>')
    against = finding.get('contradicting_evidence') or []
    if against:
        rows = ''.join(f'<tr><td class="num">{esc(c.get("step"))}</td><td>{esc(c.get("file"))}</td><td>{esc(c.get("statement"))}</td></tr>'
                       for c in against)
        out.append('<table><tr><th>Step</th><th>File</th><th>Record</th></tr>' + rows + '</table>')
        out.append(f'<p class="small">{esc(CONFLICT_LEGEND)}</p>')
    else:
        out.append(f'<p class="small">{esc(finding.get("contradicting_evidence_note"))}</p>')
    out.append('<h3>Anomalies</h3>')
    odd = finding.get('anomalies') or []
    if odd:
        rows = ''.join(f'<tr><td class="num">{esc(a.get("step"))}</td><td>{esc(a.get("file"))}</td>'
                       f'<td>{esc(a.get("bears_on") or "not recorded")}{" (decides the label)" if a.get("decides_label") else ""}</td>'
                       f'<td>{esc(a.get("statement"))}</td></tr>' for a in odd)
        out.append('<table><tr><th>Step</th><th>File</th><th>Bears on</th><th>Record</th></tr>' + rows + '</table>')
        out.append(f'<p class="small">{esc(ANOMALY_LEGEND)}</p>')
    else:
        out.append(f'<p class="small">{esc(finding.get("anomalies_note") or "")}</p>')
    out.append('<h3>Alternative explanations</h3>')
    out.append(items([step_line(a) for a in finding.get('alternative_explanations') or []], finding.get('alternative_explanations_note')))
    limits = finding.get('limitations') or {}
    out.append('<h3>Limitations of this finding</h3><p><strong>Evidence that was not available</strong> (a gap, never a negative finding):</p>')
    out.append(items([gap_line(g) for g in limits.get('evidence_not_available') or []],
                     'Every source that bears on this finding was read.'))
    out.append('<p><strong>What the evidence used cannot show:</strong></p>')
    out.append(items(limits.get('what_the_evidence_used_cannot_show') or [], 'No artifact-specific limit applies.'))
    if limits.get('not_established'):
        out.append(f'<p><strong>Not established:</strong> {esc(UNRESOLVED_LEGEND)}</p>')
        out.append(items([f"step {item.get('step')} ({item.get('file')}): {item.get('statement')}" for item in limits['not_established']]))
    notes = [f"step {n.get('hop')} ({n.get('file')}): {n.get('note')}" for n in limits.get('path_history') or []]
    if notes or limits.get('where_the_chain_ends'):
        out.append('<p><strong>Path history and end of the chain:</strong></p>' + items(notes + list(limits.get('where_the_chain_ends') or [])))
    confidence = finding.get('confidence') or {}
    steps = ', '.join(str(n) for n in confidence.get('decided_by_steps') or []) or '-'
    out.append(f'<h3>Confidence</h3><p>{chip(confidence.get("label"))} decided by step(s) {esc(steps)}.</p>')
    out.append(items(confidence.get('reasons') or []))
    out.append(f'<p class="small">{esc(confidence.get("rule"))}</p>')
    return ''.join(out)



def sources_block(origin, numbers, anchor):
    # The source table of one candidate: each record the finding rests on, with the fields needed
    # to open the same record in another tool.
    sources = origin.get('sources') or {}
    rows = []
    for ident, number in sorted(numbers.items(), key=lambda item: int(item[1][1:])):
        if ident in sources:
            rows.append(f'<tr id="{anchor}-{esc(number)}"><td class="num"><strong>{esc(number)}</strong></td>'
                        f'<td class="mono">{esc(ident)}</td><td>{esc(describe_source(sources[ident]))}</td></tr>')
    if not rows:
        return '<p class="small">No source reference was collected.</p>'
    return '<table><tr><th>No.</th><th>Reference</th><th>Where to find the record</th></tr>' + ''.join(rows) + '</table>'



def overview_block(finding):
    # Under a verdict: the step that decides the label and why, and every step with its own label (3.6.1). Empty for a
    # finding without steps.
    overview = label_overview(finding)
    out = [f'<p class="small">{esc(deciding_text(step))}</p>' for step in overview['deciding']]
    if not overview['deciding'] and overview['reasons']:
        out.append(f'<p class="small"><strong>The label is not that of a step:</strong> {esc("; ".join(overview["reasons"]))}</p>')
    elif overview['label_reason'] and overview['deciding']:
        out.append(f'<p class="small">The chain\'s label is also limited by this: {esc(overview["label_reason"])}</p>')
    if len(overview['steps']) > 1:
        rows = ''.join(f'<tr><td>{step["step"]}</td><td>{esc(step["statement"])}</td><td>{chip(step.get("label"))}'
                       + ('' if step.get('counted', True) else ' not counted for the label') + '</td></tr>'
                       for step in overview['steps'])
        out.append(f'<table class="steps"><tr><th>Step</th><th>What it states</th><th>Label</th></tr>{rows}</table>')
    return ''.join(out)



def candidate_block(origin, index, volume_index):
    # Everything about one candidate record of the selected file, in the order a reviewer reads it:
    # what was concluded, about which file, through which steps, from which records.
    anchor = f'v{volume_index}c{index}'
    numbers = source_numbers(origin)
    finding = origin.get('finding') or {}
    selected = finding.get('selected_file') or {}
    lead = origin.get('lead')
    out = [integrity_note(origin.get('evidence_integrity')),
           f'<div class="verdict">{esc(origin.get("verdict"))} {chip(origin.get("label"))}</div>']
    if not origin.get('primary'):
        out.append(overview_block(finding))
        # The primary candidate's summary is at the top of the report; other candidates get theirs here.
        out.append(f'<p>{esc(origin.get("narrative"))}</p>')
    if lead and (origin.get('chain') or [{}])[0].get('kind') != 'association':
        about = f" Origin of that program: {lead['origin_of_program']}." if lead.get('origin_of_program') else ''
        out.append(f'<div class="note"><strong>{esc(lead_heading(lead.get("basis")))}</strong> {chip(lead.get("label"))} '
                   f'{esc(str(lead.get("statement")) + about)}</div>')
    out.append('<h3>Selected file</h3>')
    out.append(facts([('Path', ' | '.join(selected.get('paths') or origin.get('candidate_paths') or [])),
                      ('Earlier paths', ' | '.join(selected.get('earlier_paths') or [])),
                      ('MFT file reference', origin.get('candidate_mft_reference')),
                      ('Record state', 'allocated' if origin.get('record_allocated') else 'deleted record (content may be partly overwritten)'),
                      ('Size (bytes)', selected.get('size')), ('SHA-256', selected.get('sha256'))]))
    out.append('<h3>Provenance chain (selected file first, origin last)</h3>' + chain_block(origin, numbers, anchor))
    dated = sum(1 for item in finding.get('observations') or [] if item.get('time_utc'))
    total = len(finding.get('observations') or [])
    out.append(f'<h3>Event timeline - the observations ({dated} dated, {total - dated} undated)</h3>')
    # 3.7 (audit of the team's 3.6.1 reports, AU17): the rows give records in the tool's words, with its short readings.
    out.append('<p class="small">Each row is one record, in the tool\'s words; what the tool reads into a record is given in brackets '
               'or as a flag, and the conclusions are in the sections around the timeline.</p>')
    out.append(timeline_block(origin, numbers, anchor))
    out.append(finding_blocks(origin, numbers, anchor))
    out.append('<h3>Source references</h3>' + sources_block(origin, numbers, anchor))
    return ''.join(out)



def integrity_note(notice):
    # The integrity warning of the evidence as a block that cannot be overlooked: red when the image
    # failed verification, amber when it was not verified. Empty when the image was verified.
    if not notice:
        return ''
    return f'<div class="alert{"" if "FAILED" in notice else " caution"}">{esc(notice)}</div>'



def selection_block(volume):
    # How many records match the selected name or path, which were analysed, and whether one was
    # singled out and why. Records that were not analysed are listed with the reason.
    selection = volume.get('candidate_selection') or {}
    if not selection.get('total'):
        return ''
    if selection.get('singled_out'):
        text = f"MFT {reference_text(selection['singled_out'])} is singled out: {selection.get('reason')}."
    else:
        text = f"No record is singled out: {selection.get('reason')}"
    left = [f"MFT {reference_text(c.get('mft_reference'))} {(c.get('paths') or ['?'])[0]} - {c.get('not_analysed_because')}"
            for c in selection.get('candidates') or [] if not c.get('analysed')]
    others = (selection.get('on_other_volumes') or {}).get('selected')
    count = f'{esc(selection["total"])} matching record(s)' + (f' on this volume and {esc(others)} on other volumes of the image' if others else '')
    return (f'<div class="note"><strong>{count}, {esc(selection.get("analysed"))} analysed.</strong> '
            f'{esc(text)}</div>' + ('<p><strong>Matching records that were not analysed in this run:</strong></p>' + items(left) if left else ''))



def relevant_gaps(report):
    # The evidence sources that could not be used for the selected file, for the summary at the top.
    # Sources about the system as a whole count from whichever volume reports them; a source that is
    # used per volume (the change journal, mail stores) counts only for a volume the file was looked for
    # on - a recovery partition without mail stores is not a gap for a file on another volume.
    volumes = report.get('volumes') or []
    several, gaps = len(volumes) > 1, []
    for volume in volumes:
        looked = volume.get('searched') is not False or volume.get('error')
        for entry in volume.get('artifact_status') or []:
            own = per_volume(entry.get('artifact'))
            if entry.get('state') in GAP_STATES and (looked or not own):
                letter = (volume.get('identity') or {}).get('drive_letter')
                where = (f" - volume at byte offset {volume.get('offset')}" + (f' ({letter}:)' if letter else '')) if several and own else ''
                text = f"{entry.get('artifact')} ({entry.get('state')}){where}"
                if text not in gaps:
                    gaps.append(text)
        if looked and LETTER_NOT_ESTABLISHED in (volume.get('evidence_gaps') or []):
            gaps.append(f"{LETTER_NOT_ESTABLISHED} - volume at byte offset {volume.get('offset')}")
    return sorted(gaps)



def status_block(volume):
    # The state of every evidence source the tool looked for on one volume, with the reason.
    # Sources in a gap state are marked: nothing can be concluded from the lack of records in them.
    rows = []
    for entry in volume.get('artifact_status') or []:
        gap = entry.get('state') in GAP_STATES
        # Records a source names as examples of its problem (the $MFT names files whose extension
        # records are missing) are listed under the detail, so they can be checked with another tool.
        examples = ''.join(f'<br><span class="small">example: {esc(example.get("text"))}</span>'
                           for example in (entry.get('examples') or [])[:10])
        examples += ''.join(f'<br><span class="small">example, not a gap: {esc(example.get("text"))}</span>'
                            for example in (entry.get('leftover_examples') or [])[:3])
        # What could not be examined, by name and reason, as the console report lists it (review of the 3.6 report: the
        # HTML said "see the artifact status list" and named none of the archives or Jump Lists it meant).
        unexamined = entry.get('unexamined') or []
        examples += ''.join(f'<br><span class="small">not examined: {esc(item.get("path"))}'
                            f'{" (deleted record)" if item.get("allocated") is False else ""} - {esc(item.get("reason"))}</span>'
                            for item in unexamined[:10])
        more = (entry.get('unexamined_total') or 0) - min(10, len(unexamined))
        if more > 0:
            examples += f'<br><span class="small">... and {more} more (see artifact_status in the JSON report)</span>'

        rows.append(f'<tr><td>{esc(entry.get("artifact"))}</td><td class="small">{esc(entry.get("source"))}</td>'
                    f'<td><span class="chip {"gap" if gap else "read"}">{esc(entry.get("state"))}</span></td>'
                    f'<td>{esc(entry.get("meaning"))}{": " + esc(entry.get("detail")) if entry.get("detail") else ""}'
                    f'{examples}</td></tr>')
    table = ('<table><tr><th>Evidence source</th><th>Where</th><th>State</th><th>Meaning and detail</th></tr>' + ''.join(rows) + '</table>'
             if rows else '<p class="small">No evidence source reported a state.</p>')
    notes = items(volume.get('warnings') or [])
    letter_known = bool((volume.get('identity') or {}).get('drive_letter')) or 'identity' not in volume
    return (table + elsewhere_block(volume.get('sources_on_other_volumes') or [], letter_known)
            + ('<h3>Notes and parsing problems</h3>' + notes if notes else ''))



def elsewhere_block(sources, letter_known=True):
    # Sources about the system as a whole that this volume does not hold but another volume of the image
    # does. Named under the volume's own table so that "not on this volume" is not read as "not available":
    # they are used for the files of every volume. A source that is unusable where it lies is marked.
    # When this volume's drive letter is not established the text says that their path-based records
    # were not used for it.
    if not sources:
        return ''
    lines = {}
    for item in sources:
        usable = item.get('state') not in GAP_STATES
        text = esc(item.get('artifact')) + ('' if usable else f' <span class="chip gap">{esc(item.get("state"))}</span>')
        lines.setdefault(item.get('volume_offset'), [])
        if text not in lines[item.get('volume_offset')]:
            lines[item.get('volume_offset')].append(text)
    parts = [f'<li>volume at byte offset {esc(offset)}: {", ".join(names)}</li>' for offset, names in sorted(lines.items(), key=lambda pair: pair[0] or 0)]
    if not letter_known:
        return ('<p class="small"><strong>Read from another volume of this image.</strong> The drive letter of this volume could not be '
                'established, so the records in them that name a file by a path with a drive letter were <strong>not used</strong> for the '
                'files of this volume:</p><ul class="small">' + ''.join(parts) + '</ul>')
    return ('<p class="small"><strong>Read from another volume of this image</strong> and used for the files of this volume as well '
            '(event logs, execution artifacts, browser history and registry records describe the system as a whole):</p><ul class="small">'
            + ''.join(parts) + '</ul>')



def volume_block(volume, index):
    # One NTFS volume: how the candidates were selected, each analysed candidate (the singled-out one
    # in full, the others folded), then the state of the evidence sources on that volume.
    letter = (volume.get('identity') or {}).get('drive_letter')
    out = [f'<h2>Volume at byte offset {esc(volume.get("offset"))}' + (f' ({esc(letter)}:)' if letter else '')
           + (f' - {esc(volume.get("label"))}' if volume.get('label') else '') + '</h2>']
    if volume.get('error'):
        return ''.join(out) + f'<div class="note warn">This volume could not be analysed: {esc(volume["error"])}</div>' + status_block(volume)
    origins = volume.get('origin') or []
    if volume.get('searched') is False:
        out.append(f'<div class="note">The selected file was not looked for on this volume: {esc(volume.get("match_type"))}. '
                   'Its evidence sources were read for the case and are listed below.</div>')
    elif not origins:
        out.append('<div class="note">No record of the selected file was found on this volume. That the file is not there now does '
                   'not show that it never was.</div>')
    out.append(selection_block(volume))
    for position, origin in enumerate(origins):
        tag = 'Selected file' if origin.get('primary') else 'Candidate (not singled out)'
        head = f'{tag}: MFT {esc(reference_text(origin.get("candidate_mft_reference")))}'
        body = candidate_block(origin, position, index)
        if origin.get('primary'):
            out.append(f'<section class="card"><h3 style="margin-top:0">{head}</h3>{body}</section>')
        else:
            out.append(f'<details><summary>{head} - {esc(origin.get("verdict"))}</summary><section class="card">{body}</section></details>')
    usb = volume.get('usb') or {}
    # The device history describes the machine and is shown once, with the volume(s) the file was looked for on.
    if volume.get('searched') is not False and (usb.get('devices') or (volume.get('shortcuts') or {}).get('hits')):
        devices = [f"{d.get('friendly_name') or d.get('device_class')} (instance {d.get('instance_id')}; registry key last written "
                   f"{d.get('key_last_write_utc')})" for d in usb.get('devices') or []]
        taken = (volume.get('registry_read_from') or {}).get('usb')
        where = f' The records come from the SYSTEM hive of the volume at byte offset {esc(taken)}.' if taken is not None else ''
        out.append('<h3>USB devices known to this system (context only)</h3>'
                   f'<p class="small">A device having been connected does not show that any particular file was copied from or to it.{where}</p>'
                   + items(devices, 'No USB storage device is recorded.'))
    out.append('<h3>State of every evidence source on this volume</h3>' + status_block(volume))
    return ''.join(out)



def case_block(case):
    # The volumes of the image: what identifies each one, which drive letter it had and how that is
    # known, and the evidence index - which artifact was read from which volume. A recorded path such
    # as 'D:\\x' is tied to a file through this table, so the reader can check it.
    if not case:
        return ''
    rows = []
    for volume in case.get('volumes') or []:
        letter = f"{volume['drive_letter']}:" if volume.get('drive_letter') else '<span class="chip gap">not established</span>'
        letter = esc(letter) if volume.get('drive_letter') else letter
        rows.append(f'<tr><td class="num">{esc(volume.get("offset"))}</td><td>{esc(volume.get("label"))}</td>'
                    f'<td class="mono">{esc(volume.get("ntfs_serial"))}</td><td class="mono">{esc(volume.get("partition_guid") or volume.get("disk_signature"))}</td>'
                    f'<td>{letter}</td><td>{esc(volume.get("drive_letter_basis"))}</td></tr>')
    out = ['<h2>Volumes and drive letters</h2><section class="card"><p class="small">A record that names a file by a path with a drive '
           'letter is used only for the volume that letter was. Where a letter could not be established, records are used only for '
           'the volume their own artifact lies on.</p>',
           '<table><tr><th>Byte offset</th><th>Label</th><th>NTFS serial</th><th>Partition identifier</th><th>Drive letter</th>'
           '<th>How the letter is known</th></tr>' + ''.join(rows) + '</table>']
    gone = [f'{letter}: - {why}' for letter, why in (case.get('drive_letters_not_in_image') or {}).items()]
    if gone:
        out.append('<p><strong>Drive letters that are not volumes of this image:</strong></p>' + items(gone))
    if case.get('notes'):
        out.append(items(case['notes']))
    index = [f'<tr><td>{esc(e.get("artifact"))}</td><td>{esc((str(e.get("drive_letter")) + ":") if e.get("drive_letter") else "")} '
             f'<span class="small">byte {esc(e.get("volume_offset"))}</span></td><td class="small">{esc(e.get("location"))}</td>'
             f'<td>{esc(e.get("state"))}</td><td class="when">{when(e.get("first_record_utc")) if e.get("first_record_utc") else ""}</td>'
             f'<td class="when">{when(e.get("last_record_utc")) if e.get("last_record_utc") else ""}</td></tr>'
             for e in case.get('evidence_index') or []]
    if index:
        out.append('<details><summary>Evidence index: which artifact was read from which volume</summary><table><tr><th>Artifact</th>'
                   '<th>Volume</th><th>Location</th><th>State</th><th>First record (UTC)</th><th>Last record (UTC)</th></tr>'
                   + ''.join(index) + '</table></details>')
    return ''.join(out) + clock_block(case) + '</section>'



def clock_block(case):
    # Recorded changes of the system clock (Security event 4616; core.clock) and the time zone of each
    # Windows installation. A change makes times on either side of it incomparable; the steps it touches say so.
    clock = case.get('clock') or {}
    out = ['<h3>System clock</h3>']
    if not clock.get('examined'):
        out.append(f"<p>Changes of the system clock were not examined: {esc(clock.get('reason') or 'no Security log was read')}.</p>")
    else:
        changes = clock.get('changes') or []
        small = clock.get('small_corrections_not_listed')
        out.append(f"<p>{len(changes)} change(s) of {clock.get('listed_from_seconds', 2):.0f} s or more recorded (Security event 4616)"
                   + (f'; {esc(small)} smaller correction(s) not listed' if small else '') + '.</p>')
        if changes:
            out.append('<table><tr><th>Recorded (UTC)</th><th>Change</th><th>Record</th></tr>'
                       + ''.join(f"<tr><td class=\"when\">{esc(c.get('recorded_utc'))}</td><td>{esc(change_line(c))}</td>"
                                 f"<td class=\"mono\">{esc((c.get('ref') or {}).get('id'))}"
                                 + (f"<br>also in {esc(', '.join(c['also_recorded_in']))}" if c.get('also_recorded_in') else '')
                                 + '</td></tr>' for c in changes) + '</table>')
        out.append(f"<p class=\"small\">{esc(clock.get('note'))}</p>")
        if clock.get('note_on_several_logs'):
            out.append(f"<p class=\"small\">{esc(clock['note_on_several_logs'])}</p>")
    zones = [f"SYSTEM hive on the volume at byte offset {zone.get('volume_offset')}: {zone.get('zone_name') or 'not named'}, "
             f"{zone.get('utc_offset') or 'offset unknown'} when the key was last written ({zone.get('key_last_write_utc')})"
             for zone in case.get('time_zones') or []]
    if zones:
        out.append('<p><strong>Time zone</strong> (all times in this report are UTC):</p>' + items(zones))
    return ''.join(out)



def coverage_block(report):
    # How much of the evidence the run read (core.status.evidence_coverage): the sources that are present
    # and were not read in full, the sources the analyst left out, and the sources the image does not hold.
    # The first group changes the run status; the other two are gaps that every finding lists as well.
    coverage = report.get('evidence_coverage') or {}
    if not coverage:
        return '<p class="small">This report does not state its evidence coverage (written by a version before 3.4).</p>'
    out = [f'<p><span class="chip {"read" if coverage.get("state") == "full" else "gap"}">{esc(coverage.get("state"))}</span> '
           f'{esc(coverage.get("meaning"))}. {esc(coverage.get("read_in_full"))} of {esc(coverage.get("sources"))} listed source(s) '
           'were read in full.</p>']
    letters = {v.get('offset'): (v.get('identity') or {}).get('drive_letter') for v in report.get('volumes') or []}
    for title, key, empty in (('Present but not read in full (these reduce the coverage of the run)', 'not_read_in_full', 'None.'),
                              ("Left out at the analyst's request", 'left_out_at_request', 'None.'),
                              ('Not present in the evidence', 'absent', 'None.')):
        rows = [f"{entry.get('artifact')}" + (f" [{entry.get('source')}]" if entry.get('source') else '') + coverage_place(entry, letters)
                + f" - {str(entry.get('state')).replace('_', ' ')}" + (f": {entry.get('detail')}" if entry.get('detail') else '')
                for entry in coverage.get(key) or []]
        out.append(f'<p><strong>{esc(title)}:</strong></p>' + items(rows, empty))
    out.append('<p class="small">Nothing is concluded from the lack of records in a source of any of these three groups. The coverage '
               'says how much of the evidence was read, not whether the conclusions drawn from it are right.</p>')
    return ''.join(out)



# What a default of 0 means for the options that have one (the list of options that differ from the defaults).
ZERO_MEANS = {'candidate_limit': ': no limit', 'candidate_offset': ': from the first', 'usn_max_mb': ': all of the journal'}



def audit_block(report):
    # Who ran what on which evidence, with which build and options: the facts needed to repeat the run.
    # The findings digest is the value two runs over the same evidence and options must share.
    audit = report.get('audit') or {}
    tool, evidence, run = audit.get('tool') or {}, report.get('evidence') or {}, audit.get('run') or {}
    stored, computed = evidence.get('stored_hashes') or {}, evidence.get('computed_hashes') or {}
    integrity, status = evidence.get('integrity') or {}, report.get('run_status') or {}
    options, defaults = report.get('analysis_options') or {}, report.get('analysis_option_defaults')
    if defaults is None:
        # A report written before 3.6.1 does not give the defaults: the options that hold a value are listed.
        changed = [f'{name} = {value}' for name, value in sorted(options.items()) if value not in (None, False, [], {}, 0, '')]
    else:
        # The options whose value is not that of a run given no option, each with that value (3.6.1: until then the default
        # budgets and window were listed as changed).
        # A default of 0 is given too, with what it means (review of the 3.6.1 change: candidate_limit = 5 had no default).
        changed = [f'{name} = {value}' + (f' (default {defaults[name]}{ZERO_MEANS.get(name, "") if defaults[name] == 0 else ""})'
                                          if not isinstance(defaults.get(name), bool) and defaults.get(name) not in (None, [], {}, '') else '')
                   for name, value in sorted(options.items()) if value != defaults.get(name)]
    case = audit.get('case') or {}
    return (facts([('Tool', f"{tool.get('name')} {tool.get('version')}"), ('Report layout version', tool.get('schema_version')),
                   ('Known-limitations version', tool.get('limitations_version')), ('Code SHA-256', tool.get('code_sha256')),
                   ('Examiner', case.get('examiner')), ('Case', case.get('case_id')), ('Evidence item', case.get('evidence_id')),
                   # 3.7 (check of batch mode, DB5): a file of a batch gives the batch's start and its own.
                   ('Batch started (UTC)' if audit.get('batch') else 'Run started (UTC)', run.get('started_utc')),
                   ('This file started (UTC)', (audit.get('batch') or {}).get('began_utc')),
                   # 3.7 (audit, AU20): the time the analysis ended; the reports are written after it.
                   (('Analysis of this file finished (UTC; its reports were written after it)' if audit.get('batch')
                     else 'Analysis finished (UTC; the reports were written after it)'), run.get('finished_utc')),
                   # The longest steps, as the console prints them (3.6, verification of the review of 3.5.0: two runs on one
                   # image were compared by their total time alone, which the HTML report was the only place to read).
                   ('Time taken', ' '.join(part for part in (time_line(audit, label=False), (f"({audit['timing_note']})" if audit.get('timing_note')
                                                                                   else None)) if part) or None),
                   *batch_lines(audit),
                   # 3.7 (second skeptic, SK2): what the time of each case-wide archive search used is made of.
                   *search_lines(audit),
                   ('Evidence file', evidence.get('image_name')), ('Evidence format', evidence.get('format_detail')),
                   ('Media size (bytes)', evidence.get('media_size')), ('Evidence SHA-256', evidence.get('sha256')),
                   ('How it was hashed', evidence.get('hash_method')),
                   ('Hashes stored in the image file', ', '.join(f'{k}={v}' for k, v in stored.items())),
                   ('Hashes given from the acquisition record', ', '.join(f'{k}={v}' for k, v in (evidence.get('expected_hashes') or {}).items())),
                   (('Hashes of the media data, from the hash record of an earlier run'
                     if (evidence.get('hash_record') or {}).get('used') else 'Hashes computed from the media data'),
                    ', '.join(f'{k}={v}' for k, v in computed.items())),
                   ('Verification', evidence.get('verification')),
                   ('Partition table (MBR)', sector_line(evidence)), ('Partition table note', evidence.get('partition_table_note')),
                   ('Evidence files supplied on the command line',
                    '; '.join(f"{e.get('item')} ({e.get('role')}): " + (f"SHA-256 {e.get('sha256')}, {e.get('size')} bytes"
                                                                       + (f", read from {e['read_from']}" if e.get('read_from') else '')
                                                                       if e.get('state') == 'hashed' else f"not usable: {e.get('error')}")
                              for e in evidence.get('external') or []) or None),
                   ('Evidence integrity', f"{integrity.get('state')}: {integrity.get('reason')}" if integrity else None),
                   ('Run status', f"{str(status.get('state')).replace('_', ' ')} - {status.get('meaning')} (exit status "
                                  f"{status.get('exit_status')})" if status else None),
                   ('Execution of the run', status.get('execution')), ('Evidence coverage', status.get('evidence_coverage')),
                   ('Outputs of this run', '; '.join(f"{o.get('kind')}: {o.get('file_name')} ({o.get('state')}"
                                                     + (f": {o.get('error')}" if o.get('error') else '') + ')'
                                                     for o in report.get('outputs') or []) or None),
                   ('Archive reader process', reader_line(audit)),
                   ('Findings SHA-256', findings_digest(report))])
            + '<p><strong>Options that differ from the defaults:</strong></p>'
            + items(changed, 'None: every evidence source was enabled with default settings.'))



# What a shell record made within 2 s of the file's creation may be (3.7, audit of the team's 3.6.1 reports).
SAVE_DIALOG = (" - made within 2 s of the file's creation: the Open/Save dialog adds the file it saves to Recent Items, "
               'so this may record the save itself')


def interaction_html(hop):
    # The lines of a step's shell records (at most six): a shortcut or Jump List entry records a file opened OR saved
    # through the shell (3.7, audit of the team's reports), and one made at the file's creation may be the save itself.
    lines = []
    for shown in (hop.get('interaction') or [])[:6]:
        through = shown.get('kind', '') + (f" of {shown['application']}" if shown.get('application') else '')
        lines.append(f'<div class="small">Opened or saved through the shell ({esc(through)}, matched by {esc(shown.get("matched_by"))}): '
                     f'{when(shown.get("last_access_utc"))} - {esc(shown.get("source_path"))}'
                     f'{esc(SAVE_DIALOG if shown.get("near_creation") else "")}</div>')
    return lines


def reference_text(value):
    # An NTFS file reference as the sources name it - record and sequence - with the 64-bit value the options take (3.7,
    # audit of the team's 3.6.1 reports, AU21: one reference appeared in three notations). The text as given when it is
    # not a number.
    try:
        number = int(str(value))
    except (TypeError, ValueError):
        return str(value)
    return f"record {number & 0xFFFFFFFFFFFF}, sequence {number >> 48} (file reference {number})"


def findings_digest(report):
    # The findings digest a report gives; for a redacted copy (core.redact, 3.7), which gives none of its own, that it
    # gives none and the digest of the original report, which is the record.
    redaction = report.get('redaction') or {}
    if redaction.get('redacted') and not report.get('findings_sha256'):
        return f"none - a redacted copy; original report: {redaction.get('original_findings_sha256')}"
    return report.get('findings_sha256')


def render(report):
    # Build the whole document from a JSON report (the dictionary main.py writes).
    # The result depends only on the report, so the same report always gives the same file.
    tool = (report.get('audit') or {}).get('tool') or report.get('tool') or {}
    primary = next((o for v in report.get('volumes') or [] for o in v.get('origin') or [] if o.get('primary')), None)
    head = (f'<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">'
            f'<title>OriginTrace report - {esc(report.get("target"))}</title><style>{STYLE}</style></head><body><main>')
    out = [head, '<header class="top"><h1>OriginTrace - file origin report</h1>',
           f'<p>Selected file: <strong>{esc(report.get("target"))}</strong></p>',
           f'<p>Evidence: {esc((report.get("evidence") or {}).get("image_name"))} &middot; {esc(tool.get("name"))} {esc(tool.get("version"))} '
           f'&middot; limitations version {esc(tool.get("limitations_version"))}</p></header>']
    integrity = (report.get('evidence') or {}).get('integrity') or {}
    status = report.get('run_status') or {}
    if (report.get('redaction') or {}).get('redacted'):
        # 3.7: a copy made by core.redact for a demonstration says so before anything else.
        out.append('<div class="alert">REDACTED COPY FOR DEMONSTRATION - NOT THE EVIDENCE RECORD. '
                   + esc(report['redaction'].get('note')) + '</div>')
    if integrity.get('state') == 'failed':
        out.append(f'<div class="alert">EVIDENCE INTEGRITY FAILURE: {esc(integrity.get("reason"))}. '
                   + ('Nothing was analysed.' if status.get('state') == 'stopped' else
                      'The image was examined because the investigator asked for it (--allow-integrity-failure). Every result '
                      'below is derived from evidence that failed integrity verification.') + '</div>')
    elif integrity.get('state') == 'verified_earlier':
        out.append(f'<div class="alert caution">{HEADLINE_EARLIER}: {esc(integrity.get("reason"))}. '
                   'This run checked only the path, size and modification time of the image\'s file(s), not their content.</div>')
    elif integrity.get('state') == 'unverified':
        out.append(f'<div class="alert caution">EVIDENCE NOT VERIFIED: {esc(integrity.get("reason"))}. The findings describe the image '
                   'as it was read; that it is the evidence as acquired has not been checked.</div>')
    if status and status.get('state') == 'complete_reduced_coverage':
        out.append(f'<div class="alert caution">RUN COMPLETE WITH REDUCED EVIDENCE COVERAGE: {esc(status.get("meaning"))}. '
                   + esc(' '.join(status.get('notes') or [])) + '</div>')
    elif status and status.get('state') != 'complete':
        out.append(f'<div class="alert">RUN {esc(str(status.get("state")).upper())}: {esc(status.get("meaning"))}. '
                   + esc(' '.join(status.get('notes') or [])) + '</div>')
    # What the installation that made the report could not load (3.5): a run without an event-log reader leaves
    # every event log unread, and the report says so first, with the repair, not only among the sources.
    for problem in ((report.get('audit') or {}).get('installation') or {}).get('problems') or []:
        out.append(f'<div class="alert">INSTALLATION PROBLEM on the computer that made this report: {esc(problem)}</div>')
    out.append('<h2>Investigation summary</h2><section class="card">')
    analysed = [(v, o) for v in report.get('volumes') or [] for o in v.get('origin') or []]
    if primary:
        out.append(f'<div class="verdict">{esc(primary.get("verdict"))} {chip(primary.get("label"))}</div>'
                   + overview_block(primary.get('finding') or {}) + f'<p>{esc(primary.get("narrative"))}</p>')
    elif analysed:
        # Several records match and none is preferred: every candidate's result is shown, none as "the" answer.
        # Each is named with its volume - the same name may lie on more than one.
        several = len(report.get('volumes') or []) > 1
        listed = []
        for volume, origin in analysed:
            letter = (volume.get('identity') or {}).get('drive_letter')
            where = (f"{letter}: " if letter else f"[volume at byte {volume.get('offset')}] ") if several else ''
            listed.append(f"MFT {origin.get('candidate_mft_reference')} {where}{(origin.get('candidate_paths') or ['?'])[0]}: "
                          f"{origin.get('verdict')} [{origin.get('label')}]")
        out.append(f'<div class="verdict">{len(analysed)} records match the selected name; none is singled out.</div>'
                   '<p>Each candidate has its own result below. Give the full path, --record or --sha256 to select one.</p>'
                   + items(listed))
    elif status.get('state') == 'stopped':
        out.append('<div class="verdict">Not analysed: the evidence failed integrity verification.</div>')
    else:
        out.append('<div class="verdict">No record of the selected file was found.</div>')
    gaps = relevant_gaps(report)
    # 3.7 (audit of the team's 3.6.1 reports, AU9): a source read in part is used for what was read; it is listed apart.
    partly = [gap for gap in gaps if gap.endswith(' (incomplete)') or ' (incomplete) - ' in gap]
    unread = [gap for gap in gaps if gap not in partly]
    out.append('<p><strong>Evidence sources not read, or not in the evidence</strong> (nothing is concluded from them):</p>'
               + items(unread, 'Every evidence source the tool looks for was read.'))
    if partly:
        out.append('<p><strong>Evidence sources read only in part</strong> (what was read is used; nothing is concluded from '
                   'the part not read):</p>' + items(partly))
    out.append('<div class="note">How to read the labels: '
               + '; '.join(f'<strong>{esc(name)}</strong> - {esc(meaning)}' for name, meaning in LABEL_MEANINGS)
               + f'. {esc(WEAKEST_LABEL)}</div>')
    out.append('<div class="note warn">This report states what the examined records show and how far they support a conclusion. '
               'It is an aid to an examiner, who remains responsible for checking the cited records. It is not a statement that the '
               'result is fit for use in court.</div></section>')
    # The volumes the file was looked for on come first; the others, whose sources were read for the case,
    # follow. Each keeps the number of its position in the report, which the source anchors are built from.
    for index, volume in sorted(enumerate(report.get('volumes') or []), key=lambda pair: (pair[1].get('searched') is False, pair[0])):
        out.append(volume_block(volume, index))
    out.append(case_block(report.get('case')))
    out.append('<h2>Evidence coverage</h2><section class="card">' + coverage_block(report) + '</section>')
    out.append('<h2>Audit information</h2><section class="card">' + audit_block(report) + '</section>')
    out.append('<h2>Time stamps</h2><section class="card">' + items(TIME_NOTE) + '</section>')
    out.append(f'<h2>Known limitations (version {esc(tool.get("limitations_version"))})</h2><section class="card">'
               '<p class="small">The full, versioned list is in KNOWN_LIMITATIONS.md of the tool that produced this report.</p>'
               + items(report.get('limitations') or []) + '</section>')
    out.append(f'<footer>Generated by {esc(tool.get("name"))} {esc(tool.get("version"))}. Findings SHA-256: '
               f'<span class="mono">{esc(findings_digest(report))}</span></footer></main></body></html>')
    return ''.join(out)



def write_html_report(report, path):
    # Write the report to a NEW file; an existing file is never overwritten.
    # The text is UTF-8 so that every file name in the evidence can be shown as it is; a character UTF-8 cannot hold is
    # written as its escape (3.7, fourth check of the archive search breakdown, V7: such a name kept the report unwritten).
    with open(path, 'x', encoding='utf-8', errors='backslashreplace') as out:
        out.write(render(report))
