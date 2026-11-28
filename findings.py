"""Explainable findings: what was observed, what is concluded from it, and how sure that is.

The lineage walk (provenance.py) produces a chain of hops and a list of dated events. This module
arranges the same material, without adding to it, into the eight parts an independent reviewer
needs to see apart from each other:

  1. observations            - records as they were found, each with its source reference;
  2. inference               - the conclusion drawn from them, step by step;
  3. supporting evidence     - which records carry each step, and what kind of statement they can support;
  4. contradicting evidence  - records that disagree about the fact a step states (each makes its step indeterminate);
  5. anomalies               - unexpected records beside a step, each with what it bears on (3.7: until then listed with
                               the contradicting evidence; review of the team's 3.6.1 reports, point C);
  6. alternative explanations - other ways the file may have arrived that the records leave open;
  7. limitations             - sources that could not be used, what the sources used cannot show, and the records whose
                               meaning is not established (3.7, point B);
  8. confidence              - the label, and the step and rule that decide it.

Observations are facts about records. Everything interpretive is in parts 2 to 8. Nothing here is
a claim that the result is fit for court; that depends on validation this tool cannot perform on itself.
"""
from __future__ import annotations

from core.capability import TIME_ONLY, lead_intro
from core.limitations import WEAKEST_LABEL, label_legend
from provenance import LABEL_ORDER

PARTS = ('observations', 'inference', 'supporting_evidence', 'contradicting_evidence', 'anomalies', 'alternative_explanations',
         'limitations', 'confidence')
NO_CONTRADICTION = ('No record that conflicts with this conclusion was found in the sources that were read. '
                    'Sources that were not available are listed under limitations.')
NO_ANOMALY = 'No anomaly was found beside the steps in the sources that were read.'
# How each list of the finding is to be read, as the reports print it (one wording for the text, HTML and front end).
CONFLICT_LEGEND = 'A conflict is two records that disagree about the fact a step states; it makes the step indeterminate.'
ANOMALY_LEGEND = ('An anomaly is something unexpected beside a step, listed with what it bears on. Where it decides how the step '
                  'is labelled - a change of the system clock across the times an association weighs, a Mark-of-the-Web rewritten '
                  'after the download, which is then not counted - the step\'s reason for its label says so; otherwise it does not '
                  'change a label.')
UNRESOLVED_LEGEND = ('Records whose meaning is not established: each is listed with its step and counted neither for nor against '
                     'the conclusion.')
NO_ALTERNATIVE = ('No other explanation is indicated by the recorded evidence. This is not a statement that other '
                  'explanations have been excluded.')
# The rule every finding quotes with its label. Built from the one list of label meanings
# (core.limitations): until 3.4 it was written out here and still called a program that only the time
# connects with a file 'inferred'.
LABEL_RULE = label_legend() + '. ' + WEAKEST_LABEL + ' (EVIDENCE_MODEL.md, section 4.)'


def file_name(hop):
    # Name of the file a hop is about, for sentences ('?' when the hop has no file, such as a stop).
    # Image paths use forward slashes; a stop hop may carry a Windows path.
    path = (hop.get('node') or ['?'])[0]
    return path.replace('\\', '/').rstrip('/').rsplit('/', 1)[-1] or '?'



def step_statement(hop):
    # The inference of one step as a sentence. An association keeps its fixed wording; a stop gives
    # the reason the chain ends there; every other step states the relationship the walk concluded.
    name = file_name(hop)
    if hop.get('kind') == 'association':
        return hop.get('statement') or f'{name}: programs ran shortly before it was created'
    if hop.get('kind') == 'stop':
        return 'The chain ends here: ' + (hop.get('reason') or 'no further evidence')
    if hop.get('kind') == 'unknown':
        return f'How {name} came to be on this volume is not established: ' + (hop.get('reason') or 'no evidence')
    return f"{name}: {hop.get('relationship') or hop.get('kind')}"



def observations(origin):
    # Every dated and undated record of the chain of events as an observation: when, what the record
    # says, which kind of source holds it, and the id of the source reference that finds it again.
    found = []
    for number, line in enumerate(origin.get('timeline') or [], start=1):
        found.append({'number': number, 'time_utc': line.get('time_utc'), 'statement': line.get('event'),
                      'recorded_in': line.get('source'), 'source_id': (line.get('source_ref') or {}).get('id'),
                      'step': line.get('hop'), 'flag': line.get('flag')})
    return found



def identity(origin):
    # What was observed about the selected file itself: its paths, MFT reference, size and hash.
    # Taken from the first step of the chain, which always describes the selected file.
    first = (origin.get('chain') or [{}])[0]
    return {'paths': list(first.get('node') or origin.get('candidate_paths') or []),
            'earlier_paths': list(first.get('historical_paths') or []), 'mft_reference': origin.get('candidate_mft_reference'),
            'record_allocated': origin.get('record_allocated'), 'sha256': first.get('sha256'), 'size': first.get('size')}



# The kinds of step whose labels make a chain's (timeline.established_verdict).
COUNTED_KINDS = ('acquisition', 'archive', 'creator', 'email', 'copy')



def weakest_steps(chain, label):
    # The step numbers whose label equals the chain's label: they are what limits the confidence. A step of a kind that
    # makes the chain's label (COUNTED_KINDS) is named first: one that establishes nothing (an unknown step) can share the
    # label without deciding it, and is named only when no such step has the label (3.6.1: the label overview named it
    # beside the step that decides). Steps of other kinds (stops) are included when they are the reason the label is
    # indeterminate. build_finding names the counted steps of the established part first; this order holds beyond them.
    same = [number for number, hop in enumerate(chain) if hop.get('label') == label]
    return ([number for number in same if chain[number].get('kind') in COUNTED_KINDS]
            or [number for number in same if chain[number].get('kind') != 'stop'] or same)



def label_steps(chain):
    # The steps whose labels make the chain's label, as timeline.origin_verdict makes it: the steps of the kinds that count up
    # to the first association (a lead after the established part is not the conclusion) - or, when the chain starts with an
    # association, that association, and for a recorded tie the counted steps of the program's own chain too (the label is
    # the weaker of the two); a coincidence in time, or an association that names no program, is all there is (3.6.1, review
    # of the change: a chain that starts with an association was taken whole, so the program's own download was named as
    # deciding, and the association - which decides - as not counted).
    split = next((i for i, hop in enumerate(chain) if hop.get('kind') == 'association'), None)
    if split != 0:
        return [n for n, hop in enumerate(chain[:split]) if hop.get('kind') in COUNTED_KINDS]
    lead = chain[0]
    if not lead.get('associated_image') or lead.get('association_basis') == TIME_ONLY:
        return [0]
    return [0] + [n + 1 for n in label_steps(chain[1:])]



def nested_steps(hop):
    # A step and, for an archive that could not be told apart from its identical copies, every step of the walks traced
    # for those copies - which can themselves end in such a step.
    yield hop
    for option in hop.get('unresolved_alternatives') or []:
        for inner in option.get('chain') or []:
            yield from nested_steps(inner)



def merged_gaps(gaps):
    # The gaps of a finding, each sentence once with every step it bears on (3.7, coverage check of the team's 3.6.1
    # reports, CV8: only the first step was kept). 'step' stays the first of them, as in reports before 3.7.
    merged = {}
    for item in gaps:
        entry = merged.setdefault(item['statement'], {'step': item['step'], 'steps': [], 'statement': item['statement']})
        if item['step'] not in entry['steps']:
            entry['steps'].append(item['step'])
    return list(merged.values())



def step_line(item):
    # One alternative of a finding with the step and file it belongs to (3.7, audit of the team's 3.6.1 reports, AU5: they
    # were printed without either, and one step's line read as another's); a line of no step (a lead) as it is.
    if item.get('step') is None:
        return item.get('statement')
    return f"step {item['step']} ({item.get('file')}): {item.get('statement')}"



def gap_line(item):
    # One gap of a finding with the steps it bears on (3.7, coverage check of the team's 3.6.1 reports, CV8).
    # A gap of a report before 3.7 names its first step only, and is shown with that one.
    steps = item.get('steps') or ([item['step']] if item.get('step') is not None else [])
    return f"{item.get('statement')} (step{'s' if len(steps) > 1 else ''} {', '.join(str(s) for s in steps)})" if steps else item.get('statement')



def unique(items, key=None):
    # Items in their first-seen order without repeats; 'key' picks what makes two items the same.
    # Used wherever the same gap or limit would otherwise be printed once per step.
    seen, kept = set(), []
    for item in items:
        mark = key(item) if key else item
        if mark not in seen:
            seen.add(mark)
            kept.append(item)
    return kept



def build_finding(origin):
    # Arrange one candidate's chain, events and sources into the eight parts described above.
    # Only material that the walk already produced is used; nothing is concluded here.
    chain = origin.get('chain') or []
    steps, supporting, against, alternatives, gaps, limits, anomalies, unresolved = [], [], [], [], [], [], [], []
    for number, hop in enumerate(chain):
        name = file_name(hop)
        steps.append({'step': number, 'file': name, 'kind': hop.get('kind'), 'statement': step_statement(hop),
                      'label': hop.get('label'), 'reason_for_label': hop.get('label_basis')})
        if hop.get('kind') != 'stop':
            supporting.append({'step': number, 'file': name, 'kinds_of_evidence': list(hop.get('families') or []),
                               'source_ids': list(hop.get('evidence_refs') or []),
                               'what_this_evidence_can_show': dict(hop.get('capabilities') or {})})
        for item in hop.get('contradictions') or []:
            # 3.7: a conflict is contradicting evidence; an anomaly is listed apart, with what it bears on.
            if item.get('kind') == 'conflict':
                against.append({'step': number, 'file': name, 'kind': 'conflict', 'statement': item.get('text')})
            else:
                anomalies.append({'step': number, 'file': name, 'kind': item.get('kind'), 'bears_on': item.get('bears_on'),
                                  'decides_label': bool(item.get('decides_label')), 'statement': item.get('text')})
        for item in hop.get('not_established') or []:
            unresolved.append({'step': number, 'file': name, 'record': item.get('record'), 'statement': item.get('statement')})
        for text in hop.get('alternatives') or []:
            alternatives.append({'step': number, 'file': name, 'statement': text})
        # The archives an unresolved step could not tell apart are among the step's own alternatives (hop_alternatives);
        # until 3.6 they were listed a second time here. The origins traced for each of them are part of the conclusion,
        # so the gaps and limits of those walks are part of the finding (review of the 3.6 gaps).
        for nested in nested_steps(hop):
            gaps += [{'step': number, 'statement': text} for text in nested.get('missing_evidence') or []]
            limits += list(nested.get('artifact_limits') or [])
    label = origin.get('label')
    # The steps that decide the label: those of the established part of the chain - a lead that follows it is not part of
    # the conclusion (origin_verdict) - and, when the label is not that of any step, the reason the verdict gives for it.
    split = next((i for i, hop in enumerate(chain) if hop.get('kind') == 'association'), None)
    counted = label_steps(chain)
    # The counted steps whose label is the chain's decide it; with none, the steps of the established part that share it (an
    # unknown step, a stop) - as before.
    deciding = ([n for n in counted if chain[n].get('label') == label]
                or weakest_steps(chain[:split] if split else chain, label))
    reasons = unique([chain[number].get('label_basis') or chain[number].get('reason') or ''
                      for number in deciding if number < len(chain)])
    if not deciding and origin.get('label_reason'):
        reasons = [f"{label}: {origin['label_reason']}"]
    lead = origin.get('lead')
    if lead and chain and chain[0].get('kind') != 'association':
        # A lead that follows an established step is listed as an alternative line of inquiry, with its own label.
        alternatives.append({'step': None, 'file': lead.get('file'), 'statement': lead_intro(lead.get('basis'))
                             + str(lead.get('statement')) + (f" Origin of that program: {lead['origin_of_program']}."
                                                             if lead.get('origin_of_program') else '')})
    # 3.7 (audit of the team's 3.6.1 reports, AU5): the same line of two steps is two alternatives, each with its step.
    alternatives = unique(alternatives, key=lambda item: (item['step'], item['statement']))
    return {
        'selected_file': identity(origin),
        'observations': observations(origin),
        'inference': {'conclusion': origin.get('verdict'), 'in_words': origin.get('narrative'), 'steps': steps, 'lead': lead},
        'supporting_evidence': supporting,
        'contradicting_evidence': against,
        'contradicting_evidence_note': None if against else NO_CONTRADICTION,
        'anomalies': anomalies,
        'anomalies_note': None if anomalies else NO_ANOMALY,
        'alternative_explanations': alternatives,
        'alternative_explanations_note': None if alternatives else NO_ALTERNATIVE,
        'limitations': {'evidence_not_available': merged_gaps(gaps),
                        'what_the_evidence_used_cannot_show': unique(limits),
                        'path_history': list(origin.get('path_history_notes') or []),
                        'not_established': unresolved,
                        'where_the_chain_ends': [hop.get('reason') for hop in chain if hop.get('kind') == 'stop' and hop.get('reason')]},
        'confidence': {'label': label, 'decided_by_steps': deciding, 'reasons': reasons,
                       # 3.6.1: what limits the chain besides its steps (an archive whose arrival is not established), and
                       # the steps that count for the label at all - a lead after the established part, or a step that
                       # establishes nothing, does not (the label overview at the top of a report).
                       'label_reason': origin.get('label_reason'),
                       'counted_steps': counted,
                       'rule': LABEL_RULE, 'scale': list(LABEL_ORDER)},
    }



def label_overview(finding):
    # The step(s) that decide a chain's label - each with its file, what it states, why it has its label and the conflicts
    # that made it so - and the label of every step (3.6.1, review of the team's 3.6.0 reports: the top of a report gave the
    # chain's label alone, so a chain whose other steps are well supported read as doubtful throughout). A step that does not
    # count for the chain's label (a lead after the established part, a step that establishes nothing) is marked as such, so
    # that a weaker label there does not seem to contradict the chain's. Built from the finding; nothing is concluded here.
    steps = [step for step in (finding.get('inference') or {}).get('steps') or [] if step.get('kind') != 'stop']
    confidence = finding.get('confidence') or {}
    counted = confidence.get('counted_steps')
    steps = [dict(step, counted=counted is None or step['step'] in counted) for step in steps]
    by_number = {step['step']: step for step in steps}
    conflicts = {}
    for item in finding.get('contradicting_evidence') or []:
        if isinstance(item, dict) and item.get('kind') == 'conflict':
            conflicts.setdefault(item.get('step'), []).append(item.get('statement'))
    deciding = [dict(by_number[number], conflicts=conflicts.get(number, [])) for number in confidence.get('decided_by_steps') or []
                if number in by_number]
    return {'label': confidence.get('label'), 'deciding': deciding, 'reasons': list(confidence.get('reasons') or []),
            'label_reason': confidence.get('label_reason'), 'steps': steps}



def deciding_text(step):
    # One deciding step in words: its number, what it states, the reason for its label and at most three of its conflicts.
    # The text report and the HTML report give the same line; the front end builds it from the same parts of the JSON.
    listed = step.get('conflicts') or []
    shown = ': ' + '; '.join(listed[:3]) + (f' (and {len(listed) - 3} more)' if len(listed) > 3 else '') if listed else ''
    return (f"The label is decided by step {step['step']} ({step['statement']}): {step.get('reason_for_label') or step.get('label')}"
            + shown)



def step_text(step):
    # One step of the per-step list: its number, what it states and its label - marked when it does not count for the chain's.
    # A step without the mark (a finding made before 3.6.1) counts.
    return f"{step['step']} {step['statement']} [{step.get('label')}" + ('' if step.get('counted', True) else ', not counted for the label') + ']'



def overview_lines(finding):
    # The label overview in words, one line each: which step decides the label and why, what else limits it, then every step
    # with its label (only for a chain of more than one step). Shared by the text report and the HTML report; the front end
    # builds the same from the JSON.
    overview = label_overview(finding)
    lines = [deciding_text(step) for step in overview['deciding']]
    if not overview['deciding'] and overview['reasons']:
        lines.append('The label is not that of a step: ' + '; '.join(overview['reasons']))
    elif overview['label_reason'] and overview['deciding']:
        lines.append(f"The chain's label is also limited by this: {overview['label_reason']}")
    if len(overview['steps']) > 1:
        lines.append('Steps: ' + '; '.join(step_text(step) for step in overview['steps']))
    return lines



def check_finding(finding, sources):
    # Consistency of a finding with its source table, as a list of problems (empty when sound):
    # every part is present, every observation and every supporting record points at a listed source.
    problems = [f'part {part!r} is missing' for part in PARTS if part not in finding]
    known = set(sources or {})
    for item in finding.get('observations') or []:
        if not item.get('source_id'):
            problems.append(f"observation {item.get('number')} has no source reference")
        elif item['source_id'] not in known:
            problems.append(f"observation {item.get('number')} points at an unlisted source {item['source_id']}")
    for step in finding.get('supporting_evidence') or []:
        for ident in step.get('source_ids') or []:
            if ident not in known:
                problems.append(f"step {step.get('step')} points at an unlisted source {ident}")
    if not (finding.get('confidence') or {}).get('label'):
        problems.append('no confidence label')
    return problems
