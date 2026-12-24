"""Expert-local machine check for the shared ``vuln-static-audit/v1`` gate."""

from __future__ import annotations

import json
import re

EXPECTED_STATES = (
    'script_eval',
    'command_construct',
    'template_injection',
    'expression_eval',
    'native_exec',
    'other',
)
STATE_RESULTS = {
    'script_eval': ['candidate', 'refuted', 'unresolved'],
    'command_construct': ['candidate', 'refuted', 'unresolved'],
    'template_injection': ['candidate', 'refuted', 'unresolved'],
    'expression_eval': ['candidate', 'refuted', 'unresolved'],
    'native_exec': ['candidate', 'refuted', 'unresolved'],
    'other': ['candidate', 'not_applicable', 'refuted', 'unresolved'],
}
ALL_RESULTS = {'candidate', 'refuted', 'not_applicable', 'unresolved'}
SEMANTIC_UNIT_IDS = (
    'exec-process-boundary',
    'exec-eval-boundary',
    'exec-load-dispatch-boundary',
    'exec-deferred-boundary',
)
SEMANTIC_REPORT_FIELDS = ('sweep_scope', 'sinks_reviewed', 'traced_sinks',
                          'excluded_sinks', 'trace_orphans', 'conclusion')
WEAK_GROUP_TERMS = (
    'source_path', 'source path', 'registration', 'registration family',
    'route family', 'shared scan', 'shared applicability', 'same component',
)
STRONG_GROUP_TERMS = (
    'same handler', 'same servlet', 'same controller', 'same operation',
    'same action', 'same method', 'same service', 'same parser',
)
GENERIC_NEGATIVE_PHRASES = (
    'route family', 'registration family', 'ordinary member',
    'found no user-controlled', 'no user-controlled command or evaluator sink',
)
AUTH_REFUTATION_TERMS = (
    'auth boundary', 'authentication', 'login required', 'session validator',
    'csrf', 'not accessible', 'requires authentication', 'admin only',
)


def problem(code, location, message, pointer='class_state', repair_kind='content'):
    return {'code': code, 'artifact': location, 'pointer': pointer,
            'message': message, 'repair_kind': repair_kind}


def _is_weak_group(conditions):
    if not isinstance(conditions, (list, tuple)) or not conditions:
        return True
    values = [str(value).lower() for value in conditions]
    strong = any(any(term in value for term in STRONG_GROUP_TERMS)
                 for value in values)
    weak = any(any(term in value for term in WEAK_GROUP_TERMS)
               for value in values)
    return weak and not strong


def _exception_ids(group):
    exceptions = group.get('exceptions')
    if not isinstance(exceptions, (list, tuple)):
        return set()
    result = set()
    for item in exceptions:
        if isinstance(item, str):
            result.add(item)
        elif isinstance(item, dict):
            for key in ('coverage_id', 'member_coverage_id', 'point_id'):
                if isinstance(item.get(key), str):
                    result.add(item[key])
    return result


def _negative_semantics(snapshot, rows):
    groups = {group.get('group_id'): group for group in snapshot.get('groups') or []
              if isinstance(group, dict)}
    problems = []
    for index, row in enumerate(rows, 1):
        if row.get('result') not in {'refuted', 'not_applicable'}:
            continue
        reason = str(row.get('class_reason') or '').strip()
        lowered = reason.lower()
        coverage_id = row.get('coverage_id') or f'row-{index}'
        if any(term in lowered for term in GENERIC_NEGATIVE_PHRASES):
            problems.append(problem(
                'expert.generic_negative_reason', 'coverage_matrix.csv',
                f'Row {index} / {coverage_id} needs a concrete handler/action-specific negative reason; '
                'a generic group enumeration is not enough.',
                pointer='class_reason'))
        if any(term in lowered for term in AUTH_REFUTATION_TERMS) and not re.search(
            r'\bnot\s+(?:a\s+|as\s+)?refutation\b|\brecorded\s+only\s+as\b', lowered
        ):
            problems.append(problem(
                'expert.auth_as_refutation', 'coverage_matrix.csv',
                f'Row {index} / {coverage_id} records access control semantics as a negative result. '
                'Keep the source-to-sink candidate and move auth to auth_precondition/blocking_controls.',
                pointer='class_reason'))
        group = groups.get(row.get('group_id'))
        if group and _is_weak_group(group.get('equivalence_conditions')):
            if coverage_id not in _exception_ids(group):
                problems.append(problem(
                    'expert.weak_group_negative', 'coverage_matrix.csv',
                    f'Row {index} / {coverage_id} inherits a negative group result from a weak '
                    'source/configuration/route relationship; prove the same concrete handler/operation '
                    'or split an exception trace.',
                    pointer='/group_id'))
            elif row.get('trace_ref') == group.get('trace_ref'):
                problems.append(problem(
                    'expert.exception_trace_not_split', 'coverage_matrix.csv',
                    f'Row {index} / {coverage_id} is a group exception but still reuses the group trace; '
                    'it must have its own candidate or counterexample trace.',
                    pointer='/trace_ref'))
    return problems


ENTRY_SOURCE_FIELDS = ('source_path', 'source_ref', 'source_location')
CLOSED_ENTRY_RESULTS = {'candidate', 'refuted', 'not_applicable'}


def _baseline_for_row(snapshot, row):
    baseline = snapshot.get('baseline') or {}
    identity = f"{row.get('baseline_key')}|{row.get('baseline_identifier')}"
    return baseline.get(identity) if isinstance(baseline, dict) else None


def _member_binding(group, coverage_id):
    if not isinstance(group, dict):
        return None
    bindings = group.get('member_bindings')
    if isinstance(bindings, dict):
        return bindings.get(coverage_id)
    if isinstance(bindings, (list, tuple)):
        for binding in bindings:
            if isinstance(binding, dict) and binding.get('coverage_id') == coverage_id:
                return {key: value for key, value in binding.items() if key != 'coverage_id'}
    return None


def _baseline_source_path(baseline):
    row = baseline.get('row') if isinstance(baseline.get('row'), dict) else {}
    for field in ENTRY_SOURCE_FIELDS:
        value = str(row.get(field) or '').strip()
        if value:
            return value
    return ''


def _is_concrete_symbol(value, evidence_refs=None):
    text = str(value or '').strip()
    if not text:
        return False
    if text in {str(ref).strip() for ref in evidence_refs or []}:
        return True
    if '/' in text or '\\' in text or '::' in text or '#' in text or ':' in text:
        return True
    # Canonical namespaces are one language-independent concrete form. A bare file stem or class
    # simple name is intentionally insufficient: it cannot distinguish same-name handlers.
    return bool(text == text.strip() and not any(char.isspace() for char in text)
                and '.' in text and len(text) > 3)


def _trace_text(trace):
    if not isinstance(trace, dict):
        return ''
    pieces = []
    for hop in trace.get('hops') or []:
        if isinstance(hop, dict):
            pieces.extend((hop.get('location'), hop.get('action')))
    return '\n'.join(str(value or '') for value in pieces)


def _entry_binding_semantics(snapshot, rows):
    """Require each closed interface conclusion to retain its canonical baseline anchor.

    This rule is language-agnostic. It prevents a common static-audit failure mode: resolving a
    route by a file stem/simple symbol, taking the first file-search match, and then applying that
    implementation to an unrelated baseline identity.
    """
    groups = {group.get('group_id'): group for group in snapshot.get('groups') or []
              if isinstance(group, dict)}
    traces = {trace.get('trace_id'): trace for trace in snapshot.get('traces') or []
              if isinstance(trace, dict)}
    problems = []
    for index, row in enumerate(rows, 1):
        if row.get('result') not in CLOSED_ENTRY_RESULTS:
            continue
        coverage_id = row.get('coverage_id') or f'row-{index}'
        baseline = _baseline_for_row(snapshot, row)
        if baseline is None:
            # The shared gate separately checks baseline identity provenance. The expert-local
            # check only enforces canonical resolution when the host has supplied its raw row.
            continue
        baseline_row = baseline.get('row') if isinstance(baseline.get('row'), dict) else {}
        group = groups.get(row.get('group_id'))
        binding = _member_binding(group, coverage_id)
        path = 'coverage_matrix.csv'
        if not isinstance(binding, dict):
            problems.append(problem(
                'expert.entry_binding_missing', path,
                f'Row {index} / {coverage_id} must have an object member binding with '
                'source_anchor, resolved_entry, resolution_evidence_refs, and candidate_match_count.',
                pointer='/group_id'))
            continue
        source_path = _baseline_source_path(baseline)
        anchor = str(binding.get('source_anchor') or '').strip()
        if source_path:
            if anchor != source_path:
                problems.append(problem(
                    'expert.entry_binding_source_anchor', path,
                    f'Row {index} / {coverage_id} source_anchor must copy the baseline source locator '
                    f'{source_path!r} instead of {anchor!r}.',
                    pointer='/group_id'))
        elif not anchor:
            problems.append(problem(
                'expert.entry_binding_source_anchor', path,
                f'Row {index} / {coverage_id} has no source_anchor; a baseline without a source_path '
                'must still be bound to a concrete entry/config locator.',
                pointer='/group_id'))
        resolved_entry = str(binding.get('resolved_entry') or '').strip()
        resolution_refs = binding.get('resolution_evidence_refs') or []
        if not _is_concrete_symbol(resolved_entry, resolution_refs):
            problems.append(problem(
                'expert.entry_binding_resolved_entry', path,
                f'Row {index} / {coverage_id} resolved_entry must be a canonical namespace, source '
                'locator, or exact evidence ref; a file stem or simple name is insufficient.',
                pointer='/group_id'))
        if not isinstance(resolution_refs, (list, tuple)) or not resolution_refs:
            problems.append(problem(
                'expert.entry_binding_resolution_evidence', path,
                f'Row {index} / {coverage_id} must cite the observation that resolved the baseline '
                'row to this concrete entry implementation.',
                pointer='/group_id'))
        match_count = binding.get('candidate_match_count')
        if not isinstance(match_count, int) or match_count < 1:
            problems.append(problem(
                'expert.entry_binding_match_count', path,
                f'Row {index} / {coverage_id} candidate_match_count must record how many concrete '
                'search matches were found before disambiguation.',
                pointer='/group_id'))
        elif match_count > 1:
            disambiguation = binding.get('disambiguation')
            if not isinstance(disambiguation, dict) or not str(
                    disambiguation.get('method') or '').strip():
                problems.append(problem(
                    'expert.entry_binding_ambiguous_match', path,
                    f'Row {index} / {coverage_id} found {match_count} matches; it must explain the '
                    'canonical disambiguation method or remain unresolved.',
                    pointer='/group_id'))
            else:
                dis_refs = disambiguation.get('evidence_refs')
                if not isinstance(dis_refs, (list, tuple)) or not dis_refs:
                    problems.append(problem(
                        'expert.entry_binding_ambiguous_match', path,
                        f'Row {index} / {coverage_id} found {match_count} matches but did not cite '
                        'the evidence used to select the canonical implementation.',
                        pointer='/group_id'))
        baseline_text = '\n'.join(str(value or '') for value in baseline_row.values())
        entry_source_locator = binding.get('resolved_entry_source_locator')
        if resolved_entry and resolved_entry not in baseline_text and not _is_concrete_symbol(
                entry_source_locator, resolution_refs):
            problems.append(problem(
                'expert.entry_binding_provenance', path,
                f'Row {index} / {coverage_id} resolved_entry is not present in the accepted baseline '
                'row and has no concrete resolved_entry_source_locator.',
                pointer='/group_id'))
        trace = traces.get(row.get('trace_ref'))
        trace_text = _trace_text(trace)
        if anchor and anchor not in trace_text:
            problems.append(problem(
                'expert.entry_trace_source_anchor', path,
                f'Row {index} / {coverage_id} trace must retain the baseline source_anchor.',
                pointer='/trace_ref'))
        if resolved_entry and resolved_entry not in trace_text:
            problems.append(problem(
                'expert.entry_trace_resolved_entry', path,
                f'Row {index} / {coverage_id} trace must retain the canonical resolved_entry.',
                pointer='/trace_ref'))
        if isinstance(trace, dict) and len(trace.get('hops') or []) < 2:
            problems.append(problem(
                'expert.entry_trace_shallow', path,
                f'Row {index} / {coverage_id} needs at least two trace hops: the accepted baseline '
                'anchor and the concrete implementation/action that supports the closed result.',
                pointer='/trace_ref'))
    return problems



ENGINE_IDENTITY_STATES = {'script_eval', 'template_injection', 'expression_eval'}
REQUEST_TRIGGER_STYLES = {'request', 'stateful', 'race'}
HTTP_REQUEST_LINE = re.compile(r'^([A-Z][A-Z0-9_-]*)\s+(\S+)\s+HTTP/(\d)(?:\.(\d))?\s*$')
REQUEST_FILE_NAME = re.compile(r'^request(?:_\d+)?\.burp$')
TRIGGER_UNSPECIFIED_TERMS = {
    'placeholder remains', 'placeholder text', 'because the output is truncated',
    'because the output was truncated', 'not yet determined', 'tbd', 'todo',
}


def _is_valid_http_request(text):
    lines = [line for line in text.replace('\r\n', '\n').split('\n') if line]
    return bool(lines and HTTP_REQUEST_LINE.match(lines[0].strip()))


def _is_not_request_marker(text):
    stripped = text.lstrip()
    return stripped.startswith('not_request_triggerable')


def _locator_found(locator, text):
    if not isinstance(locator, str) or not locator:
        return False
    pattern = r'(?<![A-Za-z0-9_])' + re.escape(locator) + r'(?=$|[\s&=:/>",\'\]])'
    return re.search(pattern, text) is not None


def _trigger_semantics(point_id, documents):
    path = f'points/{point_id}/trigger.md'
    text = documents.get(path)
    if not isinstance(text, str) or not text:
        return []
    problems = []
    lowered = text.lower()
    for term in TRIGGER_UNSPECIFIED_TERMS:
        if term in lowered:
            problems.append(problem(
                'expert.trigger_placeholder', path,
                f'trigger.md contains unresolved delivery language {term!r}; '
                'replace it with the real trigger, state, or control precondition.',
                pointer='$'))
            break
    for field in (
            'trigger_style:', 'trigger_preconditions:', 'request_sequence:',
            'environment_requirements:', 'authorization_requirements:',
            'side_effect_requirements:', 'state_setup:'):
        if field not in text:
            continue
        tail = text.split(field, 1)[1]
        next_field = re.search(r'^[A-Za-z][A-Za-z0-9_]*:', tail, re.MULTILINE)
        value = (tail[:next_field.start()] if next_field else tail).strip()
        if not value or value.lower() in {'unknown', 'tbd', 'todo'}:
            problems.append(problem(
                'expert.trigger_empty_field', path,
                f'trigger field {field.rstrip(":")} must have a concrete value.',
                pointer=field.rstrip(':')))
    return problems


def _is_concrete_evidence_locator(value, evidence_refs):
    """Return whether an attribution cites evidence, a source location, or a scoped miss."""
    text = str(value or '').strip()
    if not text:
        return False
    if text in {str(ref).strip() for ref in evidence_refs or []}:
        return True
    if text.lower().startswith('not_found:'):
        return bool(text[len('not_found:'):].strip())
    return bool('/' in text or '\\' in text or ':' in text or '#' in text)


def _execution_identity_semantics(point_id, state, point):
    if state not in ENGINE_IDENTITY_STATES:
        return []
    execution = point.get('execution_identity')
    if not isinstance(execution, dict):
        return [problem(
            'expert.execution_identity_missing', f'points/{point_id}/point.json',
            f'Candidate {point_id!r} with class_state={state!r} needs a machine-readable execution_identity.',
            pointer='/execution_identity')]
    problems = []
    for field in ('name', 'version', 'dialect'):
        if not isinstance(execution.get(field), str) or not execution.get(field).strip():
            problems.append(problem(
                f'expert.execution_identity_{field}', f'points/{point_id}/point.json',
                f'execution_identity.{field} must be concrete for {state!r}.',
                pointer=f'/execution_identity/{field}'))
    control = execution.get('interceptor_or_normalizer')
    if not isinstance(control, dict):
        problems.append(problem(
            'expert.execution_identity_control', f'points/{point_id}/point.json',
            'engine interception or normalization evidence must be an object.',
            pointer='/execution_identity/interceptor_or_normalizer'))
    else:
        for field in ('location', 'state', 'evidence_refs'):
            if not control.get(field):
                problems.append(problem(
                    f'expert.execution_identity_control_{field}', f'points/{point_id}/point.json',
                    f'interceptor_or_normalizer.{field} must be concrete.',
                    pointer=f'/execution_identity/interceptor_or_normalizer/{field}'))
    refs = execution.get('evidence_refs')
    if not isinstance(refs, (list, tuple)) or not refs:
        problems.append(problem(
            'expert.execution_identity_evidence', f'points/{point_id}/point.json',
            'engine identity must cite at least one static evidence reference.',
            pointer='/execution_identity/evidence_refs'))
    attribution = execution.get('attribution')
    if not isinstance(attribution, dict):
        problems.append(problem(
            'expert.execution_identity_attribution', f'points/{point_id}/point.json',
            'engine identity needs a three-evidence attribution map.',
            pointer='/execution_identity/attribution'))
    else:
        for field in ('engine_identity', 'engine_version', 'dialect_or_call_form'):
            value = attribution.get(field)
            if not _is_concrete_evidence_locator(value, refs):
                problems.append(problem(
                    f'expert.execution_identity_attribution_{field}', f'points/{point_id}/point.json',
                    f'attribution.{field} must cite a concrete evidence location/ref or a scoped not_found search.',
                    pointer=f'/execution_identity/attribution/{field}'))
    return problems


def _multipart_boundary(content_type, body):
    marker = re.search(r'boundary=((?:"[^"]+")|[^;\s]+)', content_type or '')
    if not marker:
        return '', False
    boundary = marker.group(1).strip('"')
    opens = body.find(f'--{boundary}')
    closes = body.find(f'--{boundary}--')
    return boundary, opens >= 0 and closes >= 0


def _raw_request_parts(text):
    normalized = text.replace('\r\n', '\n')
    lines = normalized.split('\n')
    blank = next((index for index, line in enumerate(lines) if not line.strip()), len(lines))
    headers = lines[:blank]
    body = '\n'.join(lines[blank + 1:])
    header_map = {}
    for line in headers[1:]:
        if ':' not in line:
            continue
        name, value = line.split(':', 1)
        header_map[name.strip().lower()] = value.strip()
    return {'line': headers[0] if headers else '', 'headers': header_map, 'body': body}


def _request_semantics(point_id, point, documents):
    inputs = point.get('controlled_inputs')
    if not isinstance(inputs, (list, tuple)) or not inputs:
        return [problem(
            'expert.controlled_inputs_missing', f'points/{point_id}/point.json',
            f'Candidate {point_id!r} needs machine-readable controlled_inputs for dynamic validation.',
            pointer='/controlled_inputs')]
    problems = []
    normalized = []
    found_inputs = set()
    for index, controlled_input in enumerate(inputs, 1):
        if not isinstance(controlled_input, dict) or not controlled_input.get('name'):
            problems.append(problem(
                'expert.controlled_input_contract', f'points/{point_id}/point.json',
                'Each controlled input needs a nonempty name and concrete request locator metadata.',
                pointer=f'/controlled_inputs/{index}'))
            continue
        normalized.append(controlled_input)
    request_paths = sorted(
        path for path, _ in documents.items()
        if path.startswith(f'points/{point_id}/')
        and REQUEST_FILE_NAME.match(path.rsplit('/', 1)[-1])
    )
    if not request_paths:
        return problems
    declared_files = point.get('burp_request_file')
    submitted_names = [path.rsplit('/', 1)[-1] for path in request_paths]
    if not isinstance(declared_files, (list, tuple)) or sorted(declared_files) != submitted_names:
        problems.append(problem(
            'expert.request_file_inventory', f'points/{point_id}/point.json',
            '/burp_request_file',
            f'Declared request files {declared_files!r} do not match submitted files {submitted_names!r}.'))

    trigger_style = str(point.get('trigger_style') or '').lower()
    if trigger_style == 'stateful' and len(request_paths) < 2:
        problems.append(problem(
            'expert.stateful_request_sequence_missing', f'points/{point_id}/point.json',
            '/burp_request_file',
            'A stateful candidate needs separate setup and trigger request files; '
            'an empty or single request cannot establish prior business state.'))
    for path in request_paths:
        text = documents.get(path, '')
        if _is_not_request_marker(text):
            if trigger_style in REQUEST_TRIGGER_STYLES:
                problems.append(problem(
                    'expert.request_style_contradiction', path,
                    f'trigger_style={trigger_style!r} cannot point to a not_request_triggerable file.'))
            for input_index, controlled_input in enumerate(normalized, 1):
                if controlled_input.get('required', True):
                    locator = controlled_input.get('request_locator') or controlled_input.get('name')
                    if _locator_found(locator, text):
                        found_inputs.add(input_index)
            continue
        if not _is_valid_http_request(text):
            problems.append(problem(
                'expert.request_line_invalid', path,
                'A request-triggerable candidate must start with a parseable raw HTTP request line.',
                pointer='$', repair_kind='content'))
            continue
        request = _raw_request_parts(text)
        content_type = request['headers'].get('content-type', '')
        body = request['body']
        lowered_body = body.strip().lower()
        is_multipart = 'multipart' in content_type
        is_xml = 'xml' in content_type or lowered_body.startswith('<')
        is_json = 'json' in content_type or (lowered_body.startswith('{') and lowered_body.endswith('}'))
        if is_multipart:
            boundary, complete = _multipart_boundary(content_type, body)
            if not boundary:
                problems.append(problem(
                    'expert.multipart_boundary_missing', path,
                    'A multipart request must declare a concrete or explicitly delegated boundary.',
                    pointer='/headers/content-type'))
            elif not complete:
                problems.append(problem(
                    'expert.multipart_body_incomplete', path,
                    f'multipart body is missing an opener or closing marker for boundary {boundary!r}.',
                    pointer='$'))
        elif is_xml:
            try:
                import xml.etree.ElementTree as ElementTree
            except ImportError as error:
                problems.append(problem(
                    'expert.xml_checker_unavailable', path,
                    f'XML validation is unavailable in this runtime: {error}',
                    pointer='$', repair_kind='runtime'))
            else:
                try:
                    ElementTree.fromstring(body)
                except ElementTree.ParseError as error:
                    problems.append(problem(
                        'expert.xml_body_invalid', path,
                        f'XML request body is not structurally valid: {error}.',
                        pointer='$'))
                except ImportError as error:
                    problems.append(problem(
                        'expert.xml_checker_unavailable', path,
                        f'XML validation is unavailable in this runtime: {error}',
                        pointer='$', repair_kind='runtime'))
                else:
                    soap_like = bool(re.search(r'<(?:\w+:)?Envelope\b', body)
                                     or re.search(r'<(?:\w+:)?Body\b', body))
                    if soap_like and not (re.search(r'<(?:\w+:)?Envelope\b', body)
                                           and re.search(r'<(?:\w+:)?Body\b', body)):
                        problems.append(problem(
                            'expert.soap_structural_incomplete', path,
                            'a consumed SOAP request needs a complete Envelope and Body, not just a single placeholder element.',
                            pointer='$'))
        elif is_json:
            try:
                json.loads(body)
            except json.JSONDecodeError as error:
                problems.append(problem(
                    'expert.json_body_invalid', path,
                    f'JSON request body is not structurally valid: {error}.',
                    pointer='$'))
        if ((is_multipart or is_xml or is_json
                or 'application/x-www-form-urlencoded' in content_type)
                and not body.strip()):
            problems.append(problem(
                'expert.request_body_missing', path,
                'a request file with a body content type needs a nonempty request body.',
                pointer='$'))
        body_parts = {'form', 'urlencoded', 'json', 'xml', 'multipart', 'soap',
                      'form_part', 'file_part', 'body', 'binary', 'native',
                      'xml_element', 'xml_attribute'}
        for input_index, controlled_input in enumerate(normalized, 1):
            if not controlled_input.get('required', True) or input_index in found_inputs:
                continue
            locator = controlled_input.get('request_locator') or controlled_input.get('name')
            part = str(controlled_input.get('request_part') or '').lower()
            if part in {'query', 'url', 'path'}:
                target_area = request['line']
            elif part in {'header', 'cookie'}:
                target_area = '\n'.join(f'{name}: {value}' for name, value in request['headers'].items())
            elif part in body_parts:
                target_area = body
            else:
                target_area = text
            if _locator_found(locator, target_area):
                found_inputs.add(input_index)
    for input_index, controlled_input in enumerate(normalized, 1):
        if controlled_input.get('required', True) and input_index not in found_inputs:
            locator = controlled_input.get('request_locator') or controlled_input.get('name')
            problems.append(problem(
                'expert.request_input_missing', f'points/{point_id}/point.json',
                f'Request files do not declare controlled input locator {locator!r}; '
                'supply the name and query/header/body/multipart location without inventing runtime state.',
                pointer=f'/controlled_inputs/{controlled_input.get("name", "<unnamed>")}'))
    return problems



def _semantic_sink_coverage_semantics(snapshot):
    """Check the expert-owned sink-class denominator, not one representative sink."""
    policy = snapshot.get('coverage_policy') or {}
    if policy.get('unit') != 'semantic_unit':
        return []
    expected = tuple(policy.get('required_sub_item_ids') or ())
    if expected != SEMANTIC_UNIT_IDS:
        return [problem(
            'expert.semantic_catalog_mismatch', 'coverage_matrix.csv',
            f'Frozen semantic catalog is {expected!r}; expected {SEMANTIC_UNIT_IDS!r}.',
            pointer='/sub_item_id')]
    rows = snapshot.get('rows') or []
    by_unit = {}
    for index, row in enumerate(rows, 1):
        unit = row.get('sub_item_id')
        if unit in by_unit:
            return [problem(
                'expert.semantic_duplicate', 'coverage_matrix.csv',
                f'Semantic unit {unit!r} appears in rows {by_unit[unit]} and {index}; '
                'each required unit has exactly one row.',
                pointer='/sub_item_id')]
        by_unit[unit] = index
    if set(by_unit) != set(expected):
        return [problem(
            'expert.semantic_row_set', 'coverage_matrix.csv',
            f'Matrix units are {sorted(set(by_unit))!r}; required units are {list(expected)!r}.',
            pointer='/sub_item_id')]

    report = str((snapshot.get('documents') or {}).get('analysis_report.md') or '')
    problems = []
    for row_index, unit in enumerate(expected):
        row = rows[by_unit[unit] - 1]
        matches = re.findall(
            rf'^### semantic_unit: {re.escape(unit)}\s*$', report, re.MULTILINE)
        if len(matches) != 1:
            problems.append(problem(
                'expert.semantic_report_section', 'analysis_report.md',
                f'Semantic unit {unit!r} must have exactly one `### semantic_unit:` report section.',
                pointer=f'/Semantic sink coverage/{unit}'))
            continue
        start = report.index(f'### semantic_unit: {unit}')
        next_match = re.search(r'^### semantic_unit: ', report[start + 1:], re.MULTILINE)
        body = report[start + 1:start + 1 + next_match.start()] if next_match else report[start + 1:]
        values = {}
        for field in SEMANTIC_REPORT_FIELDS:
            match = re.search(rf'^{field}:\s*(.*?)\s*$', body, re.MULTILINE)
            if match is None or not match.group(1).strip():
                problems.append(problem(
                    f'expert.semantic_report_{field}', 'analysis_report.md',
                    f'Semantic unit {unit!r} lacks a concrete {field}.',
                    pointer=f'/Semantic sink coverage/{unit}/{field}'))
            else:
                values[field] = match.group(1).strip()
        try:
            reviewed = int(values.get('sinks_reviewed', ''))
            traced = int(values.get('traced_sinks', ''))
            excluded = int(values.get('excluded_sinks', ''))
            orphans = int(values.get('trace_orphans', ''))
        except ValueError:
            problems.append(problem(
                'expert.semantic_report_counts', 'analysis_report.md',
                f'Semantic unit {unit!r} must use integer counts for sinks_reviewed, '
                'traced_sinks, excluded_sinks and trace_orphans.',
                pointer=f'/Semantic sink coverage/{unit}'))
        else:
            counts = (reviewed, traced, excluded, orphans)
            if any(value < 0 for value in counts) or (
                    traced + excluded + orphans != reviewed):
                problems.append(problem(
                    'expert.semantic_report_count_domain', 'analysis_report.md',
                    f'Semantic unit {unit!r} must satisfy '
                    'sinks_reviewed = traced_sinks + excluded_sinks + trace_orphans '
                    f'with nonnegative counts; got reviewed={reviewed}, traced={traced}, '
                    f'excluded={excluded}, orphans={orphans}.',
                    pointer=f'/Semantic sink coverage/{unit}'))
            if values.get('conclusion') == 'candidate' and traced < 1:
                problems.append(problem(
                    'expert.semantic_candidate_not_traced', 'analysis_report.md',
                    f'Semantic unit {unit!r} declares candidate but traced_sinks={traced}.',
                    pointer=f'/Semantic sink coverage/{unit}/traced_sinks'))
            if orphans != 0 and row.get('result') != 'unresolved':
                problems.append(problem(
                    'expert.semantic_trace_orphans', 'analysis_report.md',
                    f'Semantic unit {unit!r} still has {orphans} reverse-trace orphans '
                    'but reports a closed result.',
                    pointer=f'/Semantic sink coverage/{unit}/trace_orphans'))
        conclusion = values.get('conclusion')
        if conclusion and conclusion != row.get('result'):
            problems.append(problem(
                'expert.semantic_result_mismatch', 'analysis_report.md',
                f'Semantic unit {unit!r} report conclusion {conclusion!r} does not match '
                f'matrix result {row.get("result")!r}.',
                pointer='/result'))
    return problems


def check(snapshot):
    rows = snapshot.get('rows') or []
    points = snapshot.get('points') or {}
    rows_by_point = {}
    for row in rows:
        for point_id in row.get('point_ids') or []:
            rows_by_point.setdefault(point_id, []).append(row)
    problems = []
    for index, row in enumerate(rows, 1):
        state = row.get('class_state')
        if state not in EXPECTED_STATES:
            problems.append(problem(
                'expert.class_state_domain', 'coverage_matrix.csv',
                f'Row {index} uses invalid {snapshot.get("expert_id", "static expert")} '
                f'class_state {state!r}; expected one of {sorted(EXPECTED_STATES)}.'))
            continue
        allowed = STATE_RESULTS.get(state, ALL_RESULTS)
        result = row.get('result')
        if result not in allowed:
            problems.append(problem(
                'expert.class_state_result', 'coverage_matrix.csv',
                f'Row {index} class_state={state!r} cannot yield result={result!r}; allowed {sorted(allowed)}.'))
        reason = row.get('class_reason')
        if row.get('result') in {'not_applicable', 'unresolved'} and (
                not reason or reason.strip().lower() in {'unknown', 'not analyzed'}):
            problems.append(problem(
                'expert.class_reason', 'coverage_matrix.csv',
                f'Row {index} needs a concrete class-specific reason.',
                pointer='class_reason'))
    documents = snapshot.get('documents') or {}
    problems.extend(_negative_semantics(snapshot, rows))
    problems.extend(_semantic_sink_coverage_semantics(snapshot))
    if (snapshot.get('coverage_policy') or {}).get('unit') != 'semantic_unit':
        problems.extend(_entry_binding_semantics(snapshot, rows))
    for point_id, point in points.items():
        point_state = point.get('expert_class_state')
        if point_state not in EXPECTED_STATES:
            problems.append(problem(
                'expert.point_class_state_domain', f'points/{point_id}/point.json',
                f'Candidate {point_id!r} uses invalid class_state {point_state!r}.'))
            continue
        row_states = {row.get('class_state') for row in rows_by_point.get(point.get('point_id', point_id), [])}
        if not row_states or not row_states.issubset({point_state}):
            problems.append(problem(
                'expert.point_class_state_mismatch', f'points/{point_id}/point.json',
                f'Candidate {point_id!r} class_state {point_state!r} does not match matrix rows {sorted(row_states)!r}.',
                pointer='/expert_class_state'))
        if point.get('coverage_status') == 'candidate' and point.get('state') == 'included':
            problems.extend(_trigger_semantics(point_id, documents))
            problems.extend(_execution_identity_semantics(point_id, point_state, point))
            problems.extend(_request_semantics(point_id, point, documents))
    return problems


def _load_out_dir_snapshot(out_dir):
    import csv
    from pathlib import Path

    root = Path(out_dir)
    rows = []
    matrix_path = root / 'coverage_matrix.csv'
    if matrix_path.is_file():
        with matrix_path.open(encoding='utf-8') as handle:
            for row in csv.DictReader(handle):
                for list_key in ('point_ids', 'gap_ids', 'evidence_refs'):
                    raw = (row.get(list_key) or '').strip()
                    if raw.startswith('['):
                        try:
                            row[list_key] = json.loads(raw)
                        except json.JSONDecodeError:
                            pass
                rows.append(row)
    reconcil = {}
    rec_path = root / 'coverage_reconciliation.json'
    if rec_path.is_file():
        reconcil = json.loads(rec_path.read_text(encoding='utf-8'))
    points, documents = {}, {}
    for path in sorted(root.rglob('*')):
        if not path.is_file():
            continue
        rel = path.relative_to(root).as_posix()
        text = path.read_text(encoding='utf-8', errors='replace')
        documents[rel] = text
        if rel.startswith('points/') and rel.endswith('/point.json'):
            points[path.parent.name] = json.loads(text)
    return {
        'expert_id': 'vuln_code_exec',
        'rows': rows,
        'groups': reconcil.get('groups') or [],
        'points': points,
        'documents': documents,
        'coverage_policy': {'version': 1, 'unit': 'semantic_unit', 'required_sub_item_ids': list(SEMANTIC_UNIT_IDS)},
    }


if __name__ == '__main__':
    import sys

    if len(sys.argv) < 2:
        print(json.dumps({'ok': False, 'error': 'usage: static_audit_check.py <out_dir>'}))
        sys.exit(2)
    issues = check(_load_out_dir_snapshot(sys.argv[1]))
    print(json.dumps({'ok': not issues, 'problem_count': len(issues), 'problems': issues}, ensure_ascii=False, indent=2))
    sys.exit(0 if not issues else 1)
