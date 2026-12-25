"""Freeze wire criterion identities per session while preserving original work contracts."""

from copy import deepcopy
import re

from plumb.kernel.assigned_inputs import research_schema
from plumb.kernel.audit_citations import citation_contract
from plumb.kernel.goal_review import is_goal_review, restrict_schema
from plumb.kernel.work_dependencies import material_requests_allowed

_SAFE_REFERENCE_ID = re.compile(r'[A-Za-z0-9][A-Za-z0-9_-]{0,100}')


REQUEST_SECTIONS = ('material_dependencies', 'prerequisite_requests', 'external_input_requests',
                    'runtime_prerequisite_gaps', 'host_control_waits')


class DeliveryIdentityError(ValueError):
    """Keep request errors out of coverage-only author correction and syntax repair."""

    def __init__(self, path, code, message):
        super().__init__(f'{path} {message}')
        self.diagnostic = {'path': path, 'code': code, 'message': str(self)}


def session_contract(work):
    if work.operation not in ('read', 'research'):
        return {'delivery_contract_version': 1, 'acceptance_items': ()}
    # Deployment remains delivery/v3 so its files use immutable artifact staging.  Its
    # author-facing required set is narrowed separately in schema_for_session to a compact
    # business envelope; protocol-only inventories may be omitted by the model.
    return {'delivery_contract_version': 3,
            'acceptance_items': tuple({'id': f'c{index}', 'text': text}
                                      for index, text in enumerate(work.acceptance, 1))}


def _is_deployment_author(work):
    return (work.expert_id == 'deployment_engineer'
            and not work.exit_review_for
            and getattr(work, 'acceptance_scope', 'research') != 'delivery_repair')


def next_delivery_round(store, work):
    sessions = store._repo.list_collection('sessions', work_order_id=work.work_order_id)
    return max((body.get('delivery_round', 0) for _, body, _ in sessions), default=0) + 1


def submitted_output(delivery, *, contract_version=None):
    """The internal criterion projection is never an author's v2 submission."""
    if delivery.get('correction_provenance'):
        return delivery['corrected_output']
    version = delivery.get('delivery_contract_version', contract_version if contract_version is not None else 1)
    original = delivery.get('raw_output')
    if original is None and delivery.get('raw_output_elided'):
        original = delivery.get('output')
    if original is not None:
        return original
    if version >= 2:
        raise ValueError('Original delivery/v2 output is unavailable; '
                         'the internal projection cannot be audited as submitted.')
    return delivery['output']


def schema_for_session(work, session, *, store=None):
    schema = deepcopy(research_schema(work))
    from plumb.kernel.external_input import requests_allowed
    from plumb.kernel.runtime_prerequisites import runtime_gaps_allowed

    if session.delivery_contract_version >= 3:
        from plumb.contracts.host_wait import HOST_WAIT_FIELD

        schema['properties']['host_control_waits'] = deepcopy(HOST_WAIT_FIELD)
        schema['required'].append('host_control_waits')
        if not requests_allowed(work):
            schema['properties']['host_control_waits']['maxItems'] = 0
    if not requests_allowed(work):
        schema['properties']['external_input_requests']['maxItems'] = 0
    if not runtime_gaps_allowed(work):
        schema['properties']['runtime_prerequisite_gaps']['maxItems'] = 0
    if session.delivery_contract_version < 2:
        for name in ('artifact_refs', 'prerequisite_requests', 'runtime_prerequisite_gaps'):
            schema['properties'].pop(name, None)
            if name in schema['required']:
                schema['required'].remove(name)
        return schema
    schema['description'] = f'delivery/v{session.delivery_contract_version}'
    if session.delivery_contract_version >= 3:
        _staged_artifact_schema(schema, work)
    identifiers = [row['id'] for row in session.acceptance_items]
    properties = schema['properties']
    if not material_requests_allowed(work, store):
        properties['material_dependencies']['maxItems'] = 0
        properties['material_dependencies']['description'] = (
            'This assigned-evidence work cannot receive upstream analysis. Return []; '
            'describe missing original evidence in open_items and unmet/unresolved coverage '
            'for Lead action, without claiming the missing criteria are met.')
    properties['work_order_id']['enum'] = [work.work_order_id]
    properties['goal_coverage']['items']['properties']['criterion_id']['enum'] = identifiers
    _request_id_schema(properties, work, identifiers)
    _exit_schema(properties, work)
    return restrict_schema(schema, work) if is_goal_review(work) else schema


def _staged_artifact_schema(schema, work):
    # v3 selects immutable staging receipts. Keep older contracts permissive rather than
    # retroactively removing their inline artifact channel through the shared schema.
    schema['properties']['artifacts']['maxItems'] = 0
    schema['properties']['artifacts']['description'] = (
        'Staged contract: final files must already be submitted through the artifact '
        'staging tools and selected through artifact_refs; return [] here.')
    if _is_deployment_author(work):
        schema['description'] += '; deployment-business compact envelope'
        schema['required'] = ['work_order_id', 'status', 'goal_coverage', 'artifact_refs']
        schema['properties']['artifact_refs']['description'] = (
            'Selected immutable deployment receipts from this logical delivery. '
            'Protocol-only arrays may be omitted when inapplicable or empty.')


def _request_id_schema(properties, work, identifiers):
    for key in REQUEST_SECTIONS:
        if key not in properties:
            continue
        fields = properties[key]['items']['properties']
        fields['criterion_ids']['items']['enum'] = identifiers
        fields['criterion_ids']['uniqueItems'] = True
        fields['criterion_ids']['description'] = 'Unique frozen IDs of affected unmet/unresolved criteria.'
        if 'exit_gate_item_ids' not in fields:
            continue
        exits = fields['exit_gate_item_ids']
        exits['uniqueItems'] = True
        exits['description'] = 'Unique frozen IDs of affected unmet/unresolved exit items.'
        items = (work.expert_exit_gate or {}).get('items', ())
        if items:
            exits['items']['enum'] = [item['id'] for item in items]
        else:
            exits['maxItems'] = 0
            exits['description'] = (
                'This work order has no active manual exit_gate items; return [] here '
                '(do not cite AGENTS.md exit-gate IDs such as g1/g2/g3).')


def _exit_schema(properties, work):
    coverage = properties['exit_gate_coverage']['items']['properties']
    if work.expert_exit_gate:
        coverage['gate_id']['enum'] = [work.expert_exit_gate['id']]
        coverage['item_id']['enum'] = [item['id'] for item in work.expert_exit_gate['items']]
    if not work.exit_review_for:
        return
    for name in ('findings', 'evidence_produced', 'artifacts', 'artifact_refs'):
        properties[name]['maxItems'] = 0
    coverage['artifact_paths']['maxItems'] = 0
    contract = citation_contract(work)
    coverage['evidence_refs']['description'] = (contract['rule'] + ' Collected artifact IDs: '
                                               + ', '.join(contract['submitted_artifact_refs']))


# Wire IDs are opaque, but surrounding whitespace is not part of any Evidence or artifact ID.
# Normalize only that boundary noise before typed gates run; raw_output still preserves the exact
# model reply for audit.
_REFERENCE_FIELDS = (
    ('goal_coverage', 'evidence_ref'),
    ('exit_gate_coverage', 'evidence_refs'),
    ('artifacts', 'evidence_refs'),
    ('material_dependencies', 'evidence_refs'),
    ('external_input_requests', 'evidence_refs'),
    ('runtime_prerequisite_gaps', 'evidence_refs'),
)


def normalize_reference_id(ref, *, evidence=None, task_id=None):
    """Losslessly normalize boundary and internal tokenizer whitespace in opaque evidence/artifact IDs.

    EvidenceStore._SAFE_ID forbids all whitespace, so collapsing internal whitespace can never
    collide with another legal ID. When ``evidence`` and ``task_id`` are supplied, internal
    whitespace is collapsed only when the compact ID actually exists in the store; otherwise
    it is collapsed only when the compact ID satisfies ``_SAFE_ID``, and downstream existence
    checks still strictly reject nonexistent IDs.
    """
    if not isinstance(ref, str):
        return ref
    trimmed = ref.strip()
    if not trimmed or not any(ch.isspace() for ch in trimmed):
        return trimmed
    compact = re.sub(r'\s+', '', trimmed)
    if not _SAFE_REFERENCE_ID.fullmatch(compact):
        return trimmed
    if evidence is not None and task_id and callable(getattr(evidence, 'exists', None)):
        return compact if evidence.exists(task_id, compact) else trimmed
    return compact


def _trim_reference_whitespace(normalized, *, evidence=None, task_id=None):
    for section, field in _REFERENCE_FIELDS:
        rows = normalized.get(section, ())
        if not isinstance(rows, (list, tuple)):
            continue
        for row in rows:
            if not isinstance(row, dict):
                continue
            references = row.get(field, ())
            if not isinstance(references, (list, tuple)):
                continue
            row[field] = [
                normalize_reference_id(ref, evidence=evidence, task_id=task_id)
                if isinstance(ref, str) else ref
                for ref in references
            ]
    references = normalized.get('artifact_refs', ())
    if isinstance(references, (list, tuple)):
        normalized['artifact_refs'] = [
            normalize_reference_id(ref, evidence=evidence, task_id=task_id)
            if isinstance(ref, str) else ref
            for ref in references
        ]
    produced = normalized.get('evidence_produced', ())
    if isinstance(produced, (list, tuple)):
        for row in produced:
            if isinstance(row, dict) and isinstance(row.get('evidence_id'), str):
                row['evidence_id'] = row['evidence_id'].strip()


GOAL_COVERAGE_PATH = '$.goal_coverage'
COVERAGE_SET_MISMATCH = 'coverage_set_mismatch'
_COVERAGE_ROW_FIELDS = frozenset(('criterion_id', 'verdict', 'evidence_ref', 'reason'))


def coverage_set_diagnostics(output, session, message):
    """Diagnose the complete frozen coverage set before any pointer is repaired.

    A single wrong ``criterion_id`` can be a narrow identity typo, but only when the array
    still has one row for every acceptance item.  Different row counts require a substantive
    assessment reorganization and cannot be solved by renaming one or more IDs.  Every row's
    original verdict, reason and evidence must remain auditable; the host never selects,
    merges or deletes those claims.
    """
    if (session.delivery_contract_version < 2 or not isinstance(output, dict)):
        return ()
    rows = output.get('goal_coverage')
    if not isinstance(rows, list):
        return ()
    expected = tuple(row['id'] for row in session.acceptance_items)
    expected_set = set(expected)
    unknown_ids, unknown_rows = [], []
    counts = {}
    row_ids = []
    for index, row in enumerate(rows):
        identifier = row.get('criterion_id') if isinstance(row, dict) else None
        if isinstance(identifier, str):
            row_ids.append(identifier)
            if identifier not in expected_set:
                unknown_ids.append(identifier)
        else:
            row_ids.append(None)
            unknown_rows.append(index)
        if isinstance(identifier, str):
            counts[identifier] = counts.get(identifier, 0) + 1
    missing_ids = [identifier for identifier in expected if counts.get(identifier, 0) == 0]
    duplicate_ids = [identifier for identifier in dict.fromkeys(row_ids)
                     if identifier is not None and counts.get(identifier, 0) > 1]
    conflicting_verdicts = []
    for identifier in duplicate_ids:
        indices = [index for index, value in enumerate(row_ids) if value == identifier]
        verdicts = list(dict.fromkeys(row.get('verdict') if isinstance(row, dict) else None
                                      for index, row in enumerate(rows) if row_ids[index] == identifier))
        if len(verdicts) > 1:
            conflicting_verdicts.append({
                'criterion_id': identifier, 'row_indices': indices, 'verdicts': verdicts,
            })
    if (not unknown_ids and not unknown_rows and not missing_ids and not duplicate_ids):
        return ()
    repairable = (len(rows) == len(expected)
                  and all(_identity_repairable_row(row) for row in rows))
    return ({'path': GOAL_COVERAGE_PATH, 'code': COVERAGE_SET_MISMATCH,
             'message': message,
             'expected_ids': list(expected), 'expected_count': len(expected),
             'actual_count': len(rows), 'unknown_ids': unknown_ids,
             'unknown_rows': unknown_rows, 'missing_ids': missing_ids,
             'duplicate_ids': duplicate_ids,
             'conflicting_verdicts': conflicting_verdicts,
             'repairable': repairable,
             'repair_strategy': 'identity_only' if repairable else 'substantive_reorganization'},)


def _identity_repairable_row(row):
    """The only safe narrow repair changes criterion identity while preserving each claim."""
    return (isinstance(row, dict) and set(row) == _COVERAGE_ROW_FIELDS
            and isinstance(row.get('criterion_id'), str)
            and row.get('verdict') in ('met', 'unmet', 'unresolved')
            and isinstance(row.get('evidence_ref'), list)
            and all(isinstance(reference, str) for reference in row['evidence_ref'])
            and isinstance(row.get('reason'), str))


def coverage_identity_repairable(diagnostic):
    return (isinstance(diagnostic, dict)
            and diagnostic.get('code') == COVERAGE_SET_MISMATCH
            and bool(diagnostic.get('repairable')))


def coverage_correction_problem(original, candidate, fields=()):
    """Whole-array identity repair keeps every original assessment without composing claims."""
    if not isinstance(original, dict) or not isinstance(candidate, dict):
        return None
    original_rows, repaired_rows = original.get('goal_coverage'), candidate.get('goal_coverage')
    if not isinstance(original_rows, list) or not isinstance(repaired_rows, list):
        return '$.goal_coverage must remain an array of coverage assessments.'
    if len(original_rows) != len(repaired_rows):
        return '$.goal_coverage identity repair cannot add or delete assessment rows.'
    mutable_evidence = {path for path in fields if path.startswith('$.goal_coverage[')
                        and path.endswith('.evidence_ref')}
    for index, (original_row, repaired_row) in enumerate(zip(original_rows, repaired_rows)):
        if not isinstance(original_row, dict) or not isinstance(repaired_row, dict):
            return '$.goal_coverage must remain an array of assessment objects.'
        if set(original_row) != set(repaired_row):
            return '$.goal_coverage identity repair cannot add or remove row fields.'
        if (f'$.goal_coverage[{index}].evidence_ref' not in mutable_evidence
                and original_row.get('evidence_ref') != repaired_row.get('evidence_ref')):
            return '$.goal_coverage identity repair must not change evidence references.'
        if (original_row.get('verdict') != repaired_row.get('verdict')
                or original_row.get('reason') != repaired_row.get('reason')):
            return '$.goal_coverage identity repair must not change verdicts or reasons.'
    return None


def normalize_delivery_output(output, work, session, *, evidence=None):
    """Decode only the frozen wire map; do not guess from changed text or nearby IDs."""
    if session.delivery_contract_version < 2:
        return output
    if output.get('work_order_id') != work.work_order_id:
        raise ValueError('$.work_order_id must identify the dispatched work order.')
    mapping = {row['id']: row['text'] for row in session.acceptance_items}
    normalized = deepcopy(output)
    _trim_reference_whitespace(normalized, evidence=evidence, task_id=getattr(work, 'task_id', None))
    if (not getattr(work, 'exit_review_for', '')
            and isinstance(normalized.get('status'), str)
            and normalized['status'].strip().lower() == 'candidate'):
        # Compatibility alias for legacy profiles that self-report status="candidate".
        # Raw output stays preserved separately; L0 artifact and coverage gates remain authoritative.
        normalized['status'] = 'complete'
    # A coverage-only patch cannot fix invalid request values in the same original.
    properties = schema_for_session(work, session)['properties']
    for key in REQUEST_SECTIONS:
        if key not in properties:
            continue
        requests = normalized.get(key, [])
        if not isinstance(requests, list) or any(not isinstance(row, dict) for row in requests):
            raise DeliveryIdentityError(f'$.{key}', 'type', 'must be an array of objects.')
        for index, row in enumerate(requests):
            row['criterion_ids'] = _criteria(row.get('criterion_ids'), mapping, f'$.{key}[{index}]')
    rows = output.get('goal_coverage')
    if not isinstance(rows, list):
        raise ValueError('$.goal_coverage must be an array.')
    ids = [row.get('criterion_id') if isinstance(row, dict) else None for row in rows]
    if any(not isinstance(identifier, str) or identifier not in mapping for identifier in ids):
        raise ValueError('$.goal_coverage[].criterion_id must use this session acceptance_items IDs.')
    if len(ids) != len(set(ids)) or set(ids) != set(mapping):
        raise ValueError('$.goal_coverage must contain each frozen acceptance ID exactly once.')
    for row in normalized['goal_coverage']:
        row['criterion_id'] = mapping[row['criterion_id']]
    return normalized


def _criteria(identifiers, mapping, path):
    path += '.criterion_ids'
    if not isinstance(identifiers, list):
        raise DeliveryIdentityError(path, 'type', 'must be an array of this session acceptance_items IDs.')
    for index, item in enumerate(identifiers):
        if not isinstance(item, str) or item not in mapping:
            code = 'enum' if isinstance(item, str) else 'type'
            raise DeliveryIdentityError(f'{path}[{index}]', code, 'must use this session acceptance_items IDs.')
    if len(identifiers) != len(set(identifiers)):
        raise DeliveryIdentityError(path, 'uniqueItems', 'cannot contain duplicates.')
    return [mapping[identifier] for identifier in identifiers]


def normalize_criterion_ids(identifiers, session, *, path='criterion_ids', acceptance=()):
    """Tool calls share the frozen delivery identity boundary, never fuzzy prose matching."""
    if session.delivery_contract_version >= 2:
        mapping = {row['id']: row['text'] for row in session.acceptance_items}
    else:
        mapping = {text: text for text in acceptance}
    return _criteria(identifiers, mapping, path)
