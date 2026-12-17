"""Bounded protocol correction tied to one immutable logical delivery, never new research."""

from copy import deepcopy
from types import SimpleNamespace
from dataclasses import is_dataclass, replace
import json
import re

from plumb.contracts.executor import CapabilityRequest
from plumb.executor.structured_output import reject_constant, unique_object
from plumb.kernel.delivery_identity import _is_deployment_author
from plumb.kernel.delivery_validation import delivery_problems
from plumb.kernel.artifact_staging import staged_delivery_inventory
from plumb.kernel.format_fields import diagnosed_wire_fields

FORMATS = 'delivery_formats'
MAX_REPAIRS = 10
PRE_TURN_REFUNDS = 'pre_turn_refund_sessions'
SUBSTANTIVE_FINALIZATION = 'substantive_finalization'
_KEY_WITHOUT_OPEN_QUOTE = re.compile(r'[A-Za-z_][A-Za-z0-9_]*"[ \t\r\n]*:')
_EXIT_GATE_ID_PATH = re.compile(r'^\$\.exit_gate_coverage\[(\d+)\]\.(gate_id|item_id)$')
_REPAIRABLE_ENUM_ARRAY_PATH = re.compile(
    r'^\$\.(exit_gate_coverage|goal_coverage|runtime_prerequisite_gaps|'
    r'external_input_requests|host_control_waits)\[(\d+)\]\.'
    r'(gate_id|item_id|verdict|condition_kind|input_kind|kind|wait_kind)$'
)
_REPAIRABLE_TOP_ENUM_PATHS = frozenset({'$.status'})
_EMPTY_EXIT_GATE_REFS_PATH = re.compile(
    r'^\$\.(material_dependencies|prerequisite_requests|external_input_requests|'
    r'runtime_prerequisite_gaps|host_control_waits)\[(\d+)\]\.exit_gate_item_ids$'
)


def _is_repairable_exit_gate_id_error(row):
    return (isinstance(row, dict)
            and row.get('code') in ('enum', 'duplicate_item_id')
            and isinstance(row.get('path'), str)
            and bool(_EXIT_GATE_ID_PATH.fullmatch(row['path'])))


def _is_repairable_enum_error(row):
    if _is_repairable_exit_gate_id_error(row):
        return True
    if not isinstance(row, dict) or row.get('code') != 'enum':
        return False
    path = row.get('path')
    if not isinstance(path, str):
        return False
    return path in _REPAIRABLE_TOP_ENUM_PATHS or bool(_REPAIRABLE_ENUM_ARRAY_PATH.fullmatch(path))


def _is_repairable_empty_exit_gate_refs_error(row):
    return (isinstance(row, dict)
            and row.get('code') == 'maxItems'
            and row.get('expected') == 0
            and isinstance(row.get('path'), str)
            and bool(_EMPTY_EXIT_GATE_REFS_PATH.fullmatch(row['path'])))


def _is_repairable_schema_constraint_error(row):
    return _is_repairable_enum_error(row) or _is_repairable_empty_exit_gate_refs_error(row)


def _is_exempted_exit_gate_work(work):
    """Whether the host intentionally cleared expert_exit_gate for this L0 infra work order."""
    if work is None or (work.expert_exit_gate or {}).get('items'):
        return False
    from plumb.kernel.expert_policy import _deployment_business_contract, _machine_only_infra_contract

    return _machine_only_infra_contract(work) or _deployment_business_contract(work)


def _fallback_criterion_ids_for_exempted_work(value: dict, work, session=None) -> list[str]:
    goal_cov = value.get('goal_coverage')
    if isinstance(goal_cov, list):
        unmet = [
            row['criterion_id']
            for row in goal_cov
            if isinstance(row, dict)
            and isinstance(row.get('criterion_id'), str)
            and row['criterion_id'].strip()
            and row.get('verdict') != 'met'
        ]
        if unmet:
            return list(dict.fromkeys(unmet))
        any_valid = [
            row['criterion_id']
            for row in goal_cov
            if isinstance(row, dict)
            and isinstance(row.get('criterion_id'), str)
            and row['criterion_id'].strip()
        ]
        if any_valid:
            return [any_valid[0]]
    acc_items = getattr(session, 'acceptance_items', ()) if session is not None else ()
    if acc_items:
        return [item['id'] for item in acc_items if isinstance(item, dict) and item.get('id')]
    raw_acc = list(getattr(work, 'acceptance', ()) or ())
    if session is not None and getattr(session, 'delivery_contract_version', 3) == 2 and raw_acc:
        return raw_acc
    count = len(raw_acc)
    return [f'c{idx}' for idx in range(1, count + 1)] if count > 0 else ['c1']


def _strip_exempted_exit_gate_refs(value, work, session=None):
    if not isinstance(value, dict) or not _is_exempted_exit_gate_work(work):
        return value
    from plumb.kernel.delivery_identity import REQUEST_SECTIONS

    output = None
    fallback_criteria: list[str] | None = None
    status_norm = str(value.get('status') or '').strip().lower()
    needs_blocking_ref = status_norm in ('partial', 'blocked')
    for section in REQUEST_SECTIONS:
        rows = value.get(section)
        if not isinstance(rows, list):
            continue
        section_requires_ref = needs_blocking_ref or section != 'runtime_prerequisite_gaps'
        for index, row in enumerate(rows):
            if not isinstance(row, dict):
                continue
            refs = row.get('exit_gate_item_ids')
            has_str_refs = isinstance(refs, list) and bool(refs) and all(isinstance(item, str) for item in refs)
            existing_crit = row.get('criterion_ids')
            empty_crit = existing_crit is None or (isinstance(existing_crit, list) and not existing_crit)
            empty_refs = refs is None or (isinstance(refs, list) and not refs)
            if has_str_refs:
                if output is None:
                    output = deepcopy(value)
                output[section][index]['exit_gate_item_ids'] = []
                empty_refs = True
            if section_requires_ref and empty_crit and empty_refs:
                if output is None:
                    output = deepcopy(value)
                if fallback_criteria is None:
                    fallback_criteria = _fallback_criterion_ids_for_exempted_work(value, work, session=session)
                output[section][index]['criterion_ids'] = list(fallback_criteria)
    return output if output is not None else value


def _with_output(result, output):
    if is_dataclass(result):
        return replace(result, output=output)
    return SimpleNamespace(**{**vars(result), 'output': output})


def normalize_exempted_exit_gate_refs(result, work, session):
    """Strip stale AGENTS.md exit_gate_item_ids on host-exempted L0 infra work orders.

    L0 machine-gated infra experts (deployment_engineer, extractor, code_restorer,
    api_extractor) run with work.expert_exit_gate == {}, which causes schema_for_session to
    enforce exit_gate_item_ids.maxItems == 0. Meanwhile their AGENTS.md profiles still document
    g1/g2/g3. Normalizing stale string IDs to [] at the wire boundary preserves raw final_text
    in EvidenceStore for audit while preventing false protocol_contract_mismatch rejections.
    """
    if (result.stop_reason or result.output_error or not isinstance(result.output, dict)
            or not result.output or session.delivery_contract_version < 2):
        return result
    output = _strip_exempted_exit_gate_refs(result.output, work, session=session)
    return result if output is result.output else _with_output(result, output)


def archive_final(evidence, session, result):
    text = result.final_text
    if text is None and result.output is not None:
        text = json.dumps(result.output, ensure_ascii=False, allow_nan=False)
    if text is None and not result.stop_reason:
        text = ''
    if text is not None:
        evidence.put(session.task_id, session.session_id + '-final', text.encode(), kind='session_final_raw')


def validate_delivery_result(result, work, session):
    if result.stop_reason:
        return ()
    if result.output_error:
        return ({'path': '$', 'code': 'json_syntax', 'message': result.output_error},)
    return delivery_problems(result.output, work, session)


def normalize_wire_boundary_noise(result, session):
    """Keep every narration value while removing only frozen-token whitespace.

    Raw final_text stays unchanged. Schema and semantic gates still decide whether
    the preserved values, coverage and artifact choices satisfy this contract.
    """
    if (result.stop_reason or result.output_error or not isinstance(result.output, dict)
            or session.delivery_contract_version < 2):
        return result
    output = _normalized_wire_output(result.output)
    return result if output == result.output else replace(result, output=output)


def _normalized_wire_output(value):
    if not isinstance(value, dict):
        return value
    output = deepcopy(value)
    for name in ('findings', 'open_items'):
        rows = output.get(name)
        if isinstance(rows, list):
            output[name] = [_narration_text(row) for row in rows]
    _trim_wire_fields(output, ('work_order_id', 'status'))
    _trim_coverage_tokens(output, 'goal_coverage', ('criterion_id', 'verdict'))
    _trim_coverage_tokens(output, 'exit_gate_coverage', ('gate_id', 'item_id', 'verdict'))
    return output


def _narration_text(value):
    if isinstance(value, str):
        return value
    return json.dumps(value, ensure_ascii=False, sort_keys=True,
                      separators=(',', ':'), allow_nan=False)


def _trim_wire_fields(output, fields):
    for field in fields:
        value = output.get(field)
        if isinstance(value, str):
            output[field] = value.strip()


def _trim_coverage_tokens(output, name, fields):
    rows = output.get(name)
    if not isinstance(rows, list):
        return
    for row in rows:
        if isinstance(row, dict):
            _trim_wire_fields(row, fields)


def normalize_structural_inventories(result, session):
    """Add missing required inventories only at their unambiguous empty value.

    A v2 wire object must name ``artifacts`` and ``evidence_produced``.  When a live model
    omits those keys while saying nothing new, their only schema-valid meaning is ``[]``:
    no inline files and no newly produced raw observations.  The original final bytes remain
    archived separately, and every nonempty/typed/semantic value still follows the strict route;
    this never invents evidence or selects an artifact.
    """
    if (result.stop_reason or result.output_error or not isinstance(result.output, dict) or not result.output
            or session.delivery_contract_version < 2):
        return result
    # Optional wait metadata must remain absent when omitted; adding it would make
    # the host's own projection differ from an otherwise lossless format repair.
    additions = {name: [] for name in ('artifacts', 'evidence_produced')
                 if name not in result.output}
    if not additions:
        return result
    return replace(result, output={**result.output, **additions})


def format_state(store, session):
    identity = session.logical_delivery_id or session.session_id
    record = store._repo.load(FORMATS, identity)
    return record[0] if record else None


def record_format_failure(store, evidence, session, result, diagnostics):
    """Caller settles usage/session/work in the same transaction; raw bytes are already archived."""
    identity = session.logical_delivery_id or session.session_id
    previous = store._repo.load(FORMATS, identity)
    if previous and previous[0].get('last_invalid_session_id') == session.session_id:
        return previous[0]
    staged_artifacts = staged_delivery_inventory(store, session)
    loaded_agent = (store._repo.load('agents', session.agent_id)
                    if session.agent_id else None)
    recoverable_agent = bool(
        loaded_agent and loaded_agent[0].get('thread_id')
        and isinstance(loaded_agent[0].get('tool_contract'), dict))
    recoverable_staging = bool(staged_artifacts)
    if recoverable_staging:
        try:
            for artifact in staged_artifacts:
                evidence.read_bytes(session.task_id, artifact['artifact_ref'])
        except (ValueError, OSError):
            recoverable_staging = False
    empty_staged_finalization_allowed = (
        _empty_staged_finalization_allowed(session, result, staged_artifacts)
        and recoverable_agent and recoverable_staging)
    unrecoverable_json_like = _unrecoverable_json_like_final(session, result, diagnostics)
    unrecoverable_staged_finalization_allowed = (
        unrecoverable_json_like and recoverable_agent and recoverable_staging
        and (_unrepairable_original(result, diagnostics) or '').startswith(
            'protocol_content_unrecoverable:'))
    deployment_business_finalization_allowed = (
        unrecoverable_json_like and recoverable_agent
        and _deployment_business_author(store, session)
        and (_unrepairable_original(result, diagnostics) or '').startswith(
            'protocol_content_unrecoverable:'))
    needs_finalization = previous is None and (
        unrecoverable_staged_finalization_allowed
        or deployment_business_finalization_allowed
        or _needs_substantive_finalization(
            result, diagnostics,
            empty_staged_finalization_allowed=empty_staged_finalization_allowed))
    if previous:
        state, revision = previous
        if (state.get('mode') == SUBSTANTIVE_FINALIZATION
                and session.repair_of_session_id
                and isinstance(result.output, dict) and bool(result.output)):
            # A nonempty reply completed the one substantive finalization. Any remaining
            # allowance is ordinary field-level preservation against this new final, never
            # authority to rewrite its conclusions, verdicts or evidence.
            state = {**state, 'mode': None,
                     'correction_source_ref': session.session_id + '-final',
                     'source_diagnostics': list(diagnostics)}
    else:
        state, revision = {'task_id': session.task_id, 'work_order_id': session.work_order_id,
            'role': session.role,
            'logical_delivery_id': identity, 'source_session_id': session.session_id,
            'delivery_round': session.delivery_round, 'format_revision': 0, 'max_repairs': MAX_REPAIRS,
            'delivery_contract_version': session.delivery_contract_version,
            'acceptance_items': list(session.acceptance_items),
            'source_diagnostics': list(diagnostics)}, 0
        if needs_finalization:
            # One retry owns the missing substantive reply. A second claim is reserved only for
            # ordinary field-level correction after that reply is structurally valid.
            state.update({'mode': SUBSTANTIVE_FINALIZATION, 'max_repairs': 2,
                         'source_agent_id': session.agent_id,
                         'recovery_cause': (
                             'empty_final_with_verified_staged_artifacts'
                             if empty_staged_finalization_allowed
                             else 'unrecoverable_final_with_verified_staged_artifacts'
                             if unrecoverable_staged_finalization_allowed
                             else 'unrecoverable_deployment_business_final'
                             if deployment_business_finalization_allowed
                             else 'prose_final'),
                         'staged_artifacts': staged_artifacts})
    limit = state.get('max_repairs', MAX_REPAIRS)
    if (previous and state.get('mode') == SUBSTANTIVE_FINALIZATION
            and (result.output is None and result.output_error or result.output == {})):
        # A substantive reply is one attempt.  Only a structurally valid reply earns the
        # remaining ordinary field-level correction quota.
        limit = 1
    exhausted = state['format_revision'] >= limit
    if state.get('mode') == SUBSTANTIVE_FINALIZATION:
        expected_kind = 'plan/v1 JSON' if session.role == 'lead' else 'Delivery'
        if exhausted:
            message = 'protocol_blocked: substantive finalization retry limit reached'
        else:
            syntax_detail = next(
                (row.get('message') for row in diagnostics
                 if isinstance(row, dict) and row.get('code') == 'json_syntax' and row.get('message')),
                None,
            )
            cause = state.get('recovery_cause')
            if cause == 'unrecoverable_final_with_verified_staged_artifacts' and syntax_detail:
                message = (
                    f'Original JSON-like terminal reply failed JSON validation ({syntax_detail}); '
                    f'one substantive final {expected_kind} reply is required.'
                )
            elif cause == 'unrecoverable_deployment_business_final' and syntax_detail:
                message = (
                    f'Original deployment terminal reply failed JSON validation ({syntax_detail}); '
                    f'one substantive final {expected_kind} reply is required.'
                )
            elif cause == 'empty_final_with_verified_staged_artifacts':
                message = (
                    f'Original terminal reply was an empty object despite verified staged artifacts; '
                    f'one substantive final {expected_kind} reply is required.'
                )
            else:
                message = f'Original terminal reply was nonstructured; one substantive final {expected_kind} reply is required.'
    else:
        message = 'protocol_blocked: format repair limit reached' if exhausted else 'Delivery format needs correction'
    status = 'exhausted' if exhausted else 'pending'
    # Reject only a new original here; a bad repair must not discard its original's allowance.
    problem = (_unrepairable_original(result, diagnostics)
               if previous is None and not needs_finalization else None)
    if previous is None and not needs_finalization and not problem and session.role == 'expert':
        problem = _unrepairable_fields(store, evidence, session, result, diagnostics)
    if problem:
        status = 'contract_rejected' if problem.startswith('protocol_contract_mismatch:') else 'content_rejected'
        message = problem
    state = {**state, 'state': status, 'diagnostics': list(diagnostics),
             'reason': message, 'current_session_id': None, 'last_invalid_session_id': session.session_id}
    store._repo.save(FORMATS, identity, state, revision)
    return state


def _empty_staged_finalization_allowed(session, result, staged_artifacts):
    """A completed author turn staged file-backed work but omitted the Delivery body."""
    return (session.role == 'expert' and not session.repair_of_session_id
            and result.stop_reason is None and result.output == {}
            and isinstance(staged_artifacts, list) and bool(staged_artifacts))


def _deployment_business_author(store, session):
    """A deployment business handoff can reopen one same-author finalization.

    Deployment files may have been produced in the lab but never staged because the old
    author was forced to inline them.  Raw finalization still never treats a malformed
    final as acceptance: the original author must submit a truthful compact Delivery and
    stage the single fixed deployment_result.json file under the same logical delivery.
    """
    from plumb.contracts.deployment_policy import is_deployment_execution_work

    stored = store.load_work_order(session.work_order_id)
    work = stored.record if stored else None
    return (work is not None and work.operation == 'research'
            and is_deployment_execution_work(work))


def _unrecoverable_json_like_final(session, result, diagnostics):
    """Recognize a JSON-like, completed final that preservation cannot safely repair.

    The caller verifies that the original author thread can be resumed and separately decides
    whether readable staged files are available.  Deployment business recovery is the one
    bounded exception that may proceed with no prior staged receipts, because the old host
    forced file bodies into the final JSON.  This helper never infers a research result,
    selects files, or changes ordinary syntax-only repair behavior.
    """
    if (session.role != 'expert' or session.repair_of_session_id
            or result.stop_reason is not None or result.output is not None
            or not (result.output_error or '').strip()
            or not any(isinstance(row, dict) and row.get('code') == 'json_syntax'
                       and row.get('path') == '$' for row in diagnostics)
            or result.final_text == {}
            or not _looks_like_structured_candidate(result.final_text or '')):
        return False
    return True


def _needs_substantive_finalization(result, diagnostics, *,
                                    empty_staged_finalization_allowed=False):
    """A normal completed turn that ended in prose needs an author reply, not syntax repair.

    Scalar preservation is meaningful for malformed JSON because it can prove that a corrected
    wire shape did not invent or drop claims.  Plain terminal narration is different: it contains
    no frozen JSON fields to preserve.  A single bounded reply from the same original author and
    tool contract can supply the missing assessment while the normal schema, evidence and
    artifact gates remain authoritative.
    """
    if result.output == {}:
        # An empty object is a schema-valid JSON value with no substantive Delivery. It has
        # no fields to preserve; a strict staged-work finalization may ask for one author reply.
        return empty_staged_finalization_allowed and result.stop_reason is None
    if (result.stop_reason or result.output is not None or not (result.output_error or '').strip()
            or not any(row.get('code') == 'json_syntax' for row in diagnostics)
            or not (result.final_text or '').strip()):
        return False
    if _looks_like_structured_candidate(result.final_text or ''):
        return False
    try:
        _scalar_tokens(result.final_text or '')
    except ValueError:
        return True
    return False


def _looks_like_structured_candidate(text):
    # A nearly-JSON reply is still a format-repair candidate even when its lexer cannot preserve
    # values. Avoid transforming malformed JSON into a new substantive plan or work Delivery.
    stripped = text.strip()
    if stripped.startswith(('{', '[')):
        return True
    return bool(re.search(r'"[^"\r\n]+"\s*:', stripped))

def _unrepairable_original(result, diagnostics):
    if any(row.get('code') == 'coverage_content_missing' for row in diagnostics):
        return 'protocol_content_missing: Coverage rows are missing or extra; the author must supply a complete assessment.'
    if result.output == {} or (result.output is None and not (result.final_text or '').strip()):
        return ('protocol_content_missing: Original final output has no substantive content; '
                'format-only repair cannot supply conclusions or evidence.')
    if result.output is None:
        try:
            _scalar_tokens(result.final_text or '')
        except ValueError:
            try:
                # A narrow, strictly parseable JSON omission is still pure format repair.
                _missing_value_json(result.final_text or '')
            except ValueError:
                return ('protocol_content_unrecoverable: Original final text cannot be isolated as '
                        'JSON fields and values without discarding content; a new substantive reply is required.')
    if any(row.get('code') in ('type', 'enum', 'maxItems', 'uniqueItems')
           and not _is_repairable_schema_constraint_error(row)
           for row in diagnostics):
        return ('protocol_contract_mismatch: Original values violate the frozen field types, IDs or '
                'audit-only constraints. Format repair cannot replace or delete those values; '
                'correct the named fields in a new substantive reply. Diagnostics: '
                + json.dumps(list(diagnostics), ensure_ascii=False))
    return None


def _preserved_fields(original, diagnostics):
    return _field_aliases(diagnosed_wire_fields(original, diagnostics))


def _unrepairable_fields(store, evidence, session, result, diagnostics):
    if not isinstance(result.output, dict) or not any(row.get('code') == 'unknown_field' for row in diagnostics):
        return None
    # Use the same finite transformations as preservation, not an unknown-key deletion.
    # A remaining forbidden key cannot satisfy both the schema and structural equality.
    try:
        raw = evidence.read_bytes(session.task_id, session.session_id + '-final').decode('utf-8')
        try:
            original = _missing_value_json(raw)
        except json.JSONDecodeError:
            return None  # Syntax-only originals still use scalar preservation after repair.
        original = _preserved_fields(original, diagnostics)
        if session.delivery_contract_version >= 2:
            original = _normalized_wire_output(original)
    except ValueError as error:
        return 'protocol_content_unrecoverable: ' + str(error)
    work = store.load_work_order(session.work_order_id).record
    original = _strip_exempted_exit_gate_refs(original, work, session=session)
    remaining = [row for row in delivery_problems(original, work, session)
                 if row['code'] in ('unknown_field', 'type', 'enum', 'maxItems', 'uniqueItems')
                 and not _is_repairable_schema_constraint_error(row)]
    if remaining:
        return ('protocol_content_unrecoverable: No permitted field-preserving format repair can satisfy '
                'the frozen schema. The author must supply a new substantive reply. Diagnostics: '
                + json.dumps(remaining, ensure_ascii=False))
    return None


def claim_format_session(store, work, new_session_id, *, evidence=None):
    evidence = _format_evidence(store, evidence)
    _migrate_pre_turn_format_failures(store, work, evidence)
    if reason := format_block_reason(store, work, evidence=evidence):
        raise ValueError(reason)
    candidates = []
    for _id, body, revision in store._repo.list_collection(
            FORMATS, work_order_id=work.work_order_id):
        migrated = _migrate_empty_staged_rejection(store, work, body, evidence)
        if not migrated:
            migrated = _migrate_unrecoverable_staged_rejection(store, work, body, evidence)
        if migrated:
            body = migrated
            revision = store._repo.save(FORMATS, body['logical_delivery_id'],
                                        migrated, revision)
        if body['state'] in ('pending', 'running'):
            candidates.append((body, revision))
    if not candidates:
        return {}
    state, revision = candidates[-1]
    if state['state'] == 'running':
        raise ValueError('Format repair result/cleanup is not settled; a second repair cannot start.')
    if state['state'] == 'pending':
        from plumb.kernel.delivery_correction import staged_descriptor_repair_state
        if repaired := staged_descriptor_repair_state(evidence, state):
            # Migration and claim share the original CAS; a second write with the
            # loaded revision would conflict with our own migration.
            state = repaired
    index = state['format_revision'] + 1
    if index > state.get('max_repairs', MAX_REPAIRS):
        raise ValueError('protocol_blocked: format repair limit reached')
    updated = {**state, 'state': 'running', 'format_revision': index,
               'current_session_id': new_session_id}
    store._repo.save(FORMATS, state['logical_delivery_id'], updated, revision)
    return {'logical_delivery_id': state['logical_delivery_id'], 'delivery_round': state['delivery_round'],
            'format_revision': index, 'repair_of_session_id': state['source_session_id'],
            'delivery_contract_version': state['delivery_contract_version'],
            'acceptance_items': tuple(state['acceptance_items'])}


def _migrate_pre_turn_format_failures(store, work, evidence):
    """Refund durable repair claims that never reached a provider model turn.

    Infrastructure failures are not Delivery attempts.  An exhausted state may still contain
    claims that failed while starting a provider process or state database.  This migration is
    deliberately evidence-driven and generic: only a repair bound to this work order whose
    recorded cleanup is confirmed and whose provider runtime proves that no thread or model turn
    was attempted is refunded.  Refunded session ids stay persistently recorded so a repeated
    legacy migration can never grant extra repair rounds.
    """
    for identity, state, revision in list(store._repo.list_collection(
            FORMATS, work_order_id=work.work_order_id)):
        if state.get('state') != 'exhausted':
            continue
        refunded = list(state.get(PRE_TURN_REFUNDS, ()))
        repair_rows = [row for _, row, _ in store._repo.list_collection(
                'sessions', work_order_id=work.work_order_id)
            if row.get('repair_of_session_id') == state.get('source_session_id')
            and row.get('logical_delivery_id') == state.get('logical_delivery_id')
            and row.get('format_revision') <= state.get('format_revision', 0)
            and row.get('session_id') not in refunded]
        proven = [row for row in repair_rows
                  if _pre_turn_failure_proven(store, evidence, _session_view(row))]
        if not proven:
            continue
        count = len(proven)
        revision_count = max(0, int(state.get('format_revision', 0)) - count)
        limit = int(state.get('max_repairs', MAX_REPAIRS))
        state = {**state,
                 'format_revision': revision_count,
                 PRE_TURN_REFUNDS: [*refunded, *[row['session_id'] for row in proven]],
                 'state': 'exhausted' if revision_count >= limit else 'pending',
                 'current_session_id': None,
                 'reason': ('protocol_blocked: format repair limit reached' if revision_count >= limit
                            else 'Delivery format needs correction')}
        store._repo.save(FORMATS, identity, state, revision)

    return None


def _session_view(row):
    from types import SimpleNamespace
    return SimpleNamespace(**row)


def _migrate_empty_staged_rejection(store, work, state, evidence):
    """Move one pre-existing `{}` rejection into the staged finalization state.

    Older hosts classified an empty final as unrecoverable even when the same logical
    delivery had staged artifacts.  This migration is only performed when a new claim is
    explicitly attempted, the immutable original final strictly parses as an empty object
    for the bound source author round, each staged artifact bytes remain readable, and
    the source author thread and tool contract remain resumable. No acceptance is inferred here.
    """
    if not (state.get('state') == 'content_rejected'
            and not state.get('mode')
            and state.get('work_order_id') == work.work_order_id
            and state.get('task_id') == work.task_id
            and (state.get('reason') or '').startswith(
                'protocol_content_missing: Original final output has no substantive content')):
        return None
    stored_source = store.load_session(state.get('source_session_id', ''))
    if not stored_source:
        return None
    source = stored_source.record
    logical_identity = source.logical_delivery_id or source.session_id
    if (source.role != 'expert' or source.repair_of_session_id
            or source.task_id != work.task_id or source.work_order_id != work.work_order_id
            or source.delivery_round != state.get('delivery_round')
            or state.get('logical_delivery_id') != logical_identity):
        return None
    deliveries = store.list_deliveries_for_work_order(work.work_order_id)
    source_rows = [row for row in deliveries if row.get('session_id') == source.session_id]
    if not source_rows:
        return None
    source_attempt = max(row.get('attempt', 0) for row in source_rows)
    if any(row.get('disposition') == 'accepted' for row in deliveries):
        return None
    latest_attempt = max(row.get('attempt', 0) for row in deliveries) if deliveries else 0
    if latest_attempt != source_attempt:
        return None  # A newer author attempt already superseded this stale format state.
    try:
        raw = evidence.read_bytes(source.task_id, source.session_id + '-final').decode('utf-8')
        if json.loads(raw) != {}:
            return None
    except (ValueError, UnicodeDecodeError, OSError):
        return None
    inventory = staged_delivery_inventory(store, source)
    if not inventory:
        return None
    try:
        for artifact in inventory:
            evidence.read_bytes(source.task_id, artifact['artifact_ref'])
    except (ValueError, OSError):
        return None
    loaded_agent = (store._repo.load('agents', source.agent_id)
                    if source.agent_id else None)
    if not loaded_agent:
        return None
    agent = loaded_agent[0]
    contract = agent.get('tool_contract')
    if not agent.get('thread_id') or not isinstance(contract, dict):
        return None
    return {**state,
            'mode': SUBSTANTIVE_FINALIZATION,
            'recovery_cause': 'empty_final_with_verified_staged_artifacts',
            'source_agent_id': source.agent_id,
            'staged_artifacts': inventory,
            'max_repairs': 2,
            'state': 'pending',
            'current_session_id': None,
            'diagnostics': list(state.get('diagnostics', state.get('source_diagnostics', []))),
            'reason': ('Original terminal reply was nonstructured; one substantive final '
                       'Delivery reply is required.')}
def _migrate_unrecoverable_staged_rejection(store, work, state, evidence):
    """Migrate an older preservation-unrecoverable JSON final into one finalization.

    This is an explicit and idempotent migration for the same author, work, attempt, and
    logical delivery.  It never accepts inline or staged bytes as a research verdict.  It
    reopens one bounded same-author finalization opportunity; a deployment-business original
    may be reopened even without staged receipts because the old host forced five files into
    the vulnerable inline envelope.
    """
    if not (state.get('state') == 'content_rejected'
            and not state.get('mode')
            and state.get('work_order_id') == work.work_order_id
            and state.get('task_id') == work.task_id
            and (state.get('reason') or '').startswith('protocol_content_unrecoverable:')):
        return None
    diagnostics = state.get('diagnostics') or state.get('source_diagnostics') or []
    if not any(isinstance(row, dict) and row.get('code') == 'json_syntax'
               and row.get('path') == '$' for row in diagnostics):
        return None
    stored_source = store.load_session(state.get('source_session_id', ''))
    if not stored_source:
        return None
    deployment_business = _deployment_business_author(store, stored_source.record)
    source = stored_source.record
    logical_identity = source.logical_delivery_id or source.session_id
    if (source.role != 'expert' or source.repair_of_session_id
            or source.task_id != work.task_id or source.work_order_id != work.work_order_id
            or source.delivery_round != state.get('delivery_round')
            or state.get('logical_delivery_id') != logical_identity):
        return None
    deliveries = store.list_deliveries_for_work_order(work.work_order_id)
    source_rows = [row for row in deliveries if row.get('session_id') == source.session_id]
    if not source_rows:
        return None
    source_attempt = max(row.get('attempt', 0) for row in source_rows)
    if any(row.get('disposition') == 'accepted' for row in deliveries):
        return None
    latest_attempt = max((row.get('attempt', 0) for row in deliveries), default=0)
    if latest_attempt != source_attempt:
        return None
    try:
        raw = evidence.read_bytes(source.task_id, source.session_id + '-final')
        if not raw.strip() or raw == b'{}':
            return None
    except (ValueError, OSError):
        return None
    inventory = staged_delivery_inventory(store, source)
    if not deployment_business and not inventory:
        return None
    try:
        for artifact in inventory:
            evidence.read_bytes(source.task_id, artifact['artifact_ref'])
    except (ValueError, OSError):
        return None
    loaded_agent = (store._repo.load('agents', source.agent_id)
                    if source.agent_id else None)
    if not loaded_agent:
        return None
    agent = loaded_agent[0]
    contract = agent.get('tool_contract')
    if not agent.get('thread_id') or not isinstance(contract, dict):
        return None
    return {**state,
            'mode': SUBSTANTIVE_FINALIZATION,
            # Older deployment hosts logged these sessions as v1 while forcing inline
            # artifacts.  The recovery session needs today's staged-artifact channel.
            'delivery_contract_version': (3 if deployment_business
                                          else state.get('delivery_contract_version')),
            'recovery_cause': ('unrecoverable_deployment_business_final'
                               if deployment_business
                               else 'unrecoverable_final_with_verified_staged_artifacts'),
            'source_agent_id': source.agent_id,
            'staged_artifacts': inventory,
            'max_repairs': 2,
            'state': 'pending',
            'current_session_id': None,
            'diagnostics': list(diagnostics),
            'reason': ('Original JSON-like final content could not be preserved; one substantive '
                       'final Delivery reply is required.')}


def _migrate_completed_format_repairs(store, work, evidence):
    """Revaluate a completed repair once when a host default rule was too narrow.

    This is not acceptance of unsupported evidence: the immutable repair final must still parse,
    pass the same schema gate, and prove scalar preservation against its original.  A successful
    revaluation publishes an explicit durable marker so schedulers reopen only these repaired
    logical deliveries; general research or semantic blocks remain untouched.
    """
    from plumb.executor.structured_output import parse_object

    for identity, state, revision in list(store._repo.list_collection(
            FORMATS, work_order_id=work.work_order_id)):
        session_id = state.get('current_session_id')
        if state.get('state') != 'content_rejected' or not session_id or state.get('repair_revalidated'):
            continue
        stored = store.load_session(session_id)
        if not stored:
            continue
        session = stored.record
        if (session.logical_delivery_id != state.get('logical_delivery_id')
                or session.repair_of_session_id != state.get('source_session_id')
                or session.task_id != work.task_id or session.work_order_id != work.work_order_id):
            continue
        try:
            candidate = parse_object(
                evidence.read_bytes(session.task_id, session_id + '-final').decode('utf-8'))
        except (OSError, UnicodeDecodeError, ValueError):
            continue
        result = SimpleNamespace(output=candidate, output_error=None, stop_reason=None,
                                 final_text=None, submission_provenance=None)
        result = normalize_exempted_exit_gate_refs(result, work, session)
        diagnostics = validate_delivery_result(result, work, session)
        problem = repair_content_problem(
            evidence, session, result, store=store,
            allow_empty_artifacts=session.delivery_contract_version >= 2)
        updated = {**state, 'repair_revalidation_attempted': True}
        if diagnostics or problem:
            store._repo.save(FORMATS, identity, updated, revision)
            continue
        store._repo.save(FORMATS, identity, {**updated,
            'state': 'resolved', 'repair_revalidated': True,
            'reason': 'Format corrected; semantic acceptance remains independent.'}, revision)


def format_repair_review_pending(store, work):
    """Whether an ordinary format-repair rejection still needs the one-time host recap."""
    rows = [body for _, body, _ in store._repo.list_collection(FORMATS, work_order_id=work.work_order_id)]
    if not rows:
        return False
    latest = max(rows, key=lambda row: row['delivery_round'])
    return (latest.get('state') == 'content_rejected' and bool(latest.get('current_session_id'))
            and latest.get('repair_revalidation_attempted') is not True)


def revalidated_format_repair(store, work):
    """Whether this work has a completed and revalidated format repair final."""
    rows = [body for _, body, _ in store._repo.list_collection(FORMATS, work_order_id=work.work_order_id)]
    if not rows:
        return False
    latest = max(rows, key=lambda row: row['delivery_round'])
    return (latest.get('state') == 'resolved' and latest.get('repair_revalidated') is True
            and bool(latest.get('current_session_id')))


def local_format_continuation_pending(store, work):
    """Return True when a tool-free local format or author-correction turn is pending/running.

    Tool-free format repairs and author corrections (including wait_classification) only
    normalize or patch the already-submitted Delivery JSON without executing lab or research
    tools, so an unsatisfied research/preparation prerequisite on the work order must never
    starve or overwrite the pending local repair turn.
    """
    if work is None or work.status not in ('pending', 'running'):
        return False
    if work.status == 'pending' and getattr(work, 'waiting_for', '') != 'format_repair':
        return False
    rows = [body for _, body, _ in store._repo.list_collection(FORMATS, work_order_id=work.work_order_id)]
    if not rows:
        return False
    latest = max(rows, key=lambda row: row['delivery_round'])
    if latest.get('state') not in ('pending', 'running'):
        return False
    if latest.get('mode') == SUBSTANTIVE_FINALIZATION:
        return False
    if latest.get('wait_classification'):
        from plumb.kernel.wait_classification import classification_dispatch_allowed

        return classification_dispatch_allowed(store, work)
    return latest.get('mode') in (None, '', 'format_repair', 'author_correction')


def format_block_reason(store, work, *, terminal_only=False, evidence=None):
    evidence = _format_evidence(store, evidence)
    _migrate_pre_turn_format_failures(store, work, evidence)
    _migrate_completed_format_repairs(store, work, evidence)
    rows = [body for _, body, _ in store._repo.list_collection(FORMATS, work_order_id=work.work_order_id)]
    if not rows:
        return None
    latest = max(rows, key=lambda row: row['delivery_round'])
    if latest['state'] == 'pending' and latest.get('wait_classification'):
        from plumb.kernel.wait_classification import classification_pending_problem

        if problem := classification_pending_problem(store, work, latest):
            return problem
    if latest['state'] == 'exhausted':
        return latest['reason']
    if latest['state'] == 'content_rejected' and (getattr(work, 'exit_review_for', '')
                                                or latest.get('mode') == 'author_correction'):
        # A rejected audit repair cannot judge the immutable author submission.
        return latest['reason']
    if latest['state'] == 'running' and not terminal_only:
        return 'Format repair is running or awaiting confirmed cleanup; no replacement may start.'
    return None


def finish_format(store, session, *, content_problem=None):
    if not session.repair_of_session_id:
        return
    state, revision = store._repo.load(FORMATS, session.logical_delivery_id)
    if state.get('current_session_id') != session.session_id:
        raise ValueError('Format candidate belongs to a superseded repair.')
    store._repo.save(FORMATS, session.logical_delivery_id, {**state,
        'state': 'content_rejected' if content_problem else 'resolved',
        'reason': content_problem or 'Format corrected; semantic acceptance remains independent.'}, revision)


def rearm_format_after_cleanup(store, session, *, cleanup_confirmed, diagnostics=None, evidence=None):
    if not session.repair_of_session_id or cleanup_confirmed is not True:
        return
    loaded = store._repo.load(FORMATS, session.logical_delivery_id)
    if not loaded:
        return
    state, revision = loaded
    if state['state'] != 'running' or state.get('current_session_id') != session.session_id:
        return
    if _pre_turn_failure_proven(store, _format_evidence(store, evidence), session, diagnostics):
        refunded = list(state.get(PRE_TURN_REFUNDS, ()))
        if session.session_id not in refunded:
            revision_count = max(0, int(state.get('format_revision', 0)) - 1)
            refunded.append(session.session_id)
        else:
            revision_count = max(0, int(state.get('format_revision', 0)))
        limit = int(state.get('max_repairs', MAX_REPAIRS))
        store._repo.save(FORMATS, session.logical_delivery_id, {**state,
            'state': 'exhausted' if revision_count >= limit else 'pending',
            'format_revision': revision_count, 'current_session_id': None,
            PRE_TURN_REFUNDS: refunded,
            'reason': ('protocol_blocked: format repair limit reached' if revision_count >= limit
                       else 'Delivery format needs correction')}, revision)
        return
    limit = int(state.get('max_repairs', MAX_REPAIRS))
    exhausted = state['format_revision'] >= limit
    store._repo.save(FORMATS, session.logical_delivery_id, {**state,
        'state': 'exhausted' if exhausted else 'pending', 'current_session_id': None,
        'reason': ('protocol_blocked: format repair limit reached' if exhausted
                   else 'Repair interrupted; cleanup confirmed. Prior calls remain counted.')}, revision)


def _format_evidence(store, evidence=None):
    if evidence is not None:
        return evidence
    from plumb.persistence.evidence_store import EvidenceStore

    return EvidenceStore(store._repo.path.parent / 'evidence', create=False)


def _pre_turn_failure_proven(store, evidence, session, diagnostics=None):
    """Prove a repair failed before its provider model turn without textual guesses.

    Trusted executor or evidence receipts are preferred directly.  A legacy ambiguous failure can
    still be refunded only for the recorded handshake protocol when process cleanup finished and
    no thread, input, turn, or final receipt exists.  Any one of those receipts proves a model turn
    was attempted and must remain chargeable.
    """
    diagnostics = diagnostics if isinstance(diagnostics, dict) else {}
    if diagnostics.get('turn_start_attempted') is False:
        return True
    loaded = store._repo.load('runtime_failures', session.session_id)
    if loaded and loaded[0].get('turn_start_attempted') is False and loaded[0].get('cleanup_confirmed') is True:
        return True
    try:
        from plumb.persistence.session_runtime import SessionRuntime

        runtime = SessionRuntime(evidence, session.task_id, session.session_id)
        not_started = runtime.read('not_started') or {}
        if (not_started.get('cleanup_confirmed') is True
                and not_started.get('process_started') is False
                and runtime.read('spawned') is None
                and not any(runtime.read(name) is not None for name in ('thread', 'turn', 'input_submitted'))):
            return not evidence.exists(session.task_id, session.session_id + '-final')
        registered = runtime.read('registered') or {}
        finished = runtime.read('finished') or {}
        if registered.get('protocol') != 'codex-handshake/v1':
            return False
        if finished.get('cleanup_confirmed') is not True:
            return False
        if any(runtime.read(name) is not None for name in ('thread', 'turn', 'input_submitted')):
            return False
        return not evidence.exists(session.task_id, session.session_id + '-final')
    except (OSError, TypeError, ValueError, json.JSONDecodeError):
        return False


def repair_request(store, evidence, session, base_request):
    if not session.repair_of_session_id:
        return base_request
    state = format_state(store, session)
    reference = state.get('correction_source_ref', session.repair_of_session_id + '-final')
    raw = evidence.read_bytes(session.task_id, reference).decode('utf-8')
    payload = {'original_final_text': raw, 'diagnostics': state['diagnostics'],
               'delivery_contract_version': session.delivery_contract_version,
               'acceptance_items': list(session.acceptance_items), 'schema': base_request.output_schema}
    if state.get('staged_artifacts'):
        payload['staged_artifacts'] = state['staged_artifacts']
    if state.get('mode') == SUBSTANTIVE_FINALIZATION:
        if session.role == 'lead':
            lead_prompt = (
                'Substantive finalization: the prior Lead turn ended with a normal terminal reply '
                'that was not the required structured plan/v1 JSON. '
                'Continue from that same planning state and produce one complete valid plan/v1 JSON '
                'object matching the output schema alone (no prose, Markdown, or code fence). '
                'Do not invent work_order_id, evidence_id, or profile_id values.\n'
                + json.dumps(payload, ensure_ascii=False))
            request = _source_author_request(store, state, base_request, lead_prompt)
            if request is not None:
                return request
            fallback_prompt = lead_prompt + (
                '\n\nCurrent Lead planning context:\n' + base_request.prompt
                if (base_request.prompt or '').strip() else '')
            return replace(base_request, prompt=fallback_prompt, thread_id=None, dynamic_tools=(),
                           call_tool=None, documentation_search=False, network_access=False,
                           input_items=(), capability_request=None, tool_profile='format_repair',
                           tool_contract_version=2, pending_input=None, input_delivered=None,
                           finalization_only=False)
        staged_guidance = ''
        recovery_cause = state.get('recovery_cause')
        if recovery_cause == 'empty_final_with_verified_staged_artifacts':
            staged_guidance = (
                ' The prior turn staged the listed immutable files successfully, but its final '
                'wire was an empty object. Those staged artifact_refs may be selected again only '
                'for this same logical delivery; copy the exact opaque IDs from staged_artifacts. '
                'Staged files remain unreviewed work and are not acceptance. If the required '
                'assessment is not actually complete, return partial or blocked.')
        elif recovery_cause == 'unrecoverable_final_with_verified_staged_artifacts':
            staged_guidance = (
                ' The prior JSON-like final could not be preserved as the required structured '
                'Delivery without changing its claims. Do not attempt a syntax-only repair or '
                'rewrite that rejected final. Continue from the already recorded evidence and '
                'the listed staged artifacts; copy exact opaque artifact IDs only if those files '
                'belong to the completed work. Staged files remain unreviewed work and are not '
                'acceptance. If required outcomes remain unresolved, return partial or blocked.')
        elif recovery_cause == 'unrecoverable_deployment_business_final':
            staged_guidance = (
                ' The prior deployment JSON-like final could not be preserved because it inlined '
                'file bodies. Do not attempt a syntax-only repair or rewrite that rejected final. '
                'Continue from the already recorded deployment evidence. Submit only the compact '
                'business keys work_order_id,status,goal_coverage,artifact_refs; first stage the '
                'single fixed deployment_result.json file for this logical delivery and copy its exact opaque '
                'receipt IDs. A malformed final is not acceptance; if the deployment is not truly '
                'ready, return a truthful partial or blocked Delivery.')
        prompt = (
            'Substantive finalization: the prior turn ended with a normal terminal reply that was not '
            'the required structured Delivery. '
            'Continue from that same original work and already recorded evidence. Do not repeat completed '
            'actions unless a real state change requires a new observation.' + staged_guidance + ' Do not invent evidence, IDs, '
            'artifact references, access results or ready conclusions. If required outcomes remain unresolved, '
            'submit a truthful partial or blocked Delivery and name the concrete gap. Return one complete '
            'valid JSON object matching the output schema alone.\n'
            + json.dumps(payload, ensure_ascii=False))
        request = _source_author_request(store, state, base_request, prompt)
        if request is not None:
            return request
        return replace(base_request, prompt=prompt, thread_id=None, dynamic_tools=(), call_tool=None,
                       documentation_search=False, network_access=False, input_items=(),
                       capability_request=None, tool_profile='format_repair',
                       tool_contract_version=2, pending_input=None, input_delivered=None,
                       finalization_only=False)
    control_char_hint = ''
    if any(isinstance(row, dict) and row.get('code') == 'json_syntax'
           and 'Invalid control character' in str(row.get('message') or '')
           for row in (state.get('diagnostics') or ())):
        control_char_hint = (
            ' Escape any literal control characters (newlines as \\n, carriage returns as \\r, '
            'tabs as \\t, other 0x00-0x1F bytes as \\u00XX) inside JSON string literals '
            'without altering any claim, path, ID, or wording.'
        )
    prompt = ('Correct only JSON syntax and structural field placement in the enclosed rejected data. '
              'This is a format correction, not research. Preserve all substantive scalar values, '
              'claims, targets, evidence IDs and artifact references exactly. Never invent missing '
              'conclusions or evidence. No tools, searches, commands or additional research are allowed.'
              + control_char_hint + ' '
              'Return the corrected object alone. Unrecoverable content must remain rejected.\n'
              + json.dumps(payload, ensure_ascii=False))
    if state.get('mode') == 'author_correction':
        from plumb.kernel.delivery_correction import correction_prompt
        from plumb.kernel.author_patch import patch_schema

        schema = patch_schema(state, base_request.output_schema)
        prompt = correction_prompt(store, session, state, {**payload, 'schema': schema})
        base_request = replace(base_request, output_schema=schema)
    return replace(base_request, prompt=prompt, thread_id=None, dynamic_tools=(), call_tool=None,
                   documentation_search=False, network_access=False, input_items=(),
                   capability_request=None, tool_profile='format_repair', tool_contract_version=2,
                   pending_input=None, input_delivered=None, finalization_only=False)


def substantive_finalization_request(store, state, base_request, prompt=''):
    """Public boundary helper for building/preflighting a substantive_finalization request."""
    return _source_author_request(store, state, base_request, prompt)


def _source_author_request(store, state, base_request, prompt):
    """Resume one bounded finalization turn under the original author's immutable contract.

    This is not format repair.  The source author needs its own recorded observations to decide the
    missing final assessment, so the executor must resume the proven source thread.  The stored
    agent contract is used verbatim (including dynamic tools and projection) to satisfy the app
    server's safe resume comparison; no new tool capability is granted by this path.
    """
    agent_id = state.get('source_agent_id')
    loaded_agent = store._repo.load('agents', agent_id) if agent_id else None
    if not loaded_agent:
        return None
    agent, _revision = loaded_agent
    thread_id = agent.get('thread_id')
    contract = agent.get('tool_contract')
    if not thread_id or not isinstance(contract, dict):
        return None
    profile = contract.get('profile')
    try:
        capability = CapabilityRequest.from_dict(contract.get('capability_request'))
    except (TypeError, ValueError):
        return None
    raw_version = contract.get('version')
    try:
        version = int(raw_version) if raw_version is not None else base_request.tool_contract_version
    except (TypeError, ValueError):
        version = base_request.tool_contract_version
    raw_tools = contract.get('dynamic_tools')
    dynamic_tools = tuple(raw_tools) if isinstance(raw_tools, (list, tuple)) else ()
    updates = {
        'prompt': prompt,
        'thread_id': thread_id,
        'prior_tool_contract': contract,
        'tool_contract_version': version,
        'dynamic_tools': dynamic_tools,
        'documentation_search': bool(contract.get('documentation_search', False)),
        'network_access': bool(contract.get('network_access', False)),
        'tool_profile': profile if isinstance(profile, str) and profile.strip() else 'legacy',
        'capability_request': capability,
        'finalization_only': True,
    }
    if not (capability and 'images' in capability.features.required):
        updates['input_items'] = ()
    if agent.get('agent_id'):
        updates['agent_id'] = agent['agent_id']
    if agent.get('agent_dir'):
        updates['agent_dir'] = agent['agent_dir']
    if contract.get('tool_result_projection'):
        updates['tool_result_projection'] = contract['tool_result_projection']
    if contract.get('lab_observation_mode'):
        updates['lab_observation_mode'] = True
    return replace(base_request, **updates)


def repair_content_problem(evidence, session, result, *, store=None, allow_empty_artifacts=False):
    if not session.repair_of_session_id or result.output is None or result.output_error:
        return None
    state = format_state(store, session) if store is not None else None
    stored_work = (store.load_work_order(session.work_order_id)
                   if callable(getattr(store, 'load_work_order', None)) and session.work_order_id else None)
    work = stored_work.record if stored_work is not None else None
    reference = (state or {}).get('correction_source_ref', session.repair_of_session_id + '-final')
    raw = evidence.read_bytes(session.task_id, reference).decode('utf-8')
    if state and state.get('mode') == SUBSTANTIVE_FINALIZATION:
        # The original was prose, so there are no frozen JSON values to preserve.  This reply is
        # still a new substantive author claim and must pass the ordinary semantic gates.
        return None
    if state and state.get('mode') == 'author_correction':
        from plumb.kernel.delivery_correction import correction_content_problem

        original = json.loads(raw)
        if allow_empty_artifacts and session.delivery_contract_version >= 2:
            original = _normalized_wire_output(original)
            original = _strip_exempted_exit_gate_refs(original, work, session=session)
            _allow_empty_contract_defaults(original, result.output, session.delivery_contract_version, work=work)
        return correction_content_problem(original, result.output, state['correction_fields'],
                                          state.get('citation_choices'), state.get('request_choices'),
                                          state.get('artifact_choices'), state.get('artifact_reference_choices'),
                                          state.get('artifact_placeholder_removals'),
                                          state.get('wait_classification'), result.submission_provenance,
                                          state.get('artifact_selection'), state.get('local_citation_selection', False))
    try:
        candidate = json.dumps(result.output, ensure_ascii=False, allow_nan=False)
        try:
            original = _missing_value_json(raw)
        except json.JSONDecodeError:
            unchanged = _scalar_tokens(raw) == _scalar_tokens(candidate)
        else:
            source_diagnostics = (state or {}).get('source_diagnostics', ())
            original = _preserved_fields(original, source_diagnostics)
            if allow_empty_artifacts and session.delivery_contract_version >= 2:
                # Compare the same boundary representation used for the candidate;
                # otherwise harmless wire noise becomes an apparent content edit.
                original = _normalized_wire_output(original)
                original = _strip_exempted_exit_gate_refs(original, work, session=session)
                _allow_empty_contract_defaults(original, result.output, session.delivery_contract_version, work=work)
            _allow_diagnosed_exit_gate_id_repairs(original, result.output, source_diagnostics)
            _allow_diagnosed_enum_repairs(original, result.output, source_diagnostics)
            _allow_diagnosed_empty_exit_gate_refs_repairs(original, result.output, source_diagnostics)
            unchanged = (json.dumps(original, sort_keys=True, allow_nan=False)
                         == json.dumps(result.output, sort_keys=True, allow_nan=False))
    except ValueError:
        unchanged = False
    if not unchanged:
        return ('Format repair cannot prove preservation of the original substantive values; '
                'the candidate remains unaccepted by the original semantic gates.')
    return None


def _allow_diagnosed_exit_gate_id_repairs(original, candidate, diagnostics):
    """Allow repairing only explicitly diagnosed unknown/misspelled exit_gate_coverage IDs."""
    if not isinstance(original, dict) or not isinstance(candidate, dict):
        return
    orig_rows = original.get('exit_gate_coverage')
    cand_rows = candidate.get('exit_gate_coverage')
    if (not isinstance(orig_rows, list) or not isinstance(cand_rows, list)
            or len(orig_rows) != len(cand_rows)):
        return
    for row in diagnostics or ():
        if not _is_repairable_exit_gate_id_error(row):
            continue
        match = _EXIT_GATE_ID_PATH.fullmatch(row['path'])
        if not match:
            continue
        idx, field = int(match.group(1)), match.group(2)
        if idx >= len(orig_rows):
            continue
        if (isinstance(orig_rows[idx], dict) and isinstance(cand_rows[idx], dict)
                and isinstance(cand_rows[idx].get(field), str) and cand_rows[idx][field].strip()):
            orig_rows[idx] = {**orig_rows[idx], field: cand_rows[idx][field]}


def _allow_diagnosed_empty_exit_gate_refs_repairs(original, candidate, diagnostics):
    """Allow clearing explicitly diagnosed exit_gate_item_ids to [] when schema enforces maxItems=0."""
    if not isinstance(original, dict) or not isinstance(candidate, dict):
        return
    for row in diagnostics or ():
        if not _is_repairable_empty_exit_gate_refs_error(row):
            continue
        match = _EMPTY_EXIT_GATE_REFS_PATH.fullmatch(row['path'])
        if not match:
            continue
        section, idx = match.group(1), int(match.group(2))
        orig_rows = original.get(section)
        cand_rows = candidate.get(section)
        if (not isinstance(orig_rows, list) or not isinstance(cand_rows, list)
                or len(orig_rows) != len(cand_rows) or idx >= len(orig_rows)):
            continue
        if (isinstance(orig_rows[idx], dict) and isinstance(cand_rows[idx], dict)
                and cand_rows[idx].get('exit_gate_item_ids') == []):
            orig_rows[idx] = {**orig_rows[idx], 'exit_gate_item_ids': []}


def _allow_diagnosed_enum_repairs(original, candidate, diagnostics):
    """Allow repairing only explicitly diagnosed closed-vocabulary enum fields without touching claims."""
    if not isinstance(original, dict) or not isinstance(candidate, dict):
        return
    for row in diagnostics or ():
        if not _is_repairable_enum_error(row) or _is_repairable_exit_gate_id_error(row):
            continue
        path = row['path']
        if path in _REPAIRABLE_TOP_ENUM_PATHS:
            field = path.removeprefix('$.')
            if isinstance(candidate.get(field), str) and candidate[field].strip():
                original[field] = candidate[field]
            continue
        match = _REPAIRABLE_ENUM_ARRAY_PATH.fullmatch(path)
        if not match:
            continue
        section, idx_str, field = match.group(1), match.group(2), match.group(3)
        idx = int(idx_str)
        orig_rows = original.get(section)
        cand_rows = candidate.get(section)
        if (not isinstance(orig_rows, list) or not isinstance(cand_rows, list)
                or len(orig_rows) != len(cand_rows) or idx >= len(orig_rows)):
            continue
        if (isinstance(orig_rows[idx], dict) and isinstance(cand_rows[idx], dict)
                and isinstance(cand_rows[idx].get(field), str) and cand_rows[idx][field].strip()):
            orig_rows[idx] = {**orig_rows[idx], field: cand_rows[idx][field]}


def _allow_empty_contract_defaults(original, candidate, version, *, work=None):
    # A v2 repair can spell out an empty schema field, but cannot supply substantive
    # content for an empty original or replace an existing value, including null.
    if version < 2 or not isinstance(original, dict) or not original or not isinstance(candidate, dict):
        return
    fields = ('artifacts', 'evidence_produced', 'runtime_prerequisite_gaps', 'external_input_requests')
    if version >= 3:
        fields += ('host_control_waits',)
        if work is not None and _is_deployment_author(work):
            fields += ('findings', 'open_items', 'material_dependencies', 'exit_gate_coverage')
    for name in fields:
        if candidate.get(name) == []:
            original.setdefault(name, [])
    # The same proof applies to array-shaped required properties inside row objects: the only
    # schema-valid representation of an omitted empty inventory is [].
    nested_defaults = {
        'goal_coverage': ('evidence_ref',),
        'material_dependencies': ('artifact_paths', 'evidence_refs'),
        'exit_gate_coverage': ('evidence_refs', 'artifact_paths'),
        'runtime_prerequisite_gaps': ('evidence_refs',),
        'artifacts': ('evidence_refs',),
    }
    for name, row_fields in nested_defaults.items():
        original_rows = original.get(name)
        candidate_rows = candidate.get(name)
        if not isinstance(original_rows, list) or not isinstance(candidate_rows, list) or len(original_rows) != len(candidate_rows):
            continue
        for original_row, candidate_row in zip(original_rows, candidate_rows):
            if not isinstance(original_row, dict) or not isinstance(candidate_row, dict):
                continue
            for field in row_fields:
                if candidate_row.get(field) == []:
                    original_row.setdefault(field, [])


def _missing_value_json(text):
    """Recover one exact structural delimiter or control-char syntax violation from a failed final JSON object.

    Three narrowly distinguishable syntax violations are safe because every scalar value
    is still strictly provable against the repaired object:

    * an unescaped literal control character (0x00-0x1F) inside a JSON string literal:
      Python's ``json.loads(..., strict=False)`` relaxes ONLY control characters inside strings
      while still rejecting broken quotes, missing commas, duplicate keys, and NaN/Infinity.
    * a key/value pair such as ``"verdict","met"`` omitted the colon (often writing a
      comma in its place).  Replacing that one delimiter with a colon preserves every
      scalar and merely assigns the following scalar to the preceding key.
    * an object property such as ``name":value`` omitted only its opening quote.
      Inserting one opening quote at the parser's first error is scalar-neutral.

    All other failures remain impossible to prove and fall back to scalar preservation.
    """
    cleaned = text.lstrip().removeprefix('\ufeff').strip() if isinstance(text, str) else text
    try:
        value = json.loads(cleaned, object_pairs_hook=unique_object, parse_constant=reject_constant)
        if not isinstance(value, dict):
            raise json.JSONDecodeError('Top-level JSON value must be an object.', cleaned if isinstance(cleaned, str) else '', 0)
        return value
    except json.JSONDecodeError as error:
        if error.msg.startswith('Invalid control character'):
            value = json.loads(cleaned, strict=False, object_pairs_hook=unique_object,
                               parse_constant=reject_constant)
            if not isinstance(value, dict):
                raise error
            return value
        if error.msg == "Expecting property name enclosed in double quotes":
            recovered = _missing_key_open_quote(cleaned, error.pos)
            if recovered is not None:
                value = json.loads(recovered, object_pairs_hook=unique_object,
                                   parse_constant=reject_constant)
                if not isinstance(value, dict):
                    raise error
                return value
        if error.msg != "Expecting ':' delimiter":
            raise
        recovered = _missing_key_colon(cleaned, error.pos)
        if recovered is not None:
            value = json.loads(recovered, object_pairs_hook=unique_object, parse_constant=reject_constant)
            if not isinstance(value, dict):
                raise error
            return value
        raise


def _missing_key_colon(text, position):
    """Recover an omitted key/value colon without inserting or removing a string."""
    if position >= len(text) or not text[:position].rstrip().endswith('"'):
        return None
    suffix = text[position:]
    stripped = suffix.lstrip()
    if not stripped:
        return None
    if stripped.startswith('"'):
        return text[:position] + ':' + suffix
    if stripped.startswith('['):
        # The author omitted the key/value colon but correctly emitted the array value.
        # This remains scalar-neutral: no value is created, removed, or reassigned.
        return text[:position] + ':' + suffix
    if suffix.startswith(',') and suffix[1:].lstrip().startswith('"'):
        # The model wrote a comma where JSON required a colon, then supplied the next
        # quoted scalar. Replacing only that delimiter keeps all scalar values intact.
        return text[:position] + ':' + suffix[1:]
    return None


def _missing_key_open_quote(text, position):
    """Insert only the missing opening quote at the parser's object-property error."""
    if _KEY_WITHOUT_OPEN_QUOTE.match(text, position) is None:
        return None
    return text[:position] + '"' + text[position:]

def _field_aliases(value):
    if not isinstance(value, dict):
        return value
    output = dict(value)
    # Identical names elsewhere can be research data, not wire-field synonyms.
    aliases = {'goal_coverage': {'criterion': 'criterion_id', 'state': 'verdict', 'evidence': 'evidence_ref'},
               'exit_gate_coverage': {'state': 'verdict', 'evidence_ref': 'evidence_refs',
                                      'item-id': 'item_id'}}
    for name, names in aliases.items():
        if isinstance(value.get(name), list):
            output[name] = [_coverage_fields(row, names, empty_paths=name == 'exit_gate_coverage')
                            for row in value[name]]
    return output


def _coverage_fields(value, aliases, *, empty_paths):
    if not isinstance(value, dict):
        return value
    output = {}
    for key, item in value.items():
        normalized = aliases.get(key, key)
        if normalized in output:
            raise ValueError('Ambiguous field alias.')
        output[normalized] = item
    if empty_paths:
        # This schema field accepts []; adding it names no new artifact association.
        output.setdefault('artifact_paths', [])
    return output


def _scalar_tokens(text):
    """Conservative lexer: structural repair may move values, never create or erase claims."""
    decoder, values, index = json.JSONDecoder(parse_constant=reject_constant), [], 0
    while index < len(text):
        char = text[index]
        if char == '"':
            value, end = decoder.raw_decode(text, index)
            is_key = text[end:].lstrip().startswith(':')
            # Keeping field identities as well as ordered values forbids reassigning a
            # criterion's evidence to another criterion while preserving the same tokens.
            values.append(('key' if is_key else 'string', value))
            index = end
        elif char in '-0123456789' or text.startswith(('true', 'false', 'null'), index):
            value, end = decoder.raw_decode(text, index)
            values.append((type(value).__name__, json.dumps(value)))
            index = end
        elif char.isspace() or char in '{}[],:`':
            index += 1
        else:
            # Prose outside a JSON payload is not material that may silently disappear.
            raise ValueError('Original scalar content cannot be isolated unambiguously.')
    return values
