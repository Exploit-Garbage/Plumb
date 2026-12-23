"""Persist missing external inputs without turning their reports into accepted work."""

from dataclasses import replace
import json

from plumb.contracts.delivery import INCOMPLETE_EXIT_GATE_VERDICTS
from plumb.kernel.store import Stored
from plumb.persistence.leader_inputs import list_leader_inputs


def requests_allowed(work):
    return bool(work and not (work.exit_review_for or work.parent_delivery
        or work.expert_id.startswith('review_') or work.expert_id == 'conductor')
        and (not work.research_stage or work.research_stage.startswith('lab:'))
        and not {'read_source_expert_narrative_body', 'read_prior_review_body'}.intersection(work.expert_forbidden))


def request_outcome(delivery, work, evidence, task_id, outcome):
    from plumb.kernel.gates import GateOutcome, BLOCKED, PARTIAL

    if not delivery.external_input_requests:
        return outcome
    if not requests_allowed(work):
        return GateOutcome(BLOCKED, 'Assigned-evidence reviews and fixed workflows cannot request external inputs.')
    if delivery.status not in ('partial', 'blocked') or outcome.disposition != PARTIAL:
        return GateOutcome(BLOCKED, 'External input requests require incomplete work with unmet checks.')
    if delivery.material_dependencies:
        return GateOutcome(BLOCKED, 'External input waiting cannot also hand off material preparation.')
    coverage = {row.criterion_id: row.verdict for row in delivery.goal_coverage}
    if set(coverage) != set(work.acceptance):
        return GateOutcome(BLOCKED, 'External input requests must assess every original criterion.')
    declared = {row['id'] for row in (work.expert_exit_gate or {}).get('items', ())}
    reported = {row['item_id']: row['verdict'] for row in delivery.exit_gate_coverage}
    checks = {row['item_id']: row['verdict'] for row in outcome.checks
              if row['item_id'] in declared and reported.get(row['item_id']) in INCOMPLETE_EXIT_GATE_VERDICTS}
    for request in delivery.external_input_requests:
        if problem := _request_problem(request, coverage, checks, evidence, task_id):
            return GateOutcome(BLOCKED, problem, outcome.checks)
    reason = '等待外部输入：' + '；'.join(
        row['reason'] + ' 需要：' + row['required_input'] for row in delivery.external_input_requests)
    return GateOutcome(PARTIAL, reason, outcome.checks,
                       external_input_requests=delivery.external_input_requests)


def _request_problem(request, coverage, checks, evidence, task_id):
    criteria, exits = request['criterion_ids'], request['exit_gate_item_ids']
    if not criteria and not exits:
        return 'External input requests must identify affected acceptance or exit checks.'
    if any(coverage.get(identifier) not in ('unmet', 'unresolved') for identifier in criteria):
        return 'External input criterion IDs must identify currently unmet/unresolved original criteria.'
    if any(checks.get(identifier) not in INCOMPLETE_EXIT_GATE_VERDICTS for identifier in exits):
        return 'External input exit IDs must identify currently unmet/unresolved original exit checks.'
    if not request['evidence_refs'] or any(not evidence.exists(task_id, ref) for ref in request['evidence_refs']):
        return 'External input requests need existing evidence in this Task.'
    return ''


import re

SCOPE_CONTROLLER_CONFIG_OPTIONAL = 'controller_config_optional'
SCOPE_MIXED_HARD_EXTERNAL_INPUT = 'mixed_hard_external_input'
SCOPE_EXTERNAL_HUMAN_INPUT = 'external_human_input'

_HARD_EXTERNAL_BLOCKER_RE = re.compile(
    r'(?i)(?:\b(?:license|lic|credential|credentials|password|passwd|secret|token|otp|mfa|'
    r'cookie|account|login|apikey|api_key|ssh|sudo|permission|privilege|firewall|vpn|proxy|'
    r'certificate|cert|private_key|passphrase|decryption|decrypt)\b|'
    r'账号|密码|口令|凭据|凭证|许可|授权|密钥|私钥|验证码|证书|权限|登录|代理|防火墙)'
)
_OPTIONAL_TOOL_TOKEN_PATTERNS: dict[str, re.Pattern[str]] = {
    'cfr': re.compile(r'(?i)(?:preparation_tools\.cfr|cfr_jar|cfr_batch|\bcfr(?:[-_\s]?0\.152)?\b)'),
    'ilspy': re.compile(r'(?i)(?:preparation_tools\.ilspy|ilspycmd|\bilspy\b)'),
}


def _unconfigured_optional_controller_tools(store, task_id: str) -> set[str]:
    from plumb.contracts.prerequisite import preparation_tool_availability

    if store is None or not hasattr(store, '_repo'):
        return set()
    loaded = store._repo.load('task_capabilities', task_id)
    if not loaded or not isinstance(loaded[0], dict):
        return set()
    configured = loaded[0].get('configured_preparation_tools')
    if not isinstance(configured, (list, tuple)):
        return set()
    avail = preparation_tool_availability(configured)
    missing: set[str] = set()
    for tool_name in ('cfr', 'ilspy'):
        info = avail.get(tool_name)
        if isinstance(info, dict) and info.get('status') == 'unavailable_controller_config':
            missing.add(tool_name)
    return missing


def _infer_unconfigured_controller_tool_scope(
    store,
    task_id: str,
    req_list: list[dict],
    *,
    work_order_id: str,
) -> list[str]:
    """Fail-closed fallback when code_restorer omits plumb_prerequisite_request after seeing
    upfront preparation_tool_availability and submits external_input_requests purely for an
    unconfigured local controller preparation tool (cfr/ilspy).

    Returns matched missing tool names ONLY when:
    1. ``work_order_id`` belongs to ``code_restorer``;
    2. Live ``task_capabilities`` confirms the requested tool family is currently unconfigured;
    3. 100% of request items explicitly ask for an unconfigured optional tool family AND contain
       ZERO human/credential/license/permission/network blocker tokens.
    """
    if not work_order_id or not req_list or store is None or not hasattr(store, 'load_work_order'):
        return []
    stored_wo = store.load_work_order(work_order_id)
    if stored_wo is None or stored_wo.record.expert_id != 'code_restorer':
        return []
    missing_tools = _unconfigured_optional_controller_tools(store, task_id)
    if not missing_tools:
        return []
    matched_tools: list[str] = []
    for req in req_list:
        text = ' '.join(
            str(req.get(k) or '') for k in ('reason', 'required_input')
        ).strip()
        if not text or _HARD_EXTERNAL_BLOCKER_RE.search(text):
            return []
        req_tools = [
            t for t in sorted(missing_tools)
            if _OPTIONAL_TOOL_TOKEN_PATTERNS[t].search(text)
        ]
        # Fail closed if the request mentions a tool family that IS already configured on host.
        configured_mention = any(
            t not in missing_tools and pat.search(text)
            for t, pat in _OPTIONAL_TOOL_TOKEN_PATTERNS.items()
        )
        if not req_tools or configured_mention:
            return []
        for t in req_tools:
            if t not in matched_tools:
                matched_tools.append(t)
    return matched_tools


def _is_optional_controller_config_prereq(row: dict, *, allow_provisioned: bool = False) -> bool:
    if not isinstance(row, dict) or row.get('superseded_by'):
        return False
    status = row.get('status')
    blocker_code = row.get('blocker_code')
    if allow_provisioned:
        status_ok = (
            (status == 'blocked' and blocker_code == 'capability_missing')
            or (status == 'stale' and blocker_code == 'capability_provisioned')
            or status == 'satisfied'
        )
    else:
        status_ok = status == 'blocked' and blocker_code == 'capability_missing'
    if not status_ok:
        return False
    scope = str(row.get('blocker_scope') or '').strip()
    scope_ok = (
        scope == 'controller_config'
        or (not scope and row.get('action_kind') in ('cfr', 'cfr_batch', 'ilspy'))
    )
    return scope_ok and row.get('optional_for_degraded_progress') is True


def _prerequisite_evidence_index(store, task_id: str) -> dict[str, dict]:
    """Map evidence/observation/request IDs to their prerequisite_requests row."""
    from plumb.contracts.prerequisite import COLLECTION

    if store is None or not hasattr(store, '_repo'):
        return {}
    by_prereq_id: dict[str, dict] = {}
    ref_map: dict[str, dict] = {}
    for pid, row, _rev in store._repo.list_collection(COLLECTION, task_id=task_id):
        if not isinstance(row, dict):
            continue
        req_id = str(row.get('request_id') or pid or '').strip()
        if not req_id:
            continue
        by_prereq_id[req_id] = row
        ref_map[req_id] = row
        for key in ('result_refs', 'operation_ids'):
            for ref in (row.get(key) or ()):
                if isinstance(ref, str) and ref.strip():
                    ref_map[ref.strip()] = row
        shared_op = str(row.get('shared_operation_id') or '').strip()
        if shared_op:
            ref_map[shared_op] = row
    if by_prereq_id:
        for _cid, call_row, _rev in store._repo.list_collection('host_tool_calls', task_id=task_id):
            if not isinstance(call_row, dict) or call_row.get('name') != 'plumb_prerequisite_request':
                continue
            res = call_row.get('result')
            if not isinstance(res, dict):
                continue
            prereq_id = str(
                res.get('request_id')
                or (res.get('prerequisite') or {}).get('request_id')
                or ''
            ).strip()
            if prereq_id not in by_prereq_id:
                continue
            prow = by_prereq_id[prereq_id]
            obs_id = str(res.get('host_observation_id') or '').strip()
            if obs_id:
                ref_map[obs_id] = prow
            for ev_id in (res.get('evidence_ids') or ()):
                if isinstance(ev_id, str) and ev_id.strip():
                    ref_map[ev_id.strip()] = prow
    return ref_map


def classify_external_input_scope(
    store,
    task_id: str,
    requests,
    *,
    work_order_id: str = '',
    allow_provisioned: bool = False,
) -> dict:
    """Classify the dependency scope of external_input_requests without mutating or clearing waits.

    Fail-closed invariant:
    - Returns ``controller_config_optional`` ONLY when ``requests`` is non-empty AND every
      request resolves to at least one prerequisite row with ``blocker_scope == 'controller_config'``,
      ``blocker_code == 'capability_missing'``, and ``optional_for_degraded_progress is True``
      (plus any supporting ``source_refs`` belonging exclusively to those matched prerequisite rows).
    - If some refs map to optional controller-config prereqs and ANY ref is unrelated or maps
      to a non-optional/human requirement, fails closed to ``mixed_hard_external_input``.
    - Otherwise returns ``external_human_input``.
    """
    req_list = [r for r in (requests or ()) if isinstance(r, dict)]
    if not req_list:
        return {
            'dependency_scope': SCOPE_EXTERNAL_HUMAN_INPUT,
            'linked_prerequisite_ids': [],
            'optional_controller_config_only': False,
        }
    ref_map = _prerequisite_evidence_index(store, task_id)
    opt_prereq_ids: list[str] = []
    seen_opt: set[str] = set()
    any_opt = False
    any_hard = False

    for req in req_list:
        refs = [str(ref).strip() for ref in (req.get('evidence_refs') or ()) if str(ref).strip()]
        if not refs:
            any_hard = True
            continue
        matched_prows: list[dict] = []
        unmatched_refs: list[str] = []
        for ref in refs:
            prow = ref_map.get(ref)
            if prow is not None and _is_optional_controller_config_prereq(
                prow, allow_provisioned=allow_provisioned,
            ):
                if work_order_id and prow.get('consumer_work_order_id') not in ('', None, work_order_id):
                    any_hard = True
                    continue
                any_opt = True
                matched_prows.append(prow)
                pid = str(prow.get('request_id') or '').strip()
                if pid and pid not in seen_opt:
                    seen_opt.add(pid)
                    opt_prereq_ids.append(pid)
            else:
                unmatched_refs.append(ref)
        if not matched_prows:
            any_hard = True
            continue
        if unmatched_refs:
            supporting_source_refs = {
                str(s).strip()
                for prow in matched_prows
                for s in (prow.get('source_refs') or ())
                if str(s).strip()
            }
            for ref in unmatched_refs:
                if ref not in supporting_source_refs:
                    any_hard = True

    if any_opt and not any_hard:
        scope = SCOPE_CONTROLLER_CONFIG_OPTIONAL
    elif any_opt and any_hard:
        scope = SCOPE_MIXED_HARD_EXTERNAL_INPUT
    else:
        inferred_tools = _infer_unconfigured_controller_tool_scope(
            store, task_id, req_list, work_order_id=work_order_id,
        )
        if inferred_tools:
            return {
                'dependency_scope': SCOPE_CONTROLLER_CONFIG_OPTIONAL,
                'linked_prerequisite_ids': [],
                'missing_controller_tools': inferred_tools,
                'inferred_from_unconfigured_tools': True,
                'optional_controller_config_only': True,
            }
        scope = SCOPE_EXTERNAL_HUMAN_INPUT
    return {
        'dependency_scope': scope,
        'linked_prerequisite_ids': opt_prereq_ids,
        'missing_controller_tools': [],
        'inferred_from_unconfigured_tools': False,
        'optional_controller_config_only': scope == SCOPE_CONTROLLER_CONFIG_OPTIONAL,
    }


def work_external_input_scope(store, task_id: str, work_order_id: str) -> dict:
    """Return dependency-scope metadata for a work order's active external_input wait."""
    from plumb.contracts.prerequisite import COLLECTION

    pending = pending_requests(store, task_id).get(work_order_id)
    if not pending:
        return {
            'dependency_scope': SCOPE_EXTERNAL_HUMAN_INPUT,
            'linked_prerequisite_ids': [],
            'missing_controller_tools': [],
            'inferred_from_unconfigured_tools': False,
            'optional_controller_config_only': False,
        }
    classified = classify_external_input_scope(
        store, task_id, pending.get('requests') or (), work_order_id=work_order_id,
    )
    if classified['optional_controller_config_only']:
        return classified
    # Fallback ONLY when live re-classification with allow_provisioned=True confirms all
    # linked prerequisites were optional controller-config items that have since transitioned
    # to capability_provisioned or satisfied.
    persisted_linked = list(pending.get('linked_prerequisite_ids') or ())
    if (
        pending.get('dependency_scope') == SCOPE_CONTROLLER_CONFIG_OPTIONAL
        and persisted_linked
        and hasattr(store, '_repo')
    ):
        rechecked = classify_external_input_scope(
            store, task_id, pending.get('requests') or (),
            work_order_id=work_order_id, allow_provisioned=True,
        )
        all_provisioned = all(
            (loaded := store._repo.load(COLLECTION, pid)) is not None
            and isinstance(loaded[0], dict)
            and _is_optional_controller_config_prereq(loaded[0], allow_provisioned=True)
            and (
                loaded[0].get('status') == 'satisfied'
                or (loaded[0].get('status') == 'stale'
                    and loaded[0].get('blocker_code') == 'capability_provisioned')
            )
            for pid in persisted_linked
        )
        if rechecked['optional_controller_config_only'] and all_provisioned:
            return {
                'dependency_scope': SCOPE_CONTROLLER_CONFIG_OPTIONAL,
                'linked_prerequisite_ids': persisted_linked,
                'missing_controller_tools': [],
                'inferred_from_unconfigured_tools': False,
                'optional_controller_config_only': True,
            }
    persisted_tools = list(pending.get('missing_controller_tools') or ())
    if (
        pending.get('dependency_scope') == SCOPE_CONTROLLER_CONFIG_OPTIONAL
        and pending.get('inferred_from_unconfigured_tools') is True
        and persisted_tools
        and hasattr(store, 'load_work_order')
    ):
        stored_wo = store.load_work_order(work_order_id)
        if stored_wo is not None and stored_wo.record.expert_id == 'code_restorer':
            missing_now = _unconfigured_optional_controller_tools(store, task_id)
            # Only preserve inferred scope when those tools have now been provisioned on host
            # (meaning live inference stopped matching solely because the tool was configured).
            if all(t not in missing_now for t in persisted_tools):
                return {
                    'dependency_scope': SCOPE_CONTROLLER_CONFIG_OPTIONAL,
                    'linked_prerequisite_ids': [],
                    'missing_controller_tools': persisted_tools,
                    'inferred_from_unconfigured_tools': True,
                    'optional_controller_config_only': True,
                }
    return classified


def pending_requests(store, task_id):
    pending = {}
    for event in store.list_events(task_id, kinds=(
            'external_input_requested', 'external_input_recheck_requested',
            'runtime_prerequisite_gap_recheck_requested', 'external_input_classified',
            'external_input_superseded')):
        if event.get('kind') == 'external_input_requested':
            pending[event['work_order_id']] = event
        elif ((event['kind'] in ('external_input_recheck_requested', 'external_input_classified',
                                 'external_input_superseded')
               or event.get('legacy_external_input_request_id') == event['request_id'])
              and pending.get(event['work_order_id'], {}).get('request_id') == event['request_id']):
            pending.pop(event['work_order_id'], None)
    return pending


def legacy_runtime_recheck_id(store, task_id, request):
    # A legacy projection and its external record are one wait only when every original
    # item was explicitly reclassified. A mixed request retains its external authority.
    source = pending_requests(store, task_id).get(request['work_order_id'])
    if (request.get('legacy_external_input') and source
            and source['request_id'] == request['request_id']
            and len(source['requests']) == len(request['gaps'])):
        return source['request_id']
    return ''


def record_request(store, ids, work, session_id, delivery_id, outcome, *, existing_input_ids=None,
                   classification_input_window=None):
    scope_info = classify_external_input_scope(
        store, work.task_id, outcome.external_input_requests, work_order_id=work.work_order_id,
    )
    store.append_event(ids.mint('evt'), {
        'kind': 'external_input_requested', 'task_id': work.task_id,
        'work_order_id': work.work_order_id, 'session_id': session_id, 'attempt': work.attempts,
        'request_id': delivery_id, 'requests': list(outcome.external_input_requests),
        'reason': outcome.reason, 'simulation': True,
        'dependency_scope': scope_info['dependency_scope'],
        'linked_prerequisite_ids': scope_info['linked_prerequisite_ids'],
        **({'missing_controller_tools': scope_info['missing_controller_tools'],
            'inferred_from_unconfigured_tools': True}
           if scope_info.get('inferred_from_unconfigured_tools') else {}),
        'existing_input_ids': (existing_input_ids if existing_input_ids is not None else
            [row['input_id'] for row in list_leader_inputs(store, work.task_id)]),
        **({'classification_input_window': classification_input_window} if classification_input_window else {}),
    })


def block_reason(store, work):
    request = pending_requests(store, work.task_id).get(work.work_order_id)
    return request['reason'] if request else ''


def settle_wait(store, fresh, outcome):
    updated = replace(fresh.record, status='waiting', waiting_for='external_input',
                      wait_reason=outcome.reason, wait_generation=None)
    store.save_work_order(Stored(updated, fresh.revision))


def recheck_context(store, work):
    if not requests_allowed(work):
        return ''
    try:
        raw_events = store.list_events(
            work.task_id,
            kinds=(
                'external_input_requested',
                'external_input_recheck_requested',
                'runtime_prerequisite_gap_recheck_requested',
            ),
        )
    except TypeError:
        raw_events = store.list_events(work.task_id)
    events = [row for row in raw_events if row.get('work_order_id') == work.work_order_id
              and (row.get('kind') in ('external_input_requested', 'external_input_recheck_requested')
                   or (row.get('kind') == 'runtime_prerequisite_gap_recheck_requested'
                       and row.get('legacy_external_input_request_id') == row['request_id']))]
    if not events or events[-1]['kind'] == 'external_input_requested':
        return ''
    resolution = events[-1]
    if resolution['kind'] == 'runtime_prerequisite_gap_recheck_requested':
        return _runtime_recheck_context(resolution)
    if resolution.get('basis_kind') == 'accepted_internal_repair':
        return _repair_recheck_context(resolution)
    if resolution.get('basis_kind') == 'controller_config_provisioned':
        return (
            '\nController configuration update basis (local plumb.json preparation_tools now configured; '
            're-verify under unchanged acceptance and scope): '
            + json.dumps({
                'request_id': resolution['request_id'],
                'provisioned_prerequisite_ids': list(resolution.get('provisioned_prerequisite_ids') or ()),
                'reason': resolution.get('reason', ''),
            }, ensure_ascii=False)
            + '\nRe-run your fixed preparation action or fallback restoration and verify all original criteria.\n'
        )
    inputs = [row for row in list_leader_inputs(store, work.task_id) if row['input_id'] in resolution['input_ids']]
    return ('\nExternal input recheck basis (user claims, not verified evidence or new authorization): '
            + json.dumps({'request_id': resolution['request_id'], 'reason': resolution['reason'],
                          'inputs': [{'input_id': row['input_id'], 'text': row['text']} for row in inputs]},
                         ensure_ascii=False)
            + '\nVerify the changed condition under the original acceptance and scope before claiming it met.\n')


def _runtime_recheck_context(resolution):
    basis = {key: resolution[key] for key in ('request_id', 'gap_results')}
    return ('\nInternal runtime repair recheck basis (accepted repairs, not proof your original checks passed): '
            + json.dumps(basis, ensure_ascii=False)
            + '\nVerify each changed condition under the original acceptance and scope. '
              'These repair results are not new user input or new authorization.\n')


def _repair_recheck_context(resolution):
    basis = {key: resolution[key] for key in ('request_id', 'reason', 'repair_work_order_id',
        'repair_delivery_id', 'repair_attempt', 'review_work_order_id', 'review_delivery_id')}
    return ('\nInternal repair recheck basis (accepted repair, not proof your original checks passed): '
            + json.dumps(basis, ensure_ascii=False)
            + '\nRead the referenced accepted repair and its original evidence as needed. This is not '
              'a user input or new authorization. Verify the changed condition under your unchanged '
              'acceptance, exit gate and scope; report unmet/unresolved conditions explicitly.\n')
