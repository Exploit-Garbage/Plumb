"""An independently accepted repair can justify rechecking an unchanged waiting contract."""

import csv
import io
import json
import re
from pathlib import Path

from plumb.contracts.environment import environment_for
from plumb.contracts.io_registry import (
    EXPERT_IO_REGISTRY, PLANE_GOVERNANCE_RETRO, PLANE_PLATFORM_OPS, PLANE_RESEARCH_DAG,
)
from plumb.kernel.external_input import pending_requests, requests_allowed
from plumb.kernel.observation_lineage import observation_source
from plumb.kernel.port_publication import has_port_bus
from plumb.kernel.research_contract import enabled
from plumb.kernel.runtime_prerequisites import (
    RUNTIME_PREREQUISITE_WAIT, pending_gap_requests, runtime_gaps_allowed,
)
from plumb.kernel.work_dependencies import accepted_dependency
from plumb.persistence.environment_state import host_observations

_ENV_REPAIR_EXPERTS = frozenset({'deployment_engineer', 'env_doctor'})
_DAG_REVIEW_EXPERTS = frozenset({
    'review_attack_validator', 'review_falsifier', 'review_reanalyst', 'review_oracle',
})
_FORBIDDEN_REPAIR_EXPERTS = frozenset({'ops_fleet_engineer', 'env_restorer', 'conductor'})
_NEGATIVE_TRIGGER_RESULTS = frozenset({
    'no_on_target', 'unknown', 'inconclusive', 'not_reproduced', 'blocked',
})
_UNAUTH_HINTS = ('未授权', 'unauth', 'without auth', 'no_auth', 'no auth', 'unauthenticated', 'anonymous')
_AUTH_ONLY_RE = re.compile(
    r'(?:\b(?:authenticated_only|authenticated|auth_only|authorized_only|authorized\s+direct|'
    r'direct[-_]auth|admin\s+(?:session|cookie)|logged[-_\s]in|with\s+(?:cookie|token|auth)|bearer)\b'
    r'|授权直连)',
    re.IGNORECASE,
)
_BENIGN_NEGATIVE_CONTROL_HINTS = (
    'benign', 'baseline_negative', 'negative_control', 'negative-control',
    'clean_baseline', 'negative_baseline',
)
_UNAUTH_FAILURE_HINTS = ('unauth', '未授权', '302', '401', '403', 'admin session', 'login', 'redirect')
_FALSIFIER_POSITIVE = frozenset({'yes', 'true', 'confirmed', 'holds', 'pass', 'passed', 'valid'})
_FALSIFIER_NEGATIVE = frozenset({
    'no', 'false', 'refuted', 'falsified', 'rejected', 'invalid', 'unknown', 'inconclusive',
})
_REANALYST_POSITIVE = frozenset({
    'yes', 'true', 'confirmed', 'holds', 'pass', 'passed', 'valid', 'consistent', 'agreed', 'verified',
})
_REANALYST_NEGATIVE = frozenset({
    'no', 'false', 'refuted', 'falsified', 'rejected', 'invalid', 'unknown', 'inconclusive',
    'inconsistent', 'disagreed', 'diverged', 'unresolved', 'blocked',
})
_DISAGREEMENT_NONBLOCKING = frozenset({'resolved', 'none', 'no_disagreement', 'benign', 'minor_wording'})
_VALID_AUTH_SCOPES = frozenset({'unauthenticated', 'authenticated_only', 'not_applicable'})
_OWNER_DOWNSTREAM_REPAIR_EXPERTS = {
    'auth_auditor': frozenset({'auth_auditor', 'bypass_tester'}),
    'bypass_tester': frozenset({'bypass_tester', 'auth_auditor'}),
}


def waiting_requests(store, task_id):
    return {**pending_gap_requests(store, task_id), **pending_requests(store, task_id)}


def _delivery_seq(identifier):
    if isinstance(identifier, str) and identifier.startswith('del-'):
        tail = identifier[4:]
        if tail.isdigit():
            return int(tail)
    return None


def _is_newer_than_request(index, row, req_pos, request_id, repair_pos=None):
    """Require BOTH the repair delivery AND any verification/review to postdate the request."""
    req_seq = _delivery_seq(request_id)
    rep_seq = _delivery_seq(row.get('repair_delivery_id') or '')
    rev_seq = _delivery_seq(row.get('review_delivery_id') or '')

    # Enforce repair_delivery itself postdates request_id whenever comparable.
    if req_seq is not None and rep_seq is not None:
        if rep_seq <= req_seq:
            return False
    elif repair_pos is not None and req_pos >= 0:
        if repair_pos <= req_pos:
            return False

    # Enforce verification / review event or sequence postdates request_id (and is not before repair).
    if row.get('verification_kind') == 'port_bus_dag_review':
        if req_seq is not None and rev_seq is not None:
            if rev_seq <= req_seq:
                return False
            if rep_seq is not None and rev_seq < rep_seq:
                return False
            if index is not None and req_pos >= 0 and index <= req_pos:
                return False
            return True
        if index is not None and req_pos >= 0:
            if index <= req_pos:
                return False
            if repair_pos is not None and repair_pos <= req_pos:
                return False
            return repair_pos is not None or (req_seq is not None and rep_seq is not None and rep_seq > req_seq)
        return False

    if index is not None and req_pos >= 0:
        return index > req_pos
    if req_seq is not None and rep_seq is not None:
        return rep_seq > req_seq and (rev_seq is None or rev_seq > req_seq)
    return False


def repair_candidates(store, task_id, *, evidence=None):
    if store.load_task(task_id).record.status != 'running':
        return []
    waiting = waiting_requests(store, task_id)
    if not waiting:
        return []
    from plumb.kernel.store import list_task_events

    _REPAIR_EVENT_KINDS = (
        'external_input_requested', 'runtime_prerequisite_gap_recorded',
        'runtime_prerequisite_gap_assigned', 'expert_exit_review_requested',
        'expert_exit_review_settled', 'expert_exit_review_protocol_degraded_accept',
        'host_tool', 'artifact_staged', 'port_packet_published',
        'delivery_accepted', 'work_order_completed',
    )
    events = list_task_events(store, task_id, kinds=_REPAIR_EVENT_KINDS)
    positions = {row['request_id']: index for index, row in enumerate(events)
                 if row.get('kind') in ('external_input_requested',
                                        'runtime_prerequisite_gap_recorded')}
    ev = _resolve_evidence(store, evidence)
    task = store.load_task(task_id).record
    repairs = _accepted_repairs(store, task_id, events, evidence=ev)
    gap_assignments = _gap_assignment_index(events)
    orders_by_id = {stored.record.work_order_id: stored.record for stored in store.list_work_orders(task_id)}
    candidates = []
    for work_id, request in waiting.items():
        work = store.load_work_order(work_id).record
        if not _waiting_author(work):
            continue
        req_pos = positions.get(request['request_id'], -1)
        require_unauth = _requires_unauth_scope(task, work, request)
        gap_rows = [g for g in (request.get('gaps') or ()) if isinstance(g, dict)]
        gap_ids = {g.get('gap_id') for g in gap_rows if g.get('gap_id')}
        target_instances = {
            str(g.get('target_instance_ref') or '').strip()
            for g in gap_rows
            if str(g.get('target_instance_ref') or '').strip()
            and not str(g.get('target_instance_ref') or '').startswith('legacy-request:')
        }
        eligible = []
        seen_pairs = set()
        for index, row in repairs:
            if row['repair_work_order_id'] == work_id or row.get('review_work_order_id') == work_id:
                continue
            if not _is_newer_than_request(
                index, row, req_pos, request['request_id'], repair_pos=row.get('_repair_pos'),
            ):
                continue
            if row.get('_verify_after_positions') is not None:
                if not any(pos > req_pos for pos in row['_verify_after_positions']):
                    continue
            if row.get('_requires_unauth_safe') is False and require_unauth:
                continue
            scoped_consumers = row.get('_scoped_consumers')
            if scoped_consumers is not None and work_id not in scoped_consumers:
                continue
            scoped_requests = row.get('_scoped_requests')
            if scoped_requests is not None and request['request_id'] not in scoped_requests:
                continue
            scoped_gaps = row.get('_scoped_gaps')
            if scoped_gaps is not None and gap_ids and not (scoped_gaps & gap_ids):
                continue
            if not _repair_matches_waiting_scope(
                work_id, request, gap_rows, row, gap_assignments, orders_by_id,
            ):
                continue
            rev_instances = row.get('_lab_instance_refs')
            if rev_instances and target_instances and not (rev_instances & target_instances):
                continue
            pair = (row['repair_work_order_id'], row['repair_delivery_id'])
            if pair in seen_pairs:
                continue
            seen_pairs.add(pair)
            public_row = {k: v for k, v in row.items() if not k.startswith('_')}
            if scoped_gaps:
                public_row['scoped_gaps'] = sorted(scoped_gaps)
            eligible.append(public_row)
        if eligible:
            candidates.append({'work_order_id': work_id, 'request_id': request['request_id'],
                               'accepted_candidates': eligible})
    return candidates


def _gap_assignment_index(events):
    """Index runtime_prerequisite_gap_assigned by resolver work_order_id -> {(consumer_wo, gap_id)}."""
    index: dict[str, set[tuple[str, str]]] = {}
    for row in events:
        if row.get('kind') != 'runtime_prerequisite_gap_assigned':
            continue
        resolver = str(row.get('resolver_work_order_id') or '').strip()
        consumer = str(row.get('consumer_work_order_id') or '').strip()
        gap_id = str(row.get('gap_id') or '').strip()
        if resolver and consumer:
            index.setdefault(resolver, set()).add((consumer, gap_id))
    return index


def _repair_matches_waiting_scope(work_id, request, gap_rows, row, gap_assignments, orders_by_id):
    """Prevent unrelated repairs (e.g. a deployment_engineer assigned to wo-227 or an unrelated
    mainline poc_author) from polluting another waiting consumer's repair_candidates()."""
    if not gap_rows:
        return True  # Legacy external_input waits have no structured per-gap routing metadata.
    kind = row.get('verification_kind')
    repair_id = row['repair_work_order_id']
    repair_work = orders_by_id.get(repair_id)
    review_work = orders_by_id.get(row.get('review_work_order_id') or '')
    assigned_pairs = gap_assignments.get(repair_id, set())
    gap_ids = {g.get('gap_id') for g in gap_rows if g.get('gap_id')}

    # Direct assignment to this consumer/gap always qualifies.
    if any(c == work_id and (not g or not gap_ids or g in gap_ids) for c, g in assigned_pairs):
        return True
    # Upstream dependency assigned to this consumer/gap (e.g. auth_auditor assigned -> bypass_tester).
    if repair_work and any(
        any(c == work_id and (not g or not gap_ids or g in gap_ids)
            for c, g in gap_assignments.get(dep_id, set()))
        for dep_id in (repair_work.depends_on or ())
    ):
        return True

    if kind == 'port_bus_host_verify':
        # If this env repair was exclusively assigned to another consumer, do not leak it across waits.
        if assigned_pairs:
            return False
        # Unassigned deployment_engineer / env_doctor repairs should not pollute research-only gaps
        # explicitly owned by a non-env specialist (e.g. auth_auditor identity acceptance gaps).
        all_non_env_research_gaps = all(
            g.get('condition_kind') == 'other_runtime_condition'
            and bool(str(g.get('suggested_owner_expert_id') or '').strip())
            and str(g.get('suggested_owner_expert_id') or '').strip() not in _ENV_REPAIR_EXPERTS
            for g in gap_rows
        )
        if all_non_env_research_gaps:
            return False
        return True

    if kind == 'port_bus_dag_review':
        # Explicit consumer/request/gap scoping from structured verdict already passed above.
        if (row.get('_scoped_consumers') is not None
                or row.get('_scoped_requests') is not None
                or row.get('_scoped_gaps') is not None):
            return True
        # Explicit dependency/input reference between consumer and repair/review.
        if repair_work and (work_id in (repair_work.depends_on or ()) or work_id in (repair_work.inputs or ())):
            return True
        if review_work and (work_id in (review_work.depends_on or ()) or work_id in (review_work.inputs or ())):
            return True
        # If this repair was assigned to another consumer, never leak it.
        if assigned_pairs:
            return False
        # Match gap suggested_owner_expert_id (or direct downstream verifier such as bypass_tester).
        suggested_owners = {
            str(g.get('suggested_owner_expert_id') or '').strip()
            for g in gap_rows
            if str(g.get('suggested_owner_expert_id') or '').strip()
        }
        if not suggested_owners:
            return True
        allowed_experts = set(suggested_owners)
        for owner in suggested_owners:
            allowed_experts.update(_OWNER_DOWNSTREAM_REPAIR_EXPERTS.get(owner, ()))
        if repair_work and repair_work.expert_id in allowed_experts:
            return True
        return False

    return True


def _resolve_evidence(store, evidence=None):
    if evidence is not None:
        return evidence
    repo = getattr(store, '_repo', None)
    db_path = getattr(repo, 'path', None)
    if db_path is None:
        return None
    ev_dir = Path(db_path).parent / 'evidence'
    if not ev_dir.exists():
        return None
    try:
        from plumb.persistence.evidence_store import EvidenceStore

        return EvidenceStore(ev_dir, create=False)
    except Exception:
        return None


def _requires_unauth_scope(task, work, request):
    parts = [
        str(getattr(task, 'goal', '') or ''),
        *(str(c) for c in (getattr(task, 'goal_criteria', ()) or ())),
        str(getattr(work, 'goal', '') or ''),
        str(request.get('reason', '') or ''),
    ]
    for gap in request.get('gaps', ()):
        if isinstance(gap, dict):
            parts.append(str(gap.get('observed_state', '') or ''))
            parts.append(str(gap.get('minimum_unlock_condition', '') or ''))
    haystack = ' '.join(parts).lower()
    return any(hint in haystack for hint in _UNAUTH_HINTS)


def _repair_author_allowed(work):
    if not work or work.expert_id in _FORBIDDEN_REPAIR_EXPERTS or work.expert_id.startswith('review_'):
        return False
    contract = EXPERT_IO_REGISTRY.get(work.expert_id)
    if contract is not None:
        if contract.plane == PLANE_GOVERNANCE_RETRO:
            return False
        if contract.plane == PLANE_PLATFORM_OPS and work.expert_id not in _ENV_REPAIR_EXPERTS:
            return False
    return bool(requests_allowed(work) or runtime_gaps_allowed(work))


def _accepted_repairs(store, task_id, events, *, evidence=None):
    reviews = {row['work_order_id']: (index, row) for index, row in enumerate(events)
               if row.get('kind') == 'expert_exit_review_settled' and row['accepted']}
    all_orders = [stored.record for stored in store.list_work_orders(task_id)]
    port_bus_active = has_port_bus(store, task_id)
    env_state = environment_for(store, task_id)
    current_mat_gen = env_state.get('material_generation') if isinstance(env_state, dict) else None
    host_calls = host_observations(store, task_id, successful=True) if port_bus_active else {}
    host_calls_all = host_observations(store, task_id, successful=False) if port_bus_active else {}
    host_tool_positions = {
        (row.get('session_id'), row.get('call_id')): idx
        for idx, row in enumerate(events) if row.get('kind') == 'host_tool'
    } if port_bus_active else {}
    work_event_positions = _work_event_positions(events) if port_bus_active else {}
    packets_by_id = _port_packets_index(store, task_id) if port_bus_active else {}
    completed_dag_reviews = (
        _completed_dag_reviews(store, task_id, all_orders, work_event_positions)
        if port_bus_active else ()
    )

    repairs = []
    for work in all_orders:
        if not _repair_author_allowed(work):
            continue
        delivery = accepted_dependency(store, task_id, work.work_order_id)
        if not delivery:
            continue

        # Path A: legacy independent expert_exit_review_settled
        if work.work_order_id in reviews:
            index, review = reviews[work.work_order_id]
            if _current_review(work, delivery, review):
                repairs.append((index, {
                    'repair_work_order_id': work.work_order_id,
                    'repair_delivery_id': delivery['delivery_id'],
                    'repair_attempt': work.attempts,
                    'review_work_order_id': review['review_work_order_id'],
                    'review_delivery_id': review['review_delivery_id'],
                    'verification_kind': 'legacy_exit_review',
                    'goal': work.goal,
                    'acceptance': list(work.acceptance),
                }))
                continue

        if not port_bus_active:
            continue

        repair_pos = _delivery_event_pos(work, delivery, work_event_positions)

        # Path B: PortBus environment repair (deployment_engineer / env_doctor) backed by
        # objective host plumb_lab_verify observation on the current material_generation.
        if work.expert_id in _ENV_REPAIR_EXPERTS:
            verify_positions, verify_refs = _current_host_verify_positions(
                store, work, delivery, host_calls, host_tool_positions, current_mat_gen,
            )
            if verify_positions:
                repairs.append((max(verify_positions), {
                    'repair_work_order_id': work.work_order_id,
                    'repair_delivery_id': delivery['delivery_id'],
                    'repair_attempt': work.attempts,
                    'review_work_order_id': '',
                    'review_delivery_id': '',
                    'verification_kind': 'port_bus_host_verify',
                    'verify_evidence_refs': verify_refs,
                    'goal': work.goal,
                    'acceptance': list(work.acceptance),
                    '_verify_after_positions': verify_positions,
                    '_repair_pos': repair_pos,
                }))
                continue

        # Path C: PortBus research repair backed by an independently accepted downstream DAG
        # review work order with explicit provenance linkage, current instance generation, and
        # an objectively positive verification verdict (completion alone never suffices).
        contract = EXPERT_IO_REGISTRY.get(work.expert_id)
        if contract is None or contract.plane != PLANE_RESEARCH_DAG:
            continue
        if not _repair_generation_current(store, work, delivery, host_calls_all, current_mat_gen):
            continue
        matched_reviews = _match_positive_dag_reviews(
            store, task_id, work, delivery, completed_dag_reviews,
            evidence=evidence, host_calls=host_calls_all, current_mat_gen=current_mat_gen,
            packets_by_id=packets_by_id,
        )
        for rev_pos, rev_work, rev_delivery, verdict_meta in matched_reviews:
            repairs.append((rev_pos, {
                'repair_work_order_id': work.work_order_id,
                'repair_delivery_id': delivery['delivery_id'],
                'repair_attempt': work.attempts,
                'review_work_order_id': rev_work.work_order_id,
                'review_delivery_id': rev_delivery['delivery_id'],
                'verification_kind': 'port_bus_dag_review',
                'goal': work.goal,
                'acceptance': list(work.acceptance),
                '_repair_pos': repair_pos,
                '_requires_unauth_safe': verdict_meta['unauth_safe'],
                '_scoped_consumers': verdict_meta.get('scoped_consumers'),
                '_scoped_requests': verdict_meta.get('scoped_requests'),
                '_scoped_gaps': verdict_meta.get('scoped_gaps'),
                '_lab_instance_refs': verdict_meta.get('lab_instance_refs'),
            }))
    return repairs


def _work_event_positions(events):
    """Map real persisted event anchors (host_tool / session / delivery_id) to stream indices."""
    positions = {}
    for idx, row in enumerate(events):
        did = row.get('delivery_id') or row.get('source_delivery_id')
        if isinstance(did, str) and did:
            positions[('del', did)] = idx
        sid = row.get('session_id')
        if isinstance(sid, str) and sid and row.get('kind') == 'host_tool':
            positions[('sess', sid)] = idx
    return positions


def _delivery_event_pos(work, delivery, work_event_positions):
    pos = work_event_positions.get(('del', delivery['delivery_id']))
    if pos is not None:
        return pos
    sid = delivery.get('session_id')
    if sid:
        return work_event_positions.get(('sess', sid))
    return None


def _port_packets_index(store, task_id):
    repo = getattr(store, '_repo', None)
    if repo is None:
        return {}
    try:
        rows = repo.list_collection('port_packets', task_id=task_id)
    except Exception:
        return {}
    index = {}
    for pkt_id, body, _rev in rows:
        if isinstance(body, dict):
            key = str(body.get('packet_id') or pkt_id)
            index[key] = body
    return index


def _current_host_verify_positions(store, work, delivery, host_calls, host_tool_positions, current_mat_gen):
    source_session_id = observation_source(store, work, delivery.get('session_id', ''))
    if not source_session_id:
        return [], []
    positions = []
    refs = []
    for ref, call in host_calls.items():
        if call.get('work_order_id') != work.work_order_id or call.get('session_id') != source_session_id:
            continue
        if call.get('name') != 'plumb_lab_verify':
            continue
        result = call.get('result') or {}
        if result.get('cleanup_confirmed') is not True:
            continue
        if current_mat_gen is not None and result.get('material_generation') != current_mat_gen:
            continue
        pos = host_tool_positions.get((call.get('session_id'), call.get('call_id')), -1)
        if pos >= 0:
            positions.append(pos)
            refs.append(ref)
    return positions, refs


def _completed_dag_reviews(store, task_id, all_orders, work_event_positions):
    reviews = []
    for work in all_orders:
        if work.status != 'completed' or work.expert_id not in _DAG_REVIEW_EXPERTS:
            continue
        delivery = accepted_dependency(store, task_id, work.work_order_id)
        if not delivery:
            continue
        pos = _delivery_event_pos(work, delivery, work_event_positions)
        reviews.append((pos, work, delivery))
    return reviews


def _iter_port_binding_selectors(port_bindings):
    if not isinstance(port_bindings, dict):
        return
    for value in port_bindings.values():
        if isinstance(value, str) and value.strip():
            yield value.strip()
        elif isinstance(value, (list, tuple)):
            for item in value:
                if isinstance(item, str) and item.strip():
                    yield item.strip()


def _review_links_repair(repair_work, repair_delivery, review_work, packets_by_id=None):
    if repair_work.work_order_id in (review_work.depends_on or ()):
        return True
    repair_del_id = repair_delivery['delivery_id']
    if review_work.parent_delivery == repair_del_id:
        return True
    review_refs = set(review_work.inputs or ()) | set(review_work.dependency_inputs or ())
    if repair_del_id in review_refs or repair_work.work_order_id in review_refs:
        return True
    repair_artifact_refs = {
        row.get('artifact_ref')
        for row in (repair_delivery.get('artifacts') or ())
        if isinstance(row, dict) and row.get('artifact_ref')
    }
    if repair_artifact_refs and (repair_artifact_refs & review_refs):
        return True
    # Check PortBus port_bindings selectors (from:<wo>, from_work:<wo>, work:<wo>, delivery:<del>,
    # packet:<pkt>, or bare <pkt_id>).
    packets_by_id = packets_by_id or {}
    for selector in _iter_port_binding_selectors(getattr(review_work, 'port_bindings', None)):
        if selector in (
            f'from:{repair_work.work_order_id}',
            f'from_work:{repair_work.work_order_id}',
            f'work:{repair_work.work_order_id}',
            f'delivery:{repair_del_id}',
        ):
            return True
        pkt_id = selector.removeprefix('packet:').strip()
        pkt = packets_by_id.get(pkt_id)
        if isinstance(pkt, dict) and (
            pkt.get('work_order_id') == repair_work.work_order_id
            or pkt.get('delivery_id') == repair_del_id
        ):
            return True
    return False


def _effective_observation_session(store, work, delivery):
    session_id = delivery.get('session_id', '')
    if not session_id:
        return ''
    if store is not None and store.load_session(session_id) is not None:
        return observation_source(store, work, session_id) or session_id
    return session_id


def _repair_generation_current(store, repair_work, repair_delivery, host_calls, current_mat_gen):
    if current_mat_gen is None:
        return True
    if 'material_generation' in repair_delivery and repair_delivery['material_generation'] is not None:
        return repair_delivery['material_generation'] == current_mat_gen
    session_id = _effective_observation_session(store, repair_work, repair_delivery)
    gens = [
        call.get('result', {}).get('material_generation')
        for call in host_calls.values()
        if call.get('work_order_id') == repair_work.work_order_id
        and (not session_id or call.get('session_id') == session_id)
        and call.get('result', {}).get('material_generation') is not None
    ]
    if gens:
        return all(gen == current_mat_gen for gen in gens)
    return True


def _review_generation_current(store, review_work, review_delivery, host_calls, current_mat_gen):
    if current_mat_gen is None:
        return True
    if 'material_generation' in review_delivery and review_delivery['material_generation'] is not None:
        return review_delivery['material_generation'] == current_mat_gen
    session_id = _effective_observation_session(store, review_work, review_delivery)
    review_gens = [
        call.get('result', {}).get('material_generation')
        for call in host_calls.values()
        if call.get('work_order_id') == review_work.work_order_id
        and (not session_id or call.get('session_id') == session_id)
        and call.get('result', {}).get('material_generation') is not None
    ]
    if review_gens:
        return all(gen == current_mat_gen for gen in review_gens)
    # Fail-closed for live replay validators when target environment has an active generation:
    # a replay with no material_generation evidence cannot prove it ran on the current instance.
    if review_work.expert_id == 'review_attack_validator':
        return False
    return True


def _read_artifact_bytes(artifact, evidence, task_id):
    if isinstance(artifact.get('bytes_data'), (bytes, bytearray)):
        return bytes(artifact['bytes_data'])
    if isinstance(artifact.get('content'), (bytes, str)):
        val = artifact['content']
        return val if isinstance(val, bytes) else val.encode('utf-8')
    ref = artifact.get('artifact_ref')
    if ref and evidence is not None and evidence.exists(task_id, str(ref)):
        return evidence.read_bytes(task_id, str(ref))
    return None


def _is_benign_negative_control_row(row_text: str) -> bool:
    return (
        any(hint in row_text for hint in _BENIGN_NEGATIVE_CONTROL_HINTS)
        and not any(hint in row_text for hint in _UNAUTH_FAILURE_HINTS)
    )


def _evaluate_structured_verdicts(output, repair_work, repair_delivery):
    """Evaluate bound ``repair-verification-verdict`` evidence rows (fail-closed)."""
    if not isinstance(output, dict):
        return None
    verdict_items = [
        item for item in output.get('evidence_produced', ())
        if isinstance(item, dict) and item.get('kind') == 'repair-verification-verdict'
    ]
    if not verdict_items:
        return None
    matched_docs = []
    for item in verdict_items:
        try:
            doc = json.loads(item.get('content', ''))
        except (TypeError, ValueError):
            return False, {}
        if not isinstance(doc, dict):
            return False, {}
        if (doc.get('repair_work_order_id') != repair_work.work_order_id
                or doc.get('repair_delivery_id') != repair_delivery['delivery_id']):
            continue
        matched_docs.append(doc)
    if not matched_docs:
        return False, {}
    scoped_consumers = set()
    scoped_requests = set()
    scoped_gaps = set()
    all_unauth = True
    for doc in matched_docs:
        if doc.get('gap_outcome') != 'condition_met':
            return False, {}
        auth_scope = str(doc.get('auth_scope_verified') or '').strip().lower()
        if auth_scope not in _VALID_AUTH_SCOPES:
            return False, {}
        if auth_scope != 'unauthenticated':
            all_unauth = False
        if isinstance(doc.get('consumer_work_order_id'), str) and doc['consumer_work_order_id'].strip():
            scoped_consumers.add(doc['consumer_work_order_id'].strip())
        if isinstance(doc.get('request_id'), str) and doc['request_id'].strip():
            scoped_requests.add(doc['request_id'].strip())
        if isinstance(doc.get('gap_id'), str) and doc['gap_id'].strip():
            scoped_gaps.add(doc['gap_id'].strip())
    return True, {
        'unauth_safe': all_unauth,
        'scoped_consumers': scoped_consumers or None,
        'scoped_requests': scoped_requests or None,
        'scoped_gaps': scoped_gaps or None,
    }


def _evaluate_dag_review_verdict(task_id, repair_work, repair_delivery, review_work, review_delivery,
                                 *, evidence=None):
    """Distinguish review completion from an objectively positive condition verdict.

    Returns ``(passed: bool, meta: dict)``. Fail-closed on unreadable, unbound, contradictory,
    falsified, or partially negative verdicts (such as authorized=yes_on_target + unauth=no_on_target).
    Never accepts a reviewer solely because its own ``goal_coverage`` is ``met``.
    """
    output = review_delivery.get('output') or {}
    structured = _evaluate_structured_verdicts(output, repair_work, repair_delivery)
    if structured is not None:
        return structured

    if review_work.expert_id == 'review_attack_validator':
        csv_art = next(
            (art for art in (review_delivery.get('artifacts') or ())
             if isinstance(art, dict) and art.get('relative_path') == 'trigger_verdicts.csv'),
            None,
        )
        if csv_art is None:
            return False, {}
        raw = _read_artifact_bytes(csv_art, evidence, task_id)
        if not raw:
            return False, {}
        try:
            rows = list(csv.DictReader(io.StringIO(raw.decode('utf-8'), newline='')))
        except Exception:
            return False, {}
        if not rows:
            return False, {}
        positive_count = 0
        explicit_unauth_positive = False
        has_auth_only_row = False
        lab_instance_refs = set()
        for row in rows:
            tr = str(row.get('trigger_result') or row.get('verdict') or '').strip().lower()
            st = str(row.get('status') or '').strip().lower()
            row_text = ' '.join(
                str(row.get(k) or '') for k in ('point_id', 'notes', 'control_ref', 'followup', 'auth_scope')
            ).lower()
            inst = str(row.get('lab_instance_ref') or '').strip()
            if inst:
                lab_instance_refs.add(inst)
            if tr != 'yes_on_target' and st == 'achieved':
                return False, {}  # Contradictory verdict row; fail-closed.
            if tr in _NEGATIVE_TRIGGER_RESULTS or tr != 'yes_on_target':
                if tr == 'no_on_target' and _is_benign_negative_control_row(row_text):
                    continue  # Explicit benign baseline negative control passed as expected.
                # Any target/unauth failure (e.g. unauth control no_on_target) disqualifies release.
                return False, {}
            positive_count += 1
            auth_scope_col = str(row.get('auth_scope') or '').strip().lower()
            has_auth_hint = bool(_AUTH_ONLY_RE.search(row_text))
            if auth_scope_col:
                if auth_scope_col not in _VALID_AUTH_SCOPES:
                    return False, {}  # Invalid explicit auth_scope enum; fail-closed.
                if auth_scope_col == 'authenticated_only' or has_auth_hint:
                    has_auth_only_row = True
                elif auth_scope_col == 'unauthenticated':
                    explicit_unauth_positive = True
            else:
                if has_auth_hint:
                    has_auth_only_row = True
                elif any(hint in row_text for hint in _UNAUTH_HINTS):
                    explicit_unauth_positive = True
        if positive_count == 0:
            return False, {}
        return True, {
            'unauth_safe': explicit_unauth_positive and not has_auth_only_row,
            'lab_instance_refs': lab_instance_refs or None,
        }

    if review_work.expert_id == 'review_falsifier':
        csv_art = next(
            (art for art in (review_delivery.get('artifacts') or ())
             if isinstance(art, dict) and art.get('relative_path') == 'verdicts.csv'),
            None,
        )
        if csv_art is None:
            return False, {}
        raw = _read_artifact_bytes(csv_art, evidence, task_id)
        if not raw:
            return False, {}
        try:
            rows = list(csv.DictReader(io.StringIO(raw.decode('utf-8'), newline='')))
        except Exception:
            return False, {}
        if not rows:
            return False, {}
        positive_count = 0
        explicit_unauth_positive = False
        for row in rows:
            verdict_val = str(row.get('claim_holds') or row.get('verdict') or '').strip().lower()
            if verdict_val in _FALSIFIER_NEGATIVE or verdict_val not in _FALSIFIER_POSITIVE:
                return False, {}
            positive_count += 1
            row_text = ' '.join(str(v or '') for v in row.values()).lower()
            if any(hint in row_text for hint in _UNAUTH_HINTS) and not _AUTH_ONLY_RE.search(row_text):
                explicit_unauth_positive = True
        return positive_count > 0, {'unauth_safe': explicit_unauth_positive}

    if review_work.expert_id == 'review_reanalyst':
        return _evaluate_csv_pair_verdict(
            task_id, review_delivery, evidence,
            primary_name='reanalysis_index.csv',
            disagreement_name='disagreement_log.csv',
            verdict_keys=('verdict', 'consistency', 'result', 'claim_holds'),
        )

    if review_work.expert_id == 'review_oracle':
        return _evaluate_csv_pair_verdict(
            task_id, review_delivery, evidence,
            primary_name='question_verdicts.csv',
            disagreement_name='dissent_log.csv',
            verdict_keys=('verdict', 'answer_verdict', 'result', 'claim_holds'),
        )

    # Unknown review expert without a bound repair-verification-verdict is fail-closed.
    return False, {}


def _evaluate_csv_pair_verdict(task_id, review_delivery, evidence, *,
                               primary_name, disagreement_name, verdict_keys):
    """Fail-closed CSV verdict evaluation for review_reanalyst and review_oracle."""
    artifacts = review_delivery.get('artifacts') or ()
    primary_art = next(
        (art for art in artifacts if isinstance(art, dict) and art.get('relative_path') == primary_name),
        None,
    )
    if primary_art is None:
        return False, {}
    raw = _read_artifact_bytes(primary_art, evidence, task_id)
    if not raw:
        return False, {}
    try:
        rows = list(csv.DictReader(io.StringIO(raw.decode('utf-8'), newline='')))
    except Exception:
        return False, {}
    if not rows:
        return False, {}

    # Required disagreement_log.csv / dissent_log.csv must exist and be readable (fail-closed).
    disagree_art = next(
        (art for art in artifacts if isinstance(art, dict) and art.get('relative_path') == disagreement_name),
        None,
    )
    if disagree_art is None:
        return False, {}
    dis_raw = _read_artifact_bytes(disagree_art, evidence, task_id)
    if dis_raw is None:
        return False, {}
    try:
        dis_rows = list(csv.DictReader(io.StringIO(dis_raw.decode('utf-8'), newline='')))
    except Exception:
        return False, {}
    for drow in dis_rows:
        vals = [str(v or '').strip().lower() for v in drow.values() if str(v or '').strip()]
        if not vals:
            continue
        status_val = str(drow.get('status') or drow.get('resolution') or drow.get('severity') or '').strip().lower()
        if status_val not in _DISAGREEMENT_NONBLOCKING:
            return False, {}

    positive_count = 0
    explicit_unauth_positive = False
    has_auth_only_row = False
    for row in rows:
        verdict_val = ''
        for key in verdict_keys:
            candidate = str(row.get(key) or '').strip().lower()
            if candidate:
                verdict_val = candidate
                break
        if not verdict_val or verdict_val in _REANALYST_NEGATIVE or verdict_val not in _REANALYST_POSITIVE:
            return False, {}
        positive_count += 1
        auth_scope_col = str(row.get('auth_scope') or '').strip().lower()
        row_text = ' '.join(str(v or '') for v in row.values()).lower()
        has_auth_hint = bool(_AUTH_ONLY_RE.search(row_text))
        if auth_scope_col:
            if auth_scope_col not in _VALID_AUTH_SCOPES:
                return False, {}  # Invalid explicit auth_scope enum; fail-closed.
            if auth_scope_col == 'authenticated_only' or has_auth_hint:
                has_auth_only_row = True
            elif auth_scope_col == 'unauthenticated':
                explicit_unauth_positive = True
        elif has_auth_hint:
            has_auth_only_row = True
        elif any(hint in row_text for hint in _UNAUTH_HINTS):
            explicit_unauth_positive = True
    return positive_count > 0, {'unauth_safe': explicit_unauth_positive and not has_auth_only_row}


def _match_positive_dag_reviews(store, task_id, repair_work, repair_delivery, completed_dag_reviews,
                                *, evidence=None, host_calls=None, current_mat_gen=None,
                                packets_by_id=None):
    """Return all qualifying positive DAG reviews ordered newest-first so per-wait filtering
    (e.g. unauth requirement or consumer/gap scoping) never gets shadowed by an unrelated review."""
    matched = []
    for rev_pos, rev_work, rev_delivery in completed_dag_reviews:
        if rev_work.work_order_id == repair_work.work_order_id:
            continue
        if not _review_links_repair(repair_work, repair_delivery, rev_work, packets_by_id=packets_by_id):
            continue
        if not _review_generation_current(store, rev_work, rev_delivery, host_calls or {}, current_mat_gen):
            continue
        passed, verdict_meta = _evaluate_dag_review_verdict(
            task_id, repair_work, repair_delivery, rev_work, rev_delivery, evidence=evidence,
        )
        if not passed:
            continue
        rank = (
            rev_pos if rev_pos is not None else -1,
            _delivery_seq(rev_delivery.get('delivery_id') or '') or -1,
        )
        matched.append((rank, (rev_pos, rev_work, rev_delivery, verdict_meta)))
    matched.sort(key=lambda pair: pair[0], reverse=True)
    return [item for _rank, item in matched]


def _current_review(work, delivery, review):
    return (delivery.get('attempt') == work.attempts == review['attempt']
            and delivery.get('source_delivery_id') == review['source_delivery_id']
            and delivery.get('review_work_order_id') == review['review_work_order_id']
            and delivery.get('review_delivery_id') == review['review_delivery_id'])


def _waiting_author(work):
    if work.status != 'waiting':
        return False
    if work.waiting_for == RUNTIME_PREREQUISITE_WAIT:
        return runtime_gaps_allowed(work)
    if work.waiting_for == 'external_input':
        return requests_allowed(work)
    return False


def repair_brief(store, task_id, *, evidence=None):
    return ('repair_recheck_candidates: ' + json.dumps(repair_candidates(store, task_id, evidence=evidence), ensure_ascii=False),
        'repair_recheck_policy: These accepted candidates are not proven repairs of a waiting request. '
        'Assess their actual goal, accepted delivery and current missing condition. Only when an '
        'independently accepted candidate supplies a concrete changed basis, use '
        'repair_resolutions:[{work_order_id,request_id,repair_work_order_id,repair_delivery_id,reason}]. '
        'This can associate a repair after it completed; no prior binding is needed. Explain the '
        'connection without claiming the original checks passed. The host only requeues the original '
        'work under its unchanged contract. Work/delivery IDs are never user input IDs. Otherwise '
        'return repair_resolutions=[] and state the remaining blocker. Do not invent a repair or '
        'repeat planning just because an unrelated accepted candidate exists.',
        *runtime_repair_brief(store, task_id))


def repair_resolution_problem(store, task_id, plan, results, *, review_only=False, immutable_inputs=False,
                              evidence=None):
    if not plan.repair_resolutions and not plan.runtime_gap_resolutions:
        return ''
    if immutable_inputs:
        return 'Internal repair rechecks are not allowed in fixed-input planning; return repair_resolutions=[].'
    if review_only or store.load_task(task_id).record.status != 'running':
        return 'Internal repair rechecks require an active ordinary planning turn.'
    requests = waiting_requests(store, task_id)
    candidates = repair_candidates(store, task_id, evidence=evidence)
    seen = {row['work_order_id'] for row in plan.input_resolutions}
    for row in plan.repair_resolutions:
        if row['work_order_id'] in seen:
            return 'Each waiting work may have only one user-input or internal-repair resolution in a plan.'
        if problem := _resolution_problem(store, row, requests, candidates, results):
            return problem
        if enabled(store, task_id) and row['work_order_id'] in pending_gap_requests(store, task_id):
            return 'Runtime waits need explicit per-gap runtime_gap_resolutions, never one whole-request repair.'
        seen.add(row['work_order_id'])
    return runtime_resolution_problem(store, task_id, plan, requests, candidates, results, seen)


def _resolution_problem(store, row, requests, candidates, results):
    request = requests.get(row['work_order_id'])
    if not request or row['request_id'] != request['request_id']:
        return 'repair_resolutions must identify the current external-input request in this Task.'
    if not _waiting_author(store.load_work_order(row['work_order_id']).record):
        return 'Only the ordinary author still waiting for this external input can be requeued.'
    for identifier, status, delivery_id in (
            (row['work_order_id'], 'waiting', row['request_id']),
            (row['repair_work_order_id'], 'completed', row['repair_delivery_id'])):
        if results.get(identifier) != {'status': status, 'delivery_id': delivery_id}:
            return 'The current request and accepted repair must both belong to this planning snapshot.'
    choices = [candidate for waiting in candidates if waiting['work_order_id'] == row['work_order_id']
               for candidate in waiting['accepted_candidates']]
    matched = next((
        candidate for candidate in choices
        if candidate['repair_work_order_id'] == row['repair_work_order_id']
        and candidate['repair_delivery_id'] == row['repair_delivery_id']
    ), None)
    if matched is None:
        allowed_pairs = [
            f"{cand['repair_work_order_id']}/{cand['repair_delivery_id']}"
            for cand in choices
        ]
        gap_label = f" gap={row['gap_id']}" if row.get('gap_id') else ''
        guidance = (
            f"Eligible candidates for {row['work_order_id']}: {allowed_pairs}."
            if allowed_pairs
            else f"No eligible repair candidates currently exist for {row['work_order_id']}; "
                 "return repair_resolutions=[] and runtime_gap_resolutions=[] until a matching "
                 "independent review or host verification settles."
        )
        return (
            f"Rejected repair resolution ({row['work_order_id']}{gap_label} <- "
            f"{row['repair_work_order_id']}/{row['repair_delivery_id']}): "
            'The repair must be same-task original work with a current accepted delivery and '
            'successful independent review or current host verification settled after this request; '
            'stale, negative, or unreviewed results cannot release it. '
            + guidance
        )
    if row.get('gap_id') and matched.get('scoped_gaps') and row['gap_id'] not in matched['scoped_gaps']:
        return 'The independent verification verdict does not cover this exact runtime gap_id.'
    if (matched.get('verification_kind') == 'port_bus_dag_review'
            and matched.get('review_work_order_id') and matched.get('review_delivery_id')):
        if results.get(matched['review_work_order_id']) != {
            'status': 'completed', 'delivery_id': matched['review_delivery_id'],
        }:
            return 'The independent DAG review supporting this repair must belong to this planning snapshot.'
    return ''


def apply_repair_resolutions(store, ids, task_id, session_id, plan, *, evidence=None):
    from plumb.kernel.delivery_waits import refresh_wait_state

    # The caller holds the same transaction as admission and pause checks. Acceptance here
    # belongs to the repair; none of the waiting author's checks become met.
    candidates_by_pair = {
        (waiting['work_order_id'], cand['repair_work_order_id'], cand['repair_delivery_id']): cand
        for waiting in repair_candidates(store, task_id, evidence=evidence)
        for cand in waiting['accepted_candidates']
    }
    for row in plan.repair_resolutions:
        source = store.list_deliveries_for_work_order(row['repair_work_order_id'])[-1]
        cand = candidates_by_pair.get(
            (row['work_order_id'], row['repair_work_order_id'], row['repair_delivery_id']), {},
        )
        store.append_event(ids.mint('evt'), {
            'kind': 'external_input_recheck_requested', 'task_id': task_id, 'session_id': session_id,
            **row, 'basis_kind': 'accepted_internal_repair', 'repair_attempt': source.get('attempt', 0),
            'review_work_order_id': source.get('review_work_order_id') or cand.get('review_work_order_id', ''),
            'review_delivery_id': source.get('review_delivery_id') or cand.get('review_delivery_id', ''),
            'verification_kind': cand.get('verification_kind', 'legacy_exit_review'),
            'simulation': True,
        })
        refresh_wait_state(store, row['work_order_id'])
    apply_runtime_resolutions(store, ids, task_id, session_id, plan.runtime_gap_resolutions, evidence=evidence)


def unassociated_repair_reason(store, task_id, *, evidence=None):
    candidates = repair_candidates(store, task_id, evidence=evidence)
    if not candidates:
        return ''
    identities = [{key: row[key] for key in ('work_order_id', 'request_id')} | {
        'accepted_candidates': [{key: candidate[key] for key in ('repair_work_order_id', 'repair_delivery_id')}
                                for candidate in row['accepted_candidates']]} for row in candidates]
    return ('已有独审接纳工单可供判断，但尚未建立原等待复验关联；候选不证明修复关联，'
            '不能据此自动重试，也不能一概认定只缺用户输入。' + json.dumps(identities, ensure_ascii=False))


def runtime_repair_brief(store, task_id):
    if not enabled(store, task_id):
        return ()
    return ('runtime_gap_resolution_policy: For a runtime request, explicitly assess each gap using '
        'runtime_gap_resolutions:[{work_order_id,request_id,gap_id,repair_work_order_id,repair_delivery_id,reason}]. '
        'Each repair must be independently accepted, newer than the request, and observed in this plan. '
        'Explain its new basis for that exact minimum condition; a diagnostic no_change may justify '
        'rechecking but never marks the original criterion met. Previously assessed gaps persist. '
        'The host requeues once only after every current gap has an applicable accepted result. '
        'Do not also use repair_resolutions/input_resolutions/gap_assignments for that consumer.',)


def runtime_resolution_problem(store, task_id, plan, requests, candidates, results, seen):
    if plan.runtime_gap_resolutions and not enabled(store, task_id):
        return 'Per-gap repair decisions require this task\'s research contract.'
    gaps = pending_gap_requests(store, task_id)
    assigned = {row['consumer_work_order_id'] for row in plan.gap_assignments}
    identities = set()
    for row in plan.runtime_gap_resolutions:
        consumer = row['work_order_id']
        identity = consumer, row['request_id'], row['gap_id']
        if consumer in seen or consumer in assigned or identity in identities:
            return 'A runtime gap cannot be assigned, rechecked and resolved twice in the same plan.'
        request = gaps.get(consumer)
        if not request or row['gap_id'] not in {gap['gap_id'] for gap in request['gaps']}:
            return 'runtime_gap_resolutions must identify an exact current runtime gap.'
        if problem := _resolution_problem(store, row, requests, candidates, results):
            return problem
        identities.add(identity)
    return ''


def apply_runtime_resolutions(store, ids, task_id, session_id, rows, *, evidence=None):
    from plumb.kernel.external_input import legacy_runtime_recheck_id
    from plumb.kernel.runtime_prerequisites import RECHECK
    from plumb.kernel.delivery_waits import refresh_wait_state

    requests = pending_gap_requests(store, task_id)
    for row in rows:
        request = requests[row['work_order_id']]
        store.append_event(ids.mint('evt'), {**row, 'kind': 'runtime_gap_repair_assessed',
            'task_id': task_id, 'session_id': session_id, 'consumer_attempt': request['attempt'],
            'material_generation': (environment_for(store, task_id) or {}).get('material_generation'),
            'simulation': True})
    for consumer in {row['work_order_id'] for row in rows}:
        request = requests[consumer]
        results = _current_gap_decisions(store, task_id, request, evidence=evidence)
        if set(results) != {gap['gap_id'] for gap in request['gaps']}:
            continue
        store.append_event(ids.mint('evt'), {'kind': RECHECK, 'task_id': task_id, 'session_id': session_id,
            'work_order_id': consumer, 'request_id': request['request_id'], 'consumer_attempt': request['attempt'],
            'gap_results': list(results.values()), 'basis_kind': 'lead_assessed_per_gap_repairs',
            'legacy_external_input_request_id': legacy_runtime_recheck_id(store, task_id, request),
            'simulation': True})
        refresh_wait_state(store, consumer)


def _current_gap_decisions(store, task_id, request, *, evidence=None):
    results = {}
    candidates = next((row['accepted_candidates'] for row in repair_candidates(store, task_id, evidence=evidence)
                       if row['work_order_id'] == request['work_order_id']), [])
    accepted = {
        (row['repair_work_order_id'], row['repair_delivery_id']): row
        for row in candidates
    }
    generation = (environment_for(store, task_id) or {}).get('material_generation')
    for event in store.list_events(task_id, kinds=('runtime_gap_repair_assessed',)):
        if (event.get('kind') != 'runtime_gap_repair_assessed'
                or event['work_order_id'] != request['work_order_id'] or event['request_id'] != request['request_id']):
            continue
        cand = accepted.get((event['repair_work_order_id'], event['repair_delivery_id']))
        if (cand is not None
                and (not cand.get('scoped_gaps') or event['gap_id'] in cand['scoped_gaps'])
                and event['consumer_attempt'] == request['attempt']
                and event.get('material_generation') == generation):
            results[event['gap_id']] = event
    return results


def has_unobserved_repair_candidates(store, task_id, *, evidence=None):
    """Return True when a waiting consumer gained an eligible repair candidate not yet observed
    by the latest non-review-only plan (e.g. a newly completed independent DAG verification)."""
    candidates = repair_candidates(store, task_id, evidence=evidence)
    if not candidates:
        return False
    plans = [row for row in store.list_events(task_id, kinds=('plan',)) if not row.get('review_only')]
    if not plans:
        return True
    latest = plans[-1]
    observed = {tuple(item) for item in (latest.get('planning_inputs') or ()) if item}
    for wid, row in (latest.get('work_results') or {}).items():
        if not isinstance(row, dict):
            continue
        st = 'active' if row.get('status') in ('pending', 'running', 'waiting') else row.get('status')
        observed.add(('result', wid, st, row.get('delivery_id')))
    for waiting in candidates:
        for cand in waiting['accepted_candidates']:
            rep_key = ('result', cand['repair_work_order_id'], 'completed', cand['repair_delivery_id'])
            if rep_key not in observed:
                return True
            if cand.get('review_work_order_id') and cand.get('review_delivery_id'):
                rev_key = ('result', cand['review_work_order_id'], 'completed', cand['review_delivery_id'])
                if rev_key not in observed:
                    return True
    return False
