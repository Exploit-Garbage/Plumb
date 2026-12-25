"""The proposal gate — the kernel's bouncer on the conductor's plan (docs/02 §2, §4).

The conductor has zero execution authority (docs/02 §2); the kernel gates every proposal it makes
before any becomes real work. This is the mirror of the Delivery gate (``kernel.gates``): domain
logic, fixed order, first failure decides — not defensive validation. Four steps, in order:

    authorized read scope → profile existence → goal judgability → priority

- **profile existence**: ``profile_id`` must be in the mount roster. A hallucinated expert is the
  classic Lead failure mode (docs/02 §2 "模型幻觉/越 scope/过度派单被内核挡住").
- **goal judgability**: a non-empty ``goal`` *and* non-empty ``acceptance`` — the Delivery gate
  judges per acceptance criterion (docs/02 §5), so a proposal with nothing to judge can never pass.
- **priority**: must be a non-negative orderable — it decides dispatch order.

A rejected proposal is recorded in ``decisions(by=kernel)`` by the loop; an accepted one is
materialized into a real ``WorkOrder``.
"""

from dataclasses import dataclass, replace
import re

from plumb.contracts.scope import read_targets
from plumb.contracts.plan import Plan, ProposedWorkOrder, new_acceptance_problem
from plumb.kernel.ledger import BudgetLedger

# Proposal dispositions. Accepted → materialize a WorkOrder; rejected → decisions(by=kernel).
ACCEPTED = 'accepted'
REJECTED = 'rejected'


@dataclass(frozen=True, slots=True)
class ProposalVerdict:
    """The kernel's verdict on one proposed work order and why it landed there."""

    proposal: ProposedWorkOrder
    disposition: str
    reason: str
    field: str = ''
    benign_redundant: bool = False


def gate_plan(
    plan: Plan, *, roster: frozenset[str], ledger: BudgetLedger,
    allowed_read_roots: tuple[str, ...] = (),
    allowed_operations: tuple[str, ...] = ('read', 'research'),
) -> list[ProposalVerdict]:
    """Gate every proposal in a plan, in list order. Each verdict is independent.

    ``roster`` is the set of expert ids the mount report advertises (the profile-existence oracle).
    ``ledger`` is accepted for compatibility and does not restrict admission. The
    loop records rejections and materializes acceptances.
    """
    return [
        _gate_one(proposal, roster=roster, ledger=ledger, allowed_read_roots=allowed_read_roots,
                  allowed_operations=allowed_operations)
        for proposal in plan.next_work_orders
    ]


def _gate_one(
    proposal: ProposedWorkOrder, *, roster: frozenset[str], ledger: BudgetLedger,
    allowed_read_roots: tuple[str, ...],
    allowed_operations: tuple[str, ...] = ('read', 'research'),
) -> ProposalVerdict:
    if proposal.operation not in allowed_operations:
        return _reject(proposal, 'Scope permits only the authorized operation: ' + ', '.join(allowed_operations),
                       field='operation')
    if not proposal.work_order_id and not proposal.replacement_of:
        if failure := _new_contract_problem(proposal):
            return failure
    try:
        targets = read_targets(proposal.targets, allowed_read_roots)
    except ValueError as error:
        return _reject(proposal, str(error), field='targets')
    proposal = replace(proposal, targets=targets)
    # 1. profile existence — the named expert must actually be in the mount roster.
    if proposal.profile_id not in roster:
        reason = f'Profile {proposal.profile_id!r} is not in the expert roster.'
        if proposal.profile_id.startswith('expert:') and proposal.profile_id[7:].strip() in roster:
            reason += f' Use the exact profile_id {proposal.profile_id[7:].strip()!r} without the label.'
        return _reject(proposal, reason, field='profile_id')

    # 2. goal judgability — a goal the Delivery gate can judge needs both a goal and criteria.
    if not proposal.goal:
        return _reject(proposal, 'Proposal has an empty goal; nothing to judge.', field='goal')
    if not proposal.acceptance:
        return _reject(proposal, 'Proposal has no acceptance criteria; goal is not judgable.', field='acceptance')

    # 3. priority — must be a non-negative orderable for deterministic dispatch.
    if proposal.priority < 0:
        return _reject(proposal, f'Priority {proposal.priority} is negative.', field='priority')

    return ProposalVerdict(proposal, ACCEPTED, 'Proposal admitted within authorized scope.')


def _reject(
    proposal: ProposedWorkOrder,
    reason: str,
    *,
    field='',
    benign_redundant: bool = False,
) -> ProposalVerdict:
    return ProposalVerdict(proposal, REJECTED, reason, field, benign_redundant=benign_redundant)


def _new_contract_problem(proposal):
    from plumb.kernel.environment_work import proposal_purpose_problem

    if problem := proposal_purpose_problem(proposal):
        return _reject(proposal, problem, field='purpose')
    # References inherit frozen contracts; only new author work adopts today's contract rules.
    if proposal.operation != 'research':
        return _reject(proposal, 'New work must use operation="research" so its expert machine '
                       'contracts apply; read is only a legacy reference label.', field='operation')
    if problem := new_acceptance_problem(proposal.acceptance):
        return _reject(proposal, problem[1], field=problem[0])
    return None


def _normalise_review_dependencies(store, task_id, proposal):
    """Resolve a reference to an exit-review work order into its source research work."""

    if not proposal.depends_on:
        return proposal, ''
    resolved = []
    for identifier in proposal.depends_on:
        source = store.load_work_order(identifier)
        if source is None or source.record.task_id != task_id:
            continue
        if not source.record.exit_review_for:
            resolved.append(identifier)
            continue
        review_identifier = identifier
        identifier = source.record.exit_review_for
        original = store.load_work_order(identifier)
        if original is None or original.record.task_id != task_id:
            return proposal, (
                f'depends_on review work order {review_identifier} points to missing original '
                f'research work order {identifier}.')
        resolved.append(identifier)
    # Repeated IDs carry no additional material semantics; material_requirements selects files.
    return replace(proposal, depends_on=tuple(dict.fromkeys(resolved))), ''


MAX_SAME_EXPERT_REPLACEMENT_CHAIN = 2


def _id_seq(identifier: str) -> int:
    match = re.search(r'(\d+)$', str(identifier or ''))
    return int(match.group(1)) if match else 0


def _stack_mismatch_problem(store, task_id, proposal) -> str:
    if proposal.work_order_id:
        return ''
    from plumb.contracts.io_registry import EXPERT_IO_REGISTRY
    from plumb.kernel.port_bus import expert_stack_mismatch, task_detected_stacks

    contract = EXPERT_IO_REGISTRY.get(proposal.profile_id)
    if contract is None or not contract.activation_stacks:
        return ''
    detected = task_detected_stacks(store, task_id)
    if not detected:
        return ''
    if expert_stack_mismatch(contract, detected):
        return (
            f'Target stack {list(detected)!r} does not match expert {proposal.profile_id!r} '
            f'activation_stacks {list(contract.activation_stacks)!r}.'
        )
    return ''


def _has_failed_env_verification(store, task_id) -> bool:
    from plumb.contracts.environment import environment_for

    state = environment_for(store, task_id)
    if isinstance(state, dict):
        if state.get('deployment_failure'):
            return True
        if state.get('needs_reverify'):
            return True
        if state.get('status') in ('blocked', 'failed', 'degraded'):
            return True

    from plumb.kernel.store import list_task_events

    _ENV_VERIFY_KINDS = (
        'environment_verification_failed', 'deployment_verification_failed', 'environment_failed',
        'environment_verification_succeeded', 'deployment_verification_succeeded',
        'environment_progress', 'host_tool',
    )
    verify_events = list_task_events(store, task_id, kinds=_ENV_VERIFY_KINDS)
    failed = False
    for event in verify_events:
        kind = event.get('kind', '')
        if kind in ('environment_verification_failed', 'deployment_verification_failed', 'environment_failed'):
            failed = True
        elif kind in ('environment_verification_succeeded', 'deployment_verification_succeeded'):
            failed = False
        elif kind == 'host_tool' and event.get('tool') == 'plumb_lab_verify':
            if event.get('ok') is False or event.get('status') in ('failed', 'error') or event.get('failure_class'):
                failed = True
            elif event.get('ok') is True or event.get('status') == 'succeeded':
                failed = False
        elif kind == 'environment_progress':
            phase = event.get('phase')
            if phase in ('failed', 'blocked'):
                failed = True
            elif phase == 'ready':
                failed = False
    if failed:
        return True

    verify_calls = [
        (rec_id, row)
        for rec_id, row, _rev in store._repo.list_collection('host_tool_calls', task_id=task_id)
        if row.get('name') == 'plumb_lab_verify' and row.get('status') == 'finished'
    ]
    if verify_calls:
        verify_calls.sort(key=lambda item: _id_seq(item[0]))
        latest_res = (verify_calls[-1][1].get('result') or {})
        if latest_res.get('status') in ('failed', 'error') or latest_res.get('failure_class'):
            return True
    return False


def _controller_config_env_doctor_problem(store, task_id, proposal) -> str:
    if proposal.profile_id != 'env_doctor' or proposal.work_order_id:
        return ''
    from plumb.contracts.prerequisite import COLLECTION
    from plumb.kernel.runtime_prerequisites import pending_gap_requests

    controller_blockers = [
        row for _id, row, _rev in store._repo.list_collection(COLLECTION, task_id=task_id)
        if isinstance(row, dict)
        and not row.get('superseded_by')
        and row.get('status') == 'blocked'
        and row.get('blocker_code') == 'capability_missing'
        and (
            row.get('blocker_scope') == 'controller_config'
            or row.get('action_kind') in ('cfr', 'cfr_batch', 'ilspy')
        )
    ]
    if not controller_blockers:
        return ''
    text = f"{proposal.goal} {' '.join(proposal.acceptance)}".lower()
    mentions_prep_tool = any(
        token in text
        for token in ('cfr', 'ilspy', 'preparation_tools', '反编译', '恢复工具链', '还原工具链')
    )
    if not mentions_prep_tool:
        return ''
    actions = sorted({str(row.get('action_kind', '')) for row in controller_blockers if row.get('action_kind')})
    return (
        f'Controller-config env_doctor rejected: preparation_tools capability_missing ({", ".join(actions)}) '
        'is a local controller plumb.json configuration absence (repairable_by_expert=false) that remote SSH '
        'env_doctor cannot modify. Proceed with code_restorer parallel_restore.py fallback or degraded '
        'EXTRACTED_TREE audit instead of dispatching env_doctor.'
    )


def _has_new_operator_guidance_since(store, task_id, source_wo) -> bool:
    """Return True when operator notes or user conversation messages arrived after latest plan
    or remain pending, authorizing a fresh deployment or re-audit."""
    from plumb.persistence.conversation_messages import pending_messages
    from plumb.workflow.conductor.lead_context import has_unplanned_notes

    if pending_messages(store, task_id) or has_unplanned_notes(store, task_id):
        return True
    if source_wo is None:
        return False
    src_seq = _id_seq(source_wo.work_order_id)
    if src_seq <= 0:
        return False
    # If an operator note/decision arrived after the source work order was created/completed.
    seen_source = False
    for dec in store.list_decisions(task_id):
        if dec.get('work_order_id') == source_wo.work_order_id:
            seen_source = True
            continue
        if seen_source and dec.get('by') == 'operator' and dec.get('note'):
            return True
    return False


def _redundant_deployment_problem(store, task_id, proposal) -> str:
    if proposal.profile_id != 'deployment_engineer' or proposal.work_order_id or proposal.replacement_of:
        return ''
    from plumb.contracts.io_registry import PortType
    from plumb.kernel import statuses
    from plumb.kernel.port_bus import (
        CAP_HTTP_REACHABLE,
        _effective_runtime_capabilities,
        list_packets,
    )
    from plumb.kernel.runtime_prerequisites import pending_gap_requests

    active_all = list_packets(store, task_id)
    active_env = [pkt for pkt in active_all if pkt.port_type == PortType.RUNTIME_ENV_STATE.value]
    if not active_env:
        return ''
    caps = _effective_runtime_capabilities(active_all)
    from plumb.contracts.environment import environment_for

    env_state = environment_for(store, task_id)
    if isinstance(env_state, dict):
        if (
            env_state.get('needs_reverify')
            or env_state.get('deployment_failure')
            or env_state.get('status') in ('blocked', 'failed')
        ):
            return ''
        is_ready = env_state.get('status') == 'ready'
    else:
        is_ready = CAP_HTTP_REACHABLE in caps

    completed_deploys = [
        row.record for row in store.list_work_orders(task_id)
        if row.record.expert_id == 'deployment_engineer'
        and not row.record.exit_review_for
        and row.record.status == statuses.COMPLETED
    ]
    completed_deploys.sort(key=lambda w: _id_seq(w.work_order_id))
    latest_completed = completed_deploys[-1] if completed_deploys else None

    if is_ready:
        if (
            pending_gap_requests(store, task_id)
            or _has_failed_env_verification(store, task_id)
            or (latest_completed is not None and _has_new_operator_guidance_since(store, task_id, latest_completed))
        ):
            return ''
        return (
            'Redundant deployment_engineer rejected: active non-stale RuntimeEnvState '
            'already exists with verified readiness and no open runtime_prerequisite_gaps '
            'or failed environment verification.'
        )

    # Even without http_reachable, prevent unbounded deployment_engineer retries when >=2 completed
    # runs already produced no new runtime capabilities on an unchanged baseline.
    if len(completed_deploys) < 2:
        return ''
    latest_deploy = completed_deploys[-1]
    prev_deploy = completed_deploys[-2]
    if pending_gap_requests(store, task_id) or _has_new_operator_guidance_since(store, task_id, latest_deploy):
        return ''
    # Allow a retry if new source/package material arrived after the latest deployment.
    latest_seq = _id_seq(latest_deploy.work_order_id)
    if any(
        pkt.port_type in (
            PortType.EXTRACTED_TREE.value,
            PortType.RESTORED_SOURCE_TREE.value,
            PortType.PRODUCT_PACKAGE_SET.value,
        )
        and _id_seq(pkt.work_order_id) > latest_seq
        for pkt in active_all
    ):
        return ''
    prev_caps = {
        cap for pkt in active_env if pkt.work_order_id == prev_deploy.work_order_id
        for cap in (pkt.capabilities or ())
    }
    latest_caps = {
        cap for pkt in active_env if pkt.work_order_id == latest_deploy.work_order_id
        for cap in (pkt.capabilities or ())
    }
    if latest_caps - prev_caps:
        return ''
    return (
        f'Repeated deployment_engineer rejected after {len(completed_deploys)} completed runs '
        f'({prev_deploy.work_order_id}, {latest_deploy.work_order_id}) without acquiring '
        'http_reachable or new runtime capabilities on an unchanged baseline; proceed with static '
        'audit or closure unless new operator guidance or runtime_prerequisite_gap arrives.'
    )


def _is_zero_candidate_static_packet(pkt) -> bool:
    from plumb.contracts.io_registry import PortType

    if pkt.port_type != PortType.STATIC_CANDIDATE_BUNDLE.value:
        return False
    meta = pkt.summary_meta or {}
    return int(meta.get('candidate_count', 0) or 0) == 0 and not meta.get('point_ids')


def _has_new_upstream_packet(store, task_id, source, proposal) -> bool:
    from plumb.contracts.io_registry import EXPERT_IO_REGISTRY, PortType
    from plumb.kernel.port_bus import list_packets

    contract = EXPERT_IO_REGISTRY.get(proposal.profile_id)
    upstream_types = {slot.port_type.value for slot in contract.inputs} if contract else set()
    all_packets = list_packets(store, task_id, include_inactive=True)
    all_active = [pkt for pkt in all_packets if pkt.status in ('accepted', 'provisional')]
    is_static_auditor = proposal.profile_id == 'free_auditor' or proposal.profile_id.startswith('vuln_')
    source_wo_seq = _id_seq(source.work_order_id)
    max_own_pkt_seq = max(
        (_id_seq(pkt.packet_id) for pkt in all_packets if pkt.work_order_id == source.work_order_id),
        default=0,
    )
    prior_runtime_caps = {
        cap
        for pkt in all_active
        if pkt.port_type == PortType.RUNTIME_ENV_STATE.value
        and (source_wo_seq <= 0 or _id_seq(pkt.work_order_id) <= source_wo_seq)
        and (max_own_pkt_seq <= 0 or _id_seq(pkt.packet_id) <= max_own_pkt_seq)
        for cap in (pkt.capabilities or ())
    }
    active_upstream = []
    for pkt in all_active:
        if upstream_types and pkt.port_type not in upstream_types:
            continue
        if pkt.producer_expert_id == proposal.profile_id:
            continue
        if is_static_auditor:
            # Peer 0-candidate StaticCandidateBundle and capability-unchanged RuntimeEnvState
            # are not substantive new upstream evidence for repeating a static audit.
            if _is_zero_candidate_static_packet(pkt):
                continue
            if (pkt.port_type == PortType.RUNTIME_ENV_STATE.value
                    and set(pkt.capabilities or ()).issubset(prior_runtime_caps)):
                continue
        active_upstream.append(pkt)
    if not active_upstream:
        return False

    for dec in reversed(store.list_decisions(task_id)):
        if dec.get('work_order_id') == source.work_order_id and 'upstream_packet_ids' in dec:
            baseline = set(dec['upstream_packet_ids'])
            return any(pkt.packet_id not in baseline for pkt in active_upstream)

    if proposal.port_bindings and proposal.port_bindings != source.port_bindings:
        return True
    added_deps = set(proposal.depends_on) - set(source.depends_on)
    if added_deps and any(pkt.work_order_id in added_deps for pkt in active_upstream):
        return True

    if source_wo_seq > 0 and any(_id_seq(pkt.work_order_id) > source_wo_seq for pkt in active_upstream):
        return True

    deliveries = store.list_deliveries_for_work_order(source.work_order_id)
    max_del_seq = max((_id_seq(row.get('delivery_id', '')) for row in deliveries), default=0)
    if max_del_seq > 0 and any(_id_seq(pkt.delivery_id) > max_del_seq for pkt in active_upstream):
        return True

    sessions = store._repo.list_collection('sessions', work_order_id=source.work_order_id)
    max_sess_seq = max((_id_seq(body.get('session_id', '')) for _, body, _ in sessions), default=0)
    if max_sess_seq > 0 and any(_id_seq(pkt.session_id) > max_sess_seq for pkt in active_upstream):
        return True

    # Catch out-of-order completion where an older work order (e.g. a resumed WAITING code_restorer)
    # publishes a new upstream PortPacket after this auditor already published its own output packet.
    if max_own_pkt_seq > 0 and any(_id_seq(pkt.packet_id) > max_own_pkt_seq for pkt in active_upstream):
        return True

    return False


def _review_dependency_port_problem(store, task_id, proposal) -> str:
    if proposal.work_order_id or not proposal.depends_on:
        return ''
    from plumb.contracts.io_registry import EXPERT_IO_REGISTRY

    contract = EXPERT_IO_REGISTRY.get(proposal.profile_id)
    if contract is None or not (
        contract.blind_input_isolation or proposal.profile_id.startswith('review_')
    ):
        return ''
    consumer_ports = {slot.port_type for slot in contract.inputs}
    if not consumer_ports:
        return ''
    mismatches: list[str] = []
    for dep_id in proposal.depends_on:
        dep_stored = store.load_work_order(dep_id)
        if dep_stored is None or dep_stored.record.task_id != task_id:
            continue
        dep_work = dep_stored.record
        dep_contract = EXPERT_IO_REGISTRY.get(dep_work.expert_id)
        if dep_contract is None or not dep_contract.outputs:
            continue
        dep_ports = {slot.port_type for slot in dep_contract.outputs}
        if not (dep_ports & consumer_ports):
            mismatches.append(
                f'{dep_id} ({dep_work.expert_id}: {[p.value for p in sorted(dep_ports, key=lambda p: p.value)]})'
            )
    if not mismatches:
        return ''
    expected = [p.value for p in sorted(consumer_ports, key=lambda p: p.value)]
    return (
        f'Incompatible blind-review dependency for {proposal.profile_id!r}: '
        f'{", ".join(mismatches)} produces no port accepted by {proposal.profile_id!r} '
        f'(accepted input ports: {expected!r}).'
    )


def _port_binding_problem(store, task_id, proposal) -> str:
    from plumb.kernel.port_bus import proposal_port_problems

    problems = proposal_port_problems(
        store, task_id, proposal.profile_id, proposal.port_bindings,
        existing_work=bool(proposal.work_order_id or proposal.replacement_of))
    if any(problem.startswith('static_candidates has 0 verifiable') for problem in problems):
        return 'Zero-candidate dynamic_prober rejected: ' + '; '.join(problems)
    return '; '.join(problems)


def _zero_confirmed_chain_problem(store, task_id, proposal) -> str:
    if proposal.profile_id != 'chain_analyst' or proposal.work_order_id or proposal.replacement_of:
        return ''
    from plumb.contracts.io_registry import PortType
    from plumb.kernel.port_bus import VULN_LEDGER, list_packets

    active_all = list_packets(store, task_id)
    verif_pkts = [
        pkt for pkt in active_all
        if pkt.port_type in (
            PortType.DYNAMIC_VERIFICATION_SET.value,
            PortType.VALIDATED_VULN_REGISTRY.value,
        )
    ]
    if not verif_pkts:
        return ''
    positive_states = {'DYNAMIC_EXISTS', 'INDEPENDENTLY_CONFIRMED', 'EXPORTED_0DAY'}
    for _id, row, _rev in store._repo.list_collection(VULN_LEDGER, task_id=task_id):
        if isinstance(row, dict) and str(row.get('state', '')) in positive_states:
            return ''
    saw_explicit_zero = False
    for pkt in verif_pkts:
        meta = pkt.summary_meta or {}
        if 'verified_keys' in meta or 'exists_count' in meta:
            vkeys = meta.get('verified_keys') or ()
            exists_cnt = int(meta.get('exists_count', len(vkeys)) or 0)
            if vkeys or exists_cnt > 0:
                return ''
            saw_explicit_zero = True
        else:
            # Legacy test packet without explicit count metadata.
            return ''
    if saw_explicit_zero:
        return (
            'Zero-confirmed chain_analyst rejected: 0 dynamically verified vulnerabilities exist; '
            'dispatch report_writer for a truthful interim/final summary or resolve open '
            'coverage_gaps/condition_blocked items before chaining.'
        )
    return ''


def _duplicate_completed_audit_problem(store, task_id, proposal) -> str:
    eid = proposal.profile_id
    if (
        (eid != 'free_auditor' and not eid.startswith('vuln_'))
        or proposal.work_order_id
        or proposal.replacement_of
    ):
        return ''
    if (proposal.independent_reason or '').strip():
        return ''
    from plumb.kernel import statuses

    completed = [
        row.record for row in store.list_work_orders(task_id)
        if row.record.expert_id == eid
        and not row.record.exit_review_for
        and row.record.status == statuses.COMPLETED
    ]
    if not completed:
        return ''
    completed.sort(key=lambda w: _id_seq(w.work_order_id))
    latest = completed[-1]
    if _has_new_upstream_packet(store, task_id, latest, proposal):
        return ''
    return (
        f'Duplicate {eid!r} dispatch rejected after completed {latest.work_order_id} with no new '
        'upstream PortPacket: supply independent_reason explicitly stating the uncovered '
        'incremental delta scope (what the prior round did not cover vs what this round adds).'
    )


def _zero_candidate_repeat_audit_problem(store, task_id, proposal) -> str:
    """Stop unbounded zero-candidate re-audits on an unchanged upstream baseline while preserving
    legitimate exemptions: new substantive upstream packets, new operator guidance, host-generated
    auto_delta_batch, or structured non-overlapping target_scope + independent_reason."""
    eid = proposal.profile_id
    if (
        (eid != 'free_auditor' and not eid.startswith('vuln_'))
        or proposal.work_order_id
        or proposal.replacement_of
    ):
        return ''
    reason_text = (proposal.independent_reason or '').strip()
    if reason_text.startswith('auto_delta_batch:'):
        return ''
    from plumb.contracts.io_registry import PortType
    from plumb.kernel import statuses
    from plumb.kernel.port_bus import PACKET_ACCEPTED, list_packets

    completed = [
        row.record for row in store.list_work_orders(task_id)
        if row.record.expert_id == eid
        and not row.record.exit_review_for
        and row.record.status == statuses.COMPLETED
    ]
    if len(completed) < 2:
        return ''
    completed.sort(key=lambda w: _id_seq(w.work_order_id))
    packets_by_wo: dict[str, list] = {}
    for pkt in list_packets(store, task_id, allow_provisional=False):
        if pkt.status == PACKET_ACCEPTED and pkt.port_type == PortType.STATIC_CANDIDATE_BUNDLE.value:
            packets_by_wo.setdefault(pkt.work_order_id, []).append(pkt)

    streak: list = []
    for wo in reversed(completed):
        wo_pkts = packets_by_wo.get(wo.work_order_id, ())
        if not wo_pkts or not all(_is_zero_candidate_static_packet(pkt) for pkt in wo_pkts):
            break
        streak.append(wo)
    if len(streak) < 2:
        return ''
    latest = streak[0]
    if _has_new_upstream_packet(store, task_id, latest, proposal):
        return ''
    if _has_new_operator_guidance_since(store, task_id, latest):
        return ''
    # Structured non-overlapping target_scope exemption for multi-subsystem sharded audits;
    # only applies when prior streak runs were themselves explicitly target-scoped.
    proposed_targets = {str(t).strip() for t in (proposal.targets or ()) if str(t).strip()}
    prior_targets = {
        str(t).strip() for wo in streak for t in (wo.targets or ()) if str(t).strip()
    }
    all_streak_scoped = all(
        any(str(t).strip() for t in (wo.targets or ()))
        for wo in streak
    )
    if reason_text and proposed_targets and all_streak_scoped and proposed_targets.isdisjoint(prior_targets):
        return ''
    streak_ids = [wo.work_order_id for wo in reversed(streak)]
    return (
        f'Repeated zero-candidate {eid!r} dispatch rejected after {len(streak)} consecutive '
        f'zero-candidate completions ({", ".join(streak_ids)}) on an unchanged upstream baseline. '
        'Do not spin on free-text independent_reason alone: either enrich upstream source/routes '
        '(e.g. code_restorer), specify non-overlapping structured targets, or move to truthful '
        'zero-candidate report_writer closure.'
    )


def _excessive_replacement_problem(store, task_id, proposal) -> str:
    if not proposal.replacement_of:
        return ''
    stored = store.load_work_order(proposal.replacement_of)
    if stored is None or stored.record.task_id != task_id or stored.record.exit_review_for:
        return ''
    chain: list[str] = []
    seen: set[str] = set()
    cur = stored.record
    while cur is not None and cur.work_order_id not in seen:
        if cur.expert_id != proposal.profile_id:
            break
        seen.add(cur.work_order_id)
        chain.append(cur.work_order_id)
        if not cur.replacement_of:
            break
        parent = store.load_work_order(cur.replacement_of)
        cur = parent.record if parent and parent.record.task_id == task_id else None

    if len(chain) < MAX_SAME_EXPERT_REPLACEMENT_CHAIN:
        return ''
    if _has_new_upstream_packet(store, task_id, stored.record, proposal):
        return ''
    return (
        f'Excessive blind replacement rejected for {proposal.profile_id!r}: '
        f'consecutive replacement_of chain depth ({len(chain)} >= {MAX_SAME_EXPERT_REPLACEMENT_CHAIN}) '
        f'for {" -> ".join(reversed(chain))} with no new upstream PortPacket.'
    )


_SINGLETON_INFRA_EXPERTS = frozenset({'extractor', 'api_extractor'})


def _active_singleton_spine_problem(store, task_id, proposal, *, admitted_profiles=()) -> str:
    if (
        proposal.profile_id not in _SINGLETON_INFRA_EXPERTS
        or proposal.work_order_id
        or proposal.replacement_of
        or proposal.production_kind == 'preparation_plan'
    ):
        return ''
    from plumb.kernel import statuses
    from plumb.kernel.port_publication import has_port_bus
    from plumb.kernel.work_replacement import replacements

    if not has_port_bus(store, task_id):
        return ''
    if proposal.profile_id in admitted_profiles:
        return (
            f'Duplicate active singleton {proposal.profile_id!r} in the same plan rejected: '
            'only one active whole-target extraction/interface pass is permitted per epoch.'
        )
    superseded = replacements(store, task_id)
    for row in store.list_work_orders(task_id):
        work = row.record
        if (
            work.exit_review_for
            or work.work_order_id in superseded
            or work.production_kind == 'preparation_plan'
            or work.expert_id != proposal.profile_id
        ):
            continue
        if work.status in (statuses.PENDING, statuses.RUNNING, statuses.WAITING, statuses.PAUSED):
            return (
                f'Active singleton {proposal.profile_id!r} work order {work.work_order_id} '
                f'({work.status}/{work.waiting_for or "queued"}) already exists in this epoch; '
                'wait for it, resolve its blocking condition, or use replacement_of if terminal/blocked.'
            )
    return ''


def _host_gate_waiting_clone_problem(store, task_id, proposal) -> str:
    if (
        proposal.work_order_id
        or proposal.replacement_of
        or proposal.production_kind == 'preparation_plan'
    ):
        return ''
    from plumb.kernel import statuses
    from plumb.kernel.environment_dispatch import dispatch_block_reason
    from plumb.kernel.records import WorkOrder
    from plumb.kernel.work_replacement import replacements
    from plumb.workflow.conductor.work_reuse import _distinct_prober_bindings, _effective_purpose

    superseded = replacements(store, task_id)
    proposal_targets = frozenset(proposal.targets)
    eff_purpose = _effective_purpose(store, task_id, proposal)
    prospective = WorkOrder(
        'wo-clone-probe', task_id, proposal.goal or 'probe', proposal.acceptance,
        proposal.profile_id, targets=proposal.targets, operation=proposal.operation,
        research_stage=(f'lab:{eff_purpose}' if eff_purpose else ''),
        material_requirements=proposal.material_requirements,
        production_kind=proposal.production_kind,
        port_bindings=dict(proposal.port_bindings),
    )
    for row in store.list_work_orders(task_id):
        work = row.record
        if (
            work.exit_review_for
            or work.work_order_id in superseded
            or work.expert_id != proposal.profile_id
            or work.status != statuses.WAITING
            or work.waiting_for != 'dependency'
            or work.attempts > 0
            or frozenset(work.targets) != proposal_targets
            or _distinct_prober_bindings(work.expert_id, work.port_bindings, proposal.port_bindings)
        ):
            continue
        deps_done = all(
            (dep := store.load_work_order(dep_id)) is not None and dep.record.status == statuses.COMPLETED
            for dep_id in work.depends_on
        )
        if not deps_done:
            continue
        if (reason := dispatch_block_reason(store, work)) and dispatch_block_reason(store, prospective):
            return (
                f'Duplicate {proposal.profile_id!r} clone rejected: existing {work.work_order_id} '
                f'is already WAITING at attempt=0 behind a task-wide host gate ({reason}). '
                'Creating another work order will hit the same gate; resolve the gate condition first.'
            )
    return ''


def gate_dependencies(store, task_id, verdicts, *, immutable_inputs=False):
    from plumb.kernel.work_dependencies import proposal_dependency_problem
    from plumb.kernel.work_replacement import replacement_problem
    from plumb.kernel.material_admission import proposal_material_problem

    has_repo = store is not None and hasattr(store, '_repo')
    outcomes, replaced, admitted_singletons = [], set(), set()
    for verdict in verdicts:
        if verdict.disposition != ACCEPTED:
            outcomes.append(verdict)
            continue
        proposal, normalisation_problem = _normalise_review_dependencies(
            store, task_id, verdict.proposal)
        if normalisation_problem:
            outcomes.append(_reject(proposal, normalisation_problem, field='depends_on'))
            continue
        verdict = replace(verdict, proposal=proposal)
        dependency_reason = proposal_dependency_problem(
            store, task_id, verdict.proposal, immutable_inputs=immutable_inputs)
        replacement_reason = '' if dependency_reason else replacement_problem(
            store, task_id, verdict.proposal, immutable_inputs=immutable_inputs)
        material_reason = '' if dependency_reason or replacement_reason else proposal_material_problem(
            store, task_id, verdict.proposal, immutable_inputs=immutable_inputs)
        reason = dependency_reason or replacement_reason or material_reason
        field = ('depends_on' if dependency_reason
                 else 'replacement_of' if replacement_reason
                 else 'material_requirements' if material_reason else '')
        if verdict.proposal.replacement_of in replaced:
            reason = 'A plan may create only one replacement for the same blocked contract.'
            field = 'replacement_of'
        benign_redundant = False
        if not reason and has_repo:
            domain_problems = []
            for check_fn, check_field, is_benign in (
                (_stack_mismatch_problem, 'profile_id', False),
                (_controller_config_env_doctor_problem, 'profile_id', False),
                (_redundant_deployment_problem, 'profile_id', True),
                (_host_gate_waiting_clone_problem, 'profile_id', True),
                (_review_dependency_port_problem, 'depends_on', False),
                (_port_binding_problem, 'port_bindings', False),
                (_zero_confirmed_chain_problem, 'profile_id', False),
                (_duplicate_completed_audit_problem, 'independent_reason', True),
                (_zero_candidate_repeat_audit_problem, 'profile_id', True),
                (_excessive_replacement_problem, 'replacement_of', False),
            ):
                if problem_text := check_fn(store, task_id, verdict.proposal):
                    domain_problems.append((problem_text, check_field, is_benign))
            if singleton_problem := _active_singleton_spine_problem(
                store, task_id, verdict.proposal, admitted_profiles=admitted_singletons,
            ):
                domain_problems.append((singleton_problem, 'profile_id', True))
            if domain_problems:
                reason = '; '.join(item[0] for item in domain_problems)
                field = domain_problems[0][1]
                benign_redundant = all(item[2] for item in domain_problems)
        outcomes.append(
            _reject(verdict.proposal, reason, field=field, benign_redundant=benign_redundant)
            if reason else verdict
        )
        if not reason:
            if verdict.proposal.replacement_of:
                replaced.add(verdict.proposal.replacement_of)
            if (
                verdict.proposal.profile_id in _SINGLETON_INFRA_EXPERTS
                and not verdict.proposal.work_order_id
                and not verdict.proposal.replacement_of
                and verdict.proposal.production_kind != 'preparation_plan'
            ):
                admitted_singletons.add(verdict.proposal.profile_id)
    return outcomes
