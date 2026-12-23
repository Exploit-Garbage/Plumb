"""Correct terminal work explicitly without resetting its contract or historical attempts."""

from dataclasses import replace

from plumb.contracts.environment import work_purpose
from plumb.kernel import statuses
from plumb.contracts.plan import new_acceptance_problem
from plumb.kernel.store import Stored
from plumb.kernel.work_dependencies import dependency_problem
from plumb.kernel.direct_materials import replaceable_unstarted, replacement_dependencies_problem
from plumb.kernel.replacement_failures import replacement_failure_problem
from plumb.kernel.audit_acceptance import source_acceptance
from plumb.kernel.review_protocol_recovery import protocol_replacement_problem, bind_review_successor


def _is_exit_review(work):
    return bool(work.exit_review_for and work.parent_delivery and work.exit_review_delivery)


def _exit_gate_acceptance(work):
    """Turn a legacy work order's persisted expert gate into judgable acceptance criteria.

    Some imported/debug work orders were materialized with ``acceptance=()`` even though their
    ``expert_exit_gate`` already contains the concrete success assertions. A replacement must not
    deadlock merely because the legacy source row forgot to copy those criteria into ``acceptance``.
    """
    return tuple(
        item['assert'] for item in work.expert_exit_gate.get('items', ())
        if isinstance(item, dict) and item.get('assert')
    )


def _effective_acceptance(store, work, requested=()):
    if _is_exit_review(work):
        return source_acceptance(store, work)
    if work.acceptance:
        return tuple(work.acceptance)
    # A persisted exit gate remains authoritative when a legacy row omitted acceptance.
    return _exit_gate_acceptance(work) or tuple(requested)


def _replaceable_optional_controller_wait(store, source) -> bool:
    """Narrowly permit replacing a WAITING(external_input) WO backed ONLY by optional controller_config."""
    if source.status != statuses.WAITING or source.waiting_for != 'external_input':
        return False
    from plumb.kernel.external_input import (
        SCOPE_CONTROLLER_CONFIG_OPTIONAL,
        work_external_input_scope,
    )

    scope_info = work_external_input_scope(store, source.task_id, source.work_order_id)
    return scope_info.get('dependency_scope') == SCOPE_CONTROLLER_CONFIG_OPTIONAL


def replacement_problem(store, task_id, proposal, *, immutable_inputs=False):
    if not proposal.replacement_of:
        return _missing_replacement(store, task_id, proposal)
    if proposal.work_order_id or immutable_inputs:
        return 'Replacement must be a new open-research work order, not reuse or a fixed input batch.'
    stored = store.load_work_order(proposal.replacement_of)
    if not stored or stored.record.task_id != task_id:
        return 'replacement_of must identify existing blocked work in this Task.'
    source = stored.record
    from plumb.kernel.goal_review import request_for_work

    if request_for_work(store, source):
        return ('Goal verification owns a registered host responsibility; ordinary replacement '
                'cannot inherit it. The host handles protocol successors under the frozen Goal.')
    if (source.status != statuses.BLOCKED
            and not replaceable_unstarted(store, source, proposal)
            and not _replaceable_optional_controller_wait(store, source)):
        return 'Replacement requires blocked work or an explicit original-material correction before its first attempt.'
    if not _is_exit_review(source) and (source.exit_review_for or source.parent_delivery):
        return 'Only blocked original author work may be explicitly replaced.'
    if not proposal.replacement_reason.strip():
        return 'Replacement requires the concrete corrected capability or prerequisite basis.'
    from plumb.kernel.material_input_state import MATERIAL_WAITS

    if source.waiting_for in MATERIAL_WAITS and not source.attempts:
        return ('Material admission is an unstarted host responsibility. Keep this work identity; '
                'accepted input publication or explicit continuation rechecks its exact condition. '
                'A replacement_reason cannot repair missing material or change its frozen contract.')
    if problem := replacement_failure_problem(store, source):
        return problem
    if problem := protocol_replacement_problem(store, source):
        return problem
    if problem := _replacement_contract_problem(store, source, proposal):
        return problem
    if problem := replacement_dependencies_problem(store, source, proposal):
        return problem
    if source.work_order_id in proposal.depends_on:
        return 'Replacement cannot wait for the blocked contract it replaces.'
    if any(not any(_preserves_requirement(old, new) for new in proposal.material_requirements)
           for old in source.material_requirements):
        return 'Replacement cannot weaken the original required source scope, representation or coverage.'
    if any(row.record.replacement_of == source.work_order_id for row in store.list_work_orders(task_id)):
        return 'This work already has an explicit replacement; correct that successor instead.'
    return _rebind_problem(store, task_id, source, proposal)


def _replacement_contract_problem(store, source, proposal):
    try:
        acceptance = _effective_acceptance(store, source)
    except ValueError as error:
        return str(error)
    if not acceptance:
        if problem := new_acceptance_problem(proposal.acceptance):
            return f'Replacement {problem[0]}: {problem[1]}'
    acceptance = acceptance or tuple(proposal.acceptance)
    original = (source.goal, source.expert_id, acceptance, source.targets, source.operation,
                work_purpose(source))
    requested = (proposal.goal, proposal.profile_id, proposal.acceptance, proposal.targets,
                 proposal.operation, proposal.purpose)
    if original != requested:
        names = ('goal', 'profile_id', 'acceptance', 'targets', 'operation', 'purpose')
        changed = [name for name, old, new in zip(names, original, requested) if old != new]
        return ('Replacement changes frozen fields: ' + ', '.join(changed) + '. '
                'Use replacement_of and replacement_reason with empty goal/profile_id/acceptance '
                'to inherit the original contract; put corrective instructions in replacement_reason.')
    return ''


def inherit_replacement(store, task_id, proposal):
    if not proposal.replacement_of:
        return proposal
    stored = store.load_work_order(proposal.replacement_of)
    if not stored or stored.record.task_id != task_id:
        return proposal
    try:
        acceptance = _effective_acceptance(store, stored.record, proposal.acceptance)
    except ValueError:
        # Leave this proposal unchanged so replacement_problem returns the precise diagnostic.
        return proposal
    # Full replacement rows remain allowed for providers that always populate the legacy schema.
    # They must restate the source identity exactly; mismatched values stay untouched so the
    # replacement gate can reject a frozen-field change below.
    if proposal.goal or proposal.profile_id or proposal.acceptance:
        if proposal.goal and proposal.goal != stored.record.goal:
            return proposal
        if proposal.profile_id and proposal.profile_id != stored.record.expert_id:
            return proposal
        if proposal.acceptance and proposal.acceptance != acceptance:
            return proposal
        if proposal.operation != stored.record.operation:
            return proposal
    if (proposal.targets or proposal.purpose or proposal.independent_reason
            or proposal.depends_on or proposal.material_requirements or proposal.production_kind):
        return proposal
    work = stored.record
    return replace(proposal, goal=work.goal, profile_id=work.expert_id, acceptance=acceptance,
        targets=work.targets, operation=work.operation, purpose=work_purpose(work),
        depends_on=work.depends_on, material_requirements=work.material_requirements,
        production_kind=work.production_kind,
        port_bindings=dict(proposal.port_bindings or work.port_bindings or {}))


def _missing_replacement(store, task_id, proposal):
    if proposal.replacement_reason or proposal.rebind_dependents:
        return 'replacement_reason/rebind_dependents require replacement_of.'
    if proposal.work_order_id:
        return ''
    for stored in store.list_work_orders(task_id):
        work = stored.record
        if work.status != statuses.BLOCKED or work.exit_review_for:
            continue
        if (work.goal, work.expert_id, work.acceptance, work.targets, work.operation) == (
                proposal.goal, proposal.profile_id, proposal.acceptance, proposal.targets, proposal.operation):
            return 'This original contract is blocked; correcting it requires an explicit replacement_of relationship.'
    return ''


def _preserves_requirement(old, new):
    return (set(old['source_scope']) <= set(new['source_scope'])
            and old['representation'] == new['representation']
            and old.get('access') == new.get('access')
            and set(old['coverage']) <= set(new['coverage'])
            and set(old['criterion_ids']) <= set(new['criterion_ids']))


def _rebind_problem(store, task_id, source, proposal):
    if len(set(proposal.rebind_dependents)) != len(proposal.rebind_dependents):
        return 'rebind_dependents must contain distinct consumer work IDs.'
    for identifier in proposal.rebind_dependents:
        stored = store.load_work_order(identifier)
        if not stored or stored.record.task_id != task_id:
            return 'Rebound consumers must belong to this Task.'
        work = stored.record
        if _is_exit_review(source):
            if (identifier != source.exit_review_for or work.status != statuses.WAITING
                    or work.waiting_for != 'exit_gate_review'):
                return 'Review replacement may only rebind the waiting source work.'
            continue
        if (work.status not in (statuses.WAITING, statuses.PENDING)
                or source.work_order_id not in work.depends_on
                or work.exit_review_for):
            return 'Rebind requires a waiting or pending non-audit consumer with an existing dependency on the blocked source.'
        # Adding consumer -> replacement must not point back through its upstreams.
        problem = dependency_problem(store, task_id, identifier, proposal.depends_on)
        if problem:
            return problem
    return ''


def replacement_work(store, proposed, proposal):
    if not proposal.replacement_of:
        return proposed
    source = store.load_work_order(proposal.replacement_of).record
    if problem := protocol_replacement_problem(store, source):
        raise ValueError(problem)
    review_fields = {}
    if _is_exit_review(source):
        review_fields = {
            'acceptance': source_acceptance(store, source),
            'parent_delivery': source.parent_delivery,
            'exit_review_for': source.exit_review_for,
            'exit_review_attempt': source.exit_review_attempt,
            'exit_review_delivery': source.exit_review_delivery,
            'exit_review_artifact_refs': source.exit_review_artifact_refs,
        }
    inherited_stage = str(source.research_stage or '')
    if inherited_stage.endswith(':auto_verify') and not _is_exit_review(source):
        # Lead-created explicit replacements must not inherit kernel-minted :auto_verify
        # dispatch_guard bypass privileges.
        inherited_stage = inherited_stage.rsplit(':auto_verify', 1)[0]
    return replace(proposed, replacement_of=source.work_order_id,
        replacement_reason=proposal.replacement_reason, inputs=replacement_inputs(store, source),
        research_stage=inherited_stage, research_questions=source.research_questions,
        research_subjects=source.research_subjects, research_required_inputs=source.research_required_inputs,
        expert_exit_gate=source.expert_exit_gate, artifact_contract=source.artifact_contract,
        acceptance_scope=source.acceptance_scope,
        expert_forbidden=source.expert_forbidden, material_dependencies=source.material_dependencies,
        profile_source_session_id=_profile_session(store, source), **review_fields)


def replacement_inputs(store, source):
    """Return a replacement author's effective assigned-evidence inputs.

    An exit-review protocol failure does not invalidate the author's bytes. A replacement
    author must be able to re-register those bytes without re-running research or searching
    the lab host for a file that exists only in the host evidence store. Existing successors
    created before this rule are also patched at task-pack assembly by walking their frozen
    replacement ancestry.
    """
    inputs, seen = [], set()
    current = source
    while current and current.work_order_id not in seen:
        seen.add(current.work_order_id)
        inputs.extend(current.inputs)
        if current.waiting_for == 'exit_review_format_blocked':
            for delivery in store.list_deliveries_for_work_order(current.work_order_id):
                if (delivery.get('attempt') == current.attempts
                        and delivery.get('disposition') == 'review_required'
                        and not delivery.get('source_delivery_id') and delivery.get('session_id')):
                    inputs.extend(row['artifact_ref'] for row in delivery.get('artifacts', ())
                                  if row.get('artifact_ref'))
                    inputs.append(f"{delivery['session_id']}-artifact-manifest")
                    break
        if not current.replacement_of:
            break
        stored = store.load_work_order(current.replacement_of)
        current = stored.record if stored and stored.record.task_id == source.task_id else None
    return tuple(dict.fromkeys(inputs))


def replacement_input_work(store, work):
    """Assemble the effective input view without mutating the persisted work row."""
    return work if not work.replacement_of else replace(work, inputs=replacement_inputs(store, work))


def _profile_session(store, source):
    if source.profile_source_session_id:
        return source.profile_source_session_id
    sessions = [body for _, body, _ in store._repo.list_collection('sessions',
                work_order_id=source.work_order_id) if not body.get('repair_of_session_id')]
    return sessions[-1]['session_id'] if sessions else ''


def replacement_profile_entry(store, work, entry):
    if not work.replacement_of:
        return entry

    static_audit = work.artifact_contract.get('static_audit', {})
    rebase = static_audit.get('contract_rebase') if isinstance(static_audit, dict) else None
    if rebase and rebase.get('kind') == 'static_audit_coverage_policy':
        # The first bind froze the migrated profile.  Dispatch, session preparation, and
        # every later retry resolve that same profile; a missing historical session pointer
        # cannot cause a fallback to the live supply.
        frozen_path = rebase.get('profile_path')
        if not isinstance(frozen_path, str) or not frozen_path:
            raise ValueError('Migrated semantic-coverage replacement has no frozen profile path.')
        return {**entry, 'path': frozen_path}
    if not work.profile_source_session_id:
        return entry

    first_unstarted = (
        work.status == 'pending' and work.attempts == 0
        and not store._repo.list_collection('sessions', work_order_id=work.work_order_id)
    )
    if first_unstarted:
        stored_source = store.load_work_order(work.replacement_of)
        source_static = (stored_source.record.artifact_contract.get('static_audit', {})
                         if stored_source else {})
        inherited_policy = source_static.get('coverage_policy') or {
            'version': 1, 'unit': 'interface_identity', 'required_sub_item_ids': []}
        from plumb.kernel.expert_policy import expert_policy
        current_policy = expert_policy(entry).get('static_audit_coverage', {})
        if (current_policy.get('unit') in ('method_family', 'semantic_unit')
                and inherited_policy.get('unit') == 'interface_identity'
                and source_static.get('schema')):
            # A one-way interface-to-semantic-coverage profile migration may read the
            # current profile only before the first execution.
            return entry

    if not work.profile_source_session_id:
        return entry
    task = store.load_task(work.task_id).record
    directory = store.sessions_root / task.product_id / work.task_id / work.profile_source_session_id
    return {**entry, 'path': str(directory)}

def rebind_consumers(store, ids, replacement, proposal):
    _close_replaced_queue(store, ids, replacement, proposal)
    if replacement.replacement_of and replacement.exit_review_for:
        bind_review_successor(store, ids, replacement)
    target_ids = list(proposal.rebind_dependents)
    if not target_ids and replacement.replacement_of and not _is_exit_review(replacement):
        for row in store.list_work_orders(replacement.task_id):
            cand = row.record
            if (cand.work_order_id == replacement.work_order_id
                    or cand.exit_review_for
                    or cand.status not in (statuses.WAITING, statuses.PENDING)):
                continue
            has_dep = (
                replacement.replacement_of in cand.depends_on
                or any(md.get('work_order_id') == replacement.replacement_of
                       for md in cand.material_dependencies)
            )
            if not has_dep:
                continue
            if not dependency_problem(store, replacement.task_id, cand.work_order_id, replacement.depends_on):
                target_ids.append(cand.work_order_id)

    for identifier in target_ids:
        stored = store.load_work_order(identifier)
        if stored is None:
            continue
        if _is_exit_review(replacement) and identifier == replacement.exit_review_for:
            continue
        work = stored.record
        upstreams = tuple(replacement.work_order_id if item == replacement.replacement_of else item
                          for item in work.depends_on)
        requirements = tuple({**row, 'work_order_id': replacement.work_order_id}
            if row['work_order_id'] == replacement.replacement_of else row for row in work.material_dependencies)
        updated = replace(work, depends_on=upstreams, material_dependencies=requirements, dependency_inputs=())
        store.save_work_order(Stored(updated, stored.revision))
        store.append_event(ids.mint('evt'), {'kind': 'work_dependency_rebound', 'task_id': work.task_id,
            'work_order_id': identifier, 'previous_work_order_id': replacement.replacement_of,
            'replacement_work_order_id': replacement.work_order_id, 'reason': proposal.replacement_reason})


def _close_replaced_queue(store, ids, replacement, proposal):
    if not proposal.replacement_of:
        return
    stored = store.load_work_order(proposal.replacement_of)
    if stored is None:
        return
    is_unstarted = replaceable_unstarted(store, stored.record, proposal)
    is_opt_wait = (not is_unstarted) and _replaceable_optional_controller_wait(store, stored.record)
    if not is_unstarted and not is_opt_wait:
        return
    wait_prefix = (
        '由显式原材料研究后继替代：'
        if is_unstarted else '由显式降级/替代研究后继替代（原单等待仅涉及控制面可选工具配置）：'
    )
    store.save_work_order(Stored(replace(stored.record, status=statuses.CANCELLED,
        waiting_for='', wait_reason=wait_prefix + replacement.work_order_id), stored.revision))
    store.append_event(ids.mint('evt'), {'kind': 'work_dependency_replaced',
        'task_id': replacement.task_id, 'work_order_id': stored.record.work_order_id,
        'replacement_work_order_id': replacement.work_order_id,
        'removed_dependencies': sorted(set(stored.record.depends_on) - set(proposal.depends_on)),
        'reason': proposal.replacement_reason, 'simulation': True})
    if is_opt_wait:
        from plumb.kernel.external_input import pending_requests

        pending = pending_requests(store, replacement.task_id).get(stored.record.work_order_id)
        if pending is not None:
            store.append_event(ids.mint('evt'), {
                'kind': 'external_input_superseded',
                'task_id': replacement.task_id,
                'work_order_id': stored.record.work_order_id,
                'request_id': pending['request_id'],
                'replacement_work_order_id': replacement.work_order_id,
                'reason': proposal.replacement_reason,
                'simulation': True,
            })


MICRO_BATCH_SUPERSEDED_EVENT = 'work_micro_batch_superseded'


def _numeric_id_order(identifier: str) -> tuple[int, str]:
    text = str(identifier or '')
    tail = text.rsplit('-', 1)[-1]
    return (int(tail) if tail.isdigit() else 0, text)


def _work_order_cleanup_confirmed(store, task_id: str, work_order_id: str, inflight_wos: set[str]) -> bool:
    """Fail-closed cleanup check for a single superseded micro-batch work order."""
    if work_order_id in inflight_wos:
        return False
    repo = getattr(store, '_repo', None)
    if repo is None:
        return False
    for _sid, srow, _rev in repo.list_collection('sessions', task_id=task_id):
        if not isinstance(srow, dict) or srow.get('work_order_id') != work_order_id:
            continue
        if srow.get('status') == statuses.SESSION_RUNNING:
            return False
        sid = str(srow.get('session_id') or '')
        if sid:
            loaded_fail = repo.load('runtime_failures', sid)
            if loaded_fail and isinstance(loaded_fail[0], dict) and loaded_fail[0].get('cleanup_confirmed') is False:
                return False
    for _op_id, op_row, _rev in repo.list_collection('lab_operations', task_id=task_id):
        if isinstance(op_row, dict) and op_row.get('work_order_id') == work_order_id:
            if op_row.get('cleanup_confirmed') is not True:
                return False
    for _app_id, app_row, _rev in repo.list_collection('application_resources', task_id=task_id):
        if isinstance(app_row, dict) and app_row.get('work_order_id') == work_order_id:
            if app_row.get('cleanup_confirmed') is not True:
                return False
    return True


def _ledger_settled_prober_details(store, task_id: str) -> dict[str, dict]:
    """7-point fail-closed ledger-settled micro-batch supersession audit (kernel-only).

    A non-completed ``dynamic_prober`` micro-batch work order ``W`` is eligible for
    explicit supersession by a completed sibling ``W_s != W`` iff ALL 7 invariants hold:
    1. Explicit fixed non-empty ``port_bindings['unverified_vuln_keys']`` on a research
       non-exit-review ``dynamic_prober`` work order.
    2. Unambiguous resolution of every key to an existing ``vuln_ledger`` entry.
    3. 100% of keys are in ``SETTLED_CANDIDATE_STATES`` (strictly excluding
       ``CONDITION_BLOCKED``, ``STATIC_CANDIDATE``, and ``VERIFYING``).
    4. Every key's ``last_delivery_id`` is an ``accepted`` delivery belonging to a
       ``COMPLETED`` work order ``W_s != W`` in ``task_id``.
    5. Confirmed resource cleanup on ``W`` (no inflight session, no unconfirmed
       ``runtime_failures``, ``lab_operations``, or ``application_resources``).
    6. ``W`` has no existing explicit ``replacement_of`` successor.
    7. Evaluated live against current ``vuln_ledger`` so no obligation can evaporate.
    """
    repo = getattr(store, '_repo', None)
    if repo is None:
        return {}
    from plumb.kernel.port_selection import SETTLED_CANDIDATE_STATES
    from plumb.kernel.vuln_ledger import VulnLedgerReducer, vuln_record_id

    stored_orders = store.list_work_orders(task_id)
    if not stored_orders:
        return {}
    orders = [row.record for row in stored_orders]
    explicit = {w.replacement_of: w.work_order_id for w in orders if w.replacement_of}
    completed_wos = {w.work_order_id for w in orders if w.status == statuses.COMPLETED}
    if not completed_wos:
        return {}
    entries = VulnLedgerReducer.list_entries(store, task_id)
    if not entries:
        return {}

    entries_by_alias: dict[str, tuple[str, object]] = {}
    ambiguous_aliases: set[str] = set()
    for entry in entries:
        canonical_id = vuln_record_id(entry.task_id, entry.source_expert_id, entry.point_id)
        aliases = {
            str(entry.vuln_key or '').strip(),
            canonical_id,
            f'{entry.source_expert_id}:{entry.point_id}',
            f'{entry.source_expert_id}::{entry.point_id}',
        }
        for alias in aliases:
            if not alias:
                continue
            existing = entries_by_alias.get(alias)
            if existing is not None and existing[0] != canonical_id:
                ambiguous_aliases.add(alias)
            else:
                entries_by_alias[alias] = (canonical_id, entry)

    packets_by_id: dict[str, dict] = {
        pid: prow
        for pid, prow, _rev in repo.list_collection('port_packets', task_id=task_id)
        if isinstance(prow, dict)
    }

    inflight_wos = {
        s.record.work_order_id for s in store.list_inflight_sessions()
        if s.record.task_id == task_id
    }
    deliveries_cache: dict[str, dict | None] = {}
    out: dict[str, dict] = {}

    for work in orders:
        if work.status == statuses.COMPLETED or work.work_order_id in explicit:
            continue
        if (work.expert_id != 'dynamic_prober'
                or work.exit_review_for
                or work.parent_delivery):
            continue
        bindings = work.port_bindings if isinstance(work.port_bindings, dict) else {}
        raw_keys = bindings.get('unverified_vuln_keys')
        if not isinstance(raw_keys, (list, tuple)) or not raw_keys:
            continue
        norm_keys = [str(k).strip() for k in raw_keys if isinstance(k, str) and str(k).strip()]
        if len(norm_keys) != len(raw_keys):
            continue

        settling_pairs: list[tuple[str, str]] = []
        all_settled = True
        for key in norm_keys:
            lookup_key = key
            if lookup_key not in entries_by_alias and ':' in lookup_key:
                parts = [p for p in lookup_key.split(':') if p]
                if len(parts) == 3 and parts[1].startswith('pkt-'):
                    pkt_row = packets_by_id.get(parts[1])
                    if pkt_row is not None and str(pkt_row.get('producer_expert_id') or '').strip() != parts[0]:
                        all_settled = False
                        break
                    lookup_key = f'{parts[0]}:{parts[2]}'
            if lookup_key in ambiguous_aliases or lookup_key not in entries_by_alias:
                all_settled = False
                break
            _cid, entry = entries_by_alias[lookup_key]
            if entry.state not in SETTLED_CANDIDATE_STATES:
                all_settled = False
                break
            del_id = str(entry.last_delivery_id or '').strip()
            if not del_id:
                all_settled = False
                break
            if del_id not in deliveries_cache:
                loaded_del = repo.load('deliveries', del_id)
                deliveries_cache[del_id] = loaded_del[0] if loaded_del and isinstance(loaded_del[0], dict) else None
            del_row = deliveries_cache[del_id]
            if (not del_row
                    or (del_row.get('task_id') and del_row.get('task_id') != task_id)
                    or del_row.get('disposition') != 'accepted'):
                all_settled = False
                break
            settling_wo_id = str(del_row.get('work_order_id') or '').strip()
            if (not settling_wo_id
                    or settling_wo_id == work.work_order_id
                    or settling_wo_id not in completed_wos):
                all_settled = False
                break
            settling_pairs.append((settling_wo_id, del_id))

        if not all_settled or not settling_pairs:
            continue
        if not _work_order_cleanup_confirmed(store, task_id, work.work_order_id, inflight_wos):
            continue
        latest_wo_id = max(
            settling_pairs,
            key=lambda pair: (_numeric_id_order(pair[1]), _numeric_id_order(pair[0])),
        )[0]
        out[work.work_order_id] = {
            'superseded_by': latest_wo_id,
            'unverified_vuln_keys': list(norm_keys),
            'settling_work_order_ids': sorted({pair[0] for pair in settling_pairs}),
            'settling_delivery_ids': sorted({pair[1] for pair in settling_pairs}),
        }
    return out


def ledger_settled_prober_supersessions(store, task_id: str) -> dict[str, str]:
    """Return ``{superseded_work_order_id: settling_work_order_id}`` under the 7-point contract."""
    return {
        work_id: info['superseded_by']
        for work_id, info in _ledger_settled_prober_details(store, task_id).items()
    }


def reconcile_settled_prober_micro_batches(store, ids, task_id: str) -> dict[str, str]:
    """Record auditable supersession events and close non-terminal settled micro-batches."""
    details = _ledger_settled_prober_details(store, task_id)
    if not details:
        return {}
    existing_events = {
        (str(ev.get('work_order_id') or ''), str(ev.get('superseded_by') or ''))
        for ev in store.list_events(task_id, kinds=(MICRO_BATCH_SUPERSEDED_EVENT,))
    }
    reconciled: dict[str, str] = {}
    for work_id, info in sorted(details.items()):
        settling_wo_id = info['superseded_by']
        stored = store.load_work_order(work_id)
        if stored is None or stored.record.status == statuses.COMPLETED:
            continue
        if ids is not None and (work_id, settling_wo_id) not in existing_events:
            store.append_event(ids.mint('evt'), {
                'kind': MICRO_BATCH_SUPERSEDED_EVENT,
                'task_id': task_id,
                'work_order_id': work_id,
                'superseded_by': settling_wo_id,
                'unverified_vuln_keys': info['unverified_vuln_keys'],
                'settling_work_order_ids': info['settling_work_order_ids'],
                'settling_delivery_ids': info['settling_delivery_ids'],
                'reason': (
                    f'All {len(info["unverified_vuln_keys"])} fixed dynamic_prober candidate key(s) '
                    f'were settled in vuln_ledger by accepted delivery '
                    f'{", ".join(info["settling_delivery_ids"])} ({settling_wo_id}).'
                ),
                'simulation': True,
            })
            existing_events.add((work_id, settling_wo_id))
        if stored.record.status in (statuses.WAITING, statuses.PENDING):
            store.save_work_order(Stored(
                replace(
                    stored.record,
                    status=statuses.CANCELLED,
                    waiting_for='',
                    wait_reason=(
                        f'微批次全部候选键已由已接纳工单 {settling_wo_id} '
                        f'（{", ".join(info["settling_delivery_ids"])}）在账本结算，显式替代关闭。'
                    ),
                    wait_generation=None,
                ),
                stored.revision,
            ))
        reconciled[work_id] = settling_wo_id
    return reconciled


ENV_READINESS_SUPERSEDED_EVENT = 'work_env_readiness_superseded'


def _env_readiness_settled_details(store, task_id: str, *, orders=None) -> dict[str, dict]:
    """Fail-closed supersession for stale deployment_engineer orders once a newer
    deployment_engineer order on the same targets has restored host-verified readiness."""
    repo = getattr(store, '_repo', None)
    if repo is None:
        return {}
    if orders is None:
        stored_orders = store.list_work_orders(task_id)
        if not stored_orders:
            return {}
        orders = [row.record for row in stored_orders]
    deploy_orders = [
        w for w in orders
        if w.expert_id == 'deployment_engineer' and not w.exit_review_for and not w.parent_delivery
    ]
    if len(deploy_orders) < 2:
        return {}
    has_completed_deploy = any(w.status == statuses.COMPLETED for w in deploy_orders)
    has_open_deploy = any(
        w.status in (statuses.PENDING, statuses.WAITING, statuses.BLOCKED) for w in deploy_orders
    )
    if not (has_completed_deploy and has_open_deploy):
        return {}
    from plumb.contracts.deployment_policy import lead_managed
    from plumb.contracts.environment import environment_for

    env_state = environment_for(store, task_id)
    if (not isinstance(env_state, dict)
            or lead_managed(env_state)
            or env_state.get('status') != 'ready'
            or env_state.get('needs_reverify')):
        return {}
    explicit = {w.replacement_of: w.work_order_id for w in orders if w.replacement_of}
    latest_deliveries = store.latest_deliveries_for_task(task_id)

    completed_deploy: list[tuple[object, dict]] = []
    for w in deploy_orders:
        if w.status != statuses.COMPLETED:
            continue
        deliv = latest_deliveries.get(w.work_order_id)
        if isinstance(deliv, dict) and deliv.get('disposition') == 'accepted':
            completed_deploy.append((w, deliv))
    if not completed_deploy:
        return {}

    from plumb.kernel.runtime_prerequisites import ASSIGNED as RUNTIME_GAP_ASSIGNED

    orders_by_id = {w.work_order_id: w for w in orders}
    active_gap_resolvers: set[str] = set()
    if hasattr(store, 'list_events'):
        for ev in store.list_events(task_id, kinds=(RUNTIME_GAP_ASSIGNED,)):
            if not isinstance(ev, dict):
                continue
            consumer_id = str(ev.get('consumer_work_order_id') or '')
            resolver_id = str(ev.get('resolver_work_order_id') or '')
            consumer = orders_by_id.get(consumer_id)
            if (resolver_id and consumer is not None
                    and consumer.status == statuses.WAITING
                    and consumer.waiting_for == 'runtime_prerequisite_gap'):
                active_gap_resolvers.add(resolver_id)

    inflight_wos = {
        s.record.work_order_id for s in store.list_inflight_sessions()
        if s.record.task_id == task_id
    }
    out: dict[str, dict] = {}
    for w in deploy_orders:
        if (w.status not in (statuses.PENDING, statuses.WAITING, statuses.BLOCKED)
                or w.work_order_id in explicit
                or w.work_order_id in active_gap_resolvers
                or w.research_stage == 'lab:environment:prerequisite'):
            continue
        old_deliv = latest_deliveries.get(w.work_order_id)
        old_deliv_order = _numeric_id_order(old_deliv.get('delivery_id', '')) if isinstance(old_deliv, dict) else (0, '')
        old_wo_order = _numeric_id_order(w.work_order_id)
        old_targets = frozenset(w.targets)
        matching_newer = [
            (done_w, done_d) for done_w, done_d in completed_deploy
            if done_w.work_order_id != w.work_order_id
            and (frozenset(done_w.targets) == old_targets or not done_w.targets or not old_targets)
            and _numeric_id_order(done_w.work_order_id) > old_wo_order
            and _numeric_id_order(done_d.get('delivery_id', '')) > old_deliv_order
        ]
        if not matching_newer:
            continue
        if not _work_order_cleanup_confirmed(store, task_id, w.work_order_id, inflight_wos):
            continue
        settling_w, settling_d = max(
            matching_newer,
            key=lambda pair: (
                _numeric_id_order(pair[1].get('delivery_id', '')),
                _numeric_id_order(pair[0].work_order_id),
            ),
        )
        out[w.work_order_id] = {
            'superseded_by': settling_w.work_order_id,
            'settling_delivery_id': str(settling_d.get('delivery_id') or ''),
        }
    return out


def env_readiness_settled_supersessions(store, task_id: str, *, orders=None) -> dict[str, str]:
    if orders is None:
        stored_orders = store.list_work_orders(task_id)
        if not stored_orders:
            return {}
        orders = [row.record for row in stored_orders]
    deploy_orders = [
        w for w in orders
        if w.expert_id == 'deployment_engineer' and not w.exit_review_for and not w.parent_delivery
    ]
    if len(deploy_orders) < 2:
        return {}
    out: dict[str, str] = {}
    if hasattr(store, 'list_events') and any(
        w.status in (statuses.CANCELLED, statuses.BLOCKED, statuses.PENDING, statuses.WAITING)
        for w in deploy_orders
    ):
        for ev in store.list_events(task_id, kinds=(ENV_READINESS_SUPERSEDED_EVENT,)):
            if not isinstance(ev, dict):
                continue
            wid = str(ev.get('work_order_id') or '').strip()
            sup = str(ev.get('superseded_by') or '').strip()
            if wid and sup:
                out[wid] = sup
    for work_id, info in _env_readiness_settled_details(store, task_id, orders=orders).items():
        out.setdefault(work_id, info['superseded_by'])
    return out


def reconcile_settled_env_work(store, ids, task_id: str) -> dict[str, str]:
    """Record auditable supersession events and close stale PENDING/WAITING deployment orders."""
    details = _env_readiness_settled_details(store, task_id)
    if not details:
        return {}
    existing_events = {
        (str(ev.get('work_order_id') or ''), str(ev.get('superseded_by') or ''))
        for ev in store.list_events(task_id, kinds=(ENV_READINESS_SUPERSEDED_EVENT,))
    }
    reconciled: dict[str, str] = {}
    for work_id, info in sorted(details.items()):
        settling_wo_id = info['superseded_by']
        settling_del_id = info['settling_delivery_id']
        stored = store.load_work_order(work_id)
        if stored is None or stored.record.status == statuses.COMPLETED:
            continue
        if ids is not None and (work_id, settling_wo_id) not in existing_events:
            store.append_event(ids.mint('evt'), {
                'kind': ENV_READINESS_SUPERSEDED_EVENT,
                'task_id': task_id,
                'work_order_id': work_id,
                'superseded_by': settling_wo_id,
                'settling_delivery_id': settling_del_id,
                'reason': (
                    f'Environment readiness for the same targets was restored and verified by '
                    f'accepted deployment_engineer {settling_wo_id} ({settling_del_id}).'
                ),
                'simulation': True,
            })
            existing_events.add((work_id, settling_wo_id))
        if stored.record.status in (statuses.WAITING, statuses.PENDING):
            store.save_work_order(Stored(
                replace(
                    stored.record,
                    status=statuses.CANCELLED,
                    waiting_for='',
                    wait_reason=(
                        f'同目标环境就绪已由后续已接纳部署工单 {settling_wo_id} '
                        f'（{settling_del_id}）完成宿主复验，显式替代关闭。'
                    ),
                    wait_generation=None,
                ),
                stored.revision,
            ))
        reconciled[work_id] = settling_wo_id
    return reconciled


def replacements(store, task_id):
    orders = [row.record for row in store.list_work_orders(task_id)]
    out = {w.replacement_of: w.work_order_id for w in orders if w.replacement_of}
    for work_id, settling_wo_id in ledger_settled_prober_supersessions(store, task_id).items():
        out.setdefault(work_id, settling_wo_id)
    for work_id, settling_wo_id in env_readiness_settled_supersessions(store, task_id, orders=orders).items():
        out.setdefault(work_id, settling_wo_id)
    return out
