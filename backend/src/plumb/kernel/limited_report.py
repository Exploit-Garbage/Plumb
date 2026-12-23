"""Freeze one bounded reporting responsibility without settling the original research goal."""

from dataclasses import replace
import json

from plumb.kernel import statuses
from plumb.kernel.records import WorkOrder
from plumb.kernel.store import Stored

REQUESTED = 'limited_report_requested'
SETTLED = 'limited_report_settled'
STAGE = 'host:limited_report'
CLOSURE_STAGE = 'host:closure_report'
STAGES = (STAGE, CLOSURE_STAGE)
PURPOSE_BLOCKED_SNAPSHOT = 'blocked_snapshot'
PURPOSE_CLOSURE_REPORT = 'closure_report'
CRITERIA = (
    'Report the original goal, evidence-backed results and their exact source references.',
    'Separate accepted results, unaccepted partial work, unexecuted coverage and control failures.',
    'State the unresolved conditions and continuation responsibilities; do not claim the original goal achieved.',
)


def requests(store, task_id):
    return store.list_events(task_id, kinds=(REQUESTED,))


def family_ids(store, task_id):
    authors = {row['work_order_id'] for row in requests(store, task_id)}
    return authors | {row.record.work_order_id for row in store.list_work_orders(task_id)
                      if row.record.exit_review_for in authors}


def request_for_work(store, work):
    source_id = work.exit_review_for or work.work_order_id
    return next((row for row in requests(store, work.task_id)
                 if row['work_order_id'] == source_id), None)


def request_family_ids(store, request):
    source = request['work_order_id']
    return {source} | {row.record.work_order_id for row in store.list_work_orders(request['task_id'])
                       if row.record.exit_review_for == source}


def settlement(store, request):
    return next((row for row in store.list_events(request['task_id'], kinds=(SETTLED,))
                 if row['request_id'] == request['request_id']), None)


def source_basis(store, task_id, *, version=2):
    from plumb.contracts.io_registry import PortType
    from plumb.kernel.port_bus import list_packets
    from plumb.kernel.port_publication import current_dag_epoch
    from plumb.kernel.runtime_prerequisites import gap_routing_view
    from plumb.workflow.conductor.impact import validity_basis

    task = store.load_task(task_id).record
    excluded = _reporting_ids(store, task_id) if version >= 2 else family_ids(store, task_id)
    works = [row.record for row in store.list_work_orders(task_id)
             if row.record.work_order_id not in excluded]
    latest = store.latest_deliveries_for_task(task_id)
    planning_block = None
    if version >= 2 and hasattr(store, '_repo'):
        loaded_ps = store._repo.load('planning_status', task_id)
        if loaded_ps and isinstance(loaded_ps[0], dict) and loaded_ps[0].get('state') == 'blocked':
            ps_row = loaded_ps[0]
            planning_block = [
                ps_row.get('failure_kind', 'planning_rejected'),
                ps_row.get('session_id', ''),
                ps_row.get('reason', ''),
            ]
    return {'goal': task.goal, 'criteria': list(task.goal_criteria),
            **({'dag_epoch': current_dag_epoch(store, task_id),
                'planning_block': planning_block} if version >= 2 else {}),
            'authority': validity_basis(store, task_id),
            'work': [work.as_dict() for work in works],
            'runtime_gaps': gap_routing_view(store, task_id),
            # Publishing this report supersedes older report bundles, not research evidence.
            'ports': [[row.packet_id, row.status, row.delivery_id] for row in list_packets(store, task_id)
                      if row.work_order_id not in excluded
                      and row.port_type != PortType.PRODUCT_REPORT_BUNDLE.value],
            'deliveries': [[work.work_order_id, latest[work.work_order_id]['delivery_id'],
                            latest[work.work_order_id]['disposition']]
                           for work in works if work.work_order_id in latest]}


def _reporting_ids(store, task_id):
    excluded = family_ids(store, task_id)
    excluded.update(row.record.work_order_id for row in store.list_work_orders(task_id)
                    if row.record.expert_id in ('report_writer', 'report_compliance')
                    or row.record.research_stage == 'host:goal_verification')
    excluded.update(row.record.work_order_id for row in store.list_work_orders(task_id)
                    if row.record.exit_review_for in excluded)
    return excluded


def is_blocked_snapshot_work(work) -> bool:
    return getattr(work, 'research_stage', '') == STAGE


def _authority_matches(frozen_auth, live_auth, *, ignore_recoveries=False) -> bool:
    if frozen_auth == live_auth:
        return True
    if not ignore_recoveries or not isinstance(frozen_auth, dict) or not isinstance(live_auth, dict):
        return False
    return (
        {k: v for k, v in frozen_auth.items() if k != 'recoveries'}
        == {k: v for k, v in live_auth.items() if k != 'recoveries'}
    )


def basis_matches(store, task_id, frozen_basis, *, version=2, purpose=None) -> bool:
    """Compare a frozen source_basis against live state, allowing only:
    1. Pure ``/continue`` recovery event count growth in ``authority.recoveries`` for
       ``PURPOSE_BLOCKED_SNAPSHOT`` when authorization/dialogue/env/work/ports/deliveries are unchanged.
    2. The atomic ``exploratory_wait_closed_on_goal_verified`` transition recorded on Goal verification."""
    live_basis = source_basis(store, task_id, version=version)
    if frozen_basis == live_basis:
        return True
    if not isinstance(frozen_basis, dict):
        return False
    frozen_cmp = dict(frozen_basis)
    live_cmp = dict(live_basis)
    if purpose == PURPOSE_BLOCKED_SNAPSHOT:
        if ('planning_block' not in frozen_cmp
                and 'planning_block' in live_cmp
                and live_cmp['planning_block'] is None):
            frozen_cmp['planning_block'] = None
    else:
        # Formal research report freshness depends on research/authority evidence, never on a
        # subsequent control-plane planning fault (four-way settlement separation).
        frozen_cmp.pop('planning_block', None)
        live_cmp.pop('planning_block', None)
    if frozen_cmp == live_cmp:
        return True
    if set(frozen_cmp.keys()) != set(live_cmp.keys()):
        return False
    ignore_recoveries = (purpose == PURPOSE_BLOCKED_SNAPSHOT)
    closed_events = store.list_events(task_id, kinds=('exploratory_wait_closed_on_goal_verified',))
    closed_by_id = {
        ev['work_order_id']: ev
        for ev in closed_events
        if isinstance(ev, dict) and ev.get('work_order_id')
    }
    for key in frozen_cmp:
        if key in ('work', 'runtime_gaps'):
            continue
        if key == 'authority':
            if not _authority_matches(frozen_cmp[key], live_cmp[key], ignore_recoveries=ignore_recoveries):
                return False
            continue
        if frozen_cmp[key] != live_cmp[key]:
            return False
    if not closed_by_id:
        return (
            frozen_cmp.get('work') == live_cmp.get('work')
            and frozen_cmp.get('runtime_gaps') == live_cmp.get('runtime_gaps')
        )
    frozen_works = {w['work_order_id']: w for w in frozen_cmp.get('work', ())}
    live_works = {w['work_order_id']: w for w in live_cmp.get('work', ())}
    if set(frozen_works.keys()) != set(live_works.keys()):
        return False
    mutable_wait_fields = ('status', 'waiting_for', 'wait_reason', 'wait_generation')
    for wid, fw in frozen_works.items():
        lw = live_works[wid]
        if wid not in closed_by_id:
            if fw != lw:
                return False
            continue
        if (fw.get('status') != 'waiting'
                or fw.get('waiting_for') not in ('runtime_prerequisite_gap', 'dependency')
                or lw.get('status') != 'cancelled'
                or lw.get('waiting_for', '') != ''
                or lw.get('wait_reason') != closed_by_id[wid].get('reason')):
            return False
        fw_imm = {k: v for k, v in fw.items() if k not in mutable_wait_fields}
        lw_imm = {k: v for k, v in lw.items() if k not in mutable_wait_fields}
        if fw_imm != lw_imm:
            return False
    frozen_other_gaps = [
        g for g in frozen_basis.get('runtime_gaps', ())
        if g.get('consumer_work_order_id') not in closed_by_id
    ]
    live_other_gaps = [
        g for g in live_basis.get('runtime_gaps', ())
        if g.get('consumer_work_order_id') not in closed_by_id
    ]
    if frozen_other_gaps != live_other_gaps:
        return False
    if any(g.get('consumer_work_order_id') in closed_by_id for g in live_basis.get('runtime_gaps', ())):
        return False
    return True


def current(store, request):
    source = store.load_work_order(request['work_order_id']).record
    contract = source.as_dict()
    expected_stage = (CLOSURE_STAGE if request.get('purpose') == PURPOSE_CLOSURE_REPORT else STAGE)
    return (source.expert_id == 'report_writer' and source.research_stage == expected_stage
            and all(contract.get(key) == value for key, value in request['contract'].items())
            and basis_matches(store, request['task_id'], request['basis'],
                              version=request.get('basis_version', 1),
                              purpose=request.get('purpose', PURPOSE_BLOCKED_SNAPSHOT)))


def limited_report_eligible(store, task_id, *, work_order_id=None):
    if not work_order_id:
        return False
    stored = store.load_work_order(work_order_id)
    if stored is None or stored.record.task_id != task_id or stored.record.expert_id != 'report_writer':
        return False
    request = request_for_work(store, stored.record)
    return bool(request and not settlement(store, request) and current(store, request))


def family_current(store, work):
    request = request_for_work(store, work)
    return bool(request and not settlement(store, request) and current(store, request))


def _research_available(store, task_id):
    from plumb.kernel.environment_dispatch import dispatch_ready
    from plumb.kernel.lab_admission import admission_blockers, needs_node
    from plumb.kernel.research_admission import research_wait_refusal
    from plumb.workflow.conductor.material_index import static_baseline_gap

    excluded = family_ids(store, task_id)
    if any(row.record.task_id == task_id and row.record.work_order_id not in excluded
           for row in store.list_inflight_sessions()):
        return True
    blockers = admission_blockers(store, task_id)
    for row in store.list_pending_work_orders(task_id):
        work = row.record
        if (work.work_order_id in excluded or not dispatch_ready(store, work)
                or static_baseline_gap(store, task_id, candidate=work)
                or blockers and needs_node(store, work)):
            continue
        refusal = research_wait_refusal(store, work)
        if not refusal or refusal['automatic_wait']:
            return True
    return False


def ensure_request(store, ids, evidence, task_id, reason, *, purpose=PURPOSE_BLOCKED_SNAPSHOT):
    """Called at an existing idle/block or goal-closure boundary, in its transaction; never executes work."""
    from plumb.kernel.research_contract import enabled
    from plumb.workflow.conductor.impact import hard_wait

    if evidence is None or not enabled(store, task_id) or hard_wait(store, task_id):
        return None
    basis = source_basis(store, task_id)
    previous = next((
        row for row in reversed(requests(store, task_id))
        if basis_matches(
            store, task_id, row['basis'],
            version=row.get('basis_version', 1),
            purpose=purpose if row.get('purpose', PURPOSE_BLOCKED_SNAPSHOT) == PURPOSE_BLOCKED_SNAPSHOT else row.get('purpose'),
        )
        and (
            purpose != PURPOSE_CLOSURE_REPORT
            or row.get('purpose') == PURPOSE_CLOSURE_REPORT
        )
    ), None)
    if previous:
        return None if settlement(store, previous) else previous
    if _research_available(store, task_id):
        return None
    return _create_request(store, ids, evidence, task_id, reason, basis, purpose=purpose)


def _create_request(store, ids, evidence, task_id, reason, basis, *, purpose=PURPOSE_BLOCKED_SNAPSHOT):
    request_id, work_id = ids.mint('limited-report'), ids.mint('wo')
    snapshot, references = _snapshot(store, evidence, task_id, reason, basis)
    reference = request_id + '-facts'
    evidence.put(task_id, reference, json.dumps(snapshot, ensure_ascii=False).encode(),
                 kind='limited-report-facts')
    stage = CLOSURE_STAGE if purpose == PURPOSE_CLOSURE_REPORT else STAGE
    if purpose == PURPOSE_CLOSURE_REPORT:
        goal_text = (
            'Write a simulation-only formal closure report from the assigned frozen facts and archived evidence '
            'before original-Goal assessment. '
            'Do not investigate the target, acquire new observations, or treat unexecuted work as negative results. '
            'In the outer Delivery JSON envelope return findings=[] and evidence_produced=[]; '
            'inside report.json and analysis_report.md faithfully include and index all accepted PoCs and '
            'verified findings from the frozen snapshot (do not clear confirmed findings via a no-chain fast path), '
            'and stage each finding report at the exact canonical path '
            'reports/<auth_mode>/<chain_id>/<poc_id>/analysis_report.md matching report.json.findings[].report_path. '
            'Keep the report_writer original artifact contract and cite source evidence.'
        )
    else:
        goal_text = (
            'Write a simulation-only limited report from the assigned frozen facts and archived evidence. '
            'This report closes a blocked-state reporting responsibility (acceptance_effect=none), not the original research goal. '
            'Do not investigate the target, acquire new observations, or treat unexecuted work as negative results. '
            'In the outer Delivery JSON envelope return findings=[] and evidence_produced=[]; '
            'inside report.json and analysis_report.md faithfully preserve and summarize all accepted PoCs and '
            'previously reviewed formal reports alongside unresolved blockers (do not clear confirmed findings via a no-poc fast path); '
            'if accepted chain_analyst chains exist without a solidified 3/3 PoC yet, record them in analysis_report.md '
            'and optionally in report.json accepted_attack_chains with poc_solidified=false (never inside findings[]); '
            'when indexing accepted RCE findings in report.json.findings[], stage their exact canonical '
            'reports/<auth_mode>/<chain_id>/<poc_id>/analysis_report.md files. '
            'Keep the report_writer original artifact contract and cite source evidence. '
            'The host facts snapshot proves recorded process state only.'
        )
    work = WorkOrder(work_id, task_id, goal_text,
        CRITERIA, 'report_writer', operation='read', inputs=(reference, *references),
        research_stage=stage, priority=0, port_bindings=_frozen_ports(store, task_id))
    store.create_work_order(work)
    contract = {key: work.as_dict()[key] for key in
                ('goal', 'acceptance', 'operation', 'inputs', 'targets', 'depends_on', 'port_bindings')
                if key in work.as_dict()}
    event = {'kind': REQUESTED, 'task_id': task_id, 'request_id': request_id, 'basis_version': 2,
             'purpose': purpose, 'work_order_id': work_id, 'reason': reason, 'basis': basis,
             'snapshot_ref': reference, 'contract': contract, 'simulation': True}
    store.append_event(ids.mint('evt'), event)
    store.append_decision(ids.mint('dec'), {'by': 'kernel', 'task_id': task_id,
        'work_order_id': work_id, 'disposition': 'accepted',
        'reason': (
            'Frozen formal closure report admitted before original-Goal assessment.'
            if purpose == PURPOSE_CLOSURE_REPORT else
            'Frozen limited reporting responsibility admitted; original goal remains unresolved.'
        )})
    return event


def _frozen_ports(store, task_id):
    from plumb.contracts.io_registry import EXPERT_IO_REGISTRY
    from plumb.kernel.port_bus import list_packets

    packets = list_packets(store, task_id, allow_provisional=False)
    excluded = _reporting_ids(store, task_id)
    return {slot.name: [packet.packet_id for packet in packets
                        if packet.port_type == slot.port_type.value
                        and packet.work_order_id not in excluded]
            for slot in EXPERT_IO_REGISTRY['report_writer'].inputs}


def _snapshot(store, evidence, task_id, reason, basis):
    excluded, deliveries, references = _reporting_ids(store, task_id), [], set()
    for stored in store.list_work_orders(task_id):
        work = stored.record
        if work.work_order_id in excluded:
            continue
        references.update((*work.inputs, *work.dependency_inputs))
        for delivery in store.list_deliveries_for_work_order(work.work_order_id):
            deliveries.append({key: delivery.get(key) for key in
                ('delivery_id', 'work_order_id', 'attempt', 'disposition', 'reason', 'output', 'artifacts')})
            for row in delivery.get('artifacts', ()):
                references.add(row['artifact_ref'])
                references.update(row['evidence_refs'])
            references.update(_output_references(delivery))
    available = sorted(ref for ref in references if evidence.exists(task_id, ref))
    all_failures = [row for row in store.list_decisions(task_id)
                    if row.get('disposition') == 'rejected' and row.get('session_id')]
    ps_loaded = store._repo.load('planning_status', task_id) if hasattr(store, '_repo') else None
    ps_row = ps_loaded[0] if (ps_loaded and isinstance(ps_loaded[0], dict)) else None
    active_planning_problem = ps_row if (ps_row and ps_row.get('state') == 'blocked') else None
    active_session_id = active_planning_problem.get('session_id') if active_planning_problem else None
    active_failures = [
        row for row in all_failures
        if active_session_id and row.get('session_id') == active_session_id
    ]
    historical_failures = [
        {**row, 'resolved': True} for row in all_failures
        if not (active_session_id and row.get('session_id') == active_session_id)
    ]
    return ({'schema': 'limited-report-facts/v1', 'simulation': True, 'acceptance_effect': 'none',
             'original_goal_achieved': False, 'basis': basis, 'closure_reason': reason,
             'deliveries': deliveries, 'planning_failures': active_failures,
             'active_planning_problem': active_planning_problem,
             'historical_planning_failures': historical_failures,
             'unavailable_historical_refs': sorted(references - set(available))}, tuple(available))


def _output_references(delivery):
    output = delivery.get('output') or {}
    if (not isinstance(output, dict) or delivery.get('format_invalid')
            or delivery.get('protocol_rejected')):
        return set()  # Rejected wire bytes are process facts, not an evidence inventory.
    references = {row['evidence_id'] for row in output.get('evidence_produced', ())}
    for field, key in (('goal_coverage', 'evidence_ref'), ('exit_gate_coverage', 'evidence_refs'),
                       ('runtime_prerequisite_gaps', 'evidence_refs'),
                       ('external_input_requests', 'evidence_refs')):
        for row in output.get(field, ()):
            references.update(row.get(key, ()))
    return references


def reviewed_delivery(store, work, delivery):
    """Only the accepted audit of this exact submitted Delivery proves report review."""
    if not delivery or delivery['disposition'] != 'accepted':
        return False
    source_id = delivery.get('source_delivery_id', delivery['delivery_id'])
    for event in store.list_events(work.task_id, kinds=('expert_exit_review_settled',)):
        if (not event.get('accepted') or event['work_order_id'] != work.work_order_id
                or event.get('source_delivery_id') != source_id
                or event.get('attempt') != delivery['attempt']):
            continue
        review = store.load_work_order(event['review_work_order_id']).record
        results = store.list_deliveries_for_work_order(review.work_order_id)
        if (review.expert_id == 'report_compliance' and review.exit_review_for == work.work_order_id
                and review.exit_review_delivery == source_id
                and review.exit_review_attempt == delivery['attempt']
                and review.status == statuses.COMPLETED
                and any(row['delivery_id'] == event['review_delivery_id']
                        and row['disposition'] == 'accepted' for row in results)):
            return True
    return _packet_reviewed(store, work, source_id)


def _packet_reviewed(store, work, source_id):
    from plumb.contracts.io_registry import PortType
    from plumb.kernel.port_bus import list_packets

    packets = {row.packet_id for row in list_packets(store, work.task_id, include_inactive=True)
               if row.work_order_id == work.work_order_id and row.delivery_id == source_id
               and row.port_type == PortType.PRODUCT_REPORT_BUNDLE.value}
    if not packets:
        return False
    claims = {row['session_id']: row for row in
              store.list_events(work.task_id, kinds=('research_work_claimed',))}
    for stored in store.list_work_orders(work.task_id):
        review = stored.record
        if (review.expert_id != 'report_compliance' or review.exit_review_for
                or review.status != statuses.COMPLETED):
            continue
        for delivery in store.list_deliveries_for_work_order(review.work_order_id):
            if delivery['disposition'] != 'accepted' or delivery['attempt'] != review.attempts:
                continue
            claim = claims.get(delivery['session_id']) or {}
            selector = claim.get('bound_contract', {}).get('port_bindings', {}).get('product_report')
            selected = [selector] if isinstance(selector, str) else selector
            if (isinstance(selected, list) and len(selected) == 1
                    and selected[0].removeprefix('packet:') in packets):
                return True
    return False


def finish_request(store, ids, request, state, *, delivery_id='', reason=''):
    if settlement(store, request):
        return
    store.append_event(ids.mint('evt'), {'kind': SETTLED, 'task_id': request['task_id'],
        'request_id': request['request_id'], 'work_order_id': request['work_order_id'],
        'state': state, 'delivery_id': delivery_id, 'reason': reason,
        'original_goal_achieved': False, 'simulation': True})


def cancel_pending(store, request):
    for row in store.list_work_orders(request['task_id']):
        if (row.record.work_order_id == request['work_order_id']
                or row.record.exit_review_for == request['work_order_id']):
            if row.record.status == statuses.PENDING:
                store.save_work_order(Stored(replace(row.record, status=statuses.CANCELLED), row.revision))
