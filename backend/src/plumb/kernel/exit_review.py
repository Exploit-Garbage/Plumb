"""A finite independent audit joins a source delivery before that work can complete."""

from dataclasses import replace
import json

from plumb.contracts.io_registry import EXPERT_IO_REGISTRY, REVIEW_MACHINE_ONLY
from plumb.kernel.environment_dispatch import dispatch_block_reason
from plumb.kernel import statuses
from plumb.kernel.agents import attempt_failures
from plumb.kernel.execution import execution_block_reason
from plumb.kernel.format_recovery import format_block_reason
from plumb.kernel.gates import ACCEPTED, PARTIAL, REVIEW_REQUIRED
from plumb.kernel.records import ACCEPTANCE_SCOPE_RESEARCH, WorkOrder
from plumb.kernel.scheduling import waiting_work
from plumb.kernel.static_audit_shared import (
    STATIC_AUDIT_LIGHT_REVIEW_PRODUCTION, STATIC_AUDIT_REVIEW_MODE, uses_catalog_static_review,
)
from plumb.kernel.store import Stored
from plumb.kernel.audit_acceptance import review_acceptance_problem


def commit_exit_gate(store, ids, work, session_id, delivery_id, output, artifacts, outcome):
    """Called inside source settlement after its Delivery is appended. True owns its next state."""
    if outcome.disposition != REVIEW_REQUIRED:
        return False
    contract = EXPERT_IO_REGISTRY.get(work.expert_id)
    if (work.exit_review_for or (contract is not None and contract.review.tier == REVIEW_MACHINE_ONLY
                                 and work.acceptance_scope != 'delivery_repair')):
        return False
    fresh = store.load_work_order(work.work_order_id)
    if fresh.record.attempts != work.attempts or execution_block_reason(store, work.task_id):
        return False
    existing = [row.record for row in store.list_work_orders(work.task_id)
                if row.record.exit_review_delivery == delivery_id]
    if not existing:
        review = _review_order(ids, work, session_id, delivery_id, output, artifacts, store=store)
        store.create_work_order(review)
        store.append_event(ids.mint('evt'), {
            'kind': 'expert_exit_review_requested', 'task_id': work.task_id,
            'work_order_id': work.work_order_id, 'attempt': work.attempts,
            'source_delivery_id': delivery_id, 'review_work_order_id': review.work_order_id,
            'simulation': True})
    updated = replace(fresh.record, status=statuses.WAITING, waiting_for='exit_gate_review',
                      wait_reason='等待独立专家核验本次准出条件。', wait_generation=None)
    store.save_work_order(Stored(updated, fresh.revision))
    return True


def _specialist_reviewer_id(work) -> str:
    contract = EXPERT_IO_REGISTRY.get(work.expert_id)
    if (contract is not None and contract.review.reviewer_expert_id
            and work.acceptance_scope != 'delivery_repair'):
        return contract.review.reviewer_expert_id
    forbidden = {'read_source_expert_narrative_body', 'read_prior_review_body'}
    return 'conductor' if forbidden.intersection(work.expert_forbidden) else work.expert_id


def _review_order(ids, work, session_id, delivery_id, output, artifacts, *, store=None):
    if uses_catalog_static_review(work):
        return _catalog_review_order(ids, work, delivery_id, artifacts)

    reviewer = _specialist_reviewer_id(work)
    inputs = _original_refs(work, output)
    for row in artifacts:
        inputs.extend(row['evidence_refs'])
    if store is not None:
        from plumb.kernel.repair_results import review_observation_refs

        inputs.extend(review_observation_refs(store, work, output, session_id, inputs))
        inputs.extend(_report_read_receipts(store, work))
    inputs.extend(row['artifact_ref'] for row in artifacts)
    inputs.append(f'{session_id}-artifact-manifest')
    goal = ('独立准出核验，不继承作者会话。原研究目标：' + work.goal + '\n'
            '核验对象是宿主已收取的交付文件、原始证据和原准出门。'
            '请按目标级/业务级做轻量粗核：核心目标是否兑现、关键产物是否真实存在、结果与原工作目标是否存在明显偏差。'
            '不要展开成逐文件或逐单元重审，也不要为未显式列入合同的细节制造额外验收。'
            '把 acceptance 理解为目标级业务契约：关键产物经过宿主收取/机器检查且与原目标无明显偏差时，'
            '即应判定主要目标兑现；不要因缺少逐单元成功台账、逐文件映射或普通汇总数而单独推翻结果。'
            'Acceptance 若被原 Work Order 写成了超出专家 artifact_contract 的过程性扩展，'
            '先判断业务目标是否已兑现；这类扩展仅为 open_items，除非影响下游消费。'
            '原始观测仍是事实依据，交付正文只是被审对象，不能自证其结论。'
            '只判断合同兑现，不新增研究findings、不重新研究或修改目标。'
            '关键缺失或明显冲突时判unmet/unresolved；次要、长尾或超出当前合同的问题写到open_items，不要因此推翻已完成的主要目标。'
            + (
                '特别强约束（report_writer 0day 导出硬门禁）：当存在已接纳 PoC 时，report.json.findings[] 中每条 '
                'unauth_rce/auth_rce 记录的 report_path 必须逐字节等于 '
                'reports/<auth_mode>/<chain_id>/<poc_id>/analysis_report.md 且与已提交文件索引完全一致，'
                '同时 {poc_id, chain_id, auth_mode} 须与上游 poc_index.csv 对齐；'
                '任一规范路径偏离（如自定义目录、空格、改名或缺失）均会直接阻断下游 0day 导出，必须判 unmet，严禁降级写入 open_items。'
                if work.expert_id == 'report_writer' else ''
            )
            + '只提交核验结果，artifacts必须为[]；不得代作者重写文件。\n'
            f'被审工单是 {work.work_order_id}，被审交付是 {delivery_id}；'
            '被审文件保留作者原工单身份，审核回复使用本次审核工单身份。\n'
            '被审作者输出合同（不是审查者的产物要求；conditional_paths按原门判断适用性）：'
            + json.dumps(work.artifact_contract, ensure_ascii=False) + '\n'
            '已提交文件索引：' + json.dumps(list(artifacts), ensure_ascii=False))
    return WorkOrder(ids.mint('wo'), work.task_id, goal, work.acceptance, reviewer,
                     parent_delivery=delivery_id, inputs=tuple(dict.fromkeys(inputs)),
                     priority=work.priority, expert_exit_gate=work.expert_exit_gate,
                     exit_review_for=work.work_order_id, exit_review_attempt=work.attempts,
                     exit_review_delivery=delivery_id,
                     exit_review_artifact_refs=tuple(row['artifact_ref'] for row in artifacts),
                     acceptance_scope=work.acceptance_scope)


def _report_read_receipts(store, work):
    from plumb.kernel.goal_process_facts import source_reads

    if work.expert_id != 'report_writer':
        return ()
    return tuple(row['receipt_ref'] for row in source_reads(store, work.task_id, {work.work_order_id})
                 if row['receipt_ref'])


def _catalog_review_order(ids, work, delivery_id, artifacts):
    """Bounded catalog acceptance: submitted files and host checks, not source re-audit."""
    artifact_refs = [row['artifact_ref'] for row in artifacts]
    static = work.artifact_contract.get('static_audit', {})
    summary = {
        'review_mode': STATIC_AUDIT_REVIEW_MODE,
        'acceptance_profile': static.get('acceptance_profile', ''),
        'coverage_policy': static.get('coverage_policy', {}),
        'materials_index_ref': static.get('materials_index_ref', ''),
        'assigned_baseline_identities': static.get('assigned_baseline_identities', ()),
        'provenance_anchor_role': static.get('provenance_anchor_role', ''),
    }
    goal = (' Lightweight static-audit catalog acceptance. The host machine checker already '
            'completed the frozen built-in checks; those results are authoritative for row-level '
            'closure. Read only the submitted delivery and the listed collected artifacts, then '
            'perform an acceptance-level sanity check: is the machine-passing catalog consistent '
            'with the declared checkpoints, counts, open gaps, candidate records and artifact '
            'references enough for downstream consumption? Do not repeat row-level source proof, '
            're-audit source code, compare unrelated historical bytes, prove exploitability, or '
            'require dynamic verification. Minor count drift or long-tail detail belongs in '
            'open_items; only missing/unresolved declared catalog rows or material downstream-'
            'consumption defects reject the delivery. Do not reject a complete zero-candidate audit. '
            'Submit schema-valid coverage for every original item and cite the collected '
            'artifact_ref checked. This is not a source re-research task. '
            f'Source work order: {work.work_order_id}; source delivery: {delivery_id}; '
            'frozen static contract projection: ' + json.dumps(summary, ensure_ascii=False)
            + '; submitted file index: ' + json.dumps(list(artifacts), ensure_ascii=False))
    reviewer = _specialist_reviewer_id(work)
    return WorkOrder(ids.mint('wo'), work.task_id, goal, work.acceptance, reviewer,
                     parent_delivery=delivery_id, inputs=tuple(dict.fromkeys(artifact_refs)),
                     priority=work.priority, expert_exit_gate=work.expert_exit_gate,
                     exit_review_for=work.work_order_id, exit_review_attempt=work.attempts,
                     exit_review_delivery=delivery_id,
                     exit_review_artifact_refs=tuple(artifact_refs),
                     production_kind=STATIC_AUDIT_LIGHT_REVIEW_PRODUCTION,
                     acceptance_scope=work.acceptance_scope)


def _original_refs(work, output):
    refs = [*work.inputs, *work.dependency_inputs]
    for row in output.get('goal_coverage', ()):
        refs.extend(row.get('evidence_ref', ()))
    for row in output.get('exit_gate_coverage', ()):
        refs.extend(row.get('evidence_refs', ()))
    return list(dict.fromkeys(refs))


def settle_exit_reviews(store, ids, task_id, *, max_attempts=3, evidence=None):
    """Pause/stop win the same transaction; old reviews never settle a newer attempt."""
    orders_pre = store.list_work_orders(task_id)
    if not any(
        row.record.exit_review_for
        or (row.record.status == statuses.BLOCKED and row.record.waiting_for == 'exit_review_format_blocked')
        for row in orders_pre
    ):
        return
    with store.transaction() as transaction:
        if execution_block_reason(transaction, task_id):
            return
        events = transaction.list_events(task_id, kinds=('expert_exit_review_settled',))
        # Legacy settlements could reject a replacement audit as inactive when the
        # source was blocked by the prior reviewer's protocol failure. Those rows are
        # recoverable without a model call; let the new source-state rule re-evaluate
        # exactly those reviews while all other settled reviews remain immutable.
        inactive = {row['review_work_order_id'] for row in events
                    if row.get('kind') == 'expert_exit_review_settled'
                    and row.get('reason') == 'Review belongs to an inactive source attempt.'}
        settled = {row['review_work_order_id'] for row in events
                   if row.get('kind') == 'expert_exit_review_settled'} - inactive
        for stored in transaction.list_work_orders(task_id):
            review = stored.record
            if not review.exit_review_for or review.work_order_id in settled:
                continue
            if (review.work_order_id in inactive
                    and not _source_current(transaction.load_work_order(review.exit_review_for).record, review)):
                continue
            if review.status in (statuses.COMPLETED, statuses.BLOCKED):
                _settle_review(transaction, ids, review, max_attempts, evidence=evidence)
        from plumb.kernel.review_protocol_recovery import recover_interim_reviews

        recover_interim_reviews(transaction, ids, task_id, evidence)
        _degrade_unrecoverable_review_protocol_failures(transaction, ids, task_id, evidence=evidence)


def _degrade_unrecoverable_review_protocol_failures(store, ids, task_id, *, evidence=None):
    """Never permanently block valid L0-verified author artifacts over reviewer protocol failures."""
    from plumb.kernel.port_publication import promote_provisional_packets

    all_orders = [row for row in store.list_work_orders(task_id)]
    for stored_source in all_orders:
        src = stored_source.record
        if src.expert_id == 'report_writer':
            continue  # Preserved report files cannot substitute for their required independent audit.
        if src.status != statuses.BLOCKED or src.waiting_for != 'exit_review_format_blocked':
            continue
        has_active_review = any(
            r.record.exit_review_for == src.work_order_id
            and r.record.exit_review_attempt == src.attempts
            and r.record.status in (statuses.PENDING, statuses.RUNNING, statuses.WAITING)
            for r in all_orders
        )
        if has_active_review:
            continue
        deliveries = store.list_deliveries_for_work_order(src.work_order_id)
        pending_reviews = [
            d for d in deliveries
            if d.get('attempt') == src.attempts and d.get('disposition') == 'review_required'
        ]
        if not pending_reviews:
            continue
        original = pending_reviews[-1]
        accepted_id = ids.mint('del')
        reason = 'L0 checks passed; reviewer session hit unrecoverable protocol failure, preserving author delivery.'
        store.append_delivery(accepted_id, {
            **original,
            'task_id': src.task_id,
            'delivery_id': accepted_id,
            'disposition': ACCEPTED,
            'reason': reason,
            'source_delivery_id': original['delivery_id'],
        })
        store.append_decision(ids.mint('dec'), {
            'by': 'kernel',
            'task_id': src.task_id,
            'work_order_id': src.work_order_id,
            'disposition': ACCEPTED,
            'reason': reason,
            'delivery_id': accepted_id,
        })
        store.append_event(ids.mint('evt'), {
            'kind': 'expert_exit_review_protocol_degraded_accept',
            'task_id': src.task_id,
            'work_order_id': src.work_order_id,
            'source_delivery_id': original['delivery_id'],
            'accepted_delivery_id': accepted_id,
            'simulation': True,
        })
        fresh_src = store.load_work_order(src.work_order_id)
        cleared = replace(fresh_src.record, status=statuses.COMPLETED, waiting_for='',
                          wait_reason='', wait_generation=None)
        store.save_work_order(Stored(cleared, fresh_src.revision))
        if evidence is not None:
            promote_provisional_packets(store, evidence, ids, cleared, accepted_id)
            _publish_vulnerability_registry(store, ids, cleared, evidence)


def _settle_review(store, ids, review, max_attempts, *, evidence=None):
    source = store.load_work_order(review.exit_review_for)
    delivery = _review_result(store, review)
    current = _source_current(source.record, review)
    protocol = format_block_reason(store, review, terminal_only=True, evidence=evidence)
    rejected = (delivery.get('format_invalid') or delivery.get('protocol_rejected') or protocol
                or (delivery['delivery_id'] is not None and delivery['disposition'] == 'blocked'))
    if current and rejected:
        _review_protocol_failed(store, ids, review, source,
                                {**delivery, 'reason': protocol or delivery['reason']})
        return
    if current and delivery['delivery_id'] is None and _review_runtime_failed(store, ids, review, source):
        return
    if current and delivery['delivery_id'] is None and review.status == statuses.BLOCKED:
        _review_protocol_failed(store, ids, review, source, delivery)
        return
    if current and delivery['disposition'] in (ACCEPTED, PARTIAL):
        if problem := review_acceptance_problem(store, review, delivery):
            _review_protocol_failed(store, ids, review, source, {**delivery, 'reason': problem})
            return
    accepted = current and review.status == statuses.COMPLETED and delivery['disposition'] == ACCEPTED
    reason = delivery['reason'] if current else 'Review belongs to an inactive source attempt.'
    # Rejected or stale protocol bytes are retained as raw evidence, not a structured verdict.
    output = (delivery.get('output') or {}) if delivery['disposition'] in (ACCEPTED, PARTIAL) else {}
    store.append_event(ids.mint('evt'), {
        'kind': 'expert_exit_review_settled', 'task_id': review.task_id,
        'work_order_id': review.exit_review_for, 'attempt': review.exit_review_attempt,
        'review_work_order_id': review.work_order_id, 'review_delivery_id': delivery['delivery_id'],
        'source_delivery_id': review.exit_review_delivery, 'accepted': accepted, 'reason': reason,
        'failure_kind': 'no_delivery' if delivery['delivery_id'] is None else '',
        'coverage': output.get('exit_gate_coverage', []),
        'goal_coverage': output.get('goal_coverage', []), 'simulation': True})
    if not current:
        return
    _publish_verdict(store, ids, source.record, review, delivery, accepted)
    updated = _source_state(store, source.record, accepted, reason, max_attempts)
    store.save_work_order(Stored(updated, source.revision))
    if evidence is not None and accepted:
        from plumb.kernel.port_publication import promote_provisional_packets

        promote_provisional_packets(store, evidence, ids, updated, review.exit_review_delivery)
        _publish_material_index(store, ids, updated, review, evidence)
        _publish_vulnerability_registry(store, ids, updated, evidence)


def _publish_material_index(store, ids, source, review, evidence):
    if source.expert_id != 'conductor' or source.exit_review_for:
        return
    from plumb.kernel.product_material_index import publish_product_material_index

    original = next(row for row in store.list_deliveries_for_work_order(source.work_order_id)
                    if row['delivery_id'] == review.exit_review_delivery)
    receipt = publish_product_material_index(evidence, store=store,
        sessions_root=store.sessions_root,
        product_id=store.load_task(source.task_id).record.product_id, delivery=original)
    if receipt:
        store.append_event(ids.mint('evt'), {**receipt, 'task_id': source.task_id,
                                            'work_order_id': source.work_order_id,
                                            'simulation': True})


def _publish_vulnerability_registry(store, ids, source, evidence):
    if (source.expert_id != 'dynamic_prober'
            or source.acceptance_scope != ACCEPTANCE_SCOPE_RESEARCH or source.exit_review_for):
        return
    from plumb.kernel.validated_vulnerability_registry import (
        build_validated_vulnerability_registry, write_validated_vulnerability_registry,
    )

    product_id = store.load_task(source.task_id).record.product_id
    rows = build_validated_vulnerability_registry(store, evidence, product_id=product_id)
    receipt = write_validated_vulnerability_registry(
        rows, sessions_root=store.sessions_root, product_id=product_id)
    store.append_event(ids.mint('evt'), {**receipt, 'task_id': source.task_id,
        'work_order_id': source.work_order_id, 'simulation': True})


def _source_current(source, review):
    """Whether this review can still settle the source attempt.

    A failed reviewer protocol blocks the source, but it does not invalidate the
    author's attempt. A replacement review linked to that same source delivery must
    still settle it instead of being discarded as stale.
    """
    if source.attempts != review.exit_review_attempt:
        return False
    if source.status == statuses.WAITING and source.waiting_for == 'exit_gate_review':
        return True
    return source.status == statuses.BLOCKED and source.waiting_for == 'exit_review_format_blocked'


def _review_protocol_failed(store, ids, review, source, delivery):
    # An invalid auditor reply says nothing about the author's research. Preserve that
    # submission and stop this review branch without manufacturing author rework.
    reason = 'Independent exit audit protocol is blocked; no research verdict was issued: ' + delivery['reason']
    store.append_event(ids.mint('evt'), {'kind': 'expert_exit_review_settled', 'task_id': review.task_id,
        'work_order_id': source.record.work_order_id, 'attempt': review.exit_review_attempt,
        'review_work_order_id': review.work_order_id, 'review_delivery_id': delivery['delivery_id'],
        'source_delivery_id': review.exit_review_delivery, 'accepted': False,
        'failure_kind': 'review_protocol', 'reason': reason, 'coverage': [], 'goal_coverage': [],
        'simulation': True})
    updated = replace(source.record, status=statuses.BLOCKED, waiting_for='exit_review_format_blocked',
                      wait_reason=reason, wait_generation=None)
    store.save_work_order(Stored(updated, source.revision))


def _review_runtime_failed(store, ids, review, source):
    from plumb.kernel.runtime_failures import retry_state

    failure = retry_state(store, review.task_id, review)
    if failure is None or failure.get('resolved'):
        return False
    marker = f"review-runtime-{failure['session_id']}"
    if store._repo.load('events', marker) is None:
        store.append_event(marker, {'kind': 'expert_exit_review_runtime_blocked',
            'task_id': review.task_id, 'work_order_id': source.record.work_order_id,
            'review_work_order_id': review.work_order_id, 'session_id': failure['session_id'],
            'reason': failure['reason'], 'simulation': True})
        updated = replace(source.record, wait_reason='独立复核执行失败，作者交付尚未被判定：' + failure['reason'])
        store.save_work_order(Stored(updated, source.revision))
    return True


def _review_result(store, review):
    deliveries = store.list_deliveries_for_work_order(review.work_order_id)
    if deliveries and deliveries[-1].get('attempt', 0) == review.attempts:
        return deliveries[-1]
    decisions = [row for row in store.list_decisions(review.task_id)
                 if row.get('work_order_id') == review.work_order_id]
    reason = decisions[-1]['reason'] if decisions else 'No model Delivery was produced.'
    # A failed executor is a host observation, never a fabricated model Delivery.
    return {'delivery_id': None, 'disposition': 'blocked', 'output': None,
            'reason': 'Independent exit audit ended without a Delivery: ' + reason}


def _publish_verdict(store, ids, source, review, result, accepted):
    original = next(row for row in store.list_deliveries_for_work_order(source.work_order_id)
                    if row['delivery_id'] == review.exit_review_delivery)
    disposition = ACCEPTED if accepted else PARTIAL
    reason = ('Independent exit review passed.' if accepted
              else 'Independent exit review did not pass: ' + result['reason'])
    identifier = ids.mint('del')
    store.append_delivery(identifier, {**original, 'task_id': source.task_id, 'delivery_id': identifier,
        'disposition': disposition, 'reason': reason, 'source_delivery_id': original['delivery_id'],
        'review_delivery_id': result['delivery_id'], 'review_work_order_id': review.work_order_id,
        'review_coverage': (result.get('output') or {}).get('exit_gate_coverage', [])})
    store.append_decision(ids.mint('dec'), {'by': 'kernel', 'task_id': source.task_id,
        'work_order_id': source.work_order_id, 'disposition': disposition, 'reason': reason,
        'delivery_id': identifier, 'review_delivery_id': result['delivery_id']})


def _source_state(store, work, accepted, reason, max_attempts):
    cleared = replace(work, waiting_for='', wait_reason='', wait_generation=None)
    if accepted:
        return cleared.with_status(statuses.COMPLETED)
    if dependency := dispatch_block_reason(store, work):
        return waiting_work(store, cleared, dependency)
    if attempt_failures(store, work) >= max_attempts:
        return replace(cleared, status=statuses.BLOCKED, wait_reason=reason)
    return cleared.with_status(statuses.PENDING)
