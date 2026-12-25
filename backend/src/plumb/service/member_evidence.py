"""Read only evidence assigned to or recorded for this Task's selected expert."""

from collections import defaultdict

from plumb.service.source_reports import ArtifactNotFound


def member_evidence_references(store, task_id, agent_id):
    raw_sessions = (
        store.list_sessions_for_task(task_id)
        if hasattr(store, 'list_sessions_for_task')
        else [row for _, row, _ in store._repo.list_collection('sessions', task_id=task_id)]
    )
    sessions = [row for row in raw_sessions if row.get('agent_id') == agent_id]
    if not sessions:
        return []
    works = {row.record.work_order_id: row.record for row in store.list_work_orders(task_id)}
    deliveries = (
        [row for _, row in store.list_deliveries_for_task(task_id)]
        if hasattr(store, 'list_deliveries_for_task')
        else [row for _, row, _ in store._repo.list_collection('deliveries', work_order_task_id=task_id)]
    )
    calls = [row for _, row, _ in store._repo.list_collection('host_tool_calls', task_id=task_id)]
    return task_evidence_references(sessions, works, deliveries, calls).get(agent_id, [])


def task_evidence_references(sessions, works, deliveries, calls, *, owners=None):
    references, assigned = defaultdict(dict), set()
    owners = {row['session_id']: row.get('agent_id') for row in sessions} if owners is None else owners
    for session in sessions:
        owner, work_id = session.get('agent_id'), session['work_order_id']
        if work_id not in works or (owner, work_id) in assigned:
            continue
        assigned.add((owner, work_id))
        work = works[work_id]
        _add(references[owner], (*work.inputs, *work.dependency_inputs), '已分配材料', work_id=work_id)
    for call in calls:
        if call.get('session_id') not in owners or call.get('status') != 'finished':
            continue
        result = call.get('result') or {}
        refs = [*result.get('evidence_ids', ())]
        if result.get('host_observation_id'):
            refs.append(result['host_observation_id'])
        _add(references[owners[call['session_id']]], refs, '本专家宿主原始回执', session_id=call['session_id'])
    for delivery in deliveries:
        if delivery['session_id'] not in owners:
            continue
        _delivery_references(references[owners[delivery['session_id']]], delivery)
    return {owner: list(rows.values()) for owner, rows in references.items()}


def _delivery_references(references, delivery):
    # A rejected model's arbitrary citation is not a read grant. These dispositions
    # passed the existing evidence-existence gate; provenance refs are host-produced.
    if delivery['disposition'] in ('accepted', 'partial', 'review_required'):
        body = delivery.get('output') or {}
        refs = [row['evidence_id'] for row in body.get('evidence_produced', ())]
        refs.extend(ref for row in body.get('goal_coverage', ()) for ref in row.get('evidence_ref', ()))
        refs.extend(ref for row in body.get('exit_gate_coverage', ()) for ref in row.get('evidence_refs', ()))
        _add(references, refs, '交付引用（可读不代表结论通过）', session_id=delivery['session_id'])
    provenance = delivery.get('correction_provenance') or {}
    _add(references, [provenance[key] for key in ('original_ref', 'wire_ref', 'patch_ref', 'candidate_ref')
                      if provenance.get(key)], '原提交与作者修订', session_id=delivery['session_id'])


def _add(references, values, source, **owner):
    for reference in values:
        references.setdefault(reference, {'reference': reference, 'name': reference,
                                          'source': source, 'status': 'evidence', **owner})


def read_member_evidence(store, evidence, task_id, agent_id, reference):
    allowed = {row['reference']: row for row in member_evidence_references(store, task_id, agent_id)}
    if reference not in allowed:
        raise ArtifactNotFound('该证据未分配给本专家，也不在其已记录的原始回执或准入交付中。')
    data = evidence.read_bytes(task_id, reference)
    result = {**allowed[reference], 'bytes': len(data), 'media_type': 'text/plain'}
    try:
        return {**result, 'text': data.decode('utf-8')}
    except UnicodeDecodeError:
        return {**result, 'binary': True, 'text': '', 'media_type': 'application/octet-stream'}
