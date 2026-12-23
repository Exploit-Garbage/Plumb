"""Research experience uses source clocks and revisable relevance, never a runtime budget."""

from pathlib import Path, PurePosixPath

from plumb.contracts.host_tools import grant_for
from plumb.kernel.research_contract import contract_for, enabled
from plumb.kernel.review_scope import assigned_evidence_review

_INFRASTRUCTURE_EXPERTS = frozenset({
    'deployment_engineer',
    'predeploy_planner',
    'env_doctor',
    'env_restorer',
})
_PREPARATION_ONLY_EXPERTS = frozenset({
    'extractor',
    'code_restorer',
})


def record_tool_observation(store, row):
    if not enabled(store, row['task_id']) or row.get('reused_from'):
        return
    if row.get('invoked_at') is None or row.get('observed_at') is None:
        return
    work_stored = store.load_work_order(row['work_order_id'])
    if work_stored is None:
        return
    work = work_stored.record
    if assigned_evidence_review(store, work):
        return
    expert_id = str(getattr(work, 'expert_id', '') or '').strip()
    stage = str(getattr(work, 'research_stage', '') or '').strip()
    if expert_id in _INFRASTRUCTURE_EXPERTS or stage.startswith('lab:environment'):
        return
    if not _observed_target_action(row, expert_id=expert_id):
        return
    source = _source(store, work, row)
    if source is None:
        return
    reference = row['result']['host_observation_id']
    identifier = 'timing-' + reference
    event = {'kind': 'research_action_candidate', 'task_id': row['task_id'],
        'id': identifier, 'session_id': row['session_id'], 'work_order_id': work.work_order_id,
        'expert_id': expert_id,
        'call_id': row['call_id'], 'tool': row['name'], 'tool_status': row['result']['status'], 'goal': work.goal,
        'criteria': list(work.acceptance), 'source': source, 'evidence_refs': [reference],
        'started_at': row['invoked_at'], 'observed_at': row['observed_at'],
        'recorded_at': row['recorded_at'], 'clock': 'host_wall', 'simulation': True}
    store.append_event(identifier, event)


def _observed_target_action(row, *, expert_id=''):
    result = row['result']
    if result.get('status') == 'succeeded':
        return True
    if expert_id in (_INFRASTRUCTURE_EXPERTS | _PREPARATION_ONLY_EXPERTS | {'api_extractor'}):
        return False
    receipt = result.get('runner_receipt') or {}
    code = result.get('exit_code')
    # A negative experiment is still an observation. Only an actual completed
    # target process qualifies here; transport/admission failures do not.
    return (row['name'] == 'plumb_lab_run' and result.get('status') == 'failed'
            and type(code) is int and code != 0 and result.get('target_submitted') is True
            and result.get('cleanup_confirmed') is True and result.get('output_complete') is True
            and not result.get('error') and receipt.get('event') == 'finished'
            and receipt.get('exit_code') == code and receipt.get('pid') is not None
            and receipt.get('cleanup_confirmed') is True and not receipt.get('cancelled')
            and not receipt.get('error'))


def _source(store, work, row):
    name, args, result = row['name'], row['arguments'], row['result']
    remote = (grant_for(store, work.task_id) or {}).get('remote_target', {})
    if name == 'plumb_lab_process':
        source_path = args.get('source_path')
        if isinstance(source_path, str) and source_path:
            return {'kind': 'private_processing', 'path': source_path,
                    'output_path': row['result'].get('output_path')}
        return None
    if name == 'plumb_lab_run' and remote.get('path'):
        cwd = args.get('cwd')
        if cwd and _inside_remote(cwd, remote['path']):
            return {'kind': 'remote_action', 'path': cwd}
    if name in ('plumb_lab_read', 'plumb_lab_material'):
        text = result.get('document', {}).get('text')
        member = result.get('material', {}).get('member', {})
        if text is None:
            text = member.get('text')
        if not isinstance(text, str) or not text:
            return None
        path, root = args.get('path'), remote.get('path')
        if path and root and _inside_remote(path, root):
            return {'kind': 'remote_original', 'path': path, 'member': member.get('name')}
        return None
    if name != 'plumb_session_read' or not ('text' in result or 'value' in result):
        return None
    path = Path(result['path'])
    if path.is_absolute() and any(path.is_relative_to(Path(root).resolve()) for root in work.targets):
        return {'kind': 'local_original', 'path': str(path)}
    if (not path.is_absolute() and path.parts[:1] == ('inputs',)
            and path.stem in work.inputs and path.stem not in work.dependency_inputs
            and '-artifact-' not in path.stem):
        return {'kind': 'assigned_input', 'path': str(path), 'evidence_id': path.stem}
    return None


def _inside_remote(path, root):
    target = PurePosixPath(path)
    return '..' not in target.parts and target.is_relative_to(PurePosixPath(root))


_TIMING_EVENT_KINDS = (
    'research_action_candidate',
    'research_timing_assessment',
    'research_material_publication',
    'recovery',
    'session_resource_wait',
)


def timing_projection(store, task_id):
    contract = contract_for(store, task_id)
    try:
        events = store.list_events(task_id, kinds=_TIMING_EVENT_KINDS)
    except TypeError:
        events = store.list_events(task_id)
    actions = [row for row in events if row.get('kind') == 'research_action_candidate']
    assessments = [row for row in events if row.get('kind') == 'research_timing_assessment']
    submitted = contract['created_at'] if contract else None
    if assessments:
        latest = {row['action_id']: row for row in assessments}
        qualified = [(row, latest[row['id']]) for row in actions if row['id'] in latest
                     and latest[row['id']]['relevance'] == 'relevant']
        material = _material_interval(qualified, submitted, events)
        research = _earliest([(row['started_at'], row['observed_at'], row['id']) for row, _ in qualified])
        result = _earliest([(assessment['recorded_at'], assessment['recorded_at'], assessment['id'])
                            for row, assessment in qualified
                            if assessment.get('result')])
        qualification = 'lead_assessed_candidate'
    else:
        material, research, result = _deterministic_host_intervals(store, task_id, actions, submitted, events)
        qualification = 'host_observed_research_action'
    return {'enabled': enabled(store, task_id), 'submitted_at': submitted,
        'material': material, 'research': research, 'result': result,
        'research_delay_s': _difference(material, research, target=1800),
        'result_delay_s': _difference(material, result),
        'material_wait_s': _difference(_earliest([(submitted, submitted, 'task_submission')])
                                       if submitted is not None else None, material),
        'qualification': qualification, 'actions': actions, 'assessments': assessments,
        'waits': _waits(store, task_id), 'pause_intervals': _pauses(store, task_id, events),
        'resource_wait_intervals': _resource_waits(events),
        'note': '材料晚读仅给出至迟可读时点；调用开始与目标实际观察之间保留区间。'
                'Lead 关联判断不等于独立研究验收。30 分钟是开始研究的体验目标，不是超时；暂停不扣除墙钟。'}


def _action_expert_id(store, row) -> str:
    if isinstance(row.get('expert_id'), str) and row['expert_id']:
        return row['expert_id']
    wo_id = row.get('work_order_id')
    if wo_id:
        loaded = store.load_work_order(wo_id)
        if loaded is not None:
            return str(getattr(loaded.record, 'expert_id', '') or '').strip()
    return ''


def _deterministic_host_intervals(store, task_id, actions, submitted, events):
    material_rows = [
        (submitted, event['available_no_later_than'], event['id'])
        for event in events
        if event.get('kind') == 'research_material_publication'
        and isinstance(event.get('available_no_later_than'), (int, float))
    ]
    deliv_times: dict[str, float] = {}
    result_rows = []
    if hasattr(store, '_repo'):
        from plumb.contracts.io_registry import PortType
        from plumb.kernel.port_bus import list_packets
        from plumb.kernel.vuln_ledger import VulnLedgerReducer

        for deliv_id, body, _rev in store._repo.list_collection('deliveries', task_id=task_id):
            if isinstance(body, dict) and isinstance(body.get('created_at'), (int, float)):
                at = body['created_at']
                deliv_times[deliv_id] = at
                if body.get('findings'):
                    result_rows.append((at, at, deliv_id))

        for ptype in (PortType.EXTRACTED_TREE, PortType.RESTORED_SOURCE_TREE):
            for pkt in list_packets(store, task_id, port_type=ptype):
                pkt_at = deliv_times.get(pkt.delivery_id)
                if isinstance(pkt_at, (int, float)) and pkt_at > 0:
                    material_rows.append((submitted, pkt_at, pkt.packet_id))

        for entry in VulnLedgerReducer.list_entries(store, task_id):
            times = [
                ev['at'] for ev in entry.history
                if isinstance(ev, dict) and isinstance(ev.get('at'), (int, float))
            ]
            if times:
                earliest_at = min(times)
                result_rows.append((earliest_at, earliest_at, entry.vuln_key))

        for ptype in (
            PortType.STATIC_CANDIDATE_BUNDLE,
            PortType.DYNAMIC_VERIFICATION_SET,
            PortType.ATTACK_CHAIN_SET,
            PortType.VERIFIED_EXPLOIT_SET,
        ):
            for pkt in list_packets(store, task_id, port_type=ptype):
                meta = pkt.summary_meta or {}
                has_pos = any(
                    int(meta.get(k, 0) or 0) > 0
                    for k in ('candidate_count', 'exists_count', 'chain_count', 'poc_count')
                )
                pkt_at = deliv_times.get(pkt.delivery_id)
                if has_pos and isinstance(pkt_at, (int, float)) and pkt_at > 0:
                    result_rows.append((pkt_at, pkt_at, pkt.packet_id))

    research_rows = []
    for row in actions:
        exp_id = _action_expert_id(store, row)
        if exp_id in _INFRASTRUCTURE_EXPERTS:
            continue
        if (row.get('source') or {}).get('kind') != 'remote_action':
            material_rows.append((submitted, row['observed_at'], row['id']))
        if exp_id not in _PREPARATION_ONLY_EXPERTS:
            research_rows.append((row['started_at'], row['observed_at'], row['id']))

    return _earliest(material_rows), _earliest(research_rows), _earliest(result_rows)


def _material_interval(qualified, submitted, events):
    # A later first read establishes an upper bound, not a new stopwatch origin.
    rows = [(submitted, action['observed_at'], action['id']) for action, assessment in qualified
            if assessment['material_role'] == 'target' and action['source']['kind'] != 'remote_action']
    inputs = {action['source'].get('evidence_id') for action, assessment in qualified
              if assessment['material_role'] == 'target'}
    rows.extend((submitted, event['available_no_later_than'], event['id']) for event in events
                if event.get('kind') == 'research_material_publication' and event['evidence_id'] in inputs)
    return _earliest(rows)


def _earliest(rows):
    if not rows:
        return None
    return {'lower': min(row[0] for row in rows) if all(row[0] is not None for row in rows) else None,
            'upper': min(row[1] for row in rows), 'source_ids': [row[2] for row in rows],
            'clock': 'host_wall'}


def _difference(start, end, *, target=None):
    if start is None or end is None:
        return {'lower': None, 'upper': None, 'status': 'unknown'}
    if any(row['lower'] is not None and row['lower'] > row['upper'] for row in (start, end)):
        return {'lower': None, 'upper': None, 'status': 'unknown'}
    if start['lower'] is not None and end['upper'] < start['lower']:
        return {'lower': None, 'upper': None, 'status': 'unknown'}
    lower = max(0, end['lower'] - start['upper']) if end['lower'] is not None else None
    upper = max(0, end['upper'] - start['lower']) if start['lower'] is not None else None
    status = 'unknown'
    if target is not None and upper is not None and upper <= target:
        status = 'met'
    elif target is not None and lower is not None and lower > target:
        status = 'missed'
    return {'lower': lower, 'upper': upper, 'status': status}


def _waits(store, task_id):
    return [{'work_order_id': row.record.work_order_id, 'waiting_for': row.record.waiting_for,
             'reason': row.record.wait_reason} for row in store.list_work_orders(task_id)
            if row.record.wait_reason]


def begin_invocation(store, key, at):
    loaded, revision = store._repo.load('host_tool_calls', key)
    store._repo.save('host_tool_calls', key, {**loaded, 'invoked_at': at}, revision)


def record_input_publication(store, work, reference, at):
    if not enabled(store, work.task_id) or assigned_evidence_review(store, work):
        return
    identifier = f'research-material-{work.task_id}-{reference}'
    with store.transaction() as transaction:
        if transaction._repo.load('events', identifier):
            return
        transaction.append_event(identifier, {'id': identifier, 'kind': 'research_material_publication',
            'task_id': work.task_id, 'work_order_id': work.work_order_id, 'evidence_id': reference,
            'available_no_later_than': at, 'recorded_at': at, 'clock': 'host_wall',
            'source': 'assigned_input_snapshot', 'simulation': True})


def _pauses(store, task_id, events):
    resumes = [row['recorded_at'] for row in events if row.get('kind') == 'recovery'
               and row.get('resumed') and row.get('recorded_at') is not None]
    rows = []
    for row in store.list_decisions(task_id):
        if row.get('disposition') != 'paused':
            continue
        start = row.get('created_at')
        end = min((value for value in resumes if start is not None and value >= start), default=None)
        rows.append({'started_at': start, 'ended_at': end, 'source': row.get('source'),
                     'subtracted_from_wall_clock': False})
    return rows


def _resource_waits(events):
    pending, intervals = {}, []
    for event in events:
        if event.get('kind') != 'session_resource_wait':
            continue
        key = event['session_id']
        if event['status'] == 'waiting':
            pending.setdefault(key, event['updated_at'])
        elif key in pending:
            intervals.append({'session_id': key, 'started_at': pending.pop(key),
                              'ended_at': event['updated_at'], 'cause': 'laboratory_resource'})
    intervals.extend({'session_id': key, 'started_at': start, 'ended_at': None,
                      'cause': 'laboratory_resource'} for key, start in pending.items())
    return intervals
