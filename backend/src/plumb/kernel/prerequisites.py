"""One dependency ledger releases observed capabilities, not expert research verdicts."""

from dataclasses import replace
from pathlib import PurePosixPath
import stat

from plumb.contracts.prerequisite import COLLECTION, PHASE, ACTIVE, TERMINAL, DIAGNOSTICS
from plumb.contracts.deployment_policy import lead_managed, policy_for
from plumb.persistence.environment_state import (
    environment_epoch,
    host_observations,
    prerequisite_current as current,
    source_revision,
    unchanged_source_identity,
)


def requests_for_work(store, work):
    return [row for _, row, _ in store._repo.list_collection(COLLECTION, task_id=work.task_id)
            if row['consumer_work_order_id'] == work.work_order_id
            and not row.get('superseded_by')
            and not (row.get('status') == 'stale' and row.get('blocker_code') == 'capability_provisioned')]


def outstanding_requests_for_work(store, work):
    pending, _ = _wrapper_state(store, work.task_id)
    return [row for row in requests_for_work(store, work)
            if row['status'] != 'satisfied' or not current(store, row)
            or row['shared_operation_id'] in pending]


def worker_request(store, work):
    return next((row for _, row, _ in store._repo.list_collection(COLLECTION, task_id=work.task_id)
                 if row['producer_work_order_id'] == work.work_order_id), None)


def _is_optional_degraded_tool_blocker(row, work):
    if getattr(work, 'research_stage', '') == PHASE:
        return False
    if any(req.get('request_id') == row.get('request_id') for req in getattr(work, 'material_requirements', ())):
        return False
    return bool(
        row.get('optional_for_degraded_progress') is True
        or (
            row.get('blocker_code') == 'capability_missing'
            and row.get('action_kind') in ('cfr', 'cfr_batch', 'ilspy')
        )
    )


def consumer_block_reason(store, work):
    pending, _references = _wrapper_state(store, work.task_id)
    for row in requests_for_work(store, work):
        if _is_optional_degraded_tool_blocker(row, work) and row.get('status') in TERMINAL:
            continue
        if row['status'] != 'satisfied' or not current(store, row):
            return _reason(row, 'stale' if row['status'] == 'satisfied' else row['status'])
        if row['shared_operation_id'] in pending:
            return _reason(row, 'waiting_host_receipt')
    return requirements_block_reason(store, work)


def terminal_block_reason(store, work):
    for row in requests_for_work(store, work):
        if _is_optional_degraded_tool_blocker(row, work):
            continue
        if reason := _terminal_request_reason(store, row):
            return reason
    for requirement in getattr(work, 'material_requirements', ()):
        if not requirement.get('request_id') and not material_satisfies(
                store, work.task_id, requirement, targets=work.targets):
            return 'capability_missing：原始回执未提供所需范围/表示，且未登记合法准备执行链。'
    return ''


def _terminal_request_reason(store, row):
    if not current(store, row):
        return _reason(row, 'stale')
    if row['status'] in TERMINAL:
        return _reason(row, row['status'])
    if row['status'] in ACTIVE and _producer_unavailable(store, row):
        return _reason(row, 'producer_unavailable')
    return ''


def _producer_unavailable(store, row):
    producer = store.load_work_order(row['producer_work_order_id']) if row['producer_work_order_id'] else None
    return not producer or producer.record.status in ('blocked', 'cancelled')


def _reason(row, status):
    return (f"前置请求 {row['request_id']} {status}；执行者 {row['producer_work_order_id'] or '无'}；"
            f"{row.get('blocker_code') or row['reason']}；恢复条件：{row['resume_condition']}")


def consumer_inputs(store, work):
    rows = [row for row in requests_for_work(store, work) if row['status'] == 'satisfied' and current(store, row)]
    refs = [ref for row in rows for ref in row['result_refs']]
    _pending, wrappers = _wrapper_state(store, work.task_id)
    refs.extend(wrappers[row['shared_operation_id']] for row in rows if row['shared_operation_id'] in wrappers)
    return tuple(dict.fromkeys(refs))


def _wrapper_state(store, task_id):
    rows = store._repo.list_collection(COLLECTION, task_id=task_id)
    requests = {key: row['shared_operation_id'] for key, row, _ in rows}
    inline = {(row['request_session_id'], row['request_call_id']): row['shared_operation_id']
              for _, row, _ in rows if row.get('execution_mode') == 'host'}
    issued, references = set(), {}
    for _, call, _ in store._repo.list_collection('host_tool_calls', task_id=task_id):
        if call.get('reused_from'):
            continue
        operation = _wrapper_operation(call, requests, inline)
        if operation is None:
            continue
        issued.add(operation)
        result = call.get('result', {})
        reference = result.get('host_observation_id')
        if call['status'] == 'finished' and result.get('status') == 'succeeded' and reference:
            previous = references.get(operation, reference)
            references[operation] = min(previous, reference, key=lambda ref: int(ref.rsplit('-', 1)[1]))
    return issued - references.keys(), references


def _wrapper_operation(call, requests, inline):
    if call['name'] == 'plumb_prerequisite_execute':
        return requests.get(call['arguments'].get('request_id'))
    if call['name'] == 'plumb_prerequisite_request':
        return (requests.get(call.get('result', {}).get('request_id'))
                or inline.get((call['session_id'], call['call_id'])))
    return None


def material_catalog(store, task_id):
    rows = [{'request_id': row['request_id'], 'consumer_work_order_id': row['consumer_work_order_id'],
             'producer_work_order_id': row['producer_work_order_id'], 'status': row['status'],
             'current': current(store, row), 'action_kind': row['action_kind'], 'source_scope': row['source_scope'],
             'capabilities': row['capabilities'], 'blocker_code': row['blocker_code'],
             'blocker_scope': row.get('blocker_scope', ''),
             'repairable_by_expert': row.get('repairable_by_expert'),
             'optional_for_degraded_progress': bool(row.get('optional_for_degraded_progress')),
             'resume_condition': row['resume_condition']}
            for _, row, _ in store._repo.list_collection(COLLECTION, task_id=task_id)
            if not row.get('superseded_by')]
    rows.extend({'source_ref': ref, 'capabilities': facts}
                for ref, call in host_observations(store, task_id).items()
                if (facts := _read_capabilities(call, source_revision(store, task_id))))
    return rows


def has_prepared_material(store, work):
    return any(row['status'] == 'satisfied' and current(store, row)
               and any(fact['representation'] in ('files', 'source_text') for fact in row['capabilities'])
               for row in requests_for_work(store, work))


def handoff_reason(store, work, output):
    if work.exit_review_for or output.get('status') not in ('partial', 'blocked'):
        return ''
    if any(output.get(name) for name in ('findings', 'artifacts', 'artifact_refs', 'evidence_produced')):
        return ''
    reason, terminal = handoff_basis(store, work, output)
    return '' if terminal else reason


def handoff_basis(store, work, output):
    """Classify original unmet criteria before applying handoff-only output restrictions."""
    if output.get('status') not in ('partial', 'blocked'):
        return '', False
    rows = output.get('goal_coverage', [])
    coverage = {row['criterion_id']: row for row in rows}
    if len(coverage) != len(rows) or set(coverage) != set(work.acceptance):
        return '', False
    unmet = {key for key, row in coverage.items() if row['verdict'] != 'met'}
    if not unmet:
        return '', False
    pending = [row for row in _awaited_requests(store, work)
               if unmet.intersection(row['consumer_criterion_ids'])]
    requested = {key for row in pending for key in row['consumer_criterion_ids']}
    if unmet != requested:
        return '', False
    for row in pending:
        if reason := _terminal_request_reason(store, row):
            return reason, True
    for row in pending:
        if row['status'] in ACTIVE:
            return _reason(row, row['status']), False
    return '前置事实已取得，待宿主装配结果后继续原工单。', False


def _awaited_requests(store, work):
    supplied = set(work.inputs) | set(work.dependency_inputs) | _inline_supplied(store, work)
    awaiting, wrappers = _wrapper_state(store, work.task_id)
    return [row for row in requests_for_work(store, work)
            if not (_is_optional_degraded_tool_blocker(row, work) and row.get('status') in TERMINAL)
            and (row['status'] in ACTIVE or row['status'] in TERMINAL or not current(store, row)
                 or row['status'] == 'satisfied' and (row['shared_operation_id'] in awaiting
                                                     or not _request_inputs(row, wrappers) <= supplied))]


def _request_inputs(row, wrappers):
    reference = wrappers.get(row['shared_operation_id'])
    return set(row['result_refs']) | ({reference} if reference else set())


def _inline_supplied(store, work):
    sessions = {item.record.session_id for item in store.list_inflight_sessions()
                if item.record.work_order_id == work.work_order_id}
    refs = set()
    for _, call, _ in store._repo.list_collection('host_tool_calls', task_id=work.task_id):
        result = call.get('result', {})
        if (call['name'] != 'plumb_prerequisite_request' or call['status'] != 'finished'
                or call['session_id'] not in sessions or result.get('fixed_action_completed') is not True):
            continue
        row = result['prerequisite']
        if row['consumer_work_order_id'] == work.work_order_id:
            refs.update(row['result_refs'])
            refs.add(result['host_observation_id'])
    return refs


def requirement_problem(store, task_id, requirement, *, check_available=False, targets=()):
    if requirement.get('access') == 'direct':
        from plumb.kernel.direct_materials import direct_problem

        return direct_problem(store, task_id, requirement, targets)
    request_id, refs = requirement.get('request_id'), requirement.get('source_refs', [])
    if bool(request_id) == bool(refs):
        return (
            'Material requirement needs exactly one nonempty request_id or source_refs: keep both keys '
            'and set the unused one empty (e.g. "request_id": "" with "source_refs": ["task-target:<task_id>"], '
            'or "request_id": "<existing_request_id>" with "source_refs": []). Never invent a request_id.'
        )
    if request_id:
        loaded = store._repo.load(COLLECTION, request_id)
        if loaded is None or loaded[0]['task_id'] != task_id:
            return 'Material prerequisite must belong to this task.'
        if check_available:
            row = loaded[0]
            if not current(store, row):
                return _reason(row, 'stale')
            if row['status'] in ACTIVE:
                return _reason(row, 'producer_unavailable') if _producer_unavailable(store, row) else ''
            if row['status'] != 'satisfied':
                return _reason(row, row['status'])
    elif not set(refs) <= set(host_observations(store, task_id)):
        return 'Material source_refs require successful original host observations in this task.'
    if check_available:
        return _capability_gap(_requirement_facts(store, task_id, requirement), requirement)
    return ''


def requirements_block_reason(store, work):
    for requirement in getattr(work, 'material_requirements', ()):
        if reason := requirement_problem(store, work.task_id, requirement, targets=work.targets):
            return reason
        if not material_satisfies(store, work.task_id, requirement, targets=work.targets):
            return '所需材料范围/表示尚未由宿主确认：' + str(requirement.get('request_id') or requirement['source_refs'])
    return ''


def material_satisfies(store, task_id, requirement, *, targets=()):
    if requirement.get('access') == 'direct':
        return not requirement_problem(store, task_id, requirement, targets=targets)
    return not _capability_gap(_requirement_facts(store, task_id, requirement), requirement)


def _requirement_facts(store, task_id, requirement):
    request_id = requirement.get('request_id')
    if request_id:
        row = store._repo.load(COLLECTION, request_id)
        if row is None or row[0]['status'] != 'satisfied' or not current(store, row[0]):
            return []
        return row[0].get('capabilities', [])
    calls = host_observations(store, task_id)
    return [fact for ref in requirement.get('source_refs', []) if ref in calls
            for fact in _read_capabilities(calls[ref], source_revision(store, task_id))]


def _capability_gap(facts, requirement):
    scopes = requirement.get('source_scope', [])
    scopes = [scopes] if isinstance(scopes, str) else scopes
    representation = requirement.get('representation', 'observation')
    matched = [fact for fact in facts if fact['representation'] == representation
               and _access_satisfied(fact, requirement.get('access'))
               and any(_matches_scope(path, fact) for path in scopes)]
    missing = [path for path in scopes if not any(_matches_scope(path, fact) for fact in matched)]
    if not matched or missing:
        return f"Host facts do not provide {representation} at source scope: {', '.join(missing or scopes)}."
    missing_coverage = set(requirement.get('coverage', [])) - {
        item for fact in matched for item in fact.get('coverage', [])}
    if missing_coverage:
        return 'Host facts at the requested scope do not cover: ' + ', '.join(sorted(missing_coverage)) + '.'
    return ''


def _access_satisfied(fact, access):
    if access == 'complete':
        return (fact.get('complete_file') is True
                or (fact.get('restoration_output_root') is True
                    and fact.get('operation_output_verified') is True
                    and fact.get('complete_directory') is True
                    and fact.get('partial_source_scope') is not True))
    if access == 'observed':
        return (fact['representation'] == 'observation'
                or fact.get('content_observed') is True
                or fact.get('readable_text') is True
                or (fact.get('restoration_output_root') is True
                    and fact.get('operation_output_verified') is True))
    return True


def _matches_scope(path, fact):
    return (_within(path, fact['source_scope']) or
            bool(fact.get('derived') and fact.get('path') and _within(path, fact['path'])))


def _read_capabilities(call, generation):
    if (call['name'] not in ('plumb_lab_read', 'plumb_lab_material', 'plumb_lab_inspect')
            or call.get('environment_generation', -1) < generation):
        return []
    path, result = call['arguments'].get('path'), call['result']
    if not path or not PurePosixPath(path).is_absolute() or '..' in PurePosixPath(path).parts:
        return []
    facts = [{'source_scope': path, 'representation': 'observation', 'coverage': [path]}]
    mode = result.get('inspection', {}).get('mode')
    if type(mode) is int and stat.S_ISREG(mode):
        facts.append({'source_scope': path, 'representation': 'files', 'coverage': [path],
                      'complete_file': False, 'readable_text': False})
    text = result.get('document', {}).get('text')
    member = result.get('material', {}).get('member', {})
    if text is None:
        text = member.get('text')
    if isinstance(text, str) and '\x00' not in text and '\ufffd' not in text:
        coverage = [member['name']] if member else [path]
        complete = (member.get('truncated') is False if member else
                    result.get('document', {}).get('offset') == 0
                    and result.get('document', {}).get('next_offset') is None)
        facts.append({'source_scope': path, 'representation': 'files', 'coverage': coverage if complete else [],
                      'complete_file': complete, 'content_observed': True})
        name = member.get('name', path)
        if PurePosixPath(name).suffix.lower() in {'.java', '.py', '.js', '.ts', '.c', '.h', '.cpp', '.go', '.rs', '.php'}:
            facts.append({'source_scope': path, 'representation': 'source_text',
                          'coverage': coverage if complete else [], 'complete_file': complete,
                          'content_observed': True,
                          'member': member.get('name')})
    return facts


def _within(path, root):
    return PurePosixPath(path) == PurePosixPath(root)


def bind_requirements(store, ids, work):
    requirements, identifiers = [], list(getattr(work, 'prerequisite_request_ids', ()))
    for requirement in getattr(work, 'material_requirements', ()):
        identifier = requirement.get('request_id')
        if identifier:
            row = store._repo.load(COLLECTION, identifier)[0]
            if row['consumer_work_order_id'] != work.work_order_id:
                identifier = ids.mint('prereq')
                clone = {**row, 'request_id': identifier, 'consumer_work_order_id': work.work_order_id,
                         'consumer_criterion_ids': list(requirement['criterion_ids']), 'logical_delivery_id': ''}
                store._repo.save(COLLECTION, identifier, clone, 0)
            requirement = {**requirement, 'request_id': identifier}
            identifiers.append(identifier)
        requirements.append(requirement)
    return replace(work, material_requirements=tuple(requirements),
                   prerequisite_request_ids=tuple(dict.fromkeys(identifiers)))
