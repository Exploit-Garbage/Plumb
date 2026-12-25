"""Lead qualifies actual observations for timing; it cannot change their source clocks."""

import json
import time
from dataclasses import replace

from plumb.kernel.execution import execution_block_reason
from plumb.kernel.research_contract import enabled
from plumb.service.tool_arguments import validate_arguments

READ = 'plumb_research_observation'
ASSESS = 'plumb_research_assess'
LIST = 'plumb_research_candidates'
MAX_TIMING_CANDIDATES = 50


def attach(request, kernel, session_id):
    if request.role != 'lead' or not enabled(kernel._store, request.task_id):
        return request
    session = kernel._store.load_session(session_id).record
    if session.repair_of_session_id:
        return request
    actions = {row['id']: row for row in kernel._store.list_events(
        request.task_id, kinds=('research_action_candidate',))
               if row.get('kind') == 'research_action_candidate'}
    if not actions:
        return request
    assessed = _assessed_ids(kernel._store, request.task_id)
    index = _candidate_index(actions, assessed=assessed)
    original = request.call_tool

    def invoke(name, args, call_id):
        if name not in (READ, ASSESS, LIST):
            return original(name, args, call_id)
        return _call(kernel, session, actions, assessed, name, args, call_id)

    return replace(request, dynamic_tools=(*request.dynamic_tools, *_specs()), call_tool=invoke,
        prompt=request.prompt + '\nResearch timing candidates: ' + json.dumps(index, ensure_ascii=False)
        + '\nRead each original observation with plumb_research_observation before assessing it. '
          'This compact index starts at the newest unassessed page; use '
          'plumb_research_candidates with include_assessed to page through older and previously '
          'assessed action_ids, then read the original before changing a qualification. Qualify only '
          'actual target research; installation, inventory, empty indexes and unrelated scans do not '
          'count. An observed target experiment may be relevant even with a nonzero exit; preserve its '
          'actual outcome. Candidate results need a useful assertion, evidence, conditions and '
          'limitations; this does not accept a finding. Clocks are host-owned.\n')


def _assessed_ids(store, task_id):
    return {row['action_id'] for row in store.list_events(task_id, kinds=('research_timing_assessment',))
            if row.get('kind') == 'research_timing_assessment'}


def _candidate_index(actions, *, assessed=None, include_assessed=False, cursor=0):
    """Project a bounded queue page; all full actions remain available by action_id."""
    assessed = assessed or frozenset()
    queued = [actions[action_id] for action_id in actions
              if include_assessed or action_id not in assessed]
    page = int(cursor)
    pages = max(1, -(-len(queued) // MAX_TIMING_CANDIDATES))
    if page < 0 or page >= pages:
        raise ValueError('The timing-candidate cursor is outside the frozen action set.')
    offset = min(len(queued), page * MAX_TIMING_CANDIDATES)
    upper = min(len(queued), (page + 1) * MAX_TIMING_CANDIDATES)
    candidates = []
    for row in queued[offset:upper]:
        candidates.append({
            'action_id': row['id'],
            'work_order_id': row.get('work_order_id'),
            'expert_id': row.get('expert_id', ''),
            'source_kind': (row.get('source') or {}).get('kind', ''),
            'tool': row.get('tool'),
            'tool_status': row.get('tool_status'),
            'observed_at': row.get('observed_at'),
            'evidence_count': len(row.get('evidence_refs') or ()),
            'assessed': row['id'] in assessed,
        })
    return {'candidate_limit': MAX_TIMING_CANDIDATES,
            'candidate_count': len(queued),
            'omitted_candidate_count': max(0, len(queued) - len(candidates)),
            'page_count': len(candidates),
            'next_cursor': page + 1 if page + 1 < pages else None,
            'candidates': candidates}


def _call(kernel, session, actions, assessed, name, args, call_id):
    spec = next(row for row in _specs() if row['name'] == name)
    validate_arguments(spec['inputSchema'], args)
    if name == LIST:
        _active(kernel._store, session, kernel._clock.now())
        return {'status': 'ok', **_candidate_index(
            actions, assessed=assessed,
            include_assessed=args['include_assessed'], cursor=args['cursor'])}
    action = actions.get(args['action_id'])
    if action is None:
        raise ValueError('Timing assessment can only use this Lead turn\'s observed action set.')
    identifier = f'research-timing-{session.session_id}-{call_id}'
    body = {'name': name, 'arguments': args, 'session_id': session.session_id, 'task_id': session.task_id}
    with kernel._store.transaction() as store:
        prior = store._repo.load('research_timing_calls', identifier)
        if prior:
            if prior[0]['intent'] != body:
                raise ValueError('A research timing call ID cannot change its content.')
            return prior[0]['result']
        _active(store, session, kernel._clock.now())
        if name == READ:
            result = {'action': action, 'observations': [json.loads(kernel._evidence.read_bytes(
                session.task_id, ref)) for ref in action['evidence_refs']]}
        else:
            result = _assess(store, kernel._ids, session, action, args)
        store._repo.save('research_timing_calls', identifier, {'task_id': session.task_id,
            'intent': body, 'result': result}, 0)
    if name == ASSESS:
        assessed.add(action['id'])
    return result


def _active(store, expected, now):
    session = store.load_session(expected.session_id).record
    agent = store._repo.load('agents', session.agent_id)
    if (execution_block_reason(store, session.task_id) or session.status != 'running'
            or session.lease_owner != expected.lease_owner
            or session.lease_expires_at is None or session.lease_expires_at <= now
            or not agent or agent[0]['active_session_id'] != session.session_id):
        raise ValueError('The original Lead session no longer owns timing decisions.')


def _assess(store, ids, session, action, args):
    if args.get('relevance') != 'relevant' and args.get('result') is not None:
        args = {**args, 'result': None}
    _assessment_arguments(args)
    reads = [row for _, row, _ in store._repo.list_collection('research_timing_calls', task_id=session.task_id)
             if row['intent']['session_id'] == session.session_id and row['intent']['name'] == READ
             and row['intent']['arguments']['action_id'] == action['id']]
    if not reads:
        raise ValueError('Read this action\'s actual observation before qualifying research relevance.')
    if not set(args['evidence_refs']) <= set(action['evidence_refs']) or not args['evidence_refs']:
        raise ValueError('Timing relevance must cite this exact action\'s original observations.')
    identifier = ids.mint('timing-assessment')
    event = {'id': identifier, 'kind': 'research_timing_assessment', 'task_id': session.task_id,
        'session_id': session.session_id, 'action_id': action['id'], **args,
        'recorded_at': time.time(), 'qualification': 'lead_assessed_candidate', 'simulation': True}
    store.append_event(identifier, event)
    return {'status': 'recorded', 'assessment_id': identifier, 'independent_acceptance': False}


def _assessment_arguments(args):
    for key in ('question', 'goal_relation', 'reason'):
        if not args[key].strip():
            raise ValueError('Research relevance requires a concrete ' + key + '.')
    if not all(isinstance(ref, str) for ref in args['evidence_refs']):
        raise ValueError('Research timing evidence_refs must contain original evidence IDs.')
    if args['result'] is not None:
        schema = next(row['inputSchema']['properties']['result'] for row in _specs()
                      if row['name'] == ASSESS)
        validate_arguments(schema, args['result'], path='$.result')
        if not all(value.strip() for value in args['result'].values()):
            raise ValueError('A research result needs an assertion, conditions and limitations.')


def _specs():
    text = {'type': 'string', 'minLength': 1}
    result = {'type': ['object', 'null'], 'additionalProperties': False,
        'description': 'Concrete result summary when relevance is "relevant"; MUST be null when relevance is "rejected".',
        'required': ['assertion', 'conditions', 'limitations'],
        'properties': {'assertion': text, 'conditions': text, 'limitations': text}}
    return (
        {'name': READ, 'description': 'Read the original target observation for a frozen timing candidate.',
         'inputSchema': {'type': 'object', 'additionalProperties': False, 'required': ['action_id'],
                         'properties': {'action_id': text}}},
        {'name': LIST, 'description': 'Page compact timing-candidate identities bound to this frozen Lead turn.',
         'inputSchema': {'type': 'object', 'additionalProperties': False,
            'required': ['include_assessed', 'cursor'],
            'properties': {'include_assessed': {'type': 'boolean'},
                'cursor': {'type': 'integer', 'minimum': 0}}}},
        {'name': ASSESS, 'description': 'Append a revisable relevance assessment, never rewrite clocks or accept findings.',
         'inputSchema': {'type': 'object', 'additionalProperties': False,
            'required': ['action_id', 'relevance', 'material_role', 'question', 'goal_relation',
                         'reason', 'evidence_refs', 'result'],
            'properties': {'action_id': text, 'relevance': {'type': 'string', 'enum': ['relevant', 'rejected']},
                'material_role': {'type': 'string', 'enum': ['target', 'supporting']}, 'question': text,
                'goal_relation': text, 'reason': text,
                'evidence_refs': {'type': 'array', 'minItems': 1, 'items': text}, 'result': result}}})
