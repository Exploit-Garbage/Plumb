"""Environment observations inform Lead decisions without prescribing a workflow."""

from plumb.contracts.deployment_spec import runtime_spec
from plumb.contracts.preparation_evidence import PreparationEvidenceError
from plumb.kernel.effective_tags import ENVIRONMENT_CHANGING_EXPERTS
from plumb.persistence.environment_state import host_observations


def _is_environment_changer(*, expert_id=None, work=None, action=None):
    if action == 'prepare':
        return True
    eid = expert_id if expert_id is not None else getattr(work, 'expert_id', None)
    return bool(eid and eid in ENVIRONMENT_CHANGING_EXPERTS)


def fact_observations(store, task_id, references):
    if not isinstance(references, list) or any(not isinstance(ref, str) for ref in references):
        raise ValueError('evidence_ids must be an array of host observation IDs.')
    originals = host_observations(store, task_id, successful=False)
    invalid = [ref for ref in references if ref not in originals]
    if invalid:
        raise PreparationEvidenceError('Environment facts require original host observations from this task.',
            code='preparation_evidence_invalid', action='use_host_observation_ids', invalid_refs=invalid,
            message='引用本任务的原始宿主回执；失败和过期回执可记录局限，但不建立当前就绪。')
    return [originals[ref] for ref in references]


def record_fact(state, stage, details, summary, evidence_ids, work_id):
    result = {**state, 'generation': state['generation'] + 1,
              'status': 'ready' if state['status'] == 'ready' else 'observed',
              'last_observation': {'stage': stage, 'summary': summary, 'details': details,
                                   'work_order_id': work_id, 'evidence_ids': list(evidence_ids)}}
    if stage == 'identified':
        readable = details.get('material_access') == 'readable'
        result.update(material=details, material_ready=readable,
                      material_preparation=details if readable else None)
    elif stage == 'material_ready':
        result.update(material_ready=True, material_preparation=details)
    elif stage == 'documented':
        result.update(plan=details, plan_work_order_id=work_id)
    elif stage == 'compatible':
        compatibility = details.get('compatibility', details)
        if not isinstance(compatibility, dict):
            raise ValueError('A compatibility observation must be an object.')
        result['compatibility'] = compatibility
    elif stage == 'deployment_spec':
        result.update(deployment_spec=runtime_spec(details), verification=None, status='observed')
    result['evidence_ids'] = list(dict.fromkeys([*state['evidence_ids'], *evidence_ids]))
    return result


def begin_execution(state, action, *, expert_id=None, work=None):
    # Preserve host-verified readiness: non-environment-changing work must never demote
    # status, wipe verification/material_ready, or bump generation.
    if state.get('status') == 'ready' and not _is_environment_changer(
            expert_id=expert_id, work=work, action=action):
        return dict(state)
    # Arbitrary commands and bootstrap can modify source material. Only fixed diagnostic
    # adapters have a host-known read scope and bypass this mutation path entirely.
    generation = state['generation'] + 1
    result = {**state, 'stage': 'execution', 'status': 'running', 'generation': generation,
              'material_generation': generation, 'material_ready': False,
              'verification': None, 'blockers': []}
    if action == 'upload':
        result.update(material=None, material_preparation=None)
    return result


def finish_execution(state, work_id, tool, result, evidence_id, *, expert_id=None, work=None):
    operation = {'work_order_id': work_id, 'tool': tool, 'status': result['status'],
                 'exit_code': result.get('exit_code'), 'error': result.get('error'),
                 'evidence_ids': [evidence_id], 'cleanup_confirmed': result.get('cleanup_confirmed')}
    action = tool.removeprefix('plumb_lab_') if isinstance(tool, str) else None
    if state.get('status') == 'ready' and not _is_environment_changer(
            expert_id=expert_id, work=work, action=action):
        return {**state, 'last_operation': operation,
                'evidence_ids': list(dict.fromkeys([*state['evidence_ids'], evidence_id]))}
    return {**state, 'stage': 'execution', 'status': 'observed', 'last_operation': operation,
            'generation': state['generation'] + 1,
            'evidence_ids': list(dict.fromkeys([*state['evidence_ids'], evidence_id]))}


def bind_probe(state, spec):
    registered = state.get('deployment_spec')
    if registered and registered['readiness'] != spec:
        raise ValueError('Verify the exact registered service and health checks; record a revised deployment_spec first.')
    if registered:
        return state
    return {**state, 'deployment_spec': {'runtime': 'http' if 'http' in spec else 'tcp', 'readiness': spec}}


def finish_probe(state, spec, checks, result, *, accepted):
    checks = {**checks, 'ready': accepted}
    verification = {'spec': spec, 'checks': checks, 'generation': state['generation'],
                    'evidence_ids': result.get('evidence_ids', [])}
    return {**state, 'stage': 'readiness', 'status': 'ready' if accepted else 'observed',
            'verification': verification,
            **({'needs_reverify': False, 'invalidated_reason': None,
                'deployment_failure': None} if accepted else {}),
            'evidence_ids': list(dict.fromkeys([*state['evidence_ids'], *verification['evidence_ids']]))}
