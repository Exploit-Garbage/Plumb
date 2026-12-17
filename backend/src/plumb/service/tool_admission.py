"""Commit host admission only after pure intent validation, before external execution."""

from plumb.contracts.environment import environment_for
from plumb.contracts.preparation_evidence import PreparationEvidenceError
from plumb.contracts.tool_errors import ToolArgumentError
from plumb.service.environment_changes import ActionAdmissionError
from plumb.kernel.host_refusals import record_refusal, replay_refusal
from plumb.kernel.research_contract import enabled


def prepare_call(host, request, name, args, call_id, key, owner, effect, execution_id):
    def prepare(store):
        if reply := replay_refusal(store, owner.session_id, name, args, call_id):
            return {'refusal': reply}
        if store._repo.load('artifact_staging', owner.session_id + '/' + call_id):
            raise ValueError('This call ID already identifies an artifact submission.')
        if prior := store._repo.load('host_tool_calls', key):
            host._assert_call_intent(prior[0], owner=owner.ownership(), name=name,
                args=args, call_id=call_id, effect=effect, operation='Replay',
                execution_id=prior[0].get('execution_id'))
            return {'replay': host._replay(prior[0], name, args)}
        try:
            grant = host._authorize(request, name, args, store, call_id=call_id, check_repair=False,
                                    effect=effect)
        except ActionAdmissionError as error:
            return {'refusal': refused(host, store, owner, name, args, call_id, error.cause)}
        except ToolArgumentError:
            raise
        except ValueError as error:
            if not enabled(store, request.task_id):
                raise
            return {'refusal': refused(host, store, owner, name, args, call_id, domain_refusal(error))}
        from plumb.service.environment_changes import prepare_repair_refusal

        work = store.load_work_order(owner.work_order_id).record
        try:
            diagnostic = host._fixed_diagnostic(store, work, owner.session_id, name, args)
            if name == 'plumb_lab_run' and hasattr(host, 'lab') and hasattr(host.lab, 'validate_run_args'):
                host.lab.validate_run_args(request.task_id, args, context=owner)
        except PreparationEvidenceError as error:
            reply = refused(host, store, owner, name, args, call_id, domain_refusal(error))
            return {'refusal': {**reply, 'validation': error.validation}}
        except ValueError as error:
            return {'refusal': refused(host, store, owner, name, args, call_id, domain_refusal(error))}
        if cause := prepare_repair_refusal(store, host.ids, work, name, args, call_id,
                session_id=owner.session_id, fixed_diagnostic=diagnostic, effect=effect):
            return {'refusal': refused(host, store, owner, name, args, call_id, cause)}
        return _store_intent(host, store, request, grant, name, args, call_id, key, owner, effect, execution_id)

    return host._retry_persistence(prepare, phase='host_tool_admission',
                                   execution_started=False, completion_observed=False)


def domain_refusal(error):
    validation = getattr(error, 'validation', {})
    return {'code': validation.get('code', 'host_admission_denied'),
            'owner': 'host_coordinator', 'reason': str(error), 'retryable': False,
            'condition_refs': {'validation': validation} if validation else {}}


def refused(host, store, owner, name, args, call_id, cause):
    work = store.load_work_order(owner.work_order_id).record
    session = store.load_session(owner.session_id).record
    return record_refusal(store, host.evidence, host.ids, work, session, name, args, call_id, cause)


def finish_refusal(host, request, name, args, call_id, key, effect, execution_id, cause):
    """Finish an admitted-but-uninvoked call without manufacturing a node observation."""
    owner = host._owner(request)

    def settle(store):
        prior, revision = store._repo.load('host_tool_calls', key)
        host._assert_call_intent(prior, owner=owner.ownership(), name=name, args=args,
            call_id=call_id, effect=effect, operation='Refuse before invoke', execution_id=execution_id)
        if prior['status'] == 'finished':
            return prior['result']
        result = refused(host, store, owner, name, args, call_id, cause)
        store._repo.save('host_tool_calls', key, {**prior, 'status': 'finished',
            'result': result, 'raw_result': result, 'invoked_at': None,
            'remote_call_started': False}, revision)
        from plumb.service.environment_changes import release_completed_call_hold

        release_completed_call_hold(store, host.ids, request.task_id, call_id)
        return result

    return host._retry_persistence(settle, phase='host_tool_preinvoke_refusal',
                                   execution_started=False, completion_observed=True)

def _store_intent(host, store, request, grant, name, args, call_id, key, owner, effect, execution_id):
    from plumb.service.retry_tools import recovery_reply
    generation = (environment_for(store, request.task_id) or {}).get('generation')
    reused = recovery_reply(store, owner, name, args, generation)
    if reused is not None:
        store._repo.save('host_tool_calls', key, {
            **owner.ownership(), 'call_id': call_id, 'name': name, 'arguments': args,
            'status': 'finished', 'environment_generation': generation, 'result': reused,
            'operation_effect': effect.as_dict(),
            'reused_from': reused['reused_from']}, 0)
    else:
        store._repo.save('host_tool_calls', key, {
            **owner.ownership(), 'call_id': call_id, 'name': name, 'arguments': args,
            'status': 'running', 'environment_generation': generation,
            'execution_id': execution_id,
            'operation_effect': effect.as_dict()}, 0)
    return {'grant': grant, 'reused': reused, 'generation': generation}
