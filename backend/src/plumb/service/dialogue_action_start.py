"""A new research link retains the original prompt and an explicit reusable grant."""

from plumb.kernel import statuses
from plumb.service.conversations import _require_binding_idle
from plumb.contracts.research_target import remote_location
from plumb.contracts.workflow_profiles import normalize_workflow_profile

GRANT_FIELDS = frozenset({'scope', 'read_roots', 'artifacts', 'deployment',
                          'authorize_execution', 'regime', 'max_cycles', 'budget',
                          'lab_observation', 'workflow_profile'})


def action_settings(service, settings):
    if settings is None:
        host = service._host_tools
        research = host.config.research if host is not None else {}
        # Runtime deployment is an environment policy, not an artifact execution contract.
        settings = {
            key: research[key]
            for key in ('scope', 'read_roots', 'lab_observation', 'workflow_profile')
            if key in research
        }
    if not isinstance(settings, dict) or set(settings) - GRANT_FIELDS:
        raise ValueError('Research settings contain unknown authorization fields.')
    if not settings.get('scope'):
        return None
    raw_wp = settings.get('workflow_profile')
    if raw_wp is not None and str(raw_wp).strip():
        settings = {**settings, 'workflow_profile': normalize_workflow_profile(str(raw_wp))}
    return settings


def start_from_conversation(service, claim, settings):
    resolved = claim['proposal']['goal']
    if settings.get('lab_observation') is None:
        raw_target = remote_location(claim['text'])
        resolved_target = remote_location(resolved)
        if raw_target is not None and (resolved_target is None or raw_target and resolved_target != raw_target):
            raise ValueError('解析后的远程目标与原始输入不一致；请明确研究目录。')
    with service._store.transaction() as store:
        conversation, _ = service._conversation(claim['conversation_id'], store=store)
        _require_binding_idle(store, conversation, action_id=claim['action_id'])
        if conversation['task_id']:
            old = store.load_task(conversation['task_id']).record
            if old.status in (statuses.RUNNING, statuses.PAUSING, statuses.CANCELLING):
                raise ValueError('Pause or finish the current research and confirm cleanup before starting another task.')
            if any(row.record.task_id == old.task_id for row in store.list_inflight_sessions()):
                raise ValueError('The previous research still owns execution resources.')
            _require_clean_resources(store, old.task_id)
    try:
        result = _start(service, claim, settings)
    except (ValueError, OSError):
        if service._store.load_task(claim['created_task_id']):
            _bind_started(service, claim)
        raise
    _bind_started(service, claim)
    _record_goal_context(service, claim, result['task_id'])
    return result


def _bind_started(service, claim):
    service.bind_conversation(claim['conversation_id'], claim['created_task_id'], replace_current=True,
                              source_message_id=claim['message_id'], action_id=claim['action_id'])


def _record_goal_context(service, claim, task_id):
    resolved = claim['proposal']['goal']
    if not resolved or resolved == claim['text']:
        return
    with service._store.transaction() as store:
        identifier = service._ids.mint('op')
        store.append_decision(identifier, {
            'by': 'operator', 'task_id': task_id, 'disposition': 'note',
            'audience': 'lead', 'input_id': identifier, 'input_status': 'queued',
            'note': '用户明确开始研究时解析的目标引用（原始措辞保留在 Task.goal）：' + resolved,
            'conversation_id': claim['conversation_id'], 'source_message_id': claim['message_id'],
            'source_task_id': claim['task_id'], 'action_id': claim['action_id'],
            'origin': 'conversation_reference_resolution'})


def _require_clean_resources(store, task_id):
    for collection in ('application_resources', 'lab_operations'):
        if any(body['task_id'] == task_id and not body.get('cleanup_confirmed', False)
               for _, body, _ in store._repo.list_collection(collection)):
            raise ValueError('The previous research still has unconfirmed resource cleanup.')


def _is_explicit_goal_mode(claim):
    proposal = claim.get('proposal') or {}
    if claim.get('goal_mode') is True or proposal.get('goal_mode') is True:
        return True
    if claim.get('proposal_turn_id') is not None:
        return False
    return claim.get('goal_mode') is not False and bool(claim.get('goal_criteria'))


def _resolve_settings_workflow_profile(settings) -> str | None:
    import os

    raw = settings.get('workflow_profile', '') if isinstance(settings, dict) else getattr(settings, 'workflow_profile', '')
    return (str(raw or '').strip() or (os.environ.get('PLUMB_WORKFLOW_PROFILE') or '').strip() or None)


def _ensure_dag_port_bus(service, task_id, settings):
    """Initialize dag_epochs and seed PortBus for conversation-started goal/adaptive tasks."""
    from plumb.workflow.dag_engine import ensure_task_port_bus

    store = getattr(service, '_store', None)
    if store is None or not hasattr(store, '_repo'):
        return
    raw_cycles = settings.get('max_cycles', 1) if isinstance(settings, dict) else 1
    try:
        max_epochs = max(1, int(raw_cycles or 1))
    except (TypeError, ValueError):
        max_epochs = 1
    evidence = getattr(service, '_evidence', None)
    if evidence is None:
        kernel = getattr(service, '_kernel', None)
        evidence = getattr(kernel, '_evidence', None) if kernel is not None else None
    ids = getattr(service, '_ids', None)
    ensure_task_port_bus(
        store,
        evidence,
        ids,
        task_id,
        max_epochs=max_epochs,
        workflow_profile=_resolve_settings_workflow_profile(settings),
    )


def _start(service, claim, settings):
    authorization = {'scope': settings['scope'], 'read_roots': tuple(settings.get('read_roots', ())),
                     'goal': claim['text'], '_task_id': claim['created_task_id'],
                     '_resolved_goal': claim['proposal']['goal']}
    if settings.get('lab_observation') is not None:
        authorization['lab_observation'] = settings['lab_observation']
    use_goal_mode = _is_explicit_goal_mode(claim)
    criteria = (tuple(claim.get('goal_criteria') or ()) or (claim['text'],)) if use_goal_mode else ()
    artifacts = settings.get('artifacts', ())
    wp = _resolve_settings_workflow_profile(settings)
    if use_goal_mode and (artifacts or settings.get('deployment')):
        raise ValueError('Goal acceptance cannot be mixed with a fixed artifact deployment contract.')
    if use_goal_mode:
        result = service.start_goal(**authorization, acceptance=criteria,
                                    _material_max_epochs=settings.get('max_cycles', 1),
                                    workflow_profile=wp)
        _ensure_dag_port_bus(service, result['task_id'], settings)
        return result
    if not artifacts:
        result = service.start(**authorization, _material_max_epochs=settings.get('max_cycles', 1),
                               workflow_profile=wp)
        _ensure_dag_port_bus(service, result['task_id'], settings)
        return result
    return service.start_research(
        **authorization, artifacts=artifacts,
        regime=settings.get('regime', 'B'), max_cycles=settings.get('max_cycles', 1),
        deployment=settings.get('deployment'), authorize_execution=settings.get('authorize_execution', False),
        **({'workflow_profile': wp} if wp else {}),
    )
