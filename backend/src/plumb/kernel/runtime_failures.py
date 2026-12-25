"""Persist execution faults separately from Delivery judgments and research rework."""

from dataclasses import replace

from plumb.kernel import statuses
from plumb.kernel.store import Stored
from plumb.contracts.provider_error import (
    ERROR_KIND_CONTEXT_WINDOW_EXCEEDED,
    ERROR_KIND_QUOTA_EXHAUSTED,
    QUOTA_MIN_PROBE_WINDOW_S,
    _flatten_error_text,
    context_window_exceeded_failure,
    is_context_window_exceeded,
    is_quota_exhausted,
    parse_quota_reset_timestamp,
    provider_transport_failure,
    quota_exhausted_failure,
    rate_limit_failure,
)
from plumb.kernel.provider_cooldown import record_cooldown, admission_reason
from plumb.persistence.provider_cooldown import record_quota_exhaustion
from plumb.kernel.retry_receipts import recovery_blocker

FAILURES = 'runtime_failures'
RETRIES = 'runtime_retry_state'
MAX_STARTUP_ATTEMPTS = 3
MAX_RATE_LIMIT_ATTEMPTS = 3
MAX_TRANSPORT_ATTEMPTS = 3
MAX_POST_TURN_PROTOCOL_RETRIES = 2
MAX_EXPERT_TOOL_ARGUMENT_RETRIES = 1
TOOL_ERROR_FIELDS = ('code', 'tool', 'validation', 'first_call_id', 'call_id',
                     'existing_decision_id', 'next_action', 'guidance',
                     'invalid_call_count', 'same_arguments_count')


def scope_key(task_id, work=None):
    return f'work:{work.work_order_id}' if work else f'lead:{task_id}'


def retry_state(store, task_id, work=None):
    row = store._repo.load(RETRIES, scope_key(task_id, work))
    return row[0] if row else None


def _save_state(store, key, body):
    prior = store._repo.load(RETRIES, key)
    store._repo.save(RETRIES, key, body, prior[1] if prior else 0)


def external_state_backfill_timeout(diagnostic, message):
    """Recognize a tool-free provider state initialization timeout.

    This failure occurs before a model turn can produce side effects. Cleanup is still verified
    elsewhere, and the message is deliberately constrained to this provider's state-DB backfill
    receipt rather than treating every initialize error as retryable.
    """
    message = str(message)
    return (diagnostic.get('phase') == 'initialize'
            and diagnostic.get('turn_start_attempted') is False
            and 'failed to initialize sqlite state runtime' in message
            and 'timed out waiting for state db backfill' in message)


def retryable_startup(error):
    diagnostic = error.diagnostics
    return (error.cleanup_confirmed
            and diagnostic.get('phase') == 'initialize'
            and diagnostic.get('turn_start_attempted') is False
            and (diagnostic.get('retryable_startup') is True
                 or external_state_backfill_timeout(diagnostic, str(error))))


def _protocol_timeout_error(error):
    diagnostic = error.diagnostics
    if diagnostic.get('error_kind') == 'protocol_timeout':
        return True
    prior = diagnostic.get('prior_error') or {}
    return prior.get('error_kind') == 'protocol_timeout'


def _tool_argument_error(error):
    diagnostic = error.diagnostics
    if diagnostic.get('error_kind') == 'repeated_invalid_tool_arguments':
        return True
    prior = diagnostic.get('prior_error') or {}
    return prior.get('error_kind') == 'repeated_invalid_tool_arguments'


def _tool_error_summary(error):
    diagnostic = error.diagnostics
    tool = diagnostic.get('tool') or 'unknown_tool'
    validation = diagnostic.get('validation') if isinstance(diagnostic.get('validation'), dict) else {}
    parts = [f'tool={tool}']
    if validation.get('missing'):
        parts.append(f"missing={validation['missing']!r}")
    if validation.get('extra'):
        parts.append(f"extra={validation['extra']!r}")
    if validation.get('allowed_fields'):
        parts.append(f"allowed_fields={validation['allowed_fields']!r}")
    if validation.get('field'):
        parts.append(f"field={validation['field']!r}")
    if validation.get('expected') is not None:
        parts.append(f"expected={validation['expected']!r}")
    guidance = str(diagnostic.get('guidance') or '').strip()
    if guidance:
        parts.append(guidance)
    summary = '; '.join(parts) if len(parts) > 1 else str(error)
    return summary[:600]


def _post_turn_cleanup_problem(store, session, work, prior):
    chain = list(dict.fromkeys([*prior.get('recovery_sessions', ()), session.session_id]))
    for identifier in chain:
        if identifier == session.session_id:
            continue
        loaded = store.load_session(identifier)
        if loaded and loaded.record.status == statuses.SESSION_RUNNING:
            return 'The failed execution is still owned; automatic protocol retry remains blocked.'
    for collection in ('application_resources', 'lab_operations'):
        rows = store._repo.list_collection(collection, task_id=session.task_id)
        if any(row.get('session_id') in chain and not row.get('cleanup_confirmed') for _, row, _ in rows):
            return 'Owned execution resources are not cleaned; automatic protocol retry remains blocked.'
    work_id = (work.work_order_id if work else None) or session.work_order_id
    return recovery_blocker(store, session.task_id, work_id, chain) or ''


def retryable_post_turn_protocol_timeout(store, session, work, error, prior=None):
    if retryable_startup(error) or error.cleanup_confirmed is not True:
        return False
    if not _protocol_timeout_error(error):
        return False
    return _post_turn_cleanup_problem(store, session, work, prior or {}) == ''


def retryable_tool_argument_failure(store, session, work, error, prior=None):
    if work is None or getattr(session, 'role', '') != 'expert':
        return False
    if retryable_startup(error) or error.cleanup_confirmed is not True:
        return False
    if not _tool_argument_error(error):
        return False
    return _post_turn_cleanup_problem(store, session, work, prior or {}) == ''


def record_failure(store, session, error, now):
    previous = store._repo.load(FAILURES, session.session_id)
    if previous:
        return previous[0]
    stored = store.load_work_order(session.work_order_id)
    work = stored.record if stored else None
    key = scope_key(session.task_id, work)
    prior = retry_state(store, session.task_id, work) or {}
    raw_diag = {**(error.diagnostics or {}), 'reason': str(error)}
    quota_exhausted = quota_exhausted_failure(raw_diag) or is_quota_exhausted(str(error), raw_diag)
    retryable = False if quota_exhausted else retryable_startup(error)
    count = prior.get('startup_failures', 0) + 1 if retryable else 0
    retry_at = now + 2 ** count if retryable and count < MAX_STARTUP_ATTEMPTS else None
    post_turn_protocol = (
        False if quota_exhausted
        else retryable_post_turn_protocol_timeout(store, session, work, error, prior)
    )
    protocol_failures = prior.get('protocol_failures', 0) + (1 if post_turn_protocol else 0)
    tool_arg_retryable = (
        False if quota_exhausted
        else retryable_tool_argument_failure(store, session, work, error, prior)
    )
    tool_argument_failures = prior.get('tool_argument_failures', 0) + (1 if tool_arg_retryable else 0)
    recovery_sessions = list(prior.get('recovery_sessions', []))
    if post_turn_protocol:
        recovery_sessions = list(dict.fromkeys([*recovery_sessions, session.session_id]))
        if retry_at is None and protocol_failures <= MAX_POST_TURN_PROTOCOL_RETRIES:
            retry_at = now + 2 ** protocol_failures
    if tool_arg_retryable:
        recovery_sessions = list(dict.fromkeys([*recovery_sessions, session.session_id]))
        if retry_at is None and tool_argument_failures <= MAX_EXPERT_TOOL_ARGUMENT_RETRIES:
            retry_at = now + 2 ** tool_argument_failures
    transport = (not quota_exhausted
                 and not rate_limit_failure({'provider_error': error.diagnostics.get('provider_error')})
                 and provider_transport_failure(
                     {'provider_error': error.diagnostics.get('provider_error')}))
    # A different fault on the same work must not reset the bounded transport allowance.
    # Only a successful execution resolves and clears that failure chain.
    transport_failures = prior.get('transport_failures', 0) + (1 if transport else 0)
    body = {'task_id': session.task_id, 'session_id': session.session_id,
            'work_order_id': work.work_order_id if work else None,
            'expert_id': work.expert_id if work else 'conductor',
            'attempt': work.attempts if work else None, 'scope_key': key,
            'phase': error.diagnostics.get('phase', 'execution'),
            'turn_start_attempted': error.diagnostics.get('turn_start_attempted'),
            'prior_error': error.diagnostics.get('prior_error'),
            'error_kind': (ERROR_KIND_QUOTA_EXHAUSTED if quota_exhausted
                           else 'provider_transport_failure' if transport
                           else 'protocol_timeout' if _protocol_timeout_error(error)
                           else ERROR_KIND_CONTEXT_WINDOW_EXCEEDED if is_context_window_exceeded(str(error), error.diagnostics)
                           else error.diagnostics.get('error_kind', 'executor_error')),
            'reason': str(error), 'cleanup_confirmed': error.cleanup_confirmed,
            'retryable_startup': retryable, 'startup_failures': count,
            'max_startup_attempts': MAX_STARTUP_ATTEMPTS, 'retry_at': retry_at, 'created_at': now,
            'retryable_protocol_timeout': post_turn_protocol,
            'protocol_failures': protocol_failures,
            'max_protocol_retries': MAX_POST_TURN_PROTOCOL_RETRIES,
            'retryable_tool_arguments': tool_arg_retryable,
            'tool_argument_failures': tool_argument_failures,
            'max_tool_argument_retries': MAX_EXPERT_TOOL_ARGUMENT_RETRIES,
            'retryable_transport': transport, 'transport_failures': transport_failures,
            'max_transport_attempts': MAX_TRANSPORT_ATTEMPTS,
            'recovery_sessions': recovery_sessions}
    if error.diagnostics.get('error_kind') == 'lab_cleanup_dependency':
        body.update(cleanup_dependencies=error.diagnostics['cleanup_dependencies'],
                    remote_call_started=False)
    for extra_key in ('exception_type', 'process_started', 'traceback_ref', 'remediation_hint', 'timeout_kind', 'config_identity'):
        if extra_key in error.diagnostics and error.diagnostics[extra_key] is not None:
            body[extra_key] = error.diagnostics[extra_key]
    if transport:
        body['provider_error'] = error.diagnostics.get('provider_error')
    if error.diagnostics.get('tool'):
        body['tool_error'] = {key: error.diagnostics[key] for key in TOOL_ERROR_FIELDS
                              if key in error.diagnostics}
    if tool_arg_retryable or error.diagnostics.get('tool'):
        body['last_tool_error_summary'] = _tool_error_summary(error)
    if prior.get('tool_protocol_recovery'):
        body['tool_protocol_recovery'] = prior['tool_protocol_recovery']
    body.update(_provider_failure(store, session, error, prior, body, now))
    store._repo.save(FAILURES, session.session_id, body, 0)
    _save_state(store, key, {**body, 'active_session_id': None, 'resolved': False})
    store.append_event(f'execution-failed-{session.session_id}', {
        **body, 'kind': 'session_execution_failed', 'simulation': True})
    return body


def _provider_failure(store, session, error, prior, failure, now):
    diagnostic = {**failure, 'provider_error': error.diagnostics.get('provider_error')}
    if quota_exhausted_failure(diagnostic) or is_quota_exhausted(str(error), diagnostic):
        provider_error = diagnostic.get('provider_error')
        reset_text = '\n'.join(
            part for part in (str(error or ''), _flatten_error_text(provider_error)) if part
        )
        parsed_until = parse_quota_reset_timestamp(reset_text, now)
        until = parsed_until if parsed_until is not None else float(now) + QUOTA_MIN_PROBE_WINDOW_S
        provider_id = getattr(session, 'provider_id', None)
        if not provider_id and hasattr(store, '_repo'):
            demand = store._repo.load('scheduling_demands', session.task_id)
            if demand and isinstance(demand[0], dict) and demand[0].get('provider_id'):
                provider_id = str(demand[0]['provider_id'])
        if not provider_id:
            provider_id = 'default'
        if hasattr(store, '_repo'):
            until = record_quota_exhaustion(
                store,
                provider_id,
                now=now,
                until=until,
                reason=str(error),
                source_task_id=session.task_id,
                source_session_id=session.session_id,
            )
        return {
            'error_kind': ERROR_KIND_QUOTA_EXHAUSTED,
            'provider_error': provider_error,
            'provider_id': provider_id,
            'quota_exhausted_until': until,
            'retryable_rate_limit': False,
            'retry_at': None,
        }
    if not rate_limit_failure(diagnostic):
        return {}
    count = prior.get('rate_limit_failures', 0) + 1
    chain = list(dict.fromkeys([*prior.get('recovery_sessions', []), session.session_id]))
    blocker = recovery_blocker(store, session.task_id, session.work_order_id, chain)
    delay = 30 * 2 ** (count - 1)
    until = record_cooldown(store, session.provider_id, now, delay, session.session_id)
    retryable = error.cleanup_confirmed and not blocker
    return {'error_kind': 'provider_rate_limit', 'provider_error': diagnostic['provider_error'],
            'provider_id': session.provider_id, 'retryable_rate_limit': bool(retryable),
            'rate_limit_failures': count, 'max_rate_limit_attempts': MAX_RATE_LIMIT_ATTEMPTS,
            'recovery_sessions': chain, 'recovery_blocker': blocker,
            'retry_at': until if retryable and count < MAX_RATE_LIMIT_ATTEMPTS else None}


def _retire_poisoned_thread(store, session, *, reason='protocol_timeout',
                            tool_error_summary=None):
    from plumb.kernel.agents import AGENTS

    if not session.agent_id:
        return
    loaded = store._repo.load(AGENTS, session.agent_id)
    if not loaded:
        return
    agent, revision = loaded
    changed = False
    updated = dict(agent)
    if updated.get('thread_id'):
        history = list(updated.get('prior_threads', []))
        entry = {
            'thread_id': updated['thread_id'],
            'retired_by_session_id': session.session_id,
            'reason': reason,
            'tool_contract': updated.get('tool_contract'),
        }
        if tool_error_summary:
            entry['last_tool_error_summary'] = tool_error_summary
        history.append(entry)
        updated['thread_id'] = None
        updated['prior_threads'] = history
        changed = True
    if tool_error_summary:
        updated['last_tool_error_summary'] = tool_error_summary
        changed = True
    native_goals = dict(updated.get('native_goals') or {})
    saved_goal = native_goals.get(session.work_order_id)
    if saved_goal and saved_goal.get('action') == 'paused':
        native_goals[session.work_order_id] = {**saved_goal, 'action': 'cleared'}
        updated['native_goals'] = native_goals
        changed = True
    if changed:
        store._repo.save(AGENTS, session.agent_id, updated, revision)


def _has_uncleaned_external_resources(store, task_id, session_id=None):
    _ = session_id
    repo = getattr(store, '_repo', None)
    if repo is None:
        return False
    lab_rows = repo.list_collection('lab_operations', task_id=task_id, cleanup_confirmed=False)
    if any(row.get('task_id') == task_id and not row.get('cleanup_confirmed', False)
           for _identifier, row, _revision in lab_rows):
        return True
    app_rows = repo.list_collection('application_resources', task_id=task_id)
    if any(row.get('task_id') == task_id and not row.get('cleanup_confirmed', False)
           for _identifier, row, _revision in app_rows):
        return True
    return False


def settle_failed_session(store, session, error, failure, *, ids=None, now=None):
    from plumb.kernel.agents import finish_agent
    from plumb.kernel.pause import pause_request

    task = store.load_task(session.record.task_id)
    if not error.cleanup_confirmed:
        diagnostics = error.diagnostics or {}
        diag_kind = diagnostics.get('error_kind')
        fail_kind = failure.get('error_kind') if isinstance(failure, dict) else None
        external_lab_cleanup_only = (
            diagnostics.get('local_process_cleanup_confirmed') is True
            and diag_kind != 'native_goal_cleanup'
            and fail_kind != 'native_goal_cleanup'
            and _has_uncleaned_external_resources(store, session.record.task_id, session.record.session_id)
        )
        if task.record.status not in statuses.TERMINAL | {statuses.PAUSING, statuses.PAUSED}:
            # When the local process already exited cleanly and only a remote lab receipt is
            # unconfirmed, pause rather than cancel so healthy concurrent sibling work orders
            # settle cleanly to PAUSED (resumable after recovery) instead of permanent CANCELLED.
            target_status = statuses.PAUSING if external_lab_cleanup_only else statuses.CANCELLING
            store.save_task(Stored(task.record.with_status(target_status), task.revision))
            if external_lab_cleanup_only:
                created_at = (
                    now if now is not None
                    else (failure.get('created_at') if isinstance(failure, dict) else None)
                )
                if ids is not None:
                    decision_id = ids.mint('dec')
                else:
                    base_id = f'dec-pause-{session.record.session_id}'
                    decision_id = base_id
                    probe = 1
                    repo = getattr(store, '_repo', None)
                    while repo is not None and repo.load('decisions', decision_id) is not None:
                        probe += 1
                        decision_id = f'{base_id}-{probe}'
                store.append_decision(decision_id, pause_request(
                    session.record.task_id,
                    'lab_cleanup_unconfirmed',
                    created_at,
                    error_type=type(error).__name__,
                    reason=(failure.get('reason') if isinstance(failure, dict) else str(error)),
                    session_id=session.record.session_id,
                    failure_id=session.record.session_id,
                ))
        if external_lab_cleanup_only:
            if session.record.status == statuses.SESSION_RUNNING:
                store.save_session(Stored(
                    session.record.with_status(statuses.SESSION_BLOCKED).released(),
                    session.revision,
                ))
                finish_agent(store, session.record.session_id)
                work = (store.load_work_order(session.record.work_order_id)
                        if session.record.work_order_id else None)
                if work is not None:
                    updated = replace(
                        work.record,
                        status=statuses.BLOCKED,
                        waiting_for='lab_cleanup',
                        wait_reason=failure['reason'],
                    )
                    store.save_work_order(Stored(updated, work.revision))
        return
    store.save_session(Stored(session.record.with_status(statuses.SESSION_BLOCKED).released(), session.revision))
    finish_agent(store, session.record.session_id)
    ctx_exceeded = (
        failure.get('error_kind') == ERROR_KIND_CONTEXT_WINDOW_EXCEEDED
        or context_window_exceeded_failure(failure)
    )
    if (failure.get('error_kind') == 'protocol_timeout'
            or failure.get('retryable_protocol_timeout')
            or failure.get('retryable_tool_arguments')
            or ctx_exceeded):
        _retire_poisoned_thread(
            store, session.record,
            reason=('repeated_invalid_tool_arguments'
                    if failure.get('retryable_tool_arguments')
                    else ERROR_KIND_CONTEXT_WINDOW_EXCEEDED if ctx_exceeded
                    else 'protocol_timeout'),
            tool_error_summary=failure.get('last_tool_error_summary'),
        )
    work = store.load_work_order(session.record.work_order_id)
    if work is None or session.record.status != statuses.SESSION_RUNNING:
        return
    wait_reason = failure['reason']
    if failure.get('retryable_tool_arguments') and failure.get('last_tool_error_summary'):
        wait_reason = f"{failure['reason']} | 上次工具参数报错摘要: {failure['last_tool_error_summary']}"
    updated = replace(work.record, status=statuses.BLOCKED, wait_reason=wait_reason)
    if failure['retry_at'] is not None:
        waiting = 'provider_retry' if rate_limit_failure(failure) else 'startup_retry'
        updated = replace(updated, status=statuses.PENDING, waiting_for=waiting)
    if task.record.status in (statuses.PAUSING, statuses.PAUSED):
        updated = updated.with_status(statuses.PAUSED)
    elif task.record.status in (statuses.CANCELLING, statuses.CANCELLED):
        updated = updated.with_status(statuses.CANCELLED)
    store.save_work_order(Stored(updated, work.revision))


def retry_wait_reason(store, task_id, work, now):
    state = retry_state(store, task_id, work)
    if not state or state.get('resolved') or state.get('active_session_id'):
        return None
    if state['retry_at'] is not None and state['retry_at'] > now:
        reason = ('模型服务商限流，等待冷却后继续' if rate_limit_failure(state)
                 else '服务商传输链路中断，等待恢复后继续' if provider_transport_failure(state)
                 else '执行器协议超时，等待退避后重试' if state.get('retryable_protocol_timeout')
                 else '工具参数校验连续失败，等待退避后新开干净线程重试' if state.get('retryable_tool_arguments')
                 else '启动失败，等待退避后重试')
        detail = state.get('last_tool_error_summary') if state.get('retryable_tool_arguments') else state['reason']
        return f"{reason}：{detail or state['reason']}"
    return None


def claim_retry(store, session, *, tool_protocol=None):
    stored = store.load_work_order(session.work_order_id)
    work = stored.record if stored else None
    key = scope_key(session.task_id, work)
    state = retry_state(store, session.task_id, work)
    if state and not state.get('resolved'):
        recovery = (tool_protocol if tool_protocol is not None
                    else state.get('tool_protocol_recovery') or {})
        if recovery.get('pending'):
            recovery = {**recovery, 'pending': False, 'attempts': recovery['attempts'] + 1,
                        'claimed_session_id': session.session_id}
        _save_state(store, key, {**state, 'active_session_id': session.session_id,
                                **({'tool_protocol_recovery': recovery} if recovery else {})})


def execution_succeeded(store, session):
    stored = store.load_work_order(session.work_order_id)
    work = stored.record if stored else None
    key = scope_key(session.task_id, work)
    state = retry_state(store, session.task_id, work)
    if state:
        _save_state(store, key, {**state, 'resolved': True, 'retry_at': None,
                                'active_session_id': None, 'startup_failures': 0,
                                'protocol_failures': 0,
                                'tool_argument_failures': 0,
                                'rate_limit_failures': 0, 'transport_failures': 0,
                                'recovery_sessions': []})


def rearm_retry(store, task_id, work, now, *, failure=None, tool_protocol=None):
    state = retry_state(store, task_id, work)
    if failure is not None and state is not None:
        state = {**state, **failure}
    if state:
        limited = rate_limit_failure(state)
        session = store.load_session(state['session_id']).record
        chain = state.get('recovery_sessions') or ([state['session_id']] if limited else [])
        if limited:
            record_cooldown(store, session.provider_id, now, 0, session.session_id)
        is_config_invalid = state.get('error_kind') == 'executor_config_invalid'
        _save_state(store, scope_key(task_id, work), {**state, 'retry_at': now,
            'active_session_id': None, 'resolved': False, 'startup_failures': 0,
            'protocol_failures': 0,
            'tool_argument_failures': 0,
            'max_protocol_retries': state.get('max_protocol_retries', MAX_POST_TURN_PROTOCOL_RETRIES),
            'max_tool_argument_retries': state.get('max_tool_argument_retries', MAX_EXPERT_TOOL_ARGUMENT_RETRIES),
            'rate_limit_failures': 0, 'recovery_sessions': chain,
            'provider_id': session.provider_id, 'recovery_cleanup_confirmed': True,
            'retryable_startup': (False if is_config_invalid
                                  else not limited and not provider_transport_failure(state)
                                  and tool_protocol is None),
            'retryable_transport': not limited and provider_transport_failure(state),
            'transport_failures': state.get('transport_failures', 1),
            'max_transport_attempts': state.get('max_transport_attempts', MAX_TRANSPORT_ATTEMPTS),
            'retryable_rate_limit': limited, 'retryable_tool_protocol': tool_protocol is not None,
            # Explicit continuation starts a new allowance; automatic retries retain theirs.
            'tool_protocol_recovery': tool_protocol or {}})


def confirm_recovery_cleanup(store, session):
    work = store.load_work_order(session.work_order_id)
    work = work.record if work else None
    state = retry_state(store, session.task_id, work)
    if state and state['session_id'] == session.session_id:
        _save_state(store, scope_key(session.task_id, work), {**state, 'recovery_cleanup_confirmed': True})


def has_startup_retry(store, task_id, *, include_lead=False, now=None):
    # Historical callers use this name for "wait instead of ending the research loop".
    # Provider recovery shares that lifecycle but retains its own fault type and allowance.
    if store.load_task(task_id).record.status != statuses.RUNNING:
        return False
    for _, row, _ in store._repo.list_collection(RETRIES, task_id=task_id):
        if row.get('resolved') or row['retry_at'] is None:
            continue
        if row['work_order_id'] is None:
            if include_lead:
                return True
            continue
        work = store.load_work_order(row['work_order_id']).record
        if work.status == statuses.PENDING:
            return True
    demand = store._repo.load('scheduling_demands', task_id)
    if demand and (include_lead or store.list_pending_work_orders(task_id)):
        from plumb.kernel.clock import SystemClock

        return bool(admission_reason(store, demand[0]['provider_id'], SystemClock().now() if now is None else now))
    return False


def _retry_status(store, row, state, now, *, replaced=()):
    if state and state.get('resolved'):
        return 'resolved'
    if state and state['session_id'] != row['session_id']:
        return 'superseded'
    if state and state.get('active_session_id'):
        active = store.load_session(state['active_session_id'])
        if active and active.record.status == statuses.SESSION_RUNNING:
            return 'running'
    if row.get('cleanup_confirmed') is False and not (state or {}).get('recovery_cleanup_confirmed'):
        return 'cleanup_pending'
    cleanup_ok = (
        row.get('cleanup_confirmed') is True
        or bool((state or {}).get('recovery_cleanup_confirmed'))
    )
    if row.get('work_order_id') and row['work_order_id'] in replaced and cleanup_ok:
        return 'superseded'
    retry_at = state.get('retry_at') if state else row.get('retry_at')
    if retry_at is not None:
        return 'waiting' if retry_at > now else 'ready'
    if (row.get('retryable_startup') or row.get('retryable_transport')
            or row.get('retryable_rate_limit') or row.get('retryable_protocol_timeout')
            or row.get('retryable_tool_arguments')):
        return 'exhausted'
    return 'blocked'


def execution_failures(store, task_id, *, now=None):
    from plumb.kernel.clock import SystemClock
    from plumb.kernel.work_replacement import replacements

    now = SystemClock().now() if now is None else now
    replaced = replacements(store, task_id)
    records = [row for _, row, _ in store._repo.list_collection(FAILURES, task_id=task_id)]
    records.extend(_legacy_failures(store, task_id, {row['session_id'] for row in records}))
    result = []
    for row in records:
        stored = store.load_work_order(row['work_order_id']) if row['work_order_id'] else None
        work = stored.record if stored else None
        state = retry_state(store, task_id, work)
        retry_status = _retry_status(store, row, state, now, replaced=replaced)
        if state is None and work and work.status == statuses.COMPLETED:
            retry_status = 'resolved'
        result.append({**row, 'current_status': work.status if work else store.load_task(task_id).record.status,
                       'retry_at': state.get('retry_at') if state else row.get('retry_at'),
                       'recovery_cleanup_confirmed': bool(state and state.get('recovery_cleanup_confirmed')),
                       'retry_state': retry_status})
    return sorted(result, key=lambda row: (row.get('created_at', 0), row['session_id']))


def _legacy_failures(store, task_id, recorded):
    result = []
    for decision in store.list_decisions(task_id, author='kernel'):
        session_id = decision.get('session_id')
        if (decision.get('by') != 'kernel' or decision.get('disposition') != 'blocked'
                or not session_id or session_id in recorded):
            continue
        session = store.load_session(session_id)
        if session is None:
            continue
        stored = store.load_work_order(session.record.work_order_id)
        work = stored.record if stored else None
        result.append({'task_id': task_id, 'session_id': session_id,
            'work_order_id': work.work_order_id if work else None,
            'expert_id': work.expert_id if work else 'conductor', 'attempt': None,
            'reason': decision['reason'], 'phase': 'unknown', 'error_kind': 'legacy_executor_error',
            'cleanup_confirmed': None, 'retryable_startup': False, 'retry_at': None,
            'startup_failures': None, 'max_startup_attempts': MAX_STARTUP_ATTEMPTS, 'legacy': True})
        recorded.add(session_id)
    return result


_FAILURE_SEVERITY = {
    'cleanup_pending': 3,
    'blocked': 2,
    'exhausted': 2,
    'ready': 1,
    'waiting': 1,
    'running': 0,
}


def root_failure_reason(store, task_id):
    active = [row for row in execution_failures(store, task_id)
              if row['retry_state'] not in ('resolved', 'superseded')]
    if not active:
        return None
    chosen = max(
        active,
        key=lambda row: (
            _FAILURE_SEVERITY.get(row.get('retry_state', ''), 0),
            row.get('created_at') or 0,
            row.get('session_id', ''),
        ),
    )
    return chosen['reason']
