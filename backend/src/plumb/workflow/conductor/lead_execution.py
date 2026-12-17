"""One coordinator owns Lead preparation and settlement while the model runs asynchronously."""

from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from threading import Event

from plumb.executor.base import ExecutorError
from plumb.kernel import statuses
from plumb.kernel.attempt_execution import archive_completed_session
from plumb.kernel.execution import settle_session_usage, spend_round, finish_stopped_task
from plumb.kernel.runtime_failures import execution_succeeded
from plumb.kernel.research_contract import enabled
from plumb.workflow.conductor.impact import dispatch_guard
from plumb.workflow.conductor.lead_preparation import prepare_lead
from plumb.workflow.conductor.lead_format import latest_lead_format, blocked_input_review
from plumb.workflow.conductor.plan_results import remember_results
from plumb.workflow.conductor.supervision import remember_observation
from plumb.persistence.session_runtime import SessionRuntime
from plumb.persistence.write_gate import RepositoryBusy


def complete_lead(conductor, report, task_id, session_id, descriptor, research_inputs,
                  research_stage, feedback, final_attempt, review_only):
    kernel, store = conductor._kernel, conductor._store
    done, wake = Event(), Event()
    conductor._lead_runs[task_id] = done
    kernel._lead_wakes[task_id] = wake
    try:
        request, context = prepare_lead(conductor, report, task_id, session_id, descriptor,
                                    research_inputs, feedback, review_only)
        result, elapsed, interruption = _execute(conductor, request, session_id, wake)
        outcome = _settle(conductor, report, request, result, elapsed, context,
                          research_inputs, research_stage, allow_block=final_attempt)
        if interruption is not None:
            raise interruption
        return outcome
    except ExecutorError as error:
        return conductor._planning_fault(task_id, session_id, str(error), allow_block=final_attempt)
    except RepositoryBusy as error:
        from plumb.kernel.attempt_execution import _record_busy

        _record_busy(kernel, task_id, session_id, error)
        return conductor._planning_fault(task_id, session_id, str(error), allow_block=final_attempt)
    except BaseException as error:
        from plumb.kernel.attempt_execution import persist_traceback_blob

        try:
            runtime = SessionRuntime(kernel._evidence, task_id, session_id)
            process_started = bool(runtime.read('spawned') or runtime._process_groups())
            registered = runtime.read('registered') is not None
            phase = ('execution' if process_started
                     else 'pre_start' if registered
                     else 'preparation')
            tb_ref = persist_traceback_blob(kernel._evidence, task_id, session_id, error)
            is_interrupt = not isinstance(error, Exception)
            error_kind = ('operator_interrupted' if is_interrupt
                          else 'internal_prestart_error' if not process_started
                          else 'internal_execution_error')
            if not process_started:
                runtime.record_not_started(
                    phase=phase,
                    reason=str(error),
                    error_kind=error_kind,
                    exception_type=type(error).__name__,
                    traceback_ref=tb_ref,
                )
            if store.load_session(session_id).record.status == statuses.SESSION_RUNNING:
                receipt = runtime.cleanup_receipt()
                diagnostics = {
                    'error_kind': error_kind,
                    'phase': phase,
                    'process_started': process_started,
                    'turn_start_attempted': False if not process_started else None,
                    'exception_type': type(error).__name__,
                    **({'traceback_ref': tb_ref} if tb_ref else {}),
                }
                kernel._record_executor_error(
                    task_id,
                    session_id,
                    ExecutorError(str(error), cleanup_confirmed=receipt['cleanup_confirmed'],
                                  diagnostics=diagnostics),
                    0.0 if not process_started else None,
                    unstarted=not process_started,
                )
            from plumb.workflow.conductor.plan_correction import release_running_correction

            with store.transaction() as tx:
                release_running_correction(tx, task_id, session_id)
        except Exception:
            pass
        raise
    finally:
        wake.set()
        done.set()
        conductor._lead_runs.pop(task_id, None)
        kernel._lead_wakes.pop(task_id, None)



def _execute(conductor, request, session_id, wake):
    kernel = conductor._kernel
    if not enabled(conductor._store, request.task_id):
        result, elapsed = kernel.execute_session(request, session_id, executor=conductor._executor)
        return result, elapsed, None
    interruption = None
    with ThreadPoolExecutor(max_workers=1, thread_name_prefix='plumb-lead') as pool:
        future = pool.submit(_model_result, conductor, request)
        future.add_done_callback(lambda _future: wake.set())
        try:
            _coordinate(conductor, request.task_id, future, wake)
        except BaseException as error:
            interruption = error
            source = ('keyboard_interrupt' if isinstance(error, KeyboardInterrupt)
                      else 'coordinator_interrupted' if not isinstance(error, Exception)
                      else 'lead_error')
            kernel.interrupt_task(
                request.task_id,
                source=source,
                error_type=type(error).__name__,
                reason=str(error),
                session_id=session_id,
                failure_id=session_id,
            )
        result, error, elapsed = future.result()
    # Only the Task owner archives/finalizes. A worker never charges a second result.
    if error is not None:
        kernel._record_executor_error(request.task_id, session_id, error, elapsed, request=request)
        raise error
    result = archive_completed_session(kernel, request, session_id, result, elapsed)
    return result, elapsed, interruption


def _model_result(conductor, request):
    started = conductor._kernel._clock.now()
    try:
        result = conductor._executor.run(request)
        return result, None, conductor._kernel._clock.now() - started
    except ExecutorError as error:
        return None, error, conductor._kernel._clock.now() - started


def _coordinate(conductor, task_id, future, wake):
    from plumb.kernel.execution import execution_block_reason

    repo = getattr(conductor._store, '_repo', None)
    task_version_fn = getattr(repo, 'task_version', None)
    parallel = getattr(conductor._kernel, '_parallel', None)
    has_completed_fn = getattr(parallel, 'has_completed', None)
    last_version = None
    last_clock = None
    idle_ticks = 0

    while not future.done():
        wake.clear()
        current_version = task_version_fn(task_id) if callable(task_version_fn) else None
        current_clock = conductor._kernel._clock.now()
        has_completed = bool(callable(has_completed_fn) and has_completed_fn(task_id))
        state_changed = (
            last_version is None
            or current_version is None
            or current_version != last_version
            or has_completed
            or (last_clock is not None and abs(current_clock - last_clock) >= 5.0)
        )
        if state_changed or idle_ticks >= 5:
            idle_ticks = 0
            last_clock = current_clock
            if not execution_block_reason(conductor._store, task_id):
                conductor._supervise_active(task_id)
                conductor.dispatch_batch(task_id, admission_guard=lambda store, work:
                    dispatch_guard(store, work, now=conductor._kernel._clock.now()))
            last_version = task_version_fn(task_id) if callable(task_version_fn) else None
        else:
            idle_ticks += 1
        if future.done():
            break
        delay = 0.1 if state_changed else min(0.5, 0.1 * (idle_ticks + 1))
        wake.wait(delay)


def _settle(conductor, report, request, result, elapsed, context, research_inputs, research_stage, *,
            allow_block=True):
    session = context['session']
    with conductor._store.transaction() as store:
        current = store.load_session(session.session_id).record
        if current.status != statuses.SESSION_RUNNING or current.lease_owner != session.lease_owner:
            return _late_result(conductor, store, session, result, elapsed)
        if not result.stop_reason:
            execution_succeeded(store, store.load_session(session.session_id).record)
        charged, reason = settle_session_usage(store, session.session_id, session.task_id, result, elapsed,
            metering=conductor._metering is not None, debit_round=False)
        outcome = conductor._commit_plan(store, session.task_id, session.session_id, result, report, reason,
            research_inputs, research_stage, context['note_count'], context['generation'],
            context['input_ids'], context['review_only'], context['results'], context['dialogue'],
            allow_block=allow_block)
        remember_results(store, session, context['results'])
        remember_observation(store, conductor._ids, session, context['supervision'], outcome,
                             review_only=context['review_only'])
        outcome = replace(outcome, observed_completed=context['completed'])
        outcome = _finish_protocol(
            conductor, store, context, outcome, research_inputs, research_stage,
            allow_block=allow_block,
        )
        if charged:
            spend_round(store, session.task_id)
        task_stop_reason = None if reason == 'timeout' else reason
        finish_stopped_task(store, session.task_id, task_stop_reason)
        return outcome


def _late_result(conductor, store, session, result, elapsed):
    from plumb.workflow.conductor.loop import PlanRoundResult
    from plumb.workflow.conductor.plan_correction import release_running_correction

    release_running_correction(store, session.task_id, session.repair_of_session_id or session.session_id)
    settle_session_usage(store, session.session_id, session.task_id, result, elapsed,
                         metering=conductor._metering is not None, debit_round=False)
    store.append_event(conductor._ids.mint('evt'), {
        'kind': 'lead_late_result', 'task_id': session.task_id,
        'session_id': session.session_id, 'reason': 'The original Lead lease is no longer current.',
        'simulation': True})
    return PlanRoundResult(session.session_id, interrupted=True, plan_rejected=True,
                            reason='Historical Lead result archived without applying its plan.')


def _finish_protocol(conductor, store, context, outcome, research_inputs, research_stage, *,
                     allow_block=True):
    from plumb.workflow.conductor import goal

    task_id = context['session'].task_id
    state = latest_lead_format(store, task_id)
    exhausted = bool(state and state['state'] == 'exhausted')
    if (exhausted
            and not (getattr(outcome, 'malformed_model_output', False) and not allow_block)
            and (outcome.format_error or blocked_input_review(store, task_id))):
        from plumb.workflow.conductor.plan_correction import release_running_correction

        owner_session_id = context['session'].repair_of_session_id or context['session'].session_id
        release_running_correction(store, task_id, owner_session_id)
        if not conductor._input_review_has_work(task_id, store=store):
            goal.block(store, conductor._ids, task_id, state['reason'])
        outcome = replace(outcome, reason=state['reason'])
    return outcome
