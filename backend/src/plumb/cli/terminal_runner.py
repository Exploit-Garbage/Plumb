"""A terminal invocation observes the production service and never owns its execution policy."""

import json
import time
from pathlib import Path
from threading import Event, Thread
from uuid import uuid4

from plumb.cli.i18n import tr
from plumb.cli.terminal_render import Transcript, concurrency_text, conversation_reply, status_label, status_text
from plumb.cli.scrollback import ScrollbackTranscript
from plumb.cli.terminal_progress import ProgressTranscript
from plumb.cli.working import ActivityLine, activity_prefix
from plumb.cli.cleanup_display import display_status, display_work_status

POLL_SECONDS = 0.25
ACTIVE_POLL_SECONDS = 0.5

def run_prompt(service, prompt, settings, *, out, report_dir, goal_criteria=()) -> dict:
    if not prompt.strip():
        raise ValueError('Prompt must not be empty.')
    started = _start_task(service, prompt, settings, goal_criteria)
    return run_task(service, started['task_id'], out=out, report_dir=report_dir)


def run_debug_prompt(service, expert_id, prompt, settings, *, out, report_dir,
                     from_task=None, from_expert=None) -> dict:
    """Start and observe one explicitly selected expert through the normal stream path."""
    if not prompt.strip():
        raise ValueError('Prompt must not be empty.')
    started = service.start_debug_expert(
        expert_id=expert_id, prompt=prompt, scope=settings.scope,
        read_roots=settings.read_roots,
        from_task=from_task, from_expert=from_expert,
        **({'lab_observation': settings.lab_observation} if settings.lab_observation is not None else {}),
    )
    return run_task(service, started['task_id'], out=out, report_dir=report_dir,
                    run_fn=service.run_debug_expert)


def run_task(service, task_id, *, out, report_dir, run_fn=None) -> dict:
    """Observe a new or explicitly resumed task through the same production run path."""
    done, errors = Event(), []
    line = ActivityLine.for_output(out)
    worker = Thread(target=_run, args=(service, task_id, done, errors, run_fn),
                    name=f'plumb-terminal-{task_id}', daemon=False)
    try:
        print(tr(f'任务 {task_id}', f'Task {task_id}'), file=out, flush=True)
        worker.start()
        interrupted = _await_worker(service, task_id, worker, done, errors, out, line)
    except KeyboardInterrupt:
        _request_pause(service, task_id, errors, out, line)
        if worker.ident is not None:
            _await_worker(service, task_id, worker, done, errors, out, line)
        interrupted = True
    finally:
        if line is not None:
            line.clear()
    return _finish(service, task_id, errors, interrupted, out, report_dir)


def _service_evidence(service):
    ev = getattr(service, '_evidence', None)
    if ev is None:
        kernel = getattr(service, '_kernel', None)
        ev = getattr(kernel, '_evidence', None) if kernel is not None else None
    return ev


def _start_task(service, prompt, settings, goal_criteria):
    import os
    from plumb.workflow.dag_engine import ensure_task_port_bus

    observation = ({'lab_observation': settings.lab_observation}
                   if settings.lab_observation is not None else {})
    wp = getattr(settings, 'workflow_profile', '') or (os.environ.get('PLUMB_WORKFLOW_PROFILE') or '').strip() or None
    if goal_criteria:
        if settings.artifacts or settings.deployment:
            raise ValueError(tr(
                '/goal 使用开放式调度，不能混用固定制品/部署流程合同。',
                '/goal uses open-ended scheduling and cannot be combined with fixed artifact/deployment contracts.',
            ))
        result = service.start_goal(
            scope=settings.scope,
            goal=prompt,
            read_roots=settings.read_roots,
            acceptance=goal_criteria,
            **({'workflow_profile': wp} if wp else {}),
            **observation,
        )
        ensure_task_port_bus(
            getattr(service, '_store', None),
            _service_evidence(service),
            getattr(service, '_ids', None),
            result['task_id'],
            max_epochs=getattr(settings, 'max_cycles', 1) or 1,
            workflow_profile=wp,
        )
        return result
    authorization = dict(scope=settings.scope, goal=prompt, read_roots=settings.read_roots, **observation)
    if not settings.artifacts:
        result = service.start(**authorization, **({'workflow_profile': wp} if wp else {}))
        ensure_task_port_bus(
            getattr(service, '_store', None),
            _service_evidence(service),
            getattr(service, '_ids', None),
            result['task_id'],
            max_epochs=getattr(settings, 'max_cycles', 1) or 1,
            workflow_profile=wp,
        )
        return result
    return service.start_research(
        **authorization, artifacts=list(settings.artifacts), regime=settings.regime,
        max_cycles=settings.max_cycles, deployment=settings.deployment,
        authorize_execution=settings.authorize_execution,
        **({'workflow_profile': wp} if wp else {}),
    )


def _run(service, task_id, done, errors, run_fn=None):
    try:
        (run_fn or service.run)(task_id)
    except Exception as error:  # The terminal boundary must retain failures from its worker.
        errors.append(tr(f'执行失败：{error}', f'Execution failed: {error}'))
    finally:
        done.set()


def _await_worker(service, task_id, worker, done, errors, out, line):
    interrupted = False
    while True:
        try:
            interrupted = _observe(service, task_id, done, errors, out, line) or interrupted
            worker.join()
            return interrupted
        except KeyboardInterrupt:
            # Ctrl-C can arrive between polling and joining, including after done was set.
            interrupted = True
            _request_pause(service, task_id, errors, out, line)


def _observe(service, task_id, done, errors, out, line):
    previous, since = None, time.monotonic()
    last_version, last_state = None, None
    digest_fn = getattr(service, 'status_digest', None)
    interrupted, stop_requested, polling = False, False, True
    stream_fn, cursors = getattr(service, 'stream', None), {}
    progress = ProgressTranscript()
    projection = (Transcript(), ScrollbackTranscript())
    while not done.is_set():
        try:
            if polling:
                if callable(digest_fn):
                    polled = digest_fn(task_id, since_version=last_version)
                else:
                    polled = service.status(task_id)
                if isinstance(polled, dict) and polled.get('unchanged') and last_state is not None:
                    if line is not None:
                        line.redraw(_activity_row(last_state, time.monotonic(), since))
                else:
                    last_version = polled.get('task_version') if isinstance(polled, dict) else None
                    last_state = polled
                    previous, since = _progress(polled, previous, out, line, since)
                    _narrate_progress(service, task_id, progress, out, line)
            if stream_fn is not None:
                cursors, stream_fn = _digest(stream_fn, task_id, cursors, out, line, projection=projection)
            _wait(done, line)
        except KeyboardInterrupt:
            interrupted = True
            _emit(tr(
                '已请求暂停，等待执行退出和清理确认。',
                'Pause requested; waiting for worker exit and cleanup confirmation.',
            ), out, line)
            if not stop_requested:
                stop_requested = _request_pause(service, task_id, errors, out, line)
        except Exception as error:
            errors.append(tr(f'状态读取失败：{error}', f'Failed to read status: {error}'))
            polling = False
            if line is not None:
                line.clear()
            if not stop_requested:
                stop_requested = _request_pause(service, task_id, errors, out, line,
                                                source='observer_error', error_type=type(error).__name__)
    if line is not None:
        line.clear()
    if stream_fn is not None:
        _digest(stream_fn, task_id, cursors, out, line, projection=projection, flush=True)
    return interrupted


def _narrate_progress(service, task_id, progress, out, line):
    if not hasattr(service, 'progress'):
        return
    text = progress.render({'progress': service.progress(task_id)})
    if text:
        _emit(text, out, line)


def _digest(stream_fn, task_id, cursors, out, line, *, projection, flush=False):
    """Print the task's newly published frames once; a broken stream degrades to silent.

    Digest observation must never stop execution the way a broken status read does:
    the report at the end is unaffected if live lines disappear.
    """
    try:
        result = stream_fn(task_id, cursors=cursors or None)
    except Exception as error:
        _emit(tr(f'实时流读取失败：{error}', f'Live stream read failed: {error}'), out, line)
        return cursors, None  # disable further digest polling from this side only
    transcript, renderer = projection
    for frame in result.get('events', ()):
        transcript.frame(frame)
    text = renderer.render(transcript.visible(), flush=flush)
    if text:
        _emit(text, out, line)
    return result.get('cursors', cursors), stream_fn


def _wait(done, line):
    # Waiting on completion avoids treating an interrupted Thread.join as proof of worker exit.
    done.wait(ACTIVE_POLL_SECONDS if line is not None else POLL_SECONDS)


def _print_frame(frame, out, line):
    transcript = Transcript()
    transcript.frame(frame)
    text = ScrollbackTranscript().render(transcript.visible(), flush=True)
    if text:
        _emit(text, out, line)


def _request_pause(service, task_id, errors, out, line=None, *,
                   source='keyboard_interrupt', error_type=None):
    try:
        service.pause(task_id, source=source, error_type=error_type)
    except KeyboardInterrupt:
        _emit(tr(
            '暂停请求被中断，仍在等待；再次 Ctrl-C 可重试暂停。',
            'Pause request interrupted; press Ctrl-C again to retry pausing.',
        ), out, line)
        return False
    except Exception as error:
        errors.append(tr(f'暂停请求失败：{error}', f'Pause request failed: {error}'))
        _emit(errors[-1], out, line)
        return False
    return True


def _progress(state, previous, out, line, since):
    current = {key: state[key] for key in ('status', 'work_orders_by_status')}
    current['concurrency'] = concurrency_text(state)
    current['cleanup_pending'] = state.get('cleanup_pending')
    if current != previous:
        _emit(status_text(state), out, line)
        since = time.monotonic()
    if line is not None:
        line.redraw(_activity_row(state, time.monotonic(), since))
    return current, since


def _activity_row(state, now, since):
    counts = [f'{status_label(display_work_status(name, state.get("status")))} {len(items)}'
              for name, items in state.get('work_orders_by_status', {}).items() if items]
    prefix = activity_prefix(display_status(state), now, since)
    return ' · '.join([prefix, *counts])


def _emit(message, out, line):
    """A sister print must never interleave with the overwritten activity row."""
    if line is not None:
        line.clear()
    print(message, file=out, flush=True)


def _read_final(service, task_id, errors):
    state, report = None, None
    try:
        state = service.status(task_id)
    except Exception as error:
        errors.append(tr(f'最终状态读取失败：{error}', f'Failed to read final status: {error}'))
    try:
        report = service.report(task_id)
    except Exception as error:
        errors.append(tr(f'报告读取失败：{error}', f'Failed to read report: {error}'))
    status = state['status'] if state is not None else report['status'] if report is not None else 'unknown'
    return status, report


def _finish(service, task_id, errors, interrupted, out, report_dir):
    status, report = _read_final(service, task_id, errors)
    report_path = None
    if report is not None:
        try:
            report_path = _save_report(report, task_id, report_dir)
        except OSError as error:
            errors.append(tr(f'报告保存失败：{error}', f'Failed to save report: {error}'))
    if report is not None:
        _print_summary(report, out)
    else:
        print(tr(f'任务 {task_id}：{status}', f'Task {task_id}: {status}'), file=out, flush=True)
    for error in errors:
        print(error, file=out, flush=True)
    if report_path is not None:
        print(tr(f'报告：{report_path}', f'Report: {report_path}'), file=out, flush=True)
    return {'task_id': task_id, 'status': status, 'report_path': report_path,
            'exit_code': _exit_code(status, errors, interrupted)}


def _save_report(report, task_id, report_dir):
    directory = Path(report_dir)
    directory.mkdir(parents=True, exist_ok=True)
    path = directory / f'{task_id}-{uuid4().hex}.json'
    with path.open('x', encoding='utf-8') as output:
        json.dump(report, output, ensure_ascii=False, indent=2)
        output.write('\n')
    return str(path)


def _print_summary(report, out):
    print(conversation_reply(report), file=out, flush=True)


def _exit_code(status, errors, interrupted):
    if errors:
        return 1
    if interrupted or status == 'cancelled':
        return 130
    if status in ('blocked', 'failed', 'budget_exhausted', 'pausing', 'cancelling', 'unknown'):
        return 1
    return 0
