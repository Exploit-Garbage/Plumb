"""Symlink-safe, ownership-fenced garbage collection and disk telemetry for agent runtimes."""

from __future__ import annotations

import fcntl
import os
import shutil
from pathlib import Path

from plumb.persistence.dialogue_state import turn_owns_execution
from plumb.persistence.session_runtime import SessionRuntime

RUNTIME_DIR_NAME = '.codex-runtime'
LEAD_ROTATION_RESET_THRESHOLD_BYTES = 50 * 1024 * 1024  # 50 MiB cap for rotated Lead home
BLOATED_SQLITE_THRESHOLD_BYTES = 32 * 1024 * 1024  # 32 MiB threshold for legacy bloat reporting

# String constants matching plumb.kernel.statuses without introducing a persistence -> kernel import.
_TASK_COMPLETED = 'completed'
_TASK_BUDGET_EXHAUSTED = 'budget_exhausted'
_TASK_CANCELLED = 'cancelled'
_TASK_FAILED = 'failed'
_TASK_PAUSED = 'paused'
_TASK_BLOCKED = 'blocked'
_TASK_RUNNING = 'running'
_TASK_CANCELLING = 'cancelling'
_SESSION_RUNNING = 'running'


def _dir_usage(path: Path) -> tuple[int, int]:
    """Measure regular-file bytes and count under ``path`` without following symlinks."""
    if not path.exists() or path.is_symlink():
        return 0, 0
    if path.is_file():
        try:
            return path.stat(follow_symlinks=False).st_size, 1
        except OSError:
            return 0, 0
    total_bytes = 0
    total_files = 0
    stack = [path]
    while stack:
        current = stack.pop()
        try:
            with os.scandir(current) as entries:
                for entry in entries:
                    try:
                        if entry.is_symlink():
                            continue
                        if entry.is_dir(follow_symlinks=False):
                            stack.append(Path(entry.path))
                        elif entry.is_file(follow_symlinks=False):
                            total_bytes += entry.stat(follow_symlinks=False).st_size
                            total_files += 1
                    except OSError:
                        continue
        except OSError:
            continue
    return total_bytes, total_files


def _is_contained_dir(root: Path, candidate: Path) -> Path | None:
    if candidate.is_symlink() or not candidate.is_dir():
        return None
    try:
        resolved_root = root.resolve()
        resolved_candidate = candidate.resolve()
    except OSError:
        return None
    if resolved_candidate == resolved_root or not resolved_candidate.is_relative_to(resolved_root):
        return None
    return resolved_candidate


def _contained_runtime_dir(agents_root: Path, agent_dir: Path | str) -> Path | None:
    agent_path = Path(agent_dir)
    if agent_path.is_symlink():
        return None
    resolved_agent = _is_contained_dir(agents_root, agent_path)
    if resolved_agent is None:
        return None
    runtime_dir = resolved_agent / RUNTIME_DIR_NAME
    if runtime_dir.is_symlink() or not runtime_dir.is_dir():
        return None
    try:
        resolved_runtime = runtime_dir.resolve()
        if not resolved_runtime.is_relative_to(agents_root.resolve()):
            return None
    except OSError:
        return None
    return resolved_runtime


def _unlink_nested_symlinks(target: Path) -> None:
    """Explicitly unlink symlinks inside ``target`` before removal so targets are never touched."""
    stack = [target]
    while stack:
        current = stack.pop()
        try:
            with os.scandir(current) as entries:
                for entry in entries:
                    try:
                        if entry.is_symlink():
                            os.unlink(entry.path)
                        elif entry.is_dir(follow_symlinks=False):
                            stack.append(Path(entry.path))
                    except OSError:
                        continue
        except OSError:
            continue


def _safe_remove_dir(target: Path, *, expected_root: Path) -> tuple[int, int, bool]:
    resolved = _is_contained_dir(expected_root, target)
    if resolved is None:
        return 0, 0, False
    total_bytes, total_files = _dir_usage(resolved)
    _unlink_nested_symlinks(resolved)
    try:
        shutil.rmtree(resolved)
    except OSError:
        remaining_bytes, remaining_files = _dir_usage(resolved)
        reclaimed_bytes = max(0, total_bytes - remaining_bytes)
        reclaimed_files = max(0, total_files - remaining_files)
        return reclaimed_bytes, reclaimed_files, not resolved.exists()
    return total_bytes, total_files, True


def _safe_clear_dir_contents(target: Path, *, expected_root: Path) -> tuple[int, int, bool]:
    """Remove all entries inside ``target`` while keeping ``target`` itself intact (preserves sibling symlinks)."""
    resolved = _is_contained_dir(expected_root, target)
    if resolved is None:
        return 0, 0, False
    total_bytes, total_files = _dir_usage(resolved)
    _unlink_nested_symlinks(resolved)
    cleared_any = False
    try:
        with os.scandir(resolved) as entries:
            for entry in entries:
                try:
                    if entry.is_symlink() or not entry.is_dir(follow_symlinks=False):
                        os.unlink(entry.path)
                        cleared_any = True
                    else:
                        shutil.rmtree(entry.path)
                        cleared_any = True
                except OSError:
                    continue
    except OSError:
        pass
    remaining_bytes, remaining_files = _dir_usage(resolved)
    reclaimed_bytes = max(0, total_bytes - remaining_bytes)
    reclaimed_files = max(0, total_files - remaining_files)
    return reclaimed_bytes, reclaimed_files, cleared_any or (total_files > 0 and remaining_files == 0)


def _has_isolated_codex_home(runtime_dir: Path) -> bool:
    codex_home = runtime_dir / 'codex-home'
    return codex_home.is_dir() and not codex_home.is_symlink()


def prune_agent_runtime(agents_root: Path, agent_dir: Path | str, *, state_only: bool = False) -> dict:
    """Safely prune ``<agent_dir>/.codex-runtime`` (or only its ``state``/``logs`` cache)."""
    root = Path(agents_root).resolve()
    runtime_dir = _contained_runtime_dir(root, agent_dir)
    if runtime_dir is None:
        return {'pruned': False, 'bytes': 0, 'files': 0, 'mode': 'state_only' if state_only else 'full'}
    if state_only:
        reclaimed_bytes = 0
        reclaimed_files = 0
        pruned_any = False
        for name in ('state', 'logs'):
            sub = runtime_dir / name
            if sub.is_dir() and not sub.is_symlink():
                b, f, ok = _safe_remove_dir(sub, expected_root=runtime_dir)
                reclaimed_bytes += b
                reclaimed_files += f
                pruned_any = pruned_any or ok
        # Remove empty .codex-runtime if it held only legacy state/logs.
        try:
            if runtime_dir.exists() and not any(runtime_dir.iterdir()):
                runtime_dir.rmdir()
        except OSError:
            pass
        return {'pruned': pruned_any, 'bytes': reclaimed_bytes, 'files': reclaimed_files, 'mode': 'state_only'}
    b, f, ok = _safe_remove_dir(runtime_dir, expected_root=root)
    return {'pruned': ok, 'bytes': b, 'files': f, 'mode': 'full'}


def reset_lead_rotated_runtime(
    agents_root: Path,
    agent_dir: Path | str,
    *,
    threshold_bytes: int = LEAD_ROTATION_RESET_THRESHOLD_BYTES,
) -> dict:
    """Atomically clear Lead's ``state``/``logs`` and ``codex-home/{sessions,archived_sessions}``
    together once rotated and above ``threshold_bytes``.

    Never deletes rollout JSONLs underneath an intact ``state_5.sqlite``; both are reset
    together so the next Lead turn initializes cleanly in O(1).
    """
    root = Path(agents_root).resolve()
    runtime_dir = _contained_runtime_dir(root, agent_dir)
    if runtime_dir is None:
        return {'reset': False, 'bytes': 0, 'files': 0}
    total_bytes, _ = _dir_usage(runtime_dir)
    if total_bytes < threshold_bytes:
        return {'reset': False, 'bytes': 0, 'files': 0}
    reclaimed_bytes = 0
    reclaimed_files = 0
    for name in ('state', 'logs'):
        sub = runtime_dir / name
        if sub.is_dir() and not sub.is_symlink():
            b, f, _ = _safe_remove_dir(sub, expected_root=runtime_dir)
            reclaimed_bytes += b
            reclaimed_files += f
    codex_home = runtime_dir / 'codex-home'
    if codex_home.is_dir() and not codex_home.is_symlink():
        for name in ('sessions', 'archived_sessions'):
            sub = codex_home / name
            if sub.is_dir() and not sub.is_symlink():
                b, f, _ = _safe_remove_dir(sub, expected_root=codex_home)
                reclaimed_bytes += b
                reclaimed_files += f
                try:
                    sub.mkdir(parents=True, exist_ok=True, mode=0o700)
                except OSError:
                    pass
    return {'reset': reclaimed_bytes > 0 or reclaimed_files > 0, 'bytes': reclaimed_bytes, 'files': reclaimed_files}


def _lock_file_busy(lock_path: Path) -> bool:
    """Non-blocking lock check using O_NOFOLLOW without O_CREAT (never creates stray lock files)."""
    try:
        fd = os.open(lock_path, os.O_RDWR | os.O_NOFOLLOW)
    except FileNotFoundError:
        return False
    except OSError:
        return True  # Fail closed if the lock path is unreadable or a symlink.
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        return True
    except OSError:
        return True
    else:
        try:
            fcntl.flock(fd, fcntl.LOCK_UN)
        except OSError:
            pass
        return False
    finally:
        os.close(fd)


def _operator_stopped(store, task_id: str) -> bool:
    return any(
        d.get('by') == 'operator' and d.get('disposition') == 'stopped'
        for d in store.list_decisions(task_id)
    )


def _takeover_interrupted(store, task_id: str) -> bool:
    for decision in reversed(store.list_decisions(task_id)):
        if decision.get('by') != 'operator':
            continue
        action = decision.get('disposition')
        if action in ('approved', 'rejected', 'stopped'):
            return False
        if action != 'takeover_requested':
            continue
        prior = decision.get('status_before')
        if prior != _TASK_CANCELLED:
            return prior in (_TASK_RUNNING, _TASK_CANCELLING)
    return False


def is_irrevocably_terminal_task(store, task) -> bool:
    """True only for task states that can never be resumed via /continue or takeover."""
    status = getattr(task, 'status', None)
    task_id = getattr(task, 'task_id', None)
    if status in (_TASK_COMPLETED, _TASK_BUDGET_EXHAUSTED):
        return True
    if not task_id:
        return False
    if status == _TASK_CANCELLED:
        return _operator_stopped(store, task_id) or not _takeover_interrupted(store, task_id)
    if status == _TASK_FAILED:
        return _operator_stopped(store, task_id)
    return False


def _session_cleanup_unconfirmed(evidence, task_id: str, session_id: str, recovery_confirmed: bool) -> bool:
    if recovery_confirmed or evidence is None:
        return False
    try:
        runtime = SessionRuntime(evidence, task_id, session_id)
        has_receipt = any(
            runtime.read(phase) is not None
            for phase in ('registered', 'spawned', 'finished', 'result', 'native-goal', 'not_started')
        )
        if not has_receipt:
            return False
        return not bool(runtime.lifecycle_receipt().get('cleanup_confirmed', False))
    except (OSError, ValueError, TypeError):
        return True  # Fail closed on unreadable/corrupt evidence receipts.


def _has_live_workspace_activity(store) -> bool:
    """True when any research session, dialogue turn, dispatch, or action is active in the workspace."""
    if store.list_inflight_sessions():
        return True
    for _, body, _ in store._repo.list_collection('dialogue_runtimes'):
        status = body.get('status')
        if status != 'restored' and (
            status in ('running', 'cleanup_pending') or body.get('cleanup_confirmed') is False
        ):
            return True
    for _, body, _ in store._repo.list_collection('conversation_turns'):
        if turn_owns_execution(body):
            return True
    for _, body, _ in store._repo.list_collection('dispatch_requests'):
        if body.get('status') in ('running', 'cancelling'):
            return True
    for _, body, _ in store._repo.list_collection('conversation_actions'):
        if body.get('status') == 'applying':
            return True
    return False


def _all_db_known_runtime_dirs(store) -> set[Path]:
    """Collect canonical ``<agent_dir>/.codex-runtime`` paths for every DB-owned agent,
    whether or not ``.codex-runtime`` exists on disk yet."""
    known: set[Path] = set()
    for collection in ('agents', 'conversation_agents'):
        for _, body, _ in store._repo.list_collection(collection):
            agent_dir = body.get('agent_dir')
            if not agent_dir:
                continue
            try:
                known.add((Path(agent_dir).resolve() / RUNTIME_DIR_NAME).resolve())
            except OSError:
                continue
    return known


def _agent_safety_block_reason(
    store,
    evidence,
    agent: dict,
    *,
    agent_sessions: list[dict],
    pending_format_agent_ids: set[str],
    pending_format_lanes: set[str],
    unsettled_dialogue_agent_ids: set[str],
    dialogue_lock_paths: list[Path],
    recovery_confirmed_session_ids: set[str],
    failed_unconfirmed_session_ids: set[str],
    ignore_native_goals: bool = False,
    allowed_active_session_id: str | None = None,
) -> str | None:
    agent_id = agent.get('agent_id')
    active_sid = agent.get('active_session_id')
    if active_sid is not None and active_sid != allowed_active_session_id:
        return 'active_session'
    if agent.get('active_dialogue_turn_id') is not None:
        return 'active_dialogue'
    if agent_id in pending_format_agent_ids:
        return 'pending_substantive_finalization'
    lane = agent.get('lane') or ''
    if lane and lane in pending_format_lanes:
        return 'pending_format_repair'
    if agent_id in unsettled_dialogue_agent_ids:
        return 'dialogue_cleanup_pending'
    native_goals = agent.get('native_goals') or {}
    if isinstance(native_goals, dict):
        for goal_row in native_goals.values():
            if not isinstance(goal_row, dict):
                continue
            if goal_row.get('cleanup_confirmed') is False:
                return 'native_goal_cleanup_unconfirmed'
            if not ignore_native_goals and goal_row.get('action') in ('paused', 'running'):
                return 'active_or_paused_native_goal'
    evidence_root = getattr(evidence, 'root', None)
    for row in agent_sessions:
        session_id = row.get('session_id')
        if allowed_active_session_id is not None and session_id == allowed_active_session_id:
            continue
        if row.get('status') == _SESSION_RUNNING:
            return 'session_running'
        task_id = row.get('task_id')
        recovery_ok = bool(session_id and session_id in recovery_confirmed_session_ids)
        if session_id in failed_unconfirmed_session_ids and not recovery_ok:
            return 'session_cleanup_unconfirmed'
        if task_id and session_id:
            if evidence_root is not None and _lock_file_busy(
                SessionRuntime.lock_path_for(evidence_root, task_id, session_id)
            ):
                return 'execution_lock_busy'
            if _session_cleanup_unconfirmed(evidence, task_id, session_id, recovery_ok):
                return 'session_cleanup_unconfirmed'
    for lock_path in dialogue_lock_paths:
        if _lock_file_busy(lock_path):
            return 'dialogue_lock_busy'
    return None


def _collect_safety_indices(store, evidence, *, task_id: str | None = None) -> dict:
    sessions_by_agent: dict[str, list[dict]] = {}
    session_rows = (
        store._repo.list_collection('sessions', task_id=task_id)
        if task_id is not None else store._repo.list_collection('sessions')
    )
    for _, body, _ in session_rows:
        aid = body.get('agent_id')
        if aid:
            sessions_by_agent.setdefault(aid, []).append(body)

    pending_format_agent_ids: set[str] = set()
    pending_format_lanes: set[str] = set()
    format_rows = (
        store._repo.list_collection('delivery_formats', task_id=task_id)
        if task_id is not None else store._repo.list_collection('delivery_formats')
    )
    for key, body, _ in format_rows:
        if body.get('state') in ('pending', 'running'):
            if body.get('source_agent_id'):
                pending_format_agent_ids.add(body['source_agent_id'])
            logical_id = body.get('logical_delivery_id') or key
            if logical_id:
                pending_format_lanes.add(f'format:{logical_id}')

    unsettled_dialogue_agent_ids: set[str] = set()
    dialogue_locks_by_agent: dict[str, list[Path]] = {}
    evidence_root = getattr(evidence, 'root', None)
    for _, body, _ in store._repo.list_collection('dialogue_runtimes'):
        if task_id is not None and body.get('task_id') != task_id:
            continue
        aid = body.get('agent_id')
        if not aid:
            continue
        status = body.get('status')
        if status != 'restored' and (
            status in ('running', 'cleanup_pending') or body.get('cleanup_confirmed') is False
        ):
            unsettled_dialogue_agent_ids.add(aid)
        if evidence_root is not None and body.get('conversation_id') and body.get('turn_id'):
            dialogue_locks_by_agent.setdefault(aid, []).append(
                evidence_root / 'conversations' / body['conversation_id'] / f"{body['turn_id']}.lock"
            )

    # Canonical runtime retry collection (`runtime_failures.py::RETRIES = 'runtime_retry_state'`).
    recovery_confirmed_session_ids: set[str] = set()
    retry_rows = (
        store._repo.list_collection('runtime_retry_state', task_id=task_id)
        if task_id is not None else store._repo.list_collection('runtime_retry_state')
    )
    for _, body, _ in retry_rows:
        if body.get('recovery_cleanup_confirmed') is True or body.get('resolved') is True:
            if body.get('session_id'):
                recovery_confirmed_session_ids.add(body['session_id'])
            for sid in body.get('recovery_sessions') or ():
                if sid:
                    recovery_confirmed_session_ids.add(sid)

    # Use indexed queries (`records_kind` + `cleanup_confirmed=0`) instead of scanning all events.
    failed_unconfirmed_session_ids: set[str] = set()
    failure_events = store._repo.list_collection(
        'events', task_id=task_id, kinds=('session_execution_failed',)
    )
    for _, row, _ in failure_events:
        if row.get('cleanup_confirmed') is False and row.get('session_id'):
            failed_unconfirmed_session_ids.add(row['session_id'])
    failure_rows = store._repo.list_collection(
        'runtime_failures', task_id=task_id, cleanup_confirmed=False
    )
    for _, row, _ in failure_rows:
        if row.get('cleanup_confirmed') is False and row.get('session_id'):
            failed_unconfirmed_session_ids.add(row['session_id'])

    return {
        'sessions_by_agent': sessions_by_agent,
        'pending_format_agent_ids': pending_format_agent_ids,
        'pending_format_lanes': pending_format_lanes,
        'unsettled_dialogue_agent_ids': unsettled_dialogue_agent_ids,
        'dialogue_locks_by_agent': dialogue_locks_by_agent,
        'recovery_confirmed_session_ids': recovery_confirmed_session_ids,
        'failed_unconfirmed_session_ids': failed_unconfirmed_session_ids,
    }


def _work_order_irreversibly_settled(store, task_id: str, work, replaced_ids: set[str]) -> bool:
    if work.status == _TASK_COMPLETED:
        return True
    if work.status != _TASK_CANCELLED:
        return False
    return (
        work.work_order_id in replaced_ids
        or getattr(work, 'wait_reason', '') == 'exploratory_wait_closed_on_goal_verified'
        or _operator_stopped(store, task_id)
    )


def prune_settled_work_order_runtime(store, evidence, task_id: str, work_order_id: str, *,
                                     session_id: str | None = None) -> dict:
    """Tier-1 post-commit GC for settled ``format:*`` or single-work-order expert agents.

    Must only be called OUTSIDE SQLite write transactions. Best-effort on filesystem errors
    so research execution is never disrupted.
    """
    agents_root = store.sessions_root.with_suffix('.agents')
    if not agents_root.is_dir():
        return {'pruned_agents': 0, 'reclaimed_bytes': 0}
    try:
        work_stored = store.load_work_order(work_order_id) if work_order_id else None
        orders = [row.record for row in store.list_work_orders(task_id)]
        replaced_ids = {row.replacement_of for row in orders if row.replacement_of}
        indices = _collect_safety_indices(store, evidence, task_id=task_id)
        candidate_agents = []
        target_agent_id = None
        if session_id:
            session_stored = store.load_session(session_id)
            if session_stored is not None:
                target_agent_id = session_stored.record.agent_id
        for _, agent, _ in store._repo.list_collection('agents'):
            if agent.get('task_id') != task_id:
                continue
            lane = agent.get('lane') or ''
            if lane == 'conductor':
                continue
            if (target_agent_id and agent.get('agent_id') == target_agent_id
                    and lane.startswith('format:')
                    and lane not in indices['pending_format_lanes']):
                candidate_agents.append(agent)
            elif (work_stored is not None and lane == work_order_id
                  and _work_order_irreversibly_settled(store, task_id, work_stored.record, replaced_ids)):
                candidate_agents.append(agent)
        pruned_agents = 0
        reclaimed_bytes = 0
        for agent in candidate_agents:
            aid = agent['agent_id']
            reason = _agent_safety_block_reason(
                store, evidence, agent,
                agent_sessions=indices['sessions_by_agent'].get(aid, []),
                pending_format_agent_ids=indices['pending_format_agent_ids'],
                pending_format_lanes=indices['pending_format_lanes'],
                unsettled_dialogue_agent_ids=indices['unsettled_dialogue_agent_ids'],
                dialogue_lock_paths=indices['dialogue_locks_by_agent'].get(aid, []),
                recovery_confirmed_session_ids=indices['recovery_confirmed_session_ids'],
                failed_unconfirmed_session_ids=indices['failed_unconfirmed_session_ids'],
            )
            if reason is not None:
                continue
            res = prune_agent_runtime(agents_root, agent['agent_dir'], state_only=False)
            if res['pruned']:
                pruned_agents += 1
                reclaimed_bytes += res['bytes']
        return {'pruned_agents': pruned_agents, 'reclaimed_bytes': reclaimed_bytes}
    except Exception:
        return {'pruned_agents': 0, 'reclaimed_bytes': 0}


def prune_task_runtimes_on_settle(store, evidence, task_id: str) -> dict:
    """Tier-2 post-commit GC when a task settles to terminal, PAUSED, or BLOCKED.

    - Irrevocably terminal tasks: full prune of all non-conductor expert agents;
      ``state_only`` cache prune on ``conductor`` (preserves post-task dialogue thread).
    - ``PAUSED`` / ``BLOCKED`` tasks: ``state_only`` cache prune only (preserves
      ``codex-home/sessions/`` rollouts so ``/continue`` stays intact; never clears
      isolated ``state/`` while a paused ``native_goal`` exists).
    """
    agents_root = store.sessions_root.with_suffix('.agents')
    if not agents_root.is_dir():
        return {'pruned_agents': 0, 'reclaimed_bytes': 0}
    try:
        task_stored = store.load_task(task_id)
        if task_stored is None:
            return {'pruned_agents': 0, 'reclaimed_bytes': 0}
        task = task_stored.record
        irrevocable = is_irrevocably_terminal_task(store, task)
        cache_only_task = task.status in (_TASK_PAUSED, _TASK_BLOCKED)
        if not irrevocable and not cache_only_task:
            return {'pruned_agents': 0, 'reclaimed_bytes': 0}
        indices = _collect_safety_indices(store, evidence, task_id=task_id)
        resolved_agents_root = agents_root.resolve()
        pruned_agents = 0
        reclaimed_bytes = 0
        for _, agent, _ in store._repo.list_collection('agents'):
            if agent.get('task_id') != task_id:
                continue
            aid = agent['agent_id']
            runtime_dir = _contained_runtime_dir(resolved_agents_root, agent.get('agent_dir', ''))
            if runtime_dir is None:
                continue
            is_isolated = _has_isolated_codex_home(runtime_dir)
            is_conductor = agent.get('lane') == 'conductor'
            state_only = cache_only_task or is_conductor or not is_isolated
            # Only ignore paused native_goals on legacy non-isolated bloated caches.
            reason = _agent_safety_block_reason(
                store, evidence, agent,
                agent_sessions=indices['sessions_by_agent'].get(aid, []),
                pending_format_agent_ids=indices['pending_format_agent_ids'],
                pending_format_lanes=indices['pending_format_lanes'],
                unsettled_dialogue_agent_ids=indices['unsettled_dialogue_agent_ids'],
                dialogue_lock_paths=indices['dialogue_locks_by_agent'].get(aid, []),
                recovery_confirmed_session_ids=indices['recovery_confirmed_session_ids'],
                failed_unconfirmed_session_ids=indices['failed_unconfirmed_session_ids'],
                ignore_native_goals=(not is_isolated),
            )
            if reason is not None:
                continue
            res = prune_agent_runtime(resolved_agents_root, agent['agent_dir'], state_only=state_only)
            if res['pruned']:
                pruned_agents += 1
                reclaimed_bytes += res['bytes']
        return {'pruned_agents': pruned_agents, 'reclaimed_bytes': reclaimed_bytes}
    except Exception:
        return {'pruned_agents': 0, 'reclaimed_bytes': 0}


def maybe_reset_rotated_lead_runtime(
    store,
    evidence,
    task_id: str,
    *,
    session=None,
    threshold_bytes: int = LEAD_ROTATION_RESET_THRESHOLD_BYTES,
) -> dict:
    """Atomically reset Lead's ``sessions``+``state`` strictly OUTSIDE SQLite write transactions.

    Intended to run right after ``_open_lead_session`` commits and ``session_guard`` acquires the
    new Lead session lock (before ``codex app-server`` spawns), ONLY when ``thread_id is None``
    (post-rotation), ``not repair_of_session_id``, no active dialogue/repair, and size >= threshold.
    """
    agents_root = store.sessions_root.with_suffix('.agents')
    if not agents_root.is_dir():
        return {'reset': False, 'bytes': 0}
    try:
        allowed_sid = None
        target_agent_id = None
        if session is not None:
            if getattr(session, 'thread_id', None) is not None or getattr(session, 'repair_of_session_id', ''):
                return {'reset': False, 'bytes': 0}
            allowed_sid = getattr(session, 'session_id', None)
            target_agent_id = getattr(session, 'agent_id', None)
        indices = _collect_safety_indices(store, evidence, task_id=task_id)
        for _, agent, _ in store._repo.list_collection('agents'):
            if agent.get('task_id') != task_id or agent.get('lane') != 'conductor':
                continue
            if target_agent_id is not None and agent.get('agent_id') != target_agent_id:
                continue
            if agent.get('thread_id') is not None:
                continue  # Never touch an active or resumable dialogue/finalization thread.
            if allowed_sid is not None and agent.get('active_session_id') != allowed_sid:
                continue
            aid = agent['agent_id']
            reason = _agent_safety_block_reason(
                store, evidence, agent,
                agent_sessions=indices['sessions_by_agent'].get(aid, []),
                pending_format_agent_ids=indices['pending_format_agent_ids'],
                pending_format_lanes=indices['pending_format_lanes'],
                unsettled_dialogue_agent_ids=indices['unsettled_dialogue_agent_ids'],
                dialogue_lock_paths=indices['dialogue_locks_by_agent'].get(aid, []),
                recovery_confirmed_session_ids=indices['recovery_confirmed_session_ids'],
                failed_unconfirmed_session_ids=indices['failed_unconfirmed_session_ids'],
                allowed_active_session_id=allowed_sid,
            )
            if reason is not None:
                continue
            return reset_lead_rotated_runtime(agents_root, agent['agent_dir'], threshold_bytes=threshold_bytes)
        return {'reset': False, 'bytes': 0}
    except Exception:
        return {'reset': False, 'bytes': 0}


def _iter_runtime_dirs_on_disk(agents_root: Path) -> list[Path]:
    """Discover ``<agents_root>/<product>/<owner>/<agent>/.codex-runtime`` without following symlinks."""
    found: list[Path] = []
    if not agents_root.is_dir() or agents_root.is_symlink():
        return found
    resolved_root = agents_root.resolve()
    stack = [(resolved_root, 0)]
    while stack:
        current, depth = stack.pop()
        if depth > 4:
            continue
        try:
            with os.scandir(current) as entries:
                for entry in entries:
                    try:
                        if entry.is_symlink() or not entry.is_dir(follow_symlinks=False):
                            continue
                        if entry.name == RUNTIME_DIR_NAME:
                            found.append(Path(entry.path))
                        elif depth < 4:
                            stack.append((Path(entry.path), depth + 1))
                    except OSError:
                        continue
        except OSError:
            continue
    return found


def _iter_session_scratch_entries(sessions_root: Path, task_sessions: list[dict], *,
                                  products_by_task: dict[str, str]) -> list[tuple[dict, Path]]:
    """Return ``(session_row, scratch_dir)`` for contained non-symlink ``tmp`` and ``work-*`` dirs."""
    found: list[tuple[dict, Path]] = []
    if not sessions_root.is_dir() or sessions_root.is_symlink():
        return found
    resolved_root = sessions_root.resolve()
    for row in task_sessions:
        task_id = row.get('task_id')
        session_id = row.get('session_id')
        product_id = products_by_task.get(task_id or '')
        if not (task_id and session_id and product_id):
            continue
        session_dir = resolved_root / product_id / task_id / session_id
        if not session_dir.is_dir() or session_dir.is_symlink():
            continue
        try:
            with os.scandir(session_dir) as entries:
                for entry in entries:
                    if entry.is_symlink() or not entry.is_dir(follow_symlinks=False):
                        continue
                    if entry.name == 'tmp' or entry.name.startswith('work-'):
                        candidate = Path(entry.path)
                        if _is_contained_dir(resolved_root, candidate) is not None:
                            found.append((row, candidate))
        except OSError:
            continue
    return found


def _measure_sessions_scratch(sessions_root: Path) -> int:
    if not sessions_root.is_dir() or sessions_root.is_symlink():
        return 0
    total = 0
    resolved_root = sessions_root.resolve()
    stack = [(resolved_root, 0)]
    while stack:
        current, depth = stack.pop()
        if depth > 4:
            continue
        try:
            with os.scandir(current) as entries:
                for entry in entries:
                    try:
                        if entry.is_symlink() or not entry.is_dir(follow_symlinks=False):
                            continue
                        if depth == 3 and (entry.name == 'tmp' or entry.name.startswith('work-')):
                            b, _ = _dir_usage(Path(entry.path))
                            total += b
                        elif depth < 3:
                            stack.append((Path(entry.path), depth + 1))
                    except OSError:
                        continue
        except OSError:
            continue
    return total


def measure_workspace_storage(store, evidence) -> dict:
    """Read-only per-bucket workspace storage telemetry for ``operations doctor``."""
    db_path = Path(store._repo.path)
    agents_root = store.sessions_root.with_suffix('.agents')
    sessions_root = Path(store.sessions_root)
    sources_root = db_path.with_suffix('.sources')
    backups_root = db_path.with_suffix('.backups')
    reports_root = store.sessions_root.with_suffix('.reports')
    evidence_root = Path(evidence.root) if evidence is not None else db_path.parent / 'evidence'

    agents_bytes, agents_files = _dir_usage(agents_root)
    runtime_dirs = _iter_runtime_dirs_on_disk(agents_root)
    sqlite_bytes = 0
    bloated_sqlite_count = 0
    legacy_layout_agents = 0
    isolated_layout_agents = 0
    for rdir in runtime_dirs:
        if _has_isolated_codex_home(rdir):
            isolated_layout_agents += 1
        else:
            legacy_layout_agents += 1
        state_dir = rdir / 'state'
        if state_dir.is_dir() and not state_dir.is_symlink():
            sb, _ = _dir_usage(state_dir)
            sqlite_bytes += sb
            if sb >= BLOATED_SQLITE_THRESHOLD_BYTES:
                bloated_sqlite_count += 1

    sessions_bytes, sessions_files = _dir_usage(sessions_root)
    sessions_scratch_bytes = _measure_sessions_scratch(sessions_root)
    sources_bytes, sources_files = _dir_usage(sources_root)
    evidence_bytes, evidence_files = _dir_usage(evidence_root)
    backups_bytes, backups_files = _dir_usage(backups_root)
    reports_bytes, reports_files = _dir_usage(reports_root)

    db_bytes = 0
    for candidate in (
        db_path,
        Path(f'{db_path}-wal'),
        Path(f'{db_path}-shm'),
        db_path.with_suffix('.ids.sqlite'),
        Path(f"{db_path.with_suffix('.ids.sqlite')}-wal"),
        Path(f"{db_path.with_suffix('.ids.sqlite')}-shm"),
    ):
        if candidate.is_file() and not candidate.is_symlink():
            try:
                db_bytes += candidate.stat(follow_symlinks=False).st_size
            except OSError:
                pass

    total_bytes = (
        agents_bytes + sessions_bytes + sources_bytes + evidence_bytes
        + db_bytes + backups_bytes + reports_bytes
    )
    return {
        'total_workspace_bytes': total_bytes,
        'buckets': {
            'plumb_agents': {
                'path': str(agents_root),
                'bytes': agents_bytes,
                'files': agents_files,
                'runtime_dirs': len(runtime_dirs),
                'sqlite_state_bytes': sqlite_bytes,
                'bloated_sqlite_count': bloated_sqlite_count,
                'legacy_layout_agents': legacy_layout_agents,
                'isolated_layout_agents': isolated_layout_agents,
            },
            'plumb_sessions': {
                'path': str(sessions_root),
                'bytes': sessions_bytes,
                'files': sessions_files,
                'scratch_bytes': sessions_scratch_bytes,
            },
            'plumb_sources': {'path': str(sources_root), 'bytes': sources_bytes, 'files': sources_files},
            'evidence': {'path': str(evidence_root), 'bytes': evidence_bytes, 'files': evidence_files},
            'plumb_db': {'path': str(db_path), 'bytes': db_bytes},
            'plumb_backups': {'path': str(backups_root), 'bytes': backups_bytes, 'files': backups_files},
            'plumb_reports': {'path': str(reports_root), 'bytes': reports_bytes, 'files': reports_files},
        },
    }


def _classify_agent_prune(
    store,
    collection: str,
    agent: dict,
    *,
    is_isolated: bool,
    task,
    task_id: str | None,
    irrevocable_task_ids: set[str],
    work_orders_by_id: dict[str, dict],
    replaced_by_task: dict[str, set[str]],
    pending_format_lanes: set[str],
    state_only: bool,
    include_blocked: bool,
) -> tuple[str | None, str | None, str | None]:
    """Return ``(mode, category, skip_reason)`` for a single DB-owned agent."""
    is_conductor = agent.get('lane') == 'conductor' or collection == 'conversation_agents'
    if not is_isolated:
        # Legacy pre-fix layout: only state/ + logs/ live here; rollouts are in host CODEX_HOME.
        return 'state_only', 'legacy_backfill_cache', None
    if state_only:
        if task is not None and task.status == _TASK_RUNNING:
            return None, None, 'running_task_isolated_agent'
        return 'state_only', 'state_cache', None
    if task is not None and task_id in irrevocable_task_ids:
        return ('state_only', 'conductor_cache', None) if is_conductor else ('full', 'terminal_task_agent', None)
    if task is not None and task.status == _TASK_BLOCKED and include_blocked:
        return ('state_only', 'conductor_cache', None) if is_conductor else ('full', 'blocked_task_agent', None)
    if task is not None and task.status in (_TASK_PAUSED, _TASK_BLOCKED):
        return 'state_only', 'paused_or_blocked_cache', None
    if collection == 'conversation_agents':
        return 'state_only', 'conversation_cache', None

    lane = agent.get('lane') or ''
    wo_row = work_orders_by_id.get(lane)
    wo_settled = False
    if lane.startswith('format:'):
        if lane in pending_format_lanes:
            return None, None, 'pending_format_repair'
        wo_settled = True
    elif wo_row is not None and task_id:
        wo_status = wo_row.get('status')
        if wo_status == _TASK_COMPLETED:
            wo_settled = True
        elif wo_status == _TASK_CANCELLED and (
            lane in replaced_by_task.get(task_id, set())
            or wo_row.get('wait_reason') == 'exploratory_wait_closed_on_goal_verified'
            or _operator_stopped(store, task_id)
        ):
            wo_settled = True
    if wo_settled:
        return 'full', 'settled_work_order_agent', None
    return None, None, 'active_task_resumable_agent'


def _reverify_agent_before_delete(
    store,
    evidence,
    resolved_agents_root: Path,
    item: dict,
    *,
    state_only: bool,
    include_blocked: bool,
) -> tuple[bool, str | None]:
    """Re-read fresh DB and lock state right before deleting to eliminate scan-to-delete TOCTOU."""
    collection = item.get('collection')
    aid = item.get('agent_id')
    if collection is None or aid is None:
        # Orphan directory: re-verify zero live workspace activity and still absent from DB.
        if _has_live_workspace_activity(store):
            return False, 'live_workspace_activity'
        runtime_path = (Path(item['agent_dir']).resolve() / RUNTIME_DIR_NAME).resolve()
        if runtime_path in _all_db_known_runtime_dirs(store):
            return False, 'claimed_during_scan'
        return True, None

    loaded = store._repo.load(collection, aid)
    if loaded is None:
        return False, 'agent_removed_during_scan'
    fresh_agent = loaded[0]
    task_id = fresh_agent.get('task_id')
    fresh_task_stored = store.load_task(task_id) if task_id else None
    fresh_task = fresh_task_stored.record if fresh_task_stored is not None else None
    irrevocable_ids = (
        {task_id} if (fresh_task is not None and is_irrevocably_terminal_task(store, fresh_task)) else set()
    )
    runtime_dir = _contained_runtime_dir(resolved_agents_root, fresh_agent.get('agent_dir', ''))
    if runtime_dir is None:
        return False, 'runtime_dir_missing'
    is_isolated = _has_isolated_codex_home(runtime_dir)
    indices = _collect_safety_indices(store, evidence, task_id=task_id)

    work_orders_by_id = {}
    replaced_by_task: dict[str, set[str]] = {}
    if task_id:
        for row in store.list_work_orders(task_id):
            w = row.record
            work_orders_by_id[w.work_order_id] = {
                'status': w.status, 'wait_reason': getattr(w, 'wait_reason', ''),
            }
            if w.replacement_of:
                replaced_by_task.setdefault(task_id, set()).add(w.replacement_of)

    mode, _cat, skip_reason = _classify_agent_prune(
        store, collection, fresh_agent,
        is_isolated=is_isolated, task=fresh_task, task_id=task_id,
        irrevocable_task_ids=irrevocable_ids,
        work_orders_by_id=work_orders_by_id,
        replaced_by_task=replaced_by_task,
        pending_format_lanes=indices['pending_format_lanes'],
        state_only=state_only,
        include_blocked=include_blocked,
    )
    if skip_reason is not None or mode != item['mode']:
        return False, skip_reason or 'state_changed_during_scan'

    ignore_native_goals = (not is_isolated) or (
        include_blocked and fresh_task is not None and fresh_task.status == _TASK_BLOCKED
    )
    block_reason = _agent_safety_block_reason(
        store, evidence, fresh_agent,
        agent_sessions=indices['sessions_by_agent'].get(aid, []),
        pending_format_agent_ids=indices['pending_format_agent_ids'],
        pending_format_lanes=indices['pending_format_lanes'],
        unsettled_dialogue_agent_ids=indices['unsettled_dialogue_agent_ids'],
        dialogue_lock_paths=indices['dialogue_locks_by_agent'].get(aid, []),
        recovery_confirmed_session_ids=indices['recovery_confirmed_session_ids'],
        failed_unconfirmed_session_ids=indices['failed_unconfirmed_session_ids'],
        ignore_native_goals=ignore_native_goals,
    )
    if block_reason is not None:
        return False, block_reason
    return True, None


def _reverify_scratch_before_delete(store, evidence, session_row: dict) -> bool:
    """Re-verify fresh task/session/lock state right before clearing a P1 scratch dir."""
    task_id = session_row.get('task_id')
    session_id = session_row.get('session_id')
    if not (task_id and session_id):
        return False
    task_stored = store.load_task(task_id)
    if task_stored is None or not is_irrevocably_terminal_task(store, task_stored.record):
        return False
    sess_stored = store.load_session(session_id)
    if sess_stored is None or sess_stored.record.status == _SESSION_RUNNING:
        return False
    indices = _collect_safety_indices(store, evidence, task_id=task_id)
    recovery_ok = session_id in indices['recovery_confirmed_session_ids']
    if session_id in indices['failed_unconfirmed_session_ids'] and not recovery_ok:
        return False
    evidence_root = getattr(evidence, 'root', None)
    if evidence_root is not None and _lock_file_busy(
        SessionRuntime.lock_path_for(evidence_root, task_id, session_id)
    ):
        return False
    if _session_cleanup_unconfirmed(evidence, task_id, session_id, recovery_ok):
        return False
    return True


def _dir_has_entries(target: Path) -> bool:
    try:
        return any(target.iterdir())
    except OSError:
        return False


def prune_workspace_runtime(
    store,
    evidence,
    *,
    apply: bool = False,
    state_only: bool = False,
    include_blocked: bool = False,
    include_session_scratch: bool = False,
) -> dict:
    """Lock-fenced, symlink-safe workspace runtime cleanup (dry-run unless ``apply=True``).

    - Legacy pre-fix agents (no ``codex-home/`` subdir): reclaims disposable ``state/`` + ``logs/``
      cache across all inactive agents (even paused/blocked tasks, since legacy rollouts live in
      host ``CODEX_HOME``).
    - Post-fix isolated agents: full prune on irrevocably terminal tasks (or ``BLOCKED`` when
      ``include_blocked=True``) and settled single-WO / ``format:*`` agents; ``state_only`` on
      ``conductor`` and ``PAUSED``/``BLOCKED`` tasks so dialogue & ``/continue`` remain intact
      (preserving ``state/`` on isolated paused ``native_goal`` agents).
    - Orphan ``.codex-runtime`` dirs on disk without any DB owner: full prune ONLY when no live
      research session, dialogue turn, dispatch, or action exists in the workspace.
    - Optional P1 ``include_session_scratch=True``: clears contents of ``tmp/`` and ``work-*``
      scratch dirs inside ``plumb.sessions/`` ONLY for irrevocably terminal tasks (never touching
      ``out-*``, ``work`` symlinks, ``evidence/``, or ``plumb.db``).
    """
    agents_root = store.sessions_root.with_suffix('.agents')
    sessions_root = Path(store.sessions_root)
    indices = _collect_safety_indices(store, evidence, task_id=None)

    tasks_by_id = {row.record.task_id: row.record for row in store.list_tasks()}
    irrevocable_task_ids = {
        tid for tid, task in tasks_by_id.items() if is_irrevocably_terminal_task(store, task)
    }
    work_orders_by_id = {}
    replaced_by_task: dict[str, set[str]] = {}
    for _, body, _ in store._repo.list_collection('work_orders'):
        wid = body.get('work_order_id')
        tid = body.get('task_id')
        if wid:
            work_orders_by_id[wid] = body
        if tid and body.get('replacement_of'):
            replaced_by_task.setdefault(tid, set()).add(body['replacement_of'])

    planned: list[dict] = []
    skipped: list[dict] = []

    all_agents: list[tuple[str, dict]] = [
        ('agents', body) for _, body, _ in store._repo.list_collection('agents')
    ] + [
        ('conversation_agents', body) for _, body, _ in store._repo.list_collection('conversation_agents')
    ]

    resolved_agents_root = agents_root.resolve() if agents_root.exists() else agents_root
    for collection, agent in all_agents:
        agent_dir = agent.get('agent_dir')
        if not agent_dir:
            continue
        runtime_dir = _contained_runtime_dir(resolved_agents_root, agent_dir)
        if runtime_dir is None:
            continue
        aid = agent.get('agent_id')
        task_id = agent.get('task_id')
        task = tasks_by_id.get(task_id) if task_id else None
        is_isolated = _has_isolated_codex_home(runtime_dir)

        mode, category, skip_reason = _classify_agent_prune(
            store, collection, agent,
            is_isolated=is_isolated, task=task, task_id=task_id,
            irrevocable_task_ids=irrevocable_task_ids,
            work_orders_by_id=work_orders_by_id,
            replaced_by_task=replaced_by_task,
            pending_format_lanes=indices['pending_format_lanes'],
            state_only=state_only,
            include_blocked=include_blocked,
        )
        if skip_reason is not None or mode is None:
            skipped.append({'agent_id': aid, 'task_id': task_id, 'reason': skip_reason or 'ineligible'})
            continue

        ignore_native_goals = (not is_isolated) or (
            include_blocked and task is not None and task.status == _TASK_BLOCKED
        )
        block_reason = _agent_safety_block_reason(
            store, evidence, agent,
            agent_sessions=indices['sessions_by_agent'].get(aid, []),
            pending_format_agent_ids=indices['pending_format_agent_ids'],
            pending_format_lanes=indices['pending_format_lanes'],
            unsettled_dialogue_agent_ids=indices['unsettled_dialogue_agent_ids'],
            dialogue_lock_paths=indices['dialogue_locks_by_agent'].get(aid, []),
            recovery_confirmed_session_ids=indices['recovery_confirmed_session_ids'],
            failed_unconfirmed_session_ids=indices['failed_unconfirmed_session_ids'],
            ignore_native_goals=ignore_native_goals,
        )
        if block_reason is not None:
            skipped.append({'agent_id': aid, 'task_id': task_id, 'reason': block_reason})
            continue

        if mode == 'state_only':
            est_bytes = sum(
                _dir_usage(runtime_dir / sub)[0]
                for sub in ('state', 'logs')
                if (runtime_dir / sub).is_dir() and not (runtime_dir / sub).is_symlink()
            )
            if est_bytes == 0 and not any(
                (runtime_dir / sub).is_dir() for sub in ('state', 'logs')
            ):
                continue
        else:
            est_bytes = _dir_usage(runtime_dir)[0]
        planned.append({
            'collection': collection, 'agent_id': aid, 'task_id': task_id,
            'agent_dir': str(agent_dir), 'mode': mode, 'category': category, 'bytes': est_bytes,
        })

    # Orphan .codex-runtime dirs on disk: refresh DB known paths AFTER scanning disk and
    # skip completely if ANY research session, dialogue turn, dispatch, or action is live.
    on_disk_runtimes = _iter_runtime_dirs_on_disk(agents_root)
    if not _has_live_workspace_activity(store):
        known_runtime_dirs = _all_db_known_runtime_dirs(store)
        for rdir in on_disk_runtimes:
            try:
                resolved_rdir = rdir.resolve()
            except OSError:
                continue
            if resolved_rdir in known_runtime_dirs:
                continue
            est_bytes = _dir_usage(rdir)[0]
            planned.append({
                'collection': None, 'agent_id': None, 'task_id': None,
                'agent_dir': str(rdir.parent), 'mode': 'full',
                'category': 'orphan_runtime_dir', 'bytes': est_bytes,
            })

    reclaimed_bytes = 0
    pruned_agents = 0
    by_category: dict[str, dict[str, int]] = {}
    for item in planned:
        bucket = by_category.setdefault(item['category'], {'count': 0, 'bytes': 0})
        bucket['count'] += 1
        bucket['bytes'] += item['bytes']
        if apply:
            ok_to_delete, recheck_reason = _reverify_agent_before_delete(
                store, evidence, resolved_agents_root, item,
                state_only=state_only, include_blocked=include_blocked,
            )
            if not ok_to_delete:
                skipped.append({
                    'agent_id': item['agent_id'], 'task_id': item['task_id'],
                    'reason': recheck_reason or 'changed_during_scan',
                })
                continue
            res = prune_agent_runtime(
                resolved_agents_root, item['agent_dir'], state_only=(item['mode'] == 'state_only')
            )
            if res['pruned']:
                pruned_agents += 1
                reclaimed_bytes += res['bytes']

    # Optional P1: session scratch cleanup (tmp + work-* ONLY for irrevocably terminal tasks).
    scratch_bytes = 0
    scratch_dirs_count = 0
    scratch_reclaimed_bytes = 0
    scratch_pruned_dirs = 0
    if include_session_scratch and sessions_root.is_dir():
        products_by_task = {tid: task.product_id for tid, task in tasks_by_id.items()}
        safe_terminal_sessions: list[dict] = []
        evidence_root = getattr(evidence, 'root', None)
        for _, body, _ in store._repo.list_collection('sessions'):
            tid = body.get('task_id')
            sid = body.get('session_id')
            if tid not in irrevocable_task_ids or body.get('status') == _SESSION_RUNNING:
                continue
            recovery_ok = bool(sid and sid in indices['recovery_confirmed_session_ids'])
            if sid in indices['failed_unconfirmed_session_ids'] and not recovery_ok:
                continue
            if evidence_root is not None and tid and sid and _lock_file_busy(
                SessionRuntime.lock_path_for(evidence_root, tid, sid)
            ):
                continue
            if tid and sid and _session_cleanup_unconfirmed(evidence, tid, sid, recovery_ok):
                continue
            safe_terminal_sessions.append(body)
        scratch_entries = _iter_session_scratch_entries(
            sessions_root, safe_terminal_sessions, products_by_task=products_by_task
        )
        resolved_sessions_root = sessions_root.resolve()
        for session_row, target in scratch_entries:
            est = _dir_usage(target)[0]
            if est == 0 and not _dir_has_entries(target):
                continue
            scratch_dirs_count += 1
            scratch_bytes += est
            if apply:
                if not _reverify_scratch_before_delete(store, evidence, session_row):
                    continue
                b, _f, ok = _safe_clear_dir_contents(target, expected_root=resolved_sessions_root)
                if ok:
                    scratch_pruned_dirs += 1
                    scratch_reclaimed_bytes += b

    reclaimable_runtime_bytes = sum(item['bytes'] for item in planned)
    return {
        'dry_run': not apply,
        'applied': bool(apply),
        'state_only': bool(state_only),
        'include_blocked': bool(include_blocked),
        'include_session_scratch': bool(include_session_scratch),
        'candidate_agents': len(planned),
        'pruned_agents': pruned_agents if apply else 0,
        'reclaimable_runtime_bytes': reclaimable_runtime_bytes,
        'reclaimed_runtime_bytes': reclaimed_bytes if apply else 0,
        'by_category': by_category,
        'skipped_count': len(skipped),
        'skipped': skipped,
        'session_scratch_candidate_dirs': scratch_dirs_count,
        'session_scratch_pruned_dirs': scratch_pruned_dirs if apply else 0,
        'session_scratch_reclaimable_bytes': scratch_bytes,
        'session_scratch_reclaimed_bytes': scratch_reclaimed_bytes if apply else 0,
        'total_reclaimable_bytes': reclaimable_runtime_bytes + scratch_bytes,
        'total_reclaimed_bytes': (reclaimed_bytes + scratch_reclaimed_bytes) if apply else 0,
        'host_codex_home_untouched': True,
    }
