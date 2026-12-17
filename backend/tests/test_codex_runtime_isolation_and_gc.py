"""Regression suite for per-runtime shadow CODEX_HOME isolation, wrapper guardrails,
symlink-safe runtime GC, workspace storage telemetry, and operations prune-runtime (P0 + P1)."""

from __future__ import annotations

import argparse
import fcntl
import json
import os
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from plumb.cli.workspace import add_workspace_parsers, dispatch_workspace
from plumb.contracts import SessionRequest
from plumb.contracts.executor import CapabilityRequest, FeatureSet
from plumb.executor.app_server import AppServerExecutor, _Runtime
from plumb.executor.app_server_transport import AppServerTransport
from plumb.executor.base import ExecutorError
from plumb.executor.capability_probe import _local_checks
from plumb.executor.codex import CodexError, CodexExecutor
from plumb.executor.codex_environment import (
    CODEX_HOME_HOST_FALLBACK_KEYRING,
    CODEX_HOME_ISOLATED,
    auth_denied_paths,
    inspect_codex_home_mode,
    prepare_isolated_codex_home,
    reconcile_shadow_auth_on_close,
)
from plumb.executor.native_goal_probe_runtime import ProbeRuntime
from plumb.executor.provider import CodexProvider
from plumb.kernel import statuses
from plumb.kernel.agents import AGENTS, finish_agent, prepare_agent
from plumb.kernel.ids import IdSequencer
from plumb.kernel.records import Session, Task, WorkOrder
from plumb.kernel.runtime_failures import confirm_recovery_cleanup, record_failure
from plumb.kernel.store import KernelStore, Stored
from plumb.persistence.agent_runtime_gc import (
    is_irrevocably_terminal_task,
    maybe_reset_rotated_lead_runtime,
    measure_workspace_storage,
    prune_agent_runtime,
    prune_settled_work_order_runtime,
    prune_task_runtimes_on_settle,
    prune_workspace_runtime,
    reset_lead_rotated_runtime,
)
from plumb.persistence.evidence_store import EvidenceStore
from plumb.persistence.repository import Repository
from plumb.persistence.session_runtime import SessionRuntime
from plumb.service.operations import doctor, prune_runtime


def _make_store(root: Path):
    db_path = root / 'plumb.db'
    repo = Repository(db_path)
    store = KernelStore(repo)
    evidence = EvidenceStore(root / 'evidence')
    ids = IdSequencer()
    return store, evidence, ids


def _seed_task_and_work(store: KernelStore, ids: IdSequencer, *, task_status=statuses.RUNNING,
                        work_status=statuses.PENDING, product_id='prod-1', expert_id='vuln_code_exec',
                        research_stage='dag:wave1:static', lane_work=True, wait_reason='',
                        replacement_of=''):
    task_id = ids.mint('task')
    task = Task(
        task_id=task_id, product_id=product_id, goal='audit target',
        scope='authorized', mode='simulation', status=task_status,
    )
    store.save_task(Stored(task, 0))
    work_id = ids.mint('work')
    work = WorkOrder(
        work_order_id=work_id, task_id=task_id, goal='inspect',
        acceptance=('evidence',), expert_id=expert_id, status=work_status,
        research_stage=research_stage, wait_reason=wait_reason,
        replacement_of=replacement_of,
    )
    store.save_work_order(Stored(work, 0))
    return task, work


def _seed_agent_runtime(store: KernelStore, ids: IdSequencer, *, task_id: str, product_id: str = 'prod-1',
                        lane: str, expert_id: str = 'vuln_code_exec', role: str = 'expert',
                        isolated: bool = True, state_bytes: int = 4096, rollout_bytes: int = 1024,
                        thread_id: str | None = 'thr-1', active_session_id: str | None = None,
                        active_dialogue_turn_id: str | None = None, native_goals: dict | None = None,
                        auth_symlink_target: Path | None = None):
    agent_id = ids.mint('agent')
    agents_root = store.sessions_root.with_suffix('.agents')
    agent_dir = (agents_root / product_id / task_id / agent_id).resolve()
    runtime_dir = agent_dir / '.codex-runtime'
    (runtime_dir / 'state').mkdir(parents=True, exist_ok=True)
    (runtime_dir / 'logs').mkdir(parents=True, exist_ok=True)
    (runtime_dir / 'state' / 'state_5.sqlite').write_bytes(b'S' * state_bytes)
    (runtime_dir / 'logs' / 'app.log').write_bytes(b'L' * 256)
    if isolated:
        codex_home = runtime_dir / 'codex-home'
        (codex_home / 'sessions' / '2026' / '12' / '14').mkdir(parents=True, exist_ok=True)
        (codex_home / 'archived_sessions').mkdir(parents=True, exist_ok=True)
        (codex_home / 'sessions' / '2026' / '12' / '14' / f'rollout-{agent_id}.jsonl').write_bytes(
            b'R' * rollout_bytes
        )
        (codex_home / 'config.toml').write_text('model = "gpt-5"\n', encoding='utf-8')
        if auth_symlink_target is not None:
            (codex_home / 'auth.json').symlink_to(auth_symlink_target)
    body = {
        'agent_id': agent_id,
        'task_id': task_id,
        'expert_id': expert_id,
        'role': role,
        'lane': lane,
        'agent_dir': str(agent_dir),
        'thread_id': thread_id,
        'status': 'running' if active_session_id else 'idle',
        'active_session_id': active_session_id,
        'active_dialogue_turn_id': active_dialogue_turn_id,
    }
    if native_goals is not None:
        body['native_goals'] = native_goals
    store._repo.save(AGENTS, agent_id, body, 0)
    return body, agent_dir, runtime_dir


class CodexHomeIsolationTests(unittest.TestCase):
    def test_provider_mode_strict_allowlist_and_immutable_host_config(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            host_home = root / 'host-codex'
            (host_home / 'sessions' / '2026' / '12').mkdir(parents=True)
            (host_home / 'archived_sessions').mkdir(parents=True)
            (host_home / 'skills').mkdir(parents=True)
            (host_home / 'rules').mkdir(parents=True)
            for idx in range(10):
                (host_home / 'sessions' / '2026' / '12' / f'rollout-{idx}.jsonl').write_text('{"x":1}\n')
            (host_home / 'archived_sessions' / 'old.jsonl').write_text('{"old":1}\n')
            (host_home / 'config.toml').write_text('model = "gpt-5"\n', encoding='utf-8')
            (host_home / 'auth.json').write_text('{"token":"host-secret"}\n', encoding='utf-8')
            (host_home / 'models_cache.json').write_text('{"models":[]}\n', encoding='utf-8')
            (host_home / 'history.jsonl').write_text('{"h":1}\n', encoding='utf-8')
            (host_home / 'state_5.sqlite').write_bytes(b'BIGDB')
            (host_home / 'skills' / 'user_skill.md').write_text('do not inherit\n')
            (host_home / 'rules' / 'user.rules').write_text('do not inherit\n')

            provider = CodexProvider('custom', 'https://example.invalid/v1', 'PLUMB_TEST_KEY')
            runtime_dir = root / 'agent-1' / '.codex-runtime'
            env = {
                'CODEX_HOME': str(host_home),
                'PLUMB_CODEX_API_KEY_ENV': 'PLUMB_TEST_KEY',
                'PLUMB_TEST_KEY': 'provider-secret',
                'PLUMB_TASK_SECRET': 'strip-me',
            }
            with mock.patch.dict(os.environ, env, clear=True):
                isolated, info = prepare_isolated_codex_home(
                    runtime_dir,
                    provider=provider,
                    secret_env_names=('PLUMB_TASK_SECRET', 'PLUMB_TEST_KEY'),
                    include_user_config=True,
                )
                self.assertEqual(dict(os.environ), env)

            self.assertTrue(info['isolated'])
            self.assertEqual(info['mode'], CODEX_HOME_ISOLATED)
            self.assertEqual(isolated, (runtime_dir / 'codex-home').resolve())
            # Private empty session dirs (0 host rollouts!)
            self.assertTrue((isolated / 'sessions').is_dir())
            self.assertFalse((isolated / 'sessions').is_symlink())
            self.assertEqual(list((isolated / 'sessions').rglob('*')), [])
            self.assertTrue((isolated / 'archived_sessions').is_dir())
            self.assertFalse((isolated / 'archived_sessions').is_symlink())
            self.assertEqual(list((isolated / 'archived_sessions').rglob('*')), [])
            # config.toml is an atomic copy snapshot (not symlink), host stays immutable
            self.assertTrue((isolated / 'config.toml').is_file())
            self.assertFalse((isolated / 'config.toml').is_symlink())
            (isolated / 'config.toml').write_text('mutated = true\n', encoding='utf-8')
            self.assertEqual((host_home / 'config.toml').read_text(encoding='utf-8'), 'model = "gpt-5"\n')
            # auth.json MUST NOT be projected when CodexProvider is active
            self.assertFalse((isolated / 'auth.json').exists())
            self.assertFalse((isolated / 'auth.json').is_symlink())
            # models_cache copied when provider has no custom catalog; forbidden entries excluded
            self.assertTrue((isolated / 'models_cache.json').is_file())
            for excluded in ('history.jsonl', 'state_5.sqlite', 'skills', 'rules'):
                self.assertFalse((isolated / excluded).exists())
            # Removing host config.toml cleans up stale shadow snapshot on next spawn
            (host_home / 'config.toml').unlink()
            with mock.patch.dict(os.environ, env, clear=True):
                prepare_isolated_codex_home(runtime_dir, provider=provider, include_user_config=True)
            self.assertFalse((isolated / 'config.toml').exists())

    def test_official_file_auth_symlink_oauth_reconcile_and_keyring_fallback(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            host_home = root / 'host-codex'
            host_home.mkdir()
            host_auth = host_home / 'auth.json'
            host_auth.write_text('{"access_token":"orig"}\n', encoding='utf-8')
            runtime_dir = root / 'agent-1' / '.codex-runtime'

            # 1. Official file-auth mode: auth.json is symlinked (NOT copied)
            with mock.patch.dict(os.environ, {'CODEX_HOME': str(host_home)}, clear=True):
                isolated, info = prepare_isolated_codex_home(runtime_dir, provider=None)
            self.assertTrue(info['isolated'])
            shadow_auth = isolated / 'auth.json'
            self.assertTrue(shadow_auth.is_symlink())
            self.assertEqual(shadow_auth.resolve(), host_auth.resolve())

            # Simulate Codex atomic-rename OAuth refresh replacing symlink with regular file
            shadow_auth.unlink()
            shadow_auth.write_text('{"access_token":"rotated"}\n', encoding='utf-8')
            self.assertTrue(reconcile_shadow_auth_on_close(isolated))
            # Shadow token removed; host auth.json NEVER mutated by Plumb
            self.assertFalse(shadow_auth.exists())
            self.assertEqual(host_auth.read_text(encoding='utf-8'), '{"access_token":"orig"}\n')
            # Next prepare re-establishes symlink cleanly
            with mock.patch.dict(os.environ, {'CODEX_HOME': str(host_home)}, clear=True):
                prepare_isolated_codex_home(runtime_dir, provider=None)
            self.assertTrue(shadow_auth.is_symlink())

            # 2. Keyring mode (explicit cli_auth_credentials_store = "keyring") falls back safely
            (host_home / 'config.toml').write_text('cli_auth_credentials_store = "keyring"\n', encoding='utf-8')
            with mock.patch.dict(os.environ, {'CODEX_HOME': str(host_home)}, clear=True):
                resolved, fb_info = prepare_isolated_codex_home(root / 'agent-2' / '.codex-runtime', provider=None)
                mode_report = inspect_codex_home_mode(provider=None)
            self.assertFalse(fb_info['isolated'])
            self.assertEqual(fb_info['mode'], CODEX_HOME_HOST_FALLBACK_KEYRING)
            self.assertEqual(resolved, host_home)
            self.assertEqual(mode_report['effective_mode'], CODEX_HOME_HOST_FALLBACK_KEYRING)
            self.assertIn('remediation', mode_report)

            # 3. OPENAI_API_KEY overrides keyring fallback -> still isolated
            with mock.patch.dict(os.environ, {'CODEX_HOME': str(host_home), 'OPENAI_API_KEY': 'sk-test'}, clear=True):
                isolated3, info3 = prepare_isolated_codex_home(root / 'agent-3' / '.codex-runtime', provider=None)
            self.assertTrue(info3['isolated'])
            self.assertEqual(isolated3, (root / 'agent-3' / '.codex-runtime' / 'codex-home').resolve())

            # 4. Auto mode with missing auth.json falls back safely to host_home (OS keyring may hold login)
            (host_home / 'config.toml').unlink()
            host_auth.unlink()
            with mock.patch.dict(os.environ, {'CODEX_HOME': str(host_home)}, clear=True):
                resolved4, info4 = prepare_isolated_codex_home(root / 'agent-4' / '.codex-runtime', provider=None)
            self.assertFalse(info4['isolated'])
            self.assertEqual(info4['mode'], CODEX_HOME_HOST_FALLBACK_KEYRING)
            self.assertEqual(resolved4, host_home)

    def test_transport_unisolated_close_prunes_state_cache_and_reconciles_auth(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            runtime_dir = root / 'agent-1' / '.codex-runtime'
            state_dir = runtime_dir / 'state'
            state_dir.mkdir(parents=True)
            (state_dir / 'state_5.sqlite').write_bytes(b'X' * 4096)
            request = mock.Mock(resource_lock_fd=None, session_dir=str(root), publish_runtime=mock.Mock())
            transport = AppServerTransport(
                ('codex', 'app-server'), request,
                codex_home=root / 'host',
                isolated_codex_home=None,
                codex_home_info={'isolated': False, 'mode': CODEX_HOME_HOST_FALLBACK_KEYRING},
                runtime_dir=runtime_dir,
            )
            transport.process = mock.Mock(pid=12345, returncode=0)
            transport._close_group = mock.Mock()
            transport.close()
            self.assertFalse(state_dir.exists())
            self.assertEqual(transport.diagnostics['codex_home_mode'], CODEX_HOME_HOST_FALLBACK_KEYRING)

    def test_wrapper_override_guardrail_and_format_repair_ephemeral(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            isolated_home = root / 'agent-1' / '.codex-runtime' / 'codex-home'
            (isolated_home / 'sessions').mkdir(parents=True)
            host_rollout = root / 'host-codex' / 'sessions' / 'rollout-leaked.jsonl'
            host_rollout.parent.mkdir(parents=True)
            host_rollout.write_text('{}\n')

            request = SessionRequest(
                task_id='task-1', session_dir=str(root / 'sess-1'),
                taskpack_path=str(root / 'sess-1' / 'taskpack.json'), prompt='run',
                scope='test', allowed_read_roots=(str(root),),
                agent_id='agent-1', tool_profile='structured',
            )
            transport = AppServerTransport(
                ('codex', 'app-server'), request,
                codex_home=isolated_home, isolated_codex_home=isolated_home,
                codex_home_info={'isolated': True, 'mode': CODEX_HOME_ISOLATED},
                runtime_dir=isolated_home.parent,
            )
            published = []
            transport.publish = published.append
            runtime = _Runtime(transport, request, 'model', enable_native_subagents=False)
            runtime.initialize_info = {'userAgent': 'codex/test'}
            runtime._call = mock.Mock(return_value={'thread': {'id': 'thr-1', 'path': str(host_rollout)}})
            runtime._thread()

            # Production emits warning and marks breach without aborting normal research
            self.assertIsNotNone(runtime.codex_home_breach)
            self.assertEqual(runtime.codex_home_breach['error_kind'], 'codex_home_isolation_breached')
            self.assertEqual(transport.isolation_breach['error_kind'], 'codex_home_isolation_breached')
            self.assertTrue(any(ev.get('phase') == 'isolation-warning' for ev in published))

            # Capability probe _local_checks fails closed on breach!
            checks = []
            with self.assertRaises(ExecutorError) as ctx:
                _local_checks(runtime, checks)
            self.assertEqual(ctx.exception.diagnostics['error_kind'], 'codex_home_isolation_breached')
            self.assertTrue(any(c['check'] == 'codex_home_isolation' and c['status'] == 'failed' for c in checks))

            # Strict env opt-in also fails closed in production
            with mock.patch.dict(os.environ, {'PLUMB_STRICT_CODEX_HOME_ISOLATION': '1'}):
                with self.assertRaises(CodexError) as strict_ctx:
                    runtime._thread()
            self.assertEqual(strict_ctx.exception.diagnostics['error_kind'], 'codex_home_isolation_breached')

            # format_repair sends ephemeral=True on thread/start
            repair_req = SessionRequest(
                task_id='task-1', session_dir=str(root / 'sess-2'),
                taskpack_path=str(root / 'sess-2' / 'taskpack.json'), prompt='fix json',
                scope='test', allowed_read_roots=(str(root),),
                agent_id='agent-fmt', tool_profile='format_repair',
            )
            repair_rt = _Runtime(mock.Mock(), repair_req, 'model', enable_native_subagents=False)
            repair_rt._call = mock.Mock(return_value={'thread': {'id': 'thr-fmt'}})
            repair_rt._thread()
            self.assertIs(repair_rt._call.call_args.args[1]['ephemeral'], True)

    def test_native_goal_agent_dir_binding_and_single_file_legacy_migration(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            host_home = root / 'host-codex'
            (host_home / 'sessions' / '2026' / '12' / '13').mkdir(parents=True)
            (host_home / 'sessions' / '2026' / '12' / '13' / 'rollout-other.jsonl').write_text('{"other":1}\n')
            target_rollout = host_home / 'sessions' / '2026' / '12' / '13' / 'rollout-2026-thr-legacy-99.jsonl'
            target_rollout.write_text('{"thread":"thr-legacy-99"}\n')
            agent_dir = root / 'plumb.agents' / 'prod-1' / 'task-1' / 'agent-9'
            sess_dir = root / 'plumb.sessions' / 'prod-1' / 'task-1' / 'sess-2'
            agent_dir.mkdir(parents=True)
            sess_dir.mkdir(parents=True)
            # Pre-upgrade legacy state_5.sqlite pointing at host CODEX_HOME
            (agent_dir / '.codex-runtime' / 'state').mkdir(parents=True)
            (agent_dir / '.codex-runtime' / 'state' / 'state_5.sqlite').write_bytes(b'LEGACY_HOST_INDEX')
            tp = sess_dir / 'taskpack.json'
            tp.write_text('{}')

            provider = CodexProvider('custom', 'https://example.invalid/v1', 'PLUMB_TEST_KEY')
            captured_transport_kwargs = {}

            def fake_transport(args, req, **kwargs):
                captured_transport_kwargs.update(kwargs)
                return mock.Mock()

            class FakeRuntime:
                def __init__(self, transport, request, model, policy, enable_native_subagents=True):
                    self.request = request
                    self.probe_setup = None

                def run(self, prompt):
                    return SimpleNamespace(output={'ok': True})

            request = SessionRequest(
                task_id='task-1', session_dir=str(sess_dir), taskpack_path=str(tp),
                prompt='resume goal', output_schema={'type': 'object'}, scope='authorized',
                role='expert', allowed_read_roots=(str(sess_dir),), tool_profile='structured',
                agent_id='agent-9', agent_dir=str(agent_dir), thread_id='thr-legacy-99',
                native_goal_resume={'action': 'paused', 'thread_id': 'thr-legacy-99', 'cleanup_confirmed': True},
                capability_request=CapabilityRequest(
                    transport='app-server',
                    features=FeatureSet(
                        required=('native_goal',),
                        parameters=(('native_goal_objective', 'Complete work'),),
                    ),
                ),
            )
            executor = AppServerExecutor('codex', 'gpt-5', provider=provider, _capability_probe=True)
            env = {'CODEX_HOME': str(host_home), 'PLUMB_TEST_KEY': 'secret'}
            with mock.patch.dict(os.environ, env, clear=True), \
                    mock.patch('plumb.executor.app_server.AppServerTransport', side_effect=fake_transport), \
                    mock.patch('plumb.executor.app_server._runtime_type', return_value=FakeRuntime):
                executor.run(request)

            expected_home = (agent_dir / '.codex-runtime' / 'codex-home').resolve()
            self.assertEqual(captured_transport_kwargs['codex_home'], expected_home)
            self.assertEqual(captured_transport_kwargs['isolated_codex_home'], expected_home)
            migrated = list((expected_home / 'sessions').rglob('*.jsonl'))
            self.assertEqual([p.name for p in migrated], ['rollout-2026-thr-legacy-99.jsonl'])
            # Stale legacy state DB cleared so Codex re-indexes inside isolated_home/sessions/
            self.assertFalse((agent_dir / '.codex-runtime' / 'state').exists())

    def test_probe_runtime_isolates_home_and_fails_closed_on_wrapper_breach(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            host_home = root / 'host-codex'
            host_home.mkdir()
            (host_home / 'config.toml').write_text('model = "gpt-5"\n', encoding='utf-8')
            work_dir = root / 'probe-session'
            work_dir.mkdir()
            provider = CodexProvider('custom', 'https://example.invalid/v1', 'PLUMB_TEST_KEY')
            record = {'thread_ids': []}
            with mock.patch.dict(os.environ, {'CODEX_HOME': str(host_home), 'PLUMB_TEST_KEY': 'k'}, clear=True):
                probe = ProbeRuntime(
                    executable='codex', model='gpt-5', provider=provider,
                    root=root / 'probe-root', directory=work_dir, record=record,
                    observer=None, protocol_timeout_s=5.0,
                )
            expected_home = (root / 'probe-root' / 'runtime' / 'codex-home').resolve()
            self.assertEqual(probe.transport.isolated_codex_home, expected_home)
            probe.call = mock.Mock(return_value={
                'thread': {'id': 'thr-p1', 'path': str(host_home / 'sessions' / 'escaped.jsonl')}
            })
            with self.assertRaises(CodexError) as ctx:
                probe.thread('instructions')
            self.assertEqual(ctx.exception.diagnostics['error_kind'], 'codex_home_isolation_breached')

    def test_codex_exec_isolates_home_without_extra_sqlite_flags_and_cleans_up(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            host_home = root / 'host-codex'
            host_home.mkdir()
            (host_home / 'config.toml').write_text('model = "gpt-5"\n', encoding='utf-8')
            (host_home / 'auth.json').write_text('{"token":"secret"}\n', encoding='utf-8')
            sess_dir = root / 'sess-exec'
            sess_dir.mkdir()
            tp = sess_dir / 'taskpack.json'
            tp.write_text('{}')
            provider = CodexProvider('custom', 'https://example.invalid/v1', 'PLUMB_TEST_KEY')
            executor = CodexExecutor('codex', 'gpt-5', provider=provider, _capability_probe=True)
            req = SessionRequest(
                task_id='task-1', session_dir=str(sess_dir), taskpack_path=str(tp),
                prompt='run', output_schema={'type': 'object'}, scope='authorized',
                role='expert', allowed_read_roots=(str(sess_dir),), tool_profile='native_read',
            )
            observed = {}

            def fake_invoke(args, *, cwd, prompt, request, deadline, codex_home=None):
                observed['args'] = args
                observed['codex_home'] = codex_home
                observed['exists_during_run'] = (sess_dir / '.codex-runtime' / 'codex-home').is_dir()
                observed['config_omitted'] = not (codex_home / 'config.toml').exists()
                observed['auth_omitted'] = not (codex_home / 'auth.json').exists()
                raw = '\n'.join((
                    json.dumps({'type': 'item.completed', 'item': {'type': 'agent_message', 'text': '{"ok":true}'}}),
                    json.dumps({'type': 'turn.completed', 'usage': {'input_tokens': 10, 'output_tokens': 5}}),
                )) + '\n'
                return raw, None, {}

            with mock.patch.dict(os.environ, {'CODEX_HOME': str(host_home), 'PLUMB_TEST_KEY': 'k'}, clear=True), \
                    mock.patch('plumb.executor.codex._invoke', side_effect=fake_invoke):
                result = executor.run(req)

            self.assertEqual(result.output, {'ok': True})
            self.assertTrue(observed['exists_during_run'])
            self.assertTrue(observed['config_omitted'])
            self.assertTrue(observed['auth_omitted'])
            self.assertFalse(any('sqlite_home=' in arg or 'log_dir=' in arg for arg in observed['args']))
            # Denied paths include host auth.json
            joined = ' '.join(observed['args'])
            self.assertIn(str(host_home / 'auth.json'), joined)
            # Cleaned up after confirmed exit
            self.assertFalse((sess_dir / '.codex-runtime').exists())

            # Unconfirmed cleanup preserves .codex-runtime
            def failing_invoke(args, *, cwd, prompt, request, deadline, codex_home=None):
                raise CodexError('stuck', cleanup_confirmed=False)

            with mock.patch.dict(os.environ, {'CODEX_HOME': str(host_home), 'PLUMB_TEST_KEY': 'k'}, clear=True), \
                    mock.patch('plumb.executor.codex._invoke', side_effect=failing_invoke):
                with self.assertRaises(CodexError):
                    executor.run(req)
            self.assertTrue((sess_dir / '.codex-runtime').exists())


class AgentRuntimeGCTests(unittest.TestCase):
    def test_symlink_safe_prune_and_containment_guard(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            agents_root = root / 'plumb.agents'
            host_auth = root / 'host-codex' / 'auth.json'
            host_auth.parent.mkdir(parents=True)
            host_auth.write_text('{"secret":"untouched"}\n', encoding='utf-8')

            agent_dir = agents_root / 'prod-1' / 'task-1' / 'agent-1'
            codex_home = agent_dir / '.codex-runtime' / 'codex-home'
            (codex_home / 'sessions').mkdir(parents=True)
            (codex_home / 'auth.json').symlink_to(host_auth)
            (agent_dir / '.codex-runtime' / 'state').mkdir(parents=True)
            (agent_dir / '.codex-runtime' / 'state' / 'state_5.sqlite').write_bytes(b'1' * 2048)

            # Outside path rejected
            outside = root / 'outside' / 'agent-x'
            (outside / '.codex-runtime').mkdir(parents=True)
            res_out = prune_agent_runtime(agents_root, outside, state_only=False)
            self.assertFalse(res_out['pruned'])
            self.assertTrue((outside / '.codex-runtime').exists())

            # Contained prune unlinks symlink without touching host_auth
            res = prune_agent_runtime(agents_root, agent_dir, state_only=False)
            self.assertTrue(res['pruned'])
            self.assertGreaterEqual(res['bytes'], 2048)
            self.assertFalse((agent_dir / '.codex-runtime').exists())
            self.assertTrue(host_auth.is_file())
            self.assertEqual(host_auth.read_text(encoding='utf-8'), '{"secret":"untouched"}\n')

    def test_tier1_and_tier2_safety_gates_and_lead_rotation_reset(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            store, evidence, ids = _make_store(root)

            # 1. Completed work order vs ordinary cancelled work order vs superseded cancelled work order
            task, work_done = _seed_task_and_work(store, ids, task_status=statuses.RUNNING,
                                                  work_status=statuses.COMPLETED)
            work_cancelled_ordinary = WorkOrder(
                work_order_id=ids.mint('work'), task_id=task.task_id, goal='x',
                acceptance=('evidence',), expert_id='vuln_ssrf', status=statuses.CANCELLED,
                research_stage='dag:wave1:static',
            )
            store.save_work_order(Stored(work_cancelled_ordinary, 0))
            work_cancelled_expl = WorkOrder(
                work_order_id=ids.mint('work'), task_id=task.task_id, goal='x',
                acceptance=('evidence',), expert_id='vuln_xxe', status=statuses.CANCELLED,
                research_stage='dag:wave1:static',
                wait_reason='exploratory_wait_closed_on_goal_verified',
            )
            store.save_work_order(Stored(work_cancelled_expl, 0))

            _, _, r_done = _seed_agent_runtime(store, ids, task_id=task.task_id, lane=work_done.work_order_id)
            _, _, r_ord = _seed_agent_runtime(store, ids, task_id=task.task_id,
                                              lane=work_cancelled_ordinary.work_order_id)
            _, _, r_expl = _seed_agent_runtime(store, ids, task_id=task.task_id,
                                               lane=work_cancelled_expl.work_order_id)
            # Active lock prevents pruning even on COMPLETED work order
            work_locked = WorkOrder(
                work_order_id=ids.mint('work'), task_id=task.task_id, goal='x',
                acceptance=('evidence',), expert_id='vuln_sqli', status=statuses.COMPLETED,
                research_stage='dag:wave1:static',
            )
            store.save_work_order(Stored(work_locked, 0))
            agent_locked, _, r_locked = _seed_agent_runtime(store, ids, task_id=task.task_id,
                                                            lane=work_locked.work_order_id)
            sess_locked = Session(
                session_id=ids.mint('sess'), task_id=task.task_id, work_order_id=work_locked.work_order_id,
                role='expert', status=statuses.SESSION_FINISHED, agent_id=agent_locked['agent_id'],
            )
            store.save_session(Stored(sess_locked, 0))
            # Hold the REAL SessionRuntime execution lock (.<session_id>-process.lock)
            with SessionRuntime(evidence, task.task_id, sess_locked.session_id).lock():
                prune_settled_work_order_runtime(store, evidence, task.task_id, work_locked.work_order_id)
                self.assertTrue(r_locked.exists())

            prune_settled_work_order_runtime(store, evidence, task.task_id, work_done.work_order_id)
            prune_settled_work_order_runtime(store, evidence, task.task_id, work_cancelled_ordinary.work_order_id)
            prune_settled_work_order_runtime(store, evidence, task.task_id, work_cancelled_expl.work_order_id)
            self.assertFalse(r_done.exists())
            self.assertTrue(r_ord.exists())   # Ordinary CANCELLED preserved for _requeue_cancelled!
            self.assertFalse(r_expl.exists())  # Exploratory wait closure safely pruned!

            # Verify non-O_CREAT lock check created ZERO stray lock files for sessions without one
            self.assertFalse(SessionRuntime.lock_path_for(evidence.root, task.task_id, 'nonexistent').exists())

            # 2a. BLOCKED task without paused native_goal clears state/logs cache while preserving codex-home/sessions/
            task_blocked, work_b = _seed_task_and_work(store, ids, task_status=statuses.BLOCKED,
                                                       work_status=statuses.BLOCKED)
            _, _, r_blocked = _seed_agent_runtime(
                store, ids, task_id=task_blocked.task_id, lane=work_b.work_order_id,
            )
            # 2b. Isolated agent with paused native_goal preserves BOTH state/ AND codex-home/sessions/
            work_b_ng = WorkOrder(
                work_order_id=ids.mint('work'), task_id=task_blocked.task_id, goal='ng',
                acceptance=('evidence',), expert_id='vuln_xxe', status=statuses.BLOCKED,
                research_stage='dag:wave1:static',
            )
            store.save_work_order(Stored(work_b_ng, 0))
            _, _, r_blocked_ng = _seed_agent_runtime(
                store, ids, task_id=task_blocked.task_id, lane=work_b_ng.work_order_id,
                native_goals={work_b_ng.work_order_id: {'action': 'paused', 'cleanup_confirmed': True}},
            )
            prune_task_runtimes_on_settle(store, evidence, task_blocked.task_id)
            self.assertFalse((r_blocked / 'state').exists())
            self.assertFalse((r_blocked / 'logs').exists())
            self.assertTrue((r_blocked / 'codex-home' / 'sessions').is_dir())
            self.assertEqual(len(list((r_blocked / 'codex-home' / 'sessions').rglob('*.jsonl'))), 1)
            self.assertTrue((r_blocked_ng / 'state').is_dir())
            self.assertTrue((r_blocked_ng / 'codex-home' / 'sessions').is_dir())

            # 3. COMPLETED task prunes expert fully and keeps conductor codex-home/sessions warm
            task_comp, work_c = _seed_task_and_work(store, ids, task_status=statuses.COMPLETED,
                                                    work_status=statuses.COMPLETED)
            _, _, r_exp = _seed_agent_runtime(store, ids, task_id=task_comp.task_id, lane=work_c.work_order_id)
            _, _, r_cond = _seed_agent_runtime(store, ids, task_id=task_comp.task_id,
                                               lane='conductor', expert_id='conductor', role='lead')
            prune_task_runtimes_on_settle(store, evidence, task_comp.task_id)
            self.assertFalse(r_exp.exists())
            self.assertFalse((r_cond / 'state').exists())
            self.assertTrue((r_cond / 'codex-home' / 'sessions').is_dir())

            # 4. Pending substantive_finalization blocks pruning
            task_sf, work_sf = _seed_task_and_work(store, ids, task_status=statuses.COMPLETED,
                                                   work_status=statuses.COMPLETED)
            agent_sf, _, r_sf = _seed_agent_runtime(store, ids, task_id=task_sf.task_id, lane=work_sf.work_order_id)
            store._repo.save('delivery_formats', 'ldel-1', {
                'task_id': task_sf.task_id, 'work_order_id': work_sf.work_order_id,
                'state': 'pending', 'mode': 'substantive_finalization',
                'source_agent_id': agent_sf['agent_id'],
            }, 0)
            prune_task_runtimes_on_settle(store, evidence, task_sf.task_id)
            self.assertTrue(r_sf.exists())

            # 5. Lead rotation resets state + sessions STRICTLY OUTSIDE SQLite transactions
            task_lead, _ = _seed_task_and_work(store, ids, task_status=statuses.RUNNING,
                                               work_status=statuses.RUNNING,
                                               expert_id='conductor', research_stage='planning')
            sess1 = Session(
                session_id=ids.mint('sess'), task_id=task_lead.task_id, work_order_id='',
                role='lead', status=statuses.SESSION_RUNNING,
            )
            store.save_session(Stored(sess1, 0))
            lead_agent = prepare_agent(store, ids, sess1.session_id, 'conductor')
            self.assertEqual(lead_agent['lane'], 'conductor')
            lead_dir = Path(lead_agent['agent_dir'])
            (lead_dir / '.codex-runtime' / 'state').mkdir(parents=True)
            (lead_dir / '.codex-runtime' / 'state' / 'state_5.sqlite').write_bytes(b'D' * 4096)
            (lead_dir / '.codex-runtime' / 'codex-home' / 'sessions').mkdir(parents=True)
            (lead_dir / '.codex-runtime' / 'codex-home' / 'sessions' / 'old.jsonl').write_bytes(b'R' * 4096)
            # Mark thread bound and finish turn 1 (both session record AND agent record)
            a_body, a_rev = store._repo.load(AGENTS, lead_agent['agent_id'])
            store._repo.save(AGENTS, lead_agent['agent_id'], {**a_body, 'thread_id': 'lead-thr-1'}, a_rev)
            s1_stored = store.load_session(sess1.session_id)
            store.save_session(Stored(s1_stored.record.with_status(statuses.SESSION_FINISHED).released(), s1_stored.revision))
            finish_agent(store, sess1.session_id)
            # Start turn 2 inside a transaction -> prepare_agent rotates thread_id to None WITHOUT deleting disk
            sess2 = Session(
                session_id=ids.mint('sess'), task_id=task_lead.task_id, work_order_id='',
                role='lead', status=statuses.SESSION_RUNNING,
            )
            with store.transaction() as tx:
                tx.save_session(Stored(sess2, 0))
                lead_agent2 = prepare_agent(tx, ids, sess2.session_id, 'conductor')
                self.assertIsNone(lead_agent2['thread_id'])
                # Still intact inside transaction (rollback-safe!)
                self.assertTrue((lead_dir / '.codex-runtime' / 'state' / 'state_5.sqlite').is_file())
            # Post-commit outside transaction (as called by workflow/conductor/loop.py under session_guard)
            sess2_saved = store.load_session(sess2.session_id).record
            with SessionRuntime(evidence, task_lead.task_id, sess2_saved.session_id).lock():
                reset_res = maybe_reset_rotated_lead_runtime(
                    store, evidence, task_lead.task_id, session=sess2_saved, threshold_bytes=1024,
                )
            self.assertTrue(reset_res['reset'])
            self.assertFalse((lead_dir / '.codex-runtime' / 'state').exists())
            self.assertEqual(list((lead_dir / '.codex-runtime' / 'codex-home' / 'sessions').iterdir()), [])

    def test_doctor_storage_telemetry_and_prune_runtime_p0_and_p1_cli(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            store, evidence, ids = _make_store(root)
            host_home = root / 'host-codex'
            host_home.mkdir()
            (host_home / 'sessions').mkdir()
            (host_home / 'sessions' / 'user-chat.jsonl').write_text('{"user":1}\n')

            # Legacy pre-fix bloated agent on a PAUSED task (no codex-home/, only state/ + logs/)
            task_paused, work_p = _seed_task_and_work(store, ids, task_status=statuses.PAUSED,
                                                      work_status=statuses.PAUSED)
            _, _, r_legacy = _seed_agent_runtime(
                store, ids, task_id=task_paused.task_id, lane=work_p.work_order_id,
                isolated=False, state_bytes=8192,
            )

            # Completed task with isolated agent + session scratch (tmp/ & work-sess/) + preserved out-sess/
            task_done, work_d = _seed_task_and_work(store, ids, task_status=statuses.COMPLETED,
                                                    work_status=statuses.COMPLETED)
            agent_done, _, r_done = _seed_agent_runtime(
                store, ids, task_id=task_done.task_id, lane=work_d.work_order_id,
                isolated=True, state_bytes=2048, rollout_bytes=2048,
            )
            sess_done = Session(
                session_id=ids.mint('sess'), task_id=task_done.task_id, work_order_id=work_d.work_order_id,
                role='expert', status=statuses.SESSION_FINISHED, agent_id=agent_done['agent_id'],
            )
            store.save_session(Stored(sess_done, 0))
            sess_dir = store.sessions_root / task_done.product_id / task_done.task_id / sess_done.session_id
            (sess_dir / 'tmp').mkdir(parents=True)
            (sess_dir / f'work-{sess_done.session_id}').mkdir(parents=True)
            (sess_dir / 'work').symlink_to(f'work-{sess_done.session_id}', target_is_directory=True)
            (sess_dir / f'out-{sess_done.session_id}').mkdir(parents=True)
            (sess_dir / 'tmp' / 'unpack.bin').write_bytes(b'T' * 4096)
            (sess_dir / f'work-{sess_done.session_id}' / 'decompiled.java').write_bytes(b'W' * 8192)
            (sess_dir / f'out-{sess_done.session_id}' / 'findings.json').write_text('{"keep":true}\n')

            # Orphan .codex-runtime directory on disk with no DB owner
            orphan_rt = store.sessions_root.with_suffix('.agents') / 'prod-1' / 'task-gone' / 'agent-orphan' / '.codex-runtime'
            (orphan_rt / 'state').mkdir(parents=True)
            (orphan_rt / 'state' / 'state_5.sqlite').write_bytes(b'O' * 3072)

            service = SimpleNamespace(
                _store=store,
                _evidence=evidence,
                _ids=ids,
                _kernel=SimpleNamespace(_executor=SimpleNamespace(executable='codex', provider=None)),
            )

            # 1. operations doctor surfaces per-bucket storage & codex_home readiness
            with mock.patch.dict(os.environ, {'CODEX_HOME': str(host_home)}, clear=True):
                doc = doctor(service)
            self.assertIn('storage', doc)
            self.assertIn('codex_home', doc)
            buckets = doc['storage']['buckets']
            self.assertEqual(buckets['plumb_agents']['legacy_layout_agents'], 2)  # r_legacy + orphan_rt
            self.assertEqual(buckets['plumb_agents']['isolated_layout_agents'], 1)
            self.assertGreaterEqual(buckets['plumb_sessions']['scratch_bytes'], 4096 + 8192)
            self.assertEqual(doc['codex_home']['host_sessions_rollouts'], 1)

            # 2. Default prune_runtime is dry-run (deletes NOTHING)
            preview = prune_runtime(service, apply=False, include_session_scratch=True)
            self.assertTrue(preview['dry_run'])
            self.assertFalse(preview['applied'])
            self.assertEqual(preview['pruned_agents'], 0)
            self.assertEqual(preview['candidate_agents'], 3)
            self.assertGreater(preview['reclaimable_runtime_bytes'], 0)
            self.assertGreaterEqual(preview['session_scratch_reclaimable_bytes'], 4096 + 8192)
            self.assertTrue(r_legacy.exists())
            self.assertTrue(r_done.exists())
            self.assertTrue(orphan_rt.exists())
            self.assertTrue((sess_dir / f'work-{sess_done.session_id}' / 'decompiled.java').exists())

            # 3. prune_runtime --apply via CLI parser & dispatch_workspace
            parser = argparse.ArgumentParser()
            sub = parser.add_subparsers(dest='command', required=True)
            add_workspace_parsers(sub)
            parsed = parser.parse_args(['operations', 'prune-runtime', '--apply', '--include-session-scratch'])
            service.prune_runtime = lambda **kw: prune_runtime(service, **kw)
            applied = dispatch_workspace(service, parsed)

            self.assertTrue(applied['applied'])
            self.assertFalse(applied['dry_run'])
            self.assertEqual(applied['pruned_agents'], 3)
            self.assertGreater(applied['reclaimed_runtime_bytes'], 0)
            self.assertEqual(applied['session_scratch_pruned_dirs'], 2)
            self.assertGreaterEqual(applied['session_scratch_reclaimed_bytes'], 4096 + 8192)
            # Legacy cache on PAUSED task, terminal agent, and orphan all cleaned
            self.assertFalse((r_legacy / 'state').exists())
            self.assertFalse(r_done.exists())
            self.assertFalse(orphan_rt.exists())
            # P1 scratch cleared while preserving out-*, work symlink, and host sessions
            self.assertTrue((sess_dir / f'out-{sess_done.session_id}' / 'findings.json').is_file())
            self.assertTrue((sess_dir / 'work').is_symlink())
            self.assertTrue((sess_dir / f'work-{sess_done.session_id}').is_dir())
            self.assertEqual(list((sess_dir / f'work-{sess_done.session_id}').iterdir()), [])
            self.assertEqual(list((sess_dir / 'tmp').iterdir()), [])
            self.assertTrue((host_home / 'sessions' / 'user-chat.jsonl').is_file())
            # Audit receipt recorded
            audits = [b for _, b, _ in store._repo.list_collection('operations_audit')]
            self.assertTrue(any(row['action'] == 'prune_runtime' and row['detail']['applied'] for row in audits))

    def test_cleanup_unconfirmed_blocks_runtime_and_scratch_pruning_and_preserves_blocked_rollouts(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            store, evidence, ids = _make_store(root)

            # 1. Completed task whose session has cleanup_confirmed=False in evidence MUST NOT be pruned
            task_unconf, work_u = _seed_task_and_work(store, ids, task_status=statuses.COMPLETED,
                                                      work_status=statuses.COMPLETED)
            agent_u, _, r_u = _seed_agent_runtime(store, ids, task_id=task_unconf.task_id, lane=work_u.work_order_id)
            sess_u = Session(
                session_id=ids.mint('sess'), task_id=task_unconf.task_id, work_order_id=work_u.work_order_id,
                role='expert', status=statuses.SESSION_BLOCKED, agent_id=agent_u['agent_id'],
            )
            store.save_session(Stored(sess_u, 0))
            SessionRuntime(evidence, task_unconf.task_id, sess_u.session_id).append({
                'phase': 'finished', 'process_group': 99999, 'cleanup_confirmed': False,
            })
            sess_u_dir = store.sessions_root / task_unconf.product_id / task_unconf.task_id / sess_u.session_id
            (sess_u_dir / 'tmp').mkdir(parents=True)
            (sess_u_dir / 'tmp' / 'keep.bin').write_bytes(b'K' * 1024)

            # 2. BLOCKED task with isolated rollouts + scratch: default --apply + --include-session-scratch
            #    MUST clear only state/logs cache and keep both rollouts AND scratch intact!
            task_blk, work_b = _seed_task_and_work(store, ids, task_status=statuses.BLOCKED,
                                                   work_status=statuses.BLOCKED)
            agent_b, _, r_b = _seed_agent_runtime(store, ids, task_id=task_blk.task_id, lane=work_b.work_order_id)
            sess_b = Session(
                session_id=ids.mint('sess'), task_id=task_blk.task_id, work_order_id=work_b.work_order_id,
                role='expert', status=statuses.SESSION_BLOCKED, agent_id=agent_b['agent_id'],
            )
            store.save_session(Stored(sess_b, 0))
            sess_b_dir = store.sessions_root / task_blk.product_id / task_blk.task_id / sess_b.session_id
            (sess_b_dir / f'work-{sess_b.session_id}').mkdir(parents=True)
            (sess_b_dir / f'work-{sess_b.session_id}' / 'resume_artifact.txt').write_text('keep')

            res = prune_workspace_runtime(store, evidence, apply=True, include_session_scratch=True)
            # Unconfirmed cleanup session completely skipped (neither runtime nor scratch touched)
            self.assertTrue(r_u.exists())
            self.assertTrue((sess_u_dir / 'tmp' / 'keep.bin').is_file())
            self.assertTrue(any(row['reason'] == 'session_cleanup_unconfirmed' for row in res['skipped']))
            # BLOCKED task keeps codex-home/sessions/ and work-* scratch, clearing only state/logs
            self.assertFalse((r_b / 'state').exists())
            self.assertTrue((r_b / 'codex-home' / 'sessions').is_dir())
            self.assertEqual(len(list((r_b / 'codex-home' / 'sessions').rglob('*.jsonl'))), 1)
            self.assertTrue((sess_b_dir / f'work-{sess_b.session_id}' / 'resume_artifact.txt').is_file())

    def test_recovery_unblock_dialogue_orphan_fence_format_reuse_and_toctou(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            store, evidence, ids = _make_store(root)

            # 1. P0-2: Pre-confirm_recovery_cleanup blocks pruning; post-confirm_recovery_cleanup unblocks
            #    (covering BOTH expert AND Lead with empty work_order_id!)
            task_rec, work_rec = _seed_task_and_work(store, ids, task_status=statuses.COMPLETED,
                                                     work_status=statuses.COMPLETED)
            agent_exp, _, r_exp = _seed_agent_runtime(store, ids, task_id=task_rec.task_id, lane=work_rec.work_order_id)
            agent_lead, _, r_lead = _seed_agent_runtime(store, ids, task_id=task_rec.task_id,
                                                        lane='conductor', expert_id='conductor', role='lead')
            sess_exp = Session(
                session_id=ids.mint('sess'), task_id=task_rec.task_id, work_order_id=work_rec.work_order_id,
                role='expert', status=statuses.SESSION_BLOCKED, agent_id=agent_exp['agent_id'],
            )
            sess_lead = Session(
                session_id=ids.mint('sess'), task_id=task_rec.task_id, work_order_id='',
                role='lead', status=statuses.SESSION_BLOCKED, agent_id=agent_lead['agent_id'],
            )
            store.save_session(Stored(sess_exp, 0))
            store.save_session(Stored(sess_lead, 0))
            with store.transaction() as tx:
                record_failure(tx, sess_exp, CodexError('dropped', cleanup_confirmed=False), 100.0)
                record_failure(tx, sess_lead, CodexError('dropped', cleanup_confirmed=False), 100.0)
            # Before recovery confirmation: BOTH blocked
            res_before = prune_workspace_runtime(store, evidence, apply=True)
            self.assertTrue(r_exp.exists())
            self.assertTrue((r_lead / 'state').exists())
            self.assertGreaterEqual(
                sum(1 for row in res_before['skipped'] if row['reason'] == 'session_cleanup_unconfirmed'), 2
            )
            # After confirm_recovery_cleanup writes runtime_retry_state: BOTH unblocked!
            with store.transaction() as tx:
                confirm_recovery_cleanup(tx, sess_exp)
                confirm_recovery_cleanup(tx, sess_lead)
            res_after = prune_workspace_runtime(store, evidence, apply=True)
            self.assertFalse(r_exp.exists())
            self.assertFalse((r_lead / 'state').exists())
            self.assertTrue((r_lead / 'codex-home' / 'sessions').is_dir())
            self.assertGreaterEqual(res_after['pruned_agents'], 2)

            # 2. P0-3a: Live dialogue turn blocks orphan pruning even when list_inflight_sessions() is empty!
            orphan_rt = store.sessions_root.with_suffix('.agents') / 'prod-1' / 'conv-1' / 'agent-live-dlg' / '.codex-runtime'
            (orphan_rt / 'state').mkdir(parents=True)
            (orphan_rt / 'state' / 'state_5.sqlite').write_bytes(b'X' * 512)
            store._repo.save('dialogue_runtimes', 'turn-live-1', {
                'turn_id': 'turn-live-1', 'conversation_id': 'conv-1', 'task_id': None,
                'agent_id': 'agent-live-dlg', 'status': 'running', 'cleanup_confirmed': False,
            }, 0)
            prune_workspace_runtime(store, evidence, apply=True)
            self.assertTrue(orphan_rt.exists())  # Protected from false-orphan deletion!
            store._repo.save('dialogue_runtimes', 'turn-live-1', {
                'turn_id': 'turn-live-1', 'conversation_id': 'conv-1', 'task_id': None,
                'agent_id': 'agent-live-dlg', 'status': 'completed', 'cleanup_confirmed': True,
            }, 1)
            prune_workspace_runtime(store, evidence, apply=True)
            self.assertFalse(orphan_rt.exists())

            # 3. P0-3c: Pending delivery_formats blocks pruning format:<ldel_id> across repair retries
            task_fmt, work_fmt = _seed_task_and_work(store, ids, task_status=statuses.RUNNING,
                                                     work_status=statuses.RUNNING)
            agent_fmt, _, r_fmt = _seed_agent_runtime(
                store, ids, task_id=task_fmt.task_id, lane='format:ldel-repair-1',
            )
            sess_fmt = Session(
                session_id=ids.mint('sess'), task_id=task_fmt.task_id, work_order_id=work_fmt.work_order_id,
                role='expert', status=statuses.SESSION_FINISHED, agent_id=agent_fmt['agent_id'],
            )
            store.save_session(Stored(sess_fmt, 0))
            store._repo.save('delivery_formats', 'ldel-repair-1', {
                'task_id': task_fmt.task_id, 'work_order_id': work_fmt.work_order_id,
                'logical_delivery_id': 'ldel-repair-1', 'state': 'pending', 'mode': 'format_repair',
            }, 0)
            prune_settled_work_order_runtime(
                store, evidence, task_fmt.task_id, work_fmt.work_order_id, session_id=sess_fmt.session_id
            )
            self.assertTrue(r_fmt.exists())  # Preserved while format repair is still pending!
            # Once settled -> pruned cleanly
            store._repo.save('delivery_formats', 'ldel-repair-1', {
                'task_id': task_fmt.task_id, 'work_order_id': work_fmt.work_order_id,
                'logical_delivery_id': 'ldel-repair-1', 'state': 'accepted', 'mode': 'format_repair',
            }, 1)
            prune_settled_work_order_runtime(
                store, evidence, task_fmt.task_id, work_fmt.work_order_id, session_id=sess_fmt.session_id
            )
            self.assertFalse(r_fmt.exists())

            # 4. P1-3 & P2-2: --state-only skips isolated RUNNING task agents; FAILED requires operator_stopped
            task_run, work_r = _seed_task_and_work(store, ids, task_status=statuses.RUNNING,
                                                   work_status=statuses.RUNNING)
            _, _, r_run_iso = _seed_agent_runtime(store, ids, task_id=task_run.task_id, lane=work_r.work_order_id)
            res_so = prune_workspace_runtime(store, evidence, apply=True, state_only=True)
            self.assertTrue((r_run_iso / 'state').is_dir())
            self.assertTrue(any(row['reason'] == 'running_task_isolated_agent' for row in res_so['skipped']))

            task_fail, _ = _seed_task_and_work(store, ids, task_status=statuses.FAILED, work_status=statuses.BLOCKED)
            self.assertFalse(is_irrevocably_terminal_task(store, task_fail))
            store.append_decision(ids.mint('op'), {
                'by': 'operator', 'task_id': task_fail.task_id, 'disposition': 'stopped',
            })
            self.assertTrue(is_irrevocably_terminal_task(store, task_fail))

            # 5. P1-3: Corrupt evidence receipt fails closed instead of crashing prune
            task_corrupt, work_cr = _seed_task_and_work(store, ids, task_status=statuses.COMPLETED,
                                                        work_status=statuses.COMPLETED)
            agent_cr, _, r_cr = _seed_agent_runtime(store, ids, task_id=task_corrupt.task_id, lane=work_cr.work_order_id)
            sess_cr = Session(
                session_id=ids.mint('sess'), task_id=task_corrupt.task_id, work_order_id=work_cr.work_order_id,
                role='expert', status=statuses.SESSION_FINISHED, agent_id=agent_cr['agent_id'],
            )
            store.save_session(Stored(sess_cr, 0))
            bad_blob = evidence.root / task_corrupt.task_id / f'{sess_cr.session_id}-process-finished.blob'
            bad_blob.parent.mkdir(parents=True, exist_ok=True)
            bad_blob.write_text('{not valid json', encoding='utf-8')
            res_cr = prune_workspace_runtime(store, evidence, apply=True)
            self.assertTrue(r_cr.exists())
            self.assertTrue(any(row['reason'] == 'session_cleanup_unconfirmed' for row in res_cr['skipped']))

            # 6. P0-3b: Scan-to-delete TOCTOU — if an agent becomes active mid-scan, apply=True skips it!
            task_race, work_race = _seed_task_and_work(store, ids, task_status=statuses.COMPLETED,
                                                       work_status=statuses.COMPLETED)
            agent_race, _, r_race = _seed_agent_runtime(
                store, ids, task_id=task_race.task_id, lane=work_race.work_order_id
            )

            def _activate_mid_scan(_root):
                body, rev = store._repo.load(AGENTS, agent_race['agent_id'])
                store._repo.save(AGENTS, agent_race['agent_id'], {**body, 'active_session_id': 'sess-just-started'}, rev)
                return []

            with mock.patch('plumb.persistence.agent_runtime_gc._iter_runtime_dirs_on_disk', side_effect=_activate_mid_scan):
                res_race = prune_workspace_runtime(store, evidence, apply=True)
            self.assertTrue(r_race.exists())
            self.assertTrue(any(row['agent_id'] == agent_race['agent_id'] and row['reason'] == 'active_session'
                                for row in res_race['skipped']))


if __name__ == '__main__':
    unittest.main()
