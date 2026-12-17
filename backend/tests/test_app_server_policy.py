"""App-server uses the same filtered configuration home as its capability identity."""

import json
from pathlib import Path
import os
import tempfile
import tomllib
import unittest
from unittest import mock

from plumb.contracts.app_server import AppServerPolicy
from plumb.executor.app_server_transport import AppServerTransport
from plumb.runtime_config import RuntimeConfigError, apply_model_config, load_runtime_config


class AppServerPolicyTest(unittest.TestCase):
    def test_workspace_config_loads_protocol_policy_and_rejects_removed_home_switch(self):
        with tempfile.TemporaryDirectory() as directory:
            workspace = Path(directory)
            settings = {'initialize_timeout_s': 120, 'rpc_timeout_s': 45, 'max_starting': 5}
            path = workspace / 'plumb.json'
            path.write_text(json.dumps({'models': {'app_server': settings}}))
            config = load_runtime_config(workspace, environ={})
            environment = {}
            apply_model_config(config, environment)
            self.assertEqual(environment['PLUMB_CODEX_APP_SERVER_INITIALIZE_TIMEOUT_S'], '120')
            self.assertEqual(environment['PLUMB_CODEX_APP_SERVER_RPC_TIMEOUT_S'], '45')
            self.assertEqual(environment['PLUMB_CODEX_APP_SERVER_MAX_STARTING'], '5')
            self.assertEqual(AppServerPolicy.from_env(environment).as_dict(), settings)
            self.assertNotIn('PLUMB_CODEX_APP_SERVER_ISOLATED_CODEX_HOME', environment)
            path.write_text(json.dumps({'models': {'app_server': {
                **settings, 'isolated_codex_home': True}}}))
            with self.assertRaisesRegex(RuntimeConfigError, 'app_server accepts'):
                load_runtime_config(workspace, environ={})

    def test_transport_inherits_selected_home_and_filters_task_secrets(self):
        with tempfile.TemporaryDirectory() as directory:
            agent_dir = Path(directory) / 'agent-1'
            current_home = Path(directory) / 'codex-home'
            current_home.mkdir()
            request = mock.Mock(
                resource_lock_fd=None,
                session_dir=str(Path(directory) / 'sess-1'),
                agent_dir=str(agent_dir),
                secret_env_names=('PLUMB_SECRET_NOT_FOR_CHILD', 'PLUMB_TEST_TRANSPORT_KEY'),
            )
            transport = AppServerTransport(('codex', 'app-server'), request)
            transport._start_reader = mock.Mock()
            transport.publish = mock.Mock()
            transport.write = mock.Mock()
            original = {'CODEX_HOME': str(current_home),
                'PLUMB_CODEX_API_KEY_ENV': 'PLUMB_TEST_TRANSPORT_KEY',
                'PLUMB_TEST_TRANSPORT_KEY': 'controlled-transport-value',
                'PLUMB_SECRET_NOT_FOR_CHILD': 'not-forwarded',
            }
            with mock.patch.dict(os.environ, original, clear=True), mock.patch(
                'plumb.executor.app_server_transport.subprocess.Popen'
            ) as popen:
                transport.start()
                self.assertEqual(dict(os.environ), original)
            environment = popen.call_args.kwargs['env']
            self.assertEqual(environment['CODEX_HOME'], str(current_home.resolve()))
            self.assertNotIn('PLUMB_SECRET_NOT_FOR_CHILD', environment)
            self.assertEqual(environment['PLUMB_TEST_TRANSPORT_KEY'], 'controlled-transport-value')
            self.assertEqual(popen.call_args.kwargs['cwd'], request.session_dir)
            self.assertFalse((agent_dir / '.codex-runtime' / 'codex-home').exists())
            popen.assert_called_once()

    def test_transport_passes_explicit_isolated_codex_home_without_mutating_environ(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            current_home = root / 'host-codex-home'
            current_home.mkdir()
            isolated_home = root / 'agent-1' / '.codex-runtime' / 'codex-home'
            isolated_home.mkdir(parents=True)
            request = mock.Mock(
                resource_lock_fd=None,
                session_dir=str(root / 'sess-1'),
                agent_dir=str(root / 'agent-1'),
                secret_env_names=('PLUMB_SECRET_NOT_FOR_CHILD', 'PLUMB_TEST_TRANSPORT_KEY'),
            )
            transport = AppServerTransport(
                ('codex', 'app-server'), request,
                codex_home=isolated_home, isolated_codex_home=isolated_home,
            )
            transport._start_reader = mock.Mock()
            transport.publish = mock.Mock()
            transport.write = mock.Mock()
            original = {
                'CODEX_HOME': str(current_home),
                'PLUMB_CODEX_API_KEY_ENV': 'PLUMB_TEST_TRANSPORT_KEY',
                'PLUMB_TEST_TRANSPORT_KEY': 'controlled-transport-value',
                'PLUMB_SECRET_NOT_FOR_CHILD': 'not-forwarded',
            }
            with mock.patch.dict(os.environ, original, clear=True), mock.patch(
                'plumb.executor.app_server_transport.subprocess.Popen'
            ) as popen:
                transport.start()
                self.assertEqual(dict(os.environ), original)
            environment = popen.call_args.kwargs['env']
            self.assertEqual(environment['CODEX_HOME'], str(isolated_home))
            self.assertNotIn('PLUMB_SECRET_NOT_FOR_CHILD', environment)
            self.assertEqual(environment['PLUMB_TEST_TRANSPORT_KEY'], 'controlled-transport-value')

    def test_inherited_home_mcp_entries_are_disabled_and_runtime_paths_stay_separate(self):
        from plumb.executor.app_server import _build_args

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            user = root / 'codex-home' / 'config.toml'
            project = root / 'project' / '.codex' / 'config.toml'
            for path, name in ((user, 'user_fixture'), (project, 'project_fixture')):
                path.parent.mkdir(parents=True)
                path.write_text(f'[mcp_servers.{name}]\ncommand = "controlled-never-run"\n')
            originals = {path: path.read_bytes() for path in (user, project)}
            environment = {'CODEX_HOME': str(user.parent)}
            with mock.patch.dict(os.environ, environment, clear=True), \
                    mock.patch.object(Path, 'is_file', lambda path: path in originals):
                args = _build_args('codex', ('/read/root',), 'expert', None,
                    runtime_dir=root / 'runtime', tool_profile='structured', cwd=project.parent.parent)
                self.assertEqual(dict(os.environ), environment)
            settings = dict(item for arg in args if '=' in arg for item in tomllib.loads(arg).items())
            self.assertEqual(settings['mcp_servers'], {
                'user_fixture': {'command': '/bin/true', 'enabled': False},
                'project_fixture': {'command': '/bin/true', 'enabled': False},
            })
            self.assertEqual(settings['sqlite_home'], str(root / 'runtime' / 'state'))
            self.assertEqual(settings['log_dir'], str(root / 'runtime' / 'logs'))
            self.assertIn('--strict-config', args)
            self.assertNotIn('--ignore-user-config', args)
            self.assertEqual({path: path.read_bytes() for path in originals}, originals)

    def test_disabled_mcp_settings_preserves_http_vs_stdio_transport(self):
        from plumb.executor.tool_profiles import disabled_mcp_settings

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            codex_home = root / 'codex-home'
            codex_home.mkdir()
            config_file = codex_home / 'config.toml'
            config_file.write_text(
                '[mcp_servers.producthunt]\n'
                'url = "https://mcp.producthunt.com/mcp"\n\n'
                '[mcp_servers."dotted.http"]\n'
                'url = "https://example.invalid/mcp"\n\n'
                '[mcp_servers.local_stdio]\n'
                'command = "npx"\n'
                'args = ["-y", "demo"]\n'
            )
            with mock.patch.dict(os.environ, {'CODEX_HOME': str(codex_home)}, clear=True), \
                    mock.patch.object(Path, 'is_file', lambda path: path == config_file):
                raw_settings = disabled_mcp_settings(cwd=root / 'workspace')
            self.assertEqual(len(raw_settings), 1)
            parsed = tomllib.loads(raw_settings[0])
            self.assertEqual(parsed['mcp_servers'], {
                'producthunt': {'url': 'https://disabled.invalid', 'enabled': False},
                'dotted.http': {'url': 'https://disabled.invalid', 'enabled': False},
                'local_stdio': {'command': '/bin/true', 'enabled': False},
            })

    def test_config_paths_excludes_default_home_dot_codex_when_codex_home_is_redirected(self):
        from plumb.executor.tool_profiles import config_paths, disabled_mcp_settings

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            fake_home = root / 'home'
            default_dot_codex = fake_home / '.codex' / 'config.toml'
            default_dot_codex.parent.mkdir(parents=True)
            default_dot_codex.write_text(
                '[mcp_servers.producthunt]\nurl = "https://mcp.producthunt.com/mcp"\n'
            )
            custom_home = root / 'custom-codex-home'
            custom_home.mkdir()
            repo_dir = fake_home / 'work' / 'repo'
            (repo_dir / '.git').mkdir(parents=True)
            sub_dir = repo_dir / 'nested'
            sub_dir.mkdir()
            nongit_dir = fake_home / 'Desktop' / 'scratch'
            nongit_dir.mkdir(parents=True)

            # 1. Custom CODEX_HOME + git repo under $HOME: must NOT pick up $HOME/.codex/config.toml
            env_custom = {'HOME': str(fake_home), 'CODEX_HOME': str(custom_home)}
            with mock.patch.dict(os.environ, env_custom, clear=True):
                self.assertNotIn(default_dot_codex, config_paths(cwd=sub_dir, include_requirements=False))
                self.assertEqual(disabled_mcp_settings(cwd=sub_dir), ())
                # 2. Custom CODEX_HOME + non-git dir under $HOME: must ALSO skip $HOME/.codex/config.toml
                self.assertNotIn(default_dot_codex, config_paths(cwd=nongit_dir, include_requirements=False))
                self.assertEqual(disabled_mcp_settings(cwd=nongit_dir), ())

            # 3. Default CODEX_HOME (unset -> $HOME/.codex): MUST include $HOME/.codex/config.toml
            env_default = {'HOME': str(fake_home)}
            with mock.patch.dict(os.environ, env_default, clear=True):
                self.assertIn(default_dot_codex, config_paths(cwd=sub_dir, include_requirements=False))
                parsed = tomllib.loads(disabled_mcp_settings(cwd=sub_dir)[0])
                self.assertEqual(parsed['mcp_servers'], {
                    'producthunt': {'url': 'https://disabled.invalid', 'enabled': False},
                })

    def test_strict_config_error_and_capability_probe_preserve_mcp_stderr_detail(self):
        from plumb.executor.app_server import _extract_stderr_error_detail, _looks_like_strict_config_error
        from plumb.executor.base import ExecutorError
        from plumb.executor.capability_probe import _run_probe

        stderr = 'Error: url is not supported for stdio\nin `mcp_servers.producthunt`\n'
        self.assertTrue(_looks_like_strict_config_error('closed', stderr))
        self.assertTrue(_looks_like_strict_config_error('closed', 'Error: invalid transport\nin `mcp_servers.foo`\n'))
        self.assertEqual(
            _extract_stderr_error_detail(stderr),
            'url is not supported for stdio (in `mcp_servers.producthunt`)',
        )

        receipt = {
            'transport': 'app-server', 'profile': 'format_repair', 'host_tools': [],
            'features': [], 'native_subagents': False,
        }
        request = mock.Mock(tool_profile='format_repair', dynamic_tools=())
        provider = mock.Mock(base_url='http://127.0.0.1:9')
        observer = mock.Mock(metrics_snapshot=mock.Mock(return_value=[]))
        fake_error = ExecutorError(
            'Codex app-server failed during initialize: url is not supported for stdio (in `mcp_servers.producthunt`)',
            diagnostics={
                'phase': 'initialize',
                'process_started': True,
                'turn_start_attempted': False,
                'turn_id_observed': False,
                'error_kind': 'executor_config_invalid',
                'stderr': stderr,
            },
        )
        fake_cm = mock.MagicMock()
        fake_cm.__enter__.return_value = (observer, 'http://127.0.0.1:9999/v1')
        fake_cm.__exit__.return_value = False
        with mock.patch('plumb.executor.capability_probe.observe_provider', return_value=fake_cm), \
                mock.patch('plumb.executor.capability_probe.replace', return_value=provider), \
                mock.patch('plumb.executor.capability_probe.AppServerExecutor') as mock_exec, \
                mock.patch('plumb.executor.capability_probe._summarize_probe', side_effect=lambda r, *a, **kw: r):
            mock_exec.return_value.run.side_effect = fake_error
            result = _run_probe(receipt, request, provider, [], [], 'codex', 'GLM-5.3', mock.Mock())
        self.assertIn('url is not supported for stdio', result['reason'])
        self.assertEqual(result['failure_code'], 'executor_config_invalid')
        self.assertIn('mcp_servers.producthunt', result['executor_diagnostics']['stderr_excerpt'])


    def test_missing_rollout_resumes_with_fresh_thread(self):
        from plumb.contracts import SessionRequest
        from plumb.executor.app_server import _Runtime
        from plumb.executor.app_server_transport import RpcError
        from plumb.executor.tool_profiles import tool_contract

        request = SessionRequest(
            task_id='task-1', session_dir='/var/plumb/session',
            taskpack_path='/var/plumb/session/taskpack.json', prompt='run',
            scope='test', allowed_read_roots=('/var/plumb/session',),
            thread_id='missing-thread', prior_tool_contract=tool_contract(SessionRequest(
                task_id='task-1', session_dir='/var/plumb/session',
                taskpack_path='/var/plumb/session/taskpack.json', prompt='run',
                scope='test', tool_profile='structured', dynamic_tools=(),
                capability_request=None)),
            agent_id='agent-1', tool_profile='structured',
        )
        runtime = _Runtime(mock.Mock(), request, 'model', enable_native_subagents=False)
        missing = RpcError('thread/resume', {
            'code': -32000, 'message': 'no rollout found for thread id missing-thread'})
        runtime._call = mock.Mock(side_effect=(missing, {'thread': {'id': 'new-thread'}}))
        runtime._thread()
        self.assertEqual([call.args[0] for call in runtime._call.call_args_list],
                         ['thread/resume', 'thread/start'])
        self.assertEqual(runtime.state.thread_id, 'new-thread')
        self.assertFalse(runtime.state.resumed_thread)
        self.assertIn('ephemeral', runtime._call.call_args_list[1].args[1])


if __name__ == '__main__':
    unittest.main()
