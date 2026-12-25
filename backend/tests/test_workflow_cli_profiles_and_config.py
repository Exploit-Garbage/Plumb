"""Pure control-plane CLI routing, workflow profile persistence, and DAG profile wiring tests.

Intentionally contains ZERO knowledge-base imports so capability filters can never exclude it.
Covers R02, R18, Section 5.1, and WF-01..WF-04.
"""

from __future__ import annotations

import io
import json
import os
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from plumb.cli.main import main as cli_main
from plumb.cli.terminal import prompt_arguments
from plumb.cli.terminal_chat import ChatController
from plumb.contracts.io_registry import PortType
from plumb.contracts.workflow_profiles import (
    CANONICAL_WORKFLOW_PROFILES,
    WORKFLOW_PROFILE_ALIASES,
    WORKFLOW_PROFILE_CHOICES,
    normalize_workflow_profile,
)
from plumb.kernel.port_bus import list_packets
from plumb.service.dialogue_action_start import GRANT_FIELDS, action_settings
from plumb.service.facade import build_service
from plumb.workflow.dag_engine import ensure_task_port_bus, maybe_auto_dispatch_extractor_after_deploy


class WorkflowCliProfilesAndConfigTests(unittest.TestCase):
    def test_r02_executor_subcommand_not_hijacked_by_prefix_preparser(self):
        commands = {
            'start', 'start-research', 'executor', 'status', 'report', 'trace',
            'verify-delivery', 'knowledge-supply', 'chat',
        }
        # Subcommand-owned --profile all / structured MUST NOT be consumed by terminal pre-parser!
        self.assertIsNone(prompt_arguments(['executor', 'check', '--profile', 'all'], commands, input_stream=io.StringIO()))
        self.assertIsNone(prompt_arguments(['executor', 'status', '--profile', 'structured'], commands, input_stream=io.StringIO()))
        self.assertIsNone(prompt_arguments(
            ['--workspace', '/tmp/ws', 'executor', 'check', '--profile', 'all'],
            commands,
            input_stream=io.StringIO(),
        ))
        self.assertIsNone(prompt_arguments(
            ['executor', 'status', '--workspace', '/tmp/ws', '--profile', 'structured'],
            commands,
            input_stream=io.StringIO(),
        ))

        with tempfile.TemporaryDirectory() as ws:
            out = io.StringIO()
            rc = cli_main(['executor', 'status', '--workspace', ws, '--profile', 'structured'], out=out)
            # Reached executor status cleanly (never rejected by argparse with exit code 2!)
            self.assertNotEqual(rc, 2, out.getvalue())
            payload = json.loads(out.getvalue())
            self.assertEqual(payload['workspace'], str(Path(ws).resolve()))
            self.assertEqual(payload['profiles'][0]['profile'], 'structured')

    def test_r18_all_7_workflow_profile_names_accepted_and_persisted_on_empty_workspace(self):
        self.assertEqual(len(CANONICAL_WORKFLOW_PROFILES), 5)
        self.assertEqual(len(WORKFLOW_PROFILE_ALIASES), 2)
        self.assertEqual(len(WORKFLOW_PROFILE_CHOICES), 7)

        for raw_name in WORKFLOW_PROFILE_CHOICES:
            expected_canonical = normalize_workflow_profile(raw_name)
            captured = {}
            fake_svc = SimpleNamespace(
                start_research=lambda **kw: (captured.update(kw) or {'task_id': 't-1', 'status': 'running'}),
                shutdown_worker=lambda **_kw: None,
            )
            out = io.StringIO()
            rc = cli_main(
                ['start', '--profile', raw_name, '--scope', '/src', '--goal', 'audit'],
                service_factory=lambda _a: fake_svc,
                out=out,
            )
            self.assertEqual(rc, 0, f'main() rejected profile {raw_name}: {out.getvalue()}')
            self.assertEqual(captured.get('workflow_profile'), expected_canonical)

        # Empty workspace + explicit --profile whitebox_source_audit -> first /config persists workflow_profile!
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp) / 'empty_ws'
            ws.mkdir()
            src_dir = Path(tmp) / 'src_repo'
            src_dir.mkdir()
            terminal = SimpleNamespace(
                _service=lambda: SimpleNamespace(pending_interaction_cards=lambda *_a, **_kw: ()),
                service=None,
                settings=None,
                profile=ws / 'terminal.json',
                args=SimpleNamespace(
                    workspace=str(ws),
                    product='default',
                    workflow_profile='whitebox_source_audit',
                ),
                effective_workflow_profile=lambda cur='': normalize_workflow_profile(
                    'whitebox_source_audit' or cur
                ),
            )
            ctrl = ChatController(terminal)
            ctrl.conversation = {'conversation_id': 'conv-empty', 'task_id': None, 'messages': []}
            ctrl.save_configuration_roots(str(src_dir))
            self.assertIsNotNone(terminal.settings)
            self.assertEqual(terminal.settings.workflow_profile, 'whitebox_source_audit')
            saved = json.loads((ws / 'terminal.json').read_text(encoding='utf-8'))
            self.assertEqual(saved.get('workflow_profile'), 'whitebox_source_audit')

    def test_wf01_to_wf04_dialogue_grant_cli_override_extractor_guard_and_wave0_bootstraps(self):
        # WF-01: GRANT_FIELDS accepts workflow_profile without raising unknown authorization fields!
        self.assertIn('workflow_profile', GRANT_FIELDS)

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            src_dir = root / 'target_src'
            src_dir.mkdir()
            (src_dir / 'app.py').write_text('def handle(): pass\n', encoding='utf-8')
            svc = build_service(
                db_path=root / 'wf.db',
                evidence_root=root / 'evidence',
                executor=SimpleNamespace(),
                product_id='demo-prod',
            )
            self.addCleanup(svc._store._repo.close)
            self.addCleanup(svc._ids.close)

            # WF-01: action_settings accepts workflow_profile (incl. aliases) without raising unknown fields!
            validated = action_settings(svc, {
                'scope': 'whitebox audit',
                'read_roots': [str(src_dir)],
                'workflow_profile': 'full_deep_audit',
            })
            self.assertEqual(validated['workflow_profile'], 'full_closed_source_deploy')

            # WF-02: Explicit CLI/settings workflow_profile MUST beat ambient PLUMB_WORKFLOW_PROFILE env var!
            with patch.dict(os.environ, {'PLUMB_WORKFLOW_PROFILE': 'live_target_fast_verify'}, clear=False):
                started = svc.start(
                    scope='whitebox audit',
                    goal='Audit whitebox codebase',
                    read_roots=(str(src_dir),),
                    workflow_profile='whitebox_source_audit',
                )
            tid = started['task_id']
            pkts = list_packets(svc._store, tid, port_type=PortType.EXTRACTED_TREE)
            self.assertEqual(len(pkts), 1)
            self.assertIn('source_readable', pkts[0].capabilities)

            # WF-03: maybe_auto_dispatch_extractor_after_deploy MUST NOT dispatch extractor on whitebox/live/binary/blind!
            dispatched_wo = maybe_auto_dispatch_extractor_after_deploy(
                svc._store, svc._ids, tid,
            )
            self.assertIsNone(dispatched_wo)

            # WF-04: Wave-0 deterministic bootstrap work orders exist across whitebox, binary, blind & live profiles!
            wos_whitebox = svc._store.list_work_orders(tid)
            self.assertTrue(
                any(wo.record.expert_id == 'api_extractor' for wo in wos_whitebox),
                [wo.record.expert_id for wo in wos_whitebox],
            )

            bin_dir = root / 'bin_target'
            bin_dir.mkdir()
            (bin_dir / 'target.elf').write_bytes(b'\x7fELF\x02\x01\x01\x00' + b'\x00' * 32)
            bin_task = svc.start(
                scope='binary audit',
                goal='Audit native ELF binary',
                read_roots=(str(bin_dir),),
                workflow_profile='native_binary_firmware',
            )
            wos_bin = svc._store.list_work_orders(bin_task['task_id'])
            self.assertTrue(
                any(wo.record.expert_id == 'vuln_mem_primitive' for wo in wos_bin),
                [wo.record.expert_id for wo in wos_bin],
            )
            self.assertIsNone(
                maybe_auto_dispatch_extractor_after_deploy(svc._store, svc._ids, bin_task['task_id']),
            )

            # verifier_only_blind_triage without host-verified live env MUST stay fail-closed
            # (never fabricate service_ready=True), and auto-dispatch dynamic_prober once verified!
            from plumb.contracts.environment import COLLECTION as ENV_COLLECTION
            from plumb.workflow.dag_engine import register_dag_research
            blind_task = svc.start(
                scope='blind verify',
                goal='Verify remote web target',
                read_roots=(),
                workflow_profile='verifier_only_blind_triage',
            )
            self.assertEqual(svc._store.list_work_orders(blind_task['task_id']), [])
            self.assertIsNone(
                maybe_auto_dispatch_extractor_after_deploy(svc._store, svc._ids, blind_task['task_id']),
            )
            svc._store._repo.save(
                ENV_COLLECTION,
                blind_task['task_id'],
                {
                    'task_id': blind_task['task_id'],
                    'status': 'ready',
                    'service_ready': True,
                    'needs_reverify': False,
                    'protocol': 'http',
                    'server_address': 'http://127.0.0.1:18080',
                },
                0,
            )
            register_dag_research(
                store=svc._store,
                evidence=svc._evidence,
                ids=svc._ids,
                task_id=blind_task['task_id'],
                workflow_profile='verifier_only_blind_triage',
                manifest={
                    'artifacts': [],
                    'inputs': [],
                    'workflow_profile': 'verifier_only_blind_triage',
                    'seed_candidates': [
                        {'point_id': 'ext-001', 'entry_point': 'GET /api/exec', 'vuln_class': 'rce'},
                    ],
                },
            )
            wos_blind = svc._store.list_work_orders(blind_task['task_id'])
            self.assertTrue(
                any(wo.record.expert_id == 'dynamic_prober' for wo in wos_blind),
                [wo.record.expert_id for wo in wos_blind],
            )
            self.assertIsNone(
                maybe_auto_dispatch_extractor_after_deploy(svc._store, svc._ids, blind_task['task_id']),
            )

            # WF-B4: verifier_only_blind_triage started via svc.start() enables streaming dynamic verification
            from plumb.workflow.dag_engine import is_streaming_dynamic_verification_enabled
            blind_direct = svc.start(
                scope='blind direct',
                goal='Direct blind verify',
                read_roots=(),
                workflow_profile='verifier_only_blind_triage',
            )
            self.assertTrue(is_streaming_dynamic_verification_enabled(svc._store, blind_direct['task_id']))

            # WF-B1: start_research with artifacts + explicit profile under ambient PLUMB_WORKFLOW_PROFILE
            # MUST NOT crash in import_artifacts or get hijacked by ambient whitebox_source_audit!
            pkg_file = src_dir / 'pkg.jar'
            pkg_file.write_bytes(b'PK\x03\x04dummy-package')
            with patch.dict(os.environ, {'PLUMB_WORKFLOW_PROFILE': 'whitebox_source_audit'}, clear=False):
                res_full = svc.start_research(
                    scope='full audit',
                    goal='Full closed-source audit',
                    read_roots=(str(src_dir),),
                    artifacts=[{'path': str(pkg_file), 'artifact_type': 'jar', 'version': '1.0'}],
                    workflow_profile='full_closed_source_deploy',
                    bootstrap=True,
                )
                res_noboot = svc.start_research(
                    scope='noboot audit',
                    goal='No bootstrap audit',
                    read_roots=(str(src_dir),),
                    workflow_profile='whitebox_source_audit',
                    bootstrap=False,
                )
            wos_full = [wo.record.expert_id for wo in svc._store.list_work_orders(res_full['task_id'])]
            self.assertIn('extractor', wos_full)
            self.assertNotIn('api_extractor', wos_full)
            self.assertEqual(svc._store.list_work_orders(res_noboot['task_id']), [])

            # WF-B2: register_dag_research with non-empty read_roots MUST bootstrap surface_mapper for
            # live_target_fast_verify (NOT extractor) and [] for unready verifier_only_blind_triage (NOT extractor)!
            live_t = svc.start(
                scope='live fast',
                goal='Fast verify live HTTP app',
                read_roots=(str(src_dir),),
                workflow_profile='live_target_fast_verify',
                _initialize_materials=False,
            )
            svc._store._repo.save(
                ENV_COLLECTION,
                live_t['task_id'],
                {
                    'task_id': live_t['task_id'],
                    'status': 'ready',
                    'service_ready': True,
                    'needs_reverify': False,
                    'protocol': 'http',
                    'server_address': 'http://127.0.0.1:18081',
                },
                0,
            )
            register_dag_research(
                store=svc._store,
                evidence=svc._evidence,
                ids=svc._ids,
                task_id=live_t['task_id'],
                workflow_profile='live_target_fast_verify',
                bootstrap=True,
            )
            wos_live = [wo.record.expert_id for wo in svc._store.list_work_orders(live_t['task_id'])]
            self.assertEqual(wos_live, ['surface_mapper'])

            unready_blind = svc.start(
                scope='unready blind',
                goal='Blind verify with read_roots',
                read_roots=(str(src_dir),),
                workflow_profile='verifier_only_blind_triage',
                _initialize_materials=False,
            )
            register_dag_research(
                store=svc._store,
                evidence=svc._evidence,
                ids=svc._ids,
                task_id=unready_blind['task_id'],
                workflow_profile='verifier_only_blind_triage',
                bootstrap=True,
            )
            self.assertEqual(svc._store.list_work_orders(unready_blind['task_id']), [])


if __name__ == '__main__':
    unittest.main()
