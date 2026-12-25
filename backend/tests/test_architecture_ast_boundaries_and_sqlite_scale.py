"""Phase 4 regression tests: AST layer boundaries, SQLite scaling, and offline verifier."""

from __future__ import annotations

import ast
from contextlib import closing
import io
import json
from pathlib import Path
import sqlite3
import tempfile
import unittest
from unittest.mock import patch

from plumb.cli.main import main as cli_main
from plumb.contracts.delivery import CoverageItem, Delivery
from plumb.contracts.executor import SessionResult, UsageRecord
from plumb.kernel import gates, statuses
from plumb.kernel.clock import ManualClock
from plumb.kernel.delivery_record import append_delivery
from plumb.kernel.ids import IdSequencer
from plumb.kernel.lease import LeaseManager
from plumb.kernel.records import Session, Task, WorkOrder
from plumb.kernel.store import KernelStore, Stored, store_read_scope
from plumb.persistence.evidence_store import EvidenceStore
from plumb.persistence.repository import (
    MIN_SQLITE_VERSION,
    RECOMMENDED_SQLITE_VERSION,
    Repository,
    sqlite_health_status,
)
from plumb.verifier import validate_knowledge_supply_contracts, verify_delivery_directory


SRC_ROOT = Path(__file__).resolve().parents[1] / 'src' / 'plumb'
FORBIDDEN_UPPER_LAYERS = ('plumb.workflow', 'plumb.service', 'plumb.cli', 'plumb.api')


class ArchitectureAstBoundariesAndSqliteScaleTests(unittest.TestCase):
    @staticmethod
    def _resolve_import_from(py_file: Path, node: ast.ImportFrom) -> str:
        rel_parts = list(py_file.relative_to(SRC_ROOT.parent).with_suffix('').parts)
        if rel_parts and rel_parts[-1] == '__init__':
            rel_parts.pop()
        if node.level > 0:
            base = rel_parts[: max(0, len(rel_parts) - node.level)]
            if node.module:
                return '.'.join([*base, node.module])
            return '.'.join(base)
        return node.module or ''

    def test_zero_reverse_imports_in_contracts_persistence_kernel_runtime_boot_and_verifier(self):
        violations: list[str] = []

        def _scan_file(py_file: Path, banned: tuple[str, ...]) -> None:
            tree = ast.parse(py_file.read_text(encoding='utf-8'), filename=str(py_file))
            for node in ast.walk(tree):
                if isinstance(node, ast.ImportFrom):
                    resolved = self._resolve_import_from(py_file, node)
                    if resolved.startswith(banned):
                        violations.append(f'{py_file.relative_to(SRC_ROOT)}:{node.lineno} imports {resolved}')
                    for alias in node.names:
                        candidate = f'{resolved}.{alias.name}' if resolved else alias.name
                        if candidate.startswith(banned):
                            violations.append(f'{py_file.relative_to(SRC_ROOT)}:{node.lineno} imports {candidate}')
                elif isinstance(node, ast.Import):
                    for alias in node.names:
                        if alias.name.startswith(banned):
                            violations.append(f'{py_file.relative_to(SRC_ROOT)}:{node.lineno} imports {alias.name}')
                elif isinstance(node, ast.Call):
                    fn_name = (
                        node.func.id if isinstance(node.func, ast.Name)
                        else node.func.attr if isinstance(node.func, ast.Attribute)
                        else ''
                    )
                    if fn_name in ('import_module', '__import__') and node.args:
                        first = node.args[0]
                        if isinstance(first, ast.Constant) and isinstance(first.value, str) and first.value.startswith(banned):
                            violations.append(f'{py_file.relative_to(SRC_ROOT)}:{node.lineno} dynamic-imports {first.value}')

        for plane in ('contracts', 'persistence', 'kernel'):
            for py_file in sorted((SRC_ROOT / plane).rglob('*.py')):
                _scan_file(py_file, FORBIDDEN_UPPER_LAYERS)

        for single_file, banned in (
            (SRC_ROOT / 'runtime_boot.py', ('plumb.cli', 'plumb.api')),
            (SRC_ROOT / 'verifier.py', FORBIDDEN_UPPER_LAYERS),
            (SRC_ROOT / 'service' / 'ui_stream.py', ('plumb.cli', 'plumb.api')),
        ):
            _scan_file(single_file, banned)

        self.assertEqual(violations, [], 'Reverse imports violated plane boundaries:\n' + '\n'.join(violations))

    def test_zero_unfiltered_list_events_calls_anywhere_no_except_exemption(self):
        unfiltered: list[str] = []
        for py_file in sorted(SRC_ROOT.rglob('*.py')):
            source = py_file.read_text(encoding='utf-8')
            tree = ast.parse(source, filename=str(py_file))
            for node in ast.walk(tree):
                if (
                    isinstance(node, ast.Call)
                    and isinstance(node.func, ast.Attribute)
                    and node.func.attr == 'list_events'
                    and not node.keywords
                ):
                    unfiltered.append(f'{py_file.relative_to(SRC_ROOT)}:{node.lineno}')

        self.assertEqual(
            unfiltered,
            [],
            'Unfiltered list_events(task_id) calls remain (including except TypeError fallbacks):\n'
            + '\n'.join(unfiltered),
        )

    def test_sqlite_version_policy_and_count_collection(self):
        self.assertEqual(MIN_SQLITE_VERSION, (3, 35, 0))
        self.assertEqual(RECOMMENDED_SQLITE_VERSION, (3, 51, 3))

        with patch.object(sqlite3, 'sqlite_version_info', (3, 45, 1)), \
             patch.object(sqlite3, 'sqlite_version', '3.45.1'):
            older = sqlite_health_status()
            self.assertTrue(older['meets_minimum'])
            self.assertFalse(older['meets_recommended'])
            self.assertIsInstance(older['wal_reset_advisory'], str)
            self.assertIn('3.51.3', older['wal_reset_advisory'])

        with patch.object(sqlite3, 'sqlite_version_info', (3, 55, 0)), \
             patch.object(sqlite3, 'sqlite_version', '3.55.0'):
            modern = sqlite_health_status()
            self.assertTrue(modern['meets_minimum'])
            self.assertTrue(modern['meets_recommended'])
            self.assertIsNone(modern['wal_reset_advisory'])

        with tempfile.TemporaryDirectory() as tmp:
            repo = Repository(Path(tmp) / 'scale.db')
            repo.save('requests', 'req-1', {'task_id': 't-1', 'status': 'queued'}, 0)
            repo.save('requests', 'req-2', {'task_id': 't-1', 'status': 'done'}, 0)
            repo.save('requests', 'req-3', {'task_id': 't-2', 'status': 'queued'}, 0)
            self.assertEqual(repo.count_collection('requests'), 3)
            self.assertEqual(repo.count_collection('requests', task_id='t-1'), 2)
            self.assertEqual(repo.count_collection('requests', status='queued'), 2)
            self.assertEqual(repo.count_collection('requests', task_id='t-1', status='queued'), 1)

    def test_hilo_id_sequencer_batch_preallocation_and_crash_recovery(self):
        with tempfile.TemporaryDirectory() as tmp:
            ids_db = Path(tmp) / 'ids.sqlite'
            seq = IdSequencer(path=ids_db, batch_size=64)
            try:
                minted = [seq.mint('evt') for _ in range(64)]
                self.assertEqual(minted[0], 'evt-1')
                self.assertEqual(minted[-1], 'evt-64')

                with closing(sqlite3.connect(ids_db)) as conn:
                    val_64 = conn.execute("SELECT value FROM counters WHERE prefix='evt'").fetchone()[0]
                self.assertEqual(val_64, 64)

                # Simulate crash after minting evt-5 of the second batch (reserved 65..128)
                self.assertEqual(seq.mint('evt'), 'evt-65')
                with closing(sqlite3.connect(ids_db)) as conn:
                    val_128 = conn.execute("SELECT value FROM counters WHERE prefix='evt'").fetchone()[0]
                self.assertEqual(val_128, 128)
            finally:
                seq.close()

            # Restarting a fresh IdSequencer on ids.sqlite strictly resumes at 129 (zero duplicate IDs!)
            recovered = IdSequencer(path=ids_db, batch_size=64)
            try:
                self.assertEqual(recovered.mint('evt'), 'evt-129')
            finally:
                recovered.close()

    def test_lease_heartbeat_isolation_avoids_session_revision_and_dirty_churn(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo = Repository(Path(tmp) / 'lease.db')
            store = KernelStore(repo)
            clock = ManualClock(1000.0)
            lease_mgr = LeaseManager(store, clock, ttl_s=60.0)

            task = Task('task-lease', 'demo-prod', 'audit', 'authorized', 'simulation')
            store.create_task(task)
            work = WorkOrder('wo-1', task.task_id, 'audit', ('done',), 'extractor', status=statuses.RUNNING)
            store.create_work_order(work)
            sess = Session('sess-1', work.work_order_id, task.task_id, 'expert', status=statuses.SESSION_RUNNING)
            store.create_session(sess)

            granted = lease_mgr.grant(store.load_session('sess-1'), owner='worker-1')
            base_rev = granted.revision
            base_task_ver = repo.task_version(task.task_id)

            cur = granted
            for step in range(1, 6):
                clock.advance(10.0)
                cur = lease_mgr.heartbeat(cur)
                self.assertEqual(cur.record.lease_expires_at, 1000.0 + step * 10.0 + 60.0)

            # Neither sessions row revision nor UI task_version was bumped by heartbeats!
            raw_session_row = repo.load('sessions', 'sess-1')
            self.assertEqual(raw_session_row[1], base_rev)
            self.assertEqual(repo.task_version(task.task_id), base_task_ver)

            # Yet load_session and list_inflight_sessions transparently overlay the latest heartbeat!
            loaded = store.load_session('sess-1')
            self.assertEqual(loaded.record.lease_expires_at, 1110.0)
            inflight = store.list_inflight_sessions()
            self.assertEqual(len(inflight), 1)
            self.assertEqual(inflight[0].record.lease_expires_at, 1110.0)

            # Even after 5 silent in-process heartbeats, an external cross-process write MUST immediately advance task_version!
            with closing(sqlite3.connect(Path(tmp) / 'lease.db')) as ext_conn:
                ext_conn.execute(
                    "INSERT INTO records (collection, id, revision, body) VALUES ('events', 'evt-ext-1', 1, ?)",
                    (json.dumps({'task_id': task.task_id, 'kind': 'plan'}),),
                )
                ext_conn.commit()
            self.assertGreater(repo.task_version(task.task_id), base_task_ver)

            # Phantom-credit race guard: polling task_version() between SQLite commit and _bump_inproc_version()
            # MUST NOT swallow a subsequent cross-process write!
            from plumb.persistence import repository as repo_mod

            orig_bump = repo_mod._bump_inproc_version
            polled_during_commit = []

            def _interleaved_bump(resolved_key, dirty_tasks):
                polled_during_commit.append(repo.task_version(task.task_id))
                orig_bump(resolved_key, dirty_tasks)

            with patch.object(repo_mod, '_bump_inproc_version', side_effect=_interleaved_bump):
                store.append_event('evt-local-1', {'task_id': task.task_id, 'kind': 'plan'})
            self.assertEqual(len(polled_during_commit), 1)
            v_cached = repo.task_version(task.task_id)

            with closing(sqlite3.connect(Path(tmp) / 'lease.db')) as ext_conn2:
                ext_conn2.execute(
                    "INSERT INTO records (collection, id, revision, body) VALUES ('events', 'evt-ext-2', 1, ?)",
                    (json.dumps({'task_id': task.task_id, 'kind': 'plan'}),),
                )
                ext_conn2.commit()
            v_after_ext = repo.task_version(task.task_id)
            self.assertGreater(v_after_ext, v_cached)

            # list_inflight_sessions() uses PK load() per inflight session instead of full session_leases scan
            with patch.object(repo, 'list_collection', wraps=repo.list_collection) as spy_list:
                self.assertEqual(len(store.list_inflight_sessions()), 1)
                lease_scans = [c for c in spy_list.call_args_list if c.args and c.args[0] == 'session_leases']
                self.assertEqual(lease_scans, [])

    def test_work_order_checker_blob_dedup_and_delivery_raw_output_elision(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            repo = Repository(root / 'dedup.db')
            store = KernelStore(repo)
            evidence = EvidenceStore(root / 'evidence')

            task = Task('task-dedup', 'demo-prod', 'audit', 'authorized', 'simulation')
            store.create_task(task)

            large_checker = '# deterministic checker\n' + ('X = "0123456789abcdef"\n' * 1600)
            self.assertGreater(len(large_checker), 30000)

            for idx in (1, 2):
                wo = WorkOrder(
                    f'wo-static-{idx}',
                    task.task_id,
                    'static audit',
                    ('close catalog',),
                    'vuln_code_exec',
                    artifact_contract={
                        'static_audit': {
                            'version': 1,
                            'local_checker_source': large_checker,
                        },
                    },
                )
                store.create_work_order(wo)

            # Only 1 content-addressed blob row stored for both WorkOrders, and raw work_orders JSON is slim (<4KB)!
            self.assertEqual(repo.count_collection('static_checker_blobs'), 1)
            raw_wo_1, _ = repo.load('work_orders', 'wo-static-1')
            self.assertLess(len(json.dumps(raw_wo_1)), 4096)
            self.assertNotIn('local_checker_source', raw_wo_1['artifact_contract']['static_audit'])
            self.assertIn('local_checker_blob_id', raw_wo_1['artifact_contract']['static_audit'])

            # In-memory WorkOrder rehydration preserves local_checker_source 100% identically!
            rehydrated = store.load_work_order('wo-static-1').record
            self.assertEqual(
                rehydrated.artifact_contract['static_audit']['local_checker_source'],
                large_checker,
            )

            # A second independent Repository in the same Python process MUST still persist static_checker_blobs to disk!
            repo_b = Repository(root / 'second_workspace.db')
            store_b = KernelStore(repo_b)
            store_b.create_task(task)
            store_b.create_work_order(WorkOrder(
                'wo-b-1', task.task_id, 'static audit', ('close catalog',), 'vuln_code_exec',
                artifact_contract={'static_audit': {'version': 1, 'local_checker_source': large_checker}},
            ))
            self.assertEqual(repo_b.count_collection('static_checker_blobs'), 1)

            # Delivery raw_output == result.output elides duplicate JSON on disk and restores on read!
            sess = Session('sess-d1', 'wo-static-1', task.task_id, 'expert', status=statuses.SESSION_RUNNING)
            store.create_session(sess)
            delivery_dict = Delivery(
                work_order_id='wo-static-1',
                status='analyzed',
                goal_coverage=(CoverageItem('close catalog', 'met', ('ev-1',), 'verified'),),
            ).as_dict()
            res = SessionResult(task.task_id, delivery_dict, UsageRecord(10, 0, 5, 0.01, True))
            outcome = gates.GateOutcome(gates.ACCEPTED, 'accepted')
            append_delivery(
                store, evidence, 'del-1', rehydrated, sess, outcome, res,
                artifacts=(), raw_output=dict(delivery_dict), paused=False, interrupted=False,
            )
            raw_deliv_on_disk, _ = repo.load('deliveries', 'del-1')
            self.assertTrue(raw_deliv_on_disk.get('raw_output_elided'))
            self.assertIsNone(raw_deliv_on_disk.get('raw_output'))
            self.assertEqual(raw_deliv_on_disk.get('task_id'), task.task_id)

            loaded_delivs = store.list_deliveries_for_work_order('wo-static-1')
            self.assertEqual(len(loaded_delivs), 1)
            self.assertEqual(loaded_delivs[0]['raw_output'], delivery_dict)

    def test_store_read_scope_bypasses_inside_active_transaction(self):
        with tempfile.TemporaryDirectory() as tmp:
            store = KernelStore(Repository(Path(tmp) / 'scope.db'))
            task = Task('task-scope', 'demo-prod', 'audit', 'authorized', 'simulation')
            store.create_task(task)

            with store_read_scope(store, task.task_id):
                cached_before = store.list_work_orders(task.task_id)
                self.assertEqual(cached_before, [])
                with store.transaction() as tx:
                    tx.create_work_order(WorkOrder('wo-tx', task.task_id, 'goal', ('ok',), 'extractor'))
                    in_tx_orders = tx.list_work_orders(task.task_id)
                    self.assertEqual(len(in_tx_orders), 1)
                    live_in_tx = tx.load_task(task.task_id)
                    tx.save_task(Stored(live_in_tx.record.with_status(statuses.RUNNING), live_in_tx.revision))

            after_scope = store.load_task(task.task_id)
            self.assertEqual(after_scope.record.status, statuses.RUNNING)
            self.assertEqual(len(store.list_work_orders(task.task_id)), 1)

    def test_offline_verifier_and_cli_verify_delivery_zero_sqlite(self):
        supply_check = validate_knowledge_supply_contracts()
        self.assertTrue(supply_check['passed'], supply_check['problems'])
        self.assertGreaterEqual(supply_check['checked_experts'], 20)

        with tempfile.TemporaryDirectory() as tmp:
            workspace = Path(tmp)
            valid_dir = workspace / 'valid_extractor'
            valid_dir.mkdir()
            (valid_dir / 'extraction_location.json').write_text(
                json.dumps({
                    'version': 2,
                    'kind': 'materialized_readonly_tree',
                    'extracted_root_abs': str((valid_dir / 'extracted_tree').resolve()),
                    'read_only': True,
                    'file_count': 3,
                }),
                encoding='utf-8',
            )
            (valid_dir / 'analysis_report.md').write_text(
                '# Extraction Report\n\nExtracted 3 source files cleanly.\n',
                encoding='utf-8',
            )

            res_ok = verify_delivery_directory('extractor', valid_dir)
            self.assertTrue(res_ok['passed'], res_ok['problems'])

            out_ok = io.StringIO()
            code_ok = cli_main(
                ['verify-delivery', '--expert', 'extractor', '--dir', str(valid_dir)],
                out=out_ok,
            )
            self.assertEqual(code_ok, 0)
            parsed_ok = json.loads(out_ok.getvalue())
            self.assertTrue(parsed_ok['ok'])

            # Single-cause failure 1: invalid auth_scope ONLY on review_attack_validator (valid trigger_report.md present)
            bad_csv_only = workspace / 'invalid_validator_bad_auth_scope'
            bad_csv_only.mkdir()
            (bad_csv_only / 'trigger_report.md').write_text('# Replay Verdict\n', encoding='utf-8')
            (bad_csv_only / 'trigger_verdicts.csv').write_text(
                'point_id,trigger_result,evidence_ref,auth_scope\n'
                'P-1,yes_on_target,ev-1,bogus_scope\n',
                encoding='utf-8',
            )
            res_csv = verify_delivery_directory('review_attack_validator', bad_csv_only)
            self.assertFalse(res_csv['passed'])
            self.assertIn('auth_scope', '\n'.join(res_csv['problems']))

            # Single-cause failure 2: valid auth_scope CSV, missing dynamic_verification_result.json ONLY
            bad_missing_json = workspace / 'invalid_prober_missing_json'
            bad_missing_json.mkdir()
            (bad_missing_json / 'analysis_report.md').write_text('# Dynamic Probe\n', encoding='utf-8')
            (bad_missing_json / 'trigger_verdicts.csv').write_text(
                'point_id,verdict,auth_scope\nP-1,exists,unauthenticated\n',
                encoding='utf-8',
            )
            out_bad = io.StringIO()
            code_bad = cli_main(
                ['verify-delivery', '--expert', 'dynamic_prober', '--dir', str(bad_missing_json)],
                out=out_bad,
            )
            self.assertEqual(code_bad, 1)
            parsed_bad = json.loads(out_bad.getvalue())
            self.assertFalse(parsed_bad['ok'])
            self.assertIn('dynamic_verification_result.json', '\n'.join(parsed_bad['data']['problems']))

            # Zero SQLite database files created anywhere during offline verification!
            db_files = list(workspace.rglob('*.db')) + list(workspace.rglob('*.sqlite*'))
            self.assertEqual(db_files, [])

    def test_offline_verifier_enforces_semantic_unit_coverage_policy_parity(self):
        with tempfile.TemporaryDirectory() as tmp:
            incomplete_dir = Path(tmp) / 'vuln_code_exec_incomplete'
            incomplete_dir.mkdir()
            # Only 1 of vuln_code_exec's 18 required semantic_unit sub-items -> MUST fail-closed in static_audit_check.py!
            (incomplete_dir / 'coverage_matrix.csv').write_text(
                'coverage_id,baseline_key,baseline_identifier,sub_item_id,row_locator,group_id,'
                'analysis_state,result,trace_ref,class_state,class_reason,evidence_refs,point_ids,'
                'gap_ids,unresolved_reason,makeup_owner,next_step\n'
                'cov-1,route_registry,GET /ping,ce01-os-command-string,App.java:10,,'
                'direct,not_applicable,,other,No command sink present,"[""ev-1""]","[]","[]",,,\n',
                encoding='utf-8',
            )
            (incomplete_dir / 'coverage_reconciliation.json').write_text(
                json.dumps({
                    'schema': 'vuln-static-audit/v1',
                    'declared_summary': {'total_rows': 1, 'candidate_count': 0},
                    'groups': [],
                    'traces': [],
                    'gaps': [],
                }),
                encoding='utf-8',
            )
            (incomplete_dir / 'analysis_report.md').write_text(
                '# Static Audit\n\n```json static-audit-summary\n{"candidate_count": 0}\n```\n',
                encoding='utf-8',
            )
            res = verify_delivery_directory('vuln_code_exec', incomplete_dir)
            self.assertFalse(res['passed'])
            joined = '\n'.join(res['problems'])
            self.assertIn('exec-eval-boundary', joined)

            # CLI knowledge-supply check command validates all 20 checkers & isomorphism offline
            out_ks = io.StringIO()
            code_ks = cli_main(['knowledge-supply', 'check'], out=out_ks)
            self.assertEqual(code_ks, 0)
            self.assertTrue(json.loads(out_ks.getvalue())['ok'])

    def test_store_read_scope_cache_miss_mutation_isolation_and_task_overlays(self):
        from plumb.kernel.delivery_identity import submitted_output
        from plumb.service.work_execution import work_execution_context

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            repo = Repository(root / 'overlay.db')
            store = KernelStore(repo)
            evidence = EvidenceStore(root / 'evidence')
            clock = ManualClock(1000.0)
            lease_mgr = LeaseManager(store, clock, ttl_s=60.0)

            task = Task('task-ov', 'demo-prod', 'audit', 'authorized', 'simulation', status=statuses.RUNNING)
            store.create_task(task)
            wo = WorkOrder('wo-ov', task.task_id, 'audit', ('done',), 'extractor', status=statuses.RUNNING)
            store.create_work_order(wo)
            store.append_event('evt-1', {'task_id': task.task_id, 'kind': 'plan'})
            store.append_decision('op-1', {'task_id': task.task_id, 'by': 'operator', 'note': 'check'})

            # 1) Cache-miss return values must be defensive copies so caller mutations never poison scope cache
            with store_read_scope(store, task.task_id):
                first_orders = store.list_work_orders(task.task_id)
                first_orders.clear()
                self.assertEqual(len(store.list_work_orders(task.task_id)), 1)

                first_events = store.list_events(task.task_id, kinds=('plan',))
                first_events.clear()
                self.assertEqual(len(store.list_events(task.task_id, kinds=('plan',))), 1)

                first_decs = store.list_decisions(task.task_id, author='operator')
                first_decs.clear()
                self.assertEqual(len(store.list_decisions(task.task_id, author='operator')), 1)

            # 2) Long-running format-repair session (>300s) with active session_leases heartbeat keeps lease alive
            src_sess = Session('sess-src', wo.work_order_id, task.task_id, 'expert', status=statuses.SESSION_FINISHED)
            store.create_session(src_sess)
            rep_sess = Session(
                'sess-rep', wo.work_order_id, task.task_id, 'expert',
                status=statuses.SESSION_RUNNING,
                repair_of_session_id='sess-src',
                logical_delivery_id='ld-1',
                delivery_round=1,
                format_revision=1,
            )
            store.create_session(rep_sess)
            granted = lease_mgr.grant(store.load_session('sess-rep'), owner='worker-ov')
            repo.save('delivery_formats', 'ld-1', {
                'task_id': task.task_id,
                'state': 'running',
                'current_session_id': 'sess-rep',
                'source_session_id': 'sess-src',
                'work_order_id': wo.work_order_id,
                'delivery_round': 1,
                'format_revision': 1,
            }, 0)
            cur = granted
            for _ in range(8):
                clock.advance(45.0)  # total +360s (> initial +60s TTL)
                cur = lease_mgr.heartbeat(cur)

            exec_ctx = work_execution_context(store, task.task_id, now=clock.now())
            self.assertGreater(exec_ctx['sessions']['sess-rep']['lease_expires_at'], clock.now())

            # 3) Elided raw_output is restored by list_deliveries_for_task and submitted_output()
            d_out = Delivery(
                work_order_id=wo.work_order_id,
                status='analyzed',
                goal_coverage=(CoverageItem('done', 'met', ('ev-1',), 'ok'),),
            ).as_dict()
            append_delivery(
                store, evidence, 'del-ov', wo, src_sess,
                gates.GateOutcome(gates.ACCEPTED, 'accepted'),
                SessionResult(task.task_id, d_out, UsageRecord(5, 0, 5, 0.0, True)),
                artifacts=(), raw_output=dict(d_out), paused=False, interrupted=False,
            )
            raw_on_disk, _ = repo.load('deliveries', 'del-ov')
            self.assertTrue(raw_on_disk.get('raw_output_elided'))
            self.assertEqual(submitted_output(raw_on_disk, contract_version=3), d_out)
            task_delivs = store.list_deliveries_for_task(task.task_id)
            self.assertEqual(task_delivs[0][1]['raw_output'], d_out)

    def test_r07_dual_allocator_causal_ordering_and_limited_report_recovery(self):
        from plumb.persistence.published_reports import latest_source_report

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            repo = Repository(root / 'causal.db')
            self.addCleanup(repo.close)
            store = KernelStore(repo)
            evidence = EvidenceStore(root / 'evidence')
            seq_a = IdSequencer(root / 'ids.sqlite', batch_size=64)
            seq_b = IdSequencer(root / 'ids.sqlite', batch_size=64)
            self.addCleanup(seq_a.close)
            self.addCleanup(seq_b.close)

            task = Task('task-r07', 'demo', 'audit', 'scope', 'sim', status=statuses.RUNNING)
            store.create_task(task)
            # A gets evt-1..64, B gets evt-65..128; commit order is A1 -> B1 -> A2!
            id_a1 = seq_a.mint('evt')
            id_b1 = seq_b.mint('evt')
            id_a2 = seq_a.mint('evt')
            self.assertLess(int(id_a2.split('-')[1]), int(id_b1.split('-')[1]))

            ev_a1 = evidence.put(
                task.task_id, f'{id_a1}-report', json.dumps({'delivery_id': 'del-a1'}).encode('utf-8'),
                kind='limited_report',
            )
            ev_b1 = evidence.put(
                task.task_id, f'{id_b1}-report', json.dumps({'delivery_id': 'del-b1'}).encode('utf-8'),
                kind='limited_report',
            )
            ev_a2 = evidence.put(
                task.task_id, f'{id_a2}-report', json.dumps({'delivery_id': 'del-a2'}).encode('utf-8'),
                kind='limited_report',
            )
            store.append_event(id_a1, {'task_id': task.task_id, 'kind': 'limited_report',
                                       'evidence_id': ev_a1.id})
            store.append_event(id_b1, {'task_id': task.task_id, 'kind': 'limited_report',
                                       'evidence_id': ev_b1.id})
            store.append_event(id_a2, {'task_id': task.task_id, 'kind': 'limited_report',
                                       'evidence_id': ev_a2.id})

            raw_rows = repo.list_collection('events', task_id=task.task_id)
            self.assertEqual([ev_id for ev_id, _body, _rev in raw_rows], [id_a1, id_b1, id_a2])
            events = store.list_events(task.task_id, kinds=('limited_report',))
            self.assertEqual(
                [body.get('evidence_id') for body in events],
                [ev_a1.id, ev_b1.id, ev_a2.id],
            )
            latest = latest_source_report(store, evidence, task.task_id, kind='limited_report')
            self.assertIsNotNone(latest)
            self.assertEqual(latest['delivery_id'], 'del-a2')

    def test_r08_monotonic_task_version_across_tx_external_commit_and_new_reader_thread(self):
        import threading
        from types import SimpleNamespace
        from plumb.service.facade import PlumbService

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            db_path = root / 'ver.db'
            repo1 = Repository(db_path)
            repo2 = Repository(db_path)
            self.addCleanup(repo1.close)
            self.addCleanup(repo2.close)
            store1 = KernelStore(repo1)
            task = Task('task-r08', 'demo', 'audit', 'scope', 'sim', status=statuses.RUNNING)
            store1.create_task(task)

            v0 = repo1.task_version(task.task_id)
            # 1) Intra-transaction double write MUST advance version monotonically on every save
            with store1.transaction() as tx:
                v_tx0 = tx._repo.task_version(task.task_id)
                tx.append_event('evt-tx-1', {'task_id': task.task_id, 'kind': 'plan'})
                v_tx1 = tx._repo.task_version(task.task_id)
                tx.append_event('evt-tx-2', {'task_id': task.task_id, 'kind': 'plan'})
                v_tx2 = tx._repo.task_version(task.task_id)
                self.assertGreater(v_tx1, v_tx0)
                self.assertGreater(v_tx2, v_tx1)

                # status_digest inside active tx MUST NOT return unchanged=True
                svc = PlumbService.__new__(PlumbService)
                svc._store = store1
                svc._kernel = SimpleNamespace(_product_id='demo')
                svc.status = lambda _tid: {'task_id': _tid, 'status': 'running'}
                dig = svc.status_digest(task.task_id, since_version=v_tx2)
                self.assertFalse(dig.get('unchanged', False))

            v_after_tx = repo1.task_version(task.task_id)
            self.assertGreater(v_after_tx, v0)

            # 2) External handle writes -> fresh reader thread on repo1 MUST observe strictly higher version
            KernelStore(repo2).append_event('evt-ext-1', {'task_id': task.task_id, 'kind': 'plan'})
            thread_ver = []

            def _read_in_fresh_thread():
                thread_ver.append(repo1.task_version(task.task_id))

            t = threading.Thread(target=_read_in_fresh_thread)
            t.start()
            t.join(timeout=5.0)
            self.assertEqual(len(thread_ver), 1)
            self.assertGreater(thread_ver[0], v_after_tx)

    def test_r09_admission_read_scope_masks_in_tx_and_clones_dicts(self):
        from plumb.kernel.impact_basis import admission_read_scope
        from plumb.kernel.session_input import SessionInput

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            repo = Repository(root / 'adm.db')
            self.addCleanup(repo.close)
            store = KernelStore(repo)
            evidence = EvidenceStore(root / 'adm_ev')
            task = Task('task-r09', 'demo', 'audit', 'scope', 'sim', status=statuses.RUNNING)
            store.create_task(task)
            store.create_work_order(WorkOrder('wo-1', task.task_id, 'audit', ('done',), 'extractor', status=statuses.RUNNING))
            store.create_session(Session('s1', 'wo-1', task.task_id, 'expert', status=statuses.SESSION_RUNNING))
            store.append_event('evt-r09-1', {'task_id': task.task_id, 'kind': 'plan', 'tag': 'orig'})
            s_inp = SessionInput(store, evidence, task.task_id, 's1')
            repo.save('conversation_messages', 'msg-1', {
                'message_id': 'msg-1',
                'task_id': task.task_id,
                'role': 'user',
                'agent_id': None,
                'status': 'queued',
                'text': 'focus on auth',
            }, 0)

            with store_read_scope(store, task.task_id), admission_read_scope(store, task.task_id):
                evs1 = store.list_events(task.task_id, kinds=('plan',))
                evs1[0]['tag'] = 'POISONED'
                evs2 = store.list_events(task.task_id, kinds=('plan',))
                self.assertEqual(evs2[0]['tag'], 'orig')

                pend1 = s_inp.pending()
                self.assertEqual(len(pend1), 1)
                pend1[0]['text'] = 'POISONED'
                self.assertEqual(s_inp.pending()[0]['text'], 'focus on auth')

                # Inside nested transaction accessed via original `store`, uncommitted writes MUST be visible!
                with store.transaction():
                    store.append_event('evt-r09-2', {'task_id': task.task_id, 'kind': 'plan', 'tag': 'in_tx'})
                    tx_evs = store.list_events(task.task_id, kinds=('plan',))
                    self.assertEqual(len(tx_evs), 2)
                    repo.save('conversation_messages', 'msg-2', {
                        'message_id': 'msg-2',
                        'task_id': task.task_id,
                        'role': 'user',
                        'agent_id': None,
                        'status': 'queued',
                        'text': 'in-tx note',
                    }, 0)
                    self.assertEqual(len(s_inp.pending()), 2)

    def test_r13_bounded_lock_and_commit_no_5ms_overshoot_and_r27_no_bare_fallback(self):
        from plumb.kernel.research_timing import timing_projection
        from plumb.persistence import repository as repo_mod
        from plumb.persistence.write_gate import RepositoryBusy

        # 1) R13: 1ms remaining budget sleeps <= 1ms (never 5ms floor) and cancellation aborts before commit
        slept: list[float] = []
        now_t = [100.0]

        def _fake_monotonic():
            return now_t[0]

        def _fake_sleep(sec: float):
            slept.append(sec)
            now_t[0] += sec

        class _BusyDb:
            def execute(self, _sql):
                raise sqlite3.OperationalError('database is locked')

            def commit(self):
                raise sqlite3.OperationalError('database is locked')

        with patch.object(repo_mod.time, 'monotonic', _fake_monotonic), \
             patch.object(repo_mod.time, 'sleep', _fake_sleep):
            with self.assertRaises(RepositoryBusy):
                repo_mod._lock_statement(_BusyDb(), 'BEGIN IMMEDIATE', deadline=100.001, cancelled=None)
            self.assertTrue(slept)
            self.assertLessEqual(max(slept), 0.0011)

            slept.clear()
            now_t[0] = 200.0
            with self.assertRaises(RepositoryBusy):
                repo_mod._commit_statement(_BusyDb(), deadline=200.001, cancelled=None)
            self.assertTrue(slept)
            self.assertLessEqual(max(slept), 0.0011)

        # 2) R27: TypeError inside store.list_events NEVER triggers an unfiltered bare list_events(task_id) fallback
        calls: list[tuple[tuple, dict]] = []

        class _ExplodingStore:
            def load_task(self, _tid):
                return Stored(Task('task-r27', 'demo', 'audit', 'scope', 'sim', status=statuses.RUNNING), 1)

            def list_events(self, *args, **kwargs):
                calls.append((args, kwargs))
                raise TypeError('simulated internal JSON decode TypeError')

            def list_work_orders(self, _tid):
                return []

        with self.assertRaises(TypeError):
            timing_projection(_ExplodingStore(), 'task-r27')
        self.assertTrue(calls)
        self.assertTrue(all(bool(kw) for _a, kw in calls))

    def test_r28_zero_sqlite3_subprocess_import_and_h_arch3_symlink_root_normalization(self):
        import subprocess
        import sys
        from plumb.contracts.scope import read_targets
        from plumb.persistence.session_runtime import SessionRuntime
        from plumb.service.session_paths import resolve_session_path

        # 1) R28: Subprocess with sqlite3 & _sqlite3 explicitly blocked MUST import & run verifier + cli.main offline!
        src_dir = str(SRC_ROOT.parent)
        script = (
            "import io, json, sys\n"
            "sys.modules['sqlite3'] = None\n"
            "sys.modules['_sqlite3'] = None\n"
            "import plumb.verifier as v\n"
            "import plumb.cli.main as m\n"
            "import plumb.contracts.card_copy as cc\n"
            "out = io.StringIO()\n"
            "rc = m.main(['knowledge-supply', 'check'], out=out)\n"
            "assert rc == 0, out.getvalue()\n"
            "assert json.loads(out.getvalue())['ok'] is True\n"
            "print('ZERO_SQLITE_OK')\n"
        )
        proc = subprocess.run(
            [sys.executable, '-c', script],
            env={'PYTHONPATH': src_dir, 'PATH': '/usr/bin:/bin'},
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stdout + '\n' + proc.stderr)
        self.assertIn('ZERO_SQLITE_OK', proc.stdout)

        # 2) H-Arch3: Symlinked temp root (simulating macOS /var -> /private/var) passes all containment checks!
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            real_root = base / 'real_private_var'
            real_root.mkdir()
            alias_root = base / 'var_symlink'
            alias_root.symlink_to(real_root)
            sample = real_root / 'app.py'
            sample.write_text('print("ok")\n', encoding='utf-8')

            self.assertEqual(read_targets((str(alias_root / 'app.py'),), (str(alias_root),)), (str(sample.resolve()),))
            self.assertEqual(read_targets((str(real_root / 'app.py'),), (str(alias_root),)), (str(sample.resolve()),))

            sym_ev = EvidenceStore(alias_root / 'evidence')
            rt = SessionRuntime(sym_ev, 'task-sym', 'sess-sym')
            ev_rec = rt.publish_stream({'phase': 'stream-1', 'kind': 'status', 'text': 'hello'})
            self.assertEqual(ev_rec.id, 'sess-sym-process-stream-1')

            sess_dir = alias_root / 'sdir'
            sess_dir.mkdir()
            (sess_dir / 'note.txt').write_text('ok', encoding='utf-8')
            _logical, resolved = resolve_session_path(sess_dir, 'note.txt', allowed_roots=(str(alias_root),))
            self.assertEqual(resolved, (sess_dir / 'note.txt').resolve())

            # Arch-B3: symlink inside evidence root (pointing outside OR inside) MUST fail BEFORE mkdir!
            from plumb.persistence.session_runtime import append_jsonl_frame
            ev_root = base / 'ev_escape_root'
            ev_root.mkdir()
            outside = base / 'outside_target'
            outside.mkdir()
            (ev_root / 'task-out').symlink_to(outside)
            with self.assertRaises(ValueError):
                append_jsonl_frame(
                    ev_root,
                    ev_root / 'task-out' / 'streams' / 's1.jsonl',
                    {'phase': 'stream-1', 'text': 'escape'},
                )
            self.assertFalse((outside / 'streams').exists())

            inside_target = ev_root / 'other_dir'
            inside_target.mkdir()
            (ev_root / 'task-in').symlink_to(inside_target)
            with self.assertRaises(ValueError):
                append_jsonl_frame(
                    ev_root,
                    ev_root / 'task-in' / 'streams' / 's1.jsonl',
                    {'phase': 'stream-1', 'text': 'internal-link'},
                )
            self.assertFalse((inside_target / 'streams').exists())

    def test_arch_review_regressions_tuple_unpack_legacy_snapshot_cross_task_version_and_bounded_ids(self):
        import threading
        import time as _time
        from plumb.kernel.research_timing import timing_projection
        from plumb.service.member_artifacts import read_member_artifact

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            # 1) Arch-B1 & Arch-B2: list_deliveries_for_task tuple unpacking in member_artifacts & research_timing
            repo = Repository(root / 'arch_reg.db')
            self.addCleanup(repo.close)
            store = KernelStore(repo)
            evidence = EvidenceStore(root / 'arch_ev')
            task = Task('task-ar', 'demo', 'audit', 'scope', 'sim', status=statuses.RUNNING)
            store.create_task(task)
            wo = WorkOrder('wo-ar', task.task_id, 'audit', ('done',), 'extractor', status=statuses.RUNNING)
            store.create_work_order(wo)
            sess = Session('sess-ar', wo.work_order_id, task.task_id, 'expert', status=statuses.SESSION_FINISHED)
            store.create_session(sess)
            art_ev = evidence.put(task.task_id, 'art-sub-1', b'hello-submitted', kind='artifact')
            store.append_delivery('del-1', {
                'delivery_id': 'del-1',
                'work_order_id': wo.work_order_id,
                'session_id': sess.session_id,
                'disposition': 'rework',
                'reason': 'needs revision',
                'created_at': 1234.5,
                'findings': [{'title': 'x'}],
                'artifacts': [{
                    'artifact_ref': art_ev.id,
                    'relative_path': 'notes.txt',
                    'media_type': 'text/plain',
                }],
            })
            read_res = read_member_artifact(store, evidence, task.task_id, sess.agent_id, art_ev.id)
            self.assertEqual(read_res['status'], 'submitted')
            self.assertEqual(read_res['text'], 'hello-submitted')

            proj = timing_projection(store, task.task_id)
            self.assertIsNotNone(proj['result'])
            self.assertEqual(proj['result']['upper'], 1234.5)
            self.assertIn('del-1', proj['result']['source_ids'])

            # 2) Arch-B5: cross-task lab_operations & OLD.task_id UPDATE bump task_version
            task_b = Task('task-b', 'demo', 'audit', 'scope', 'sim', status=statuses.RUNNING)
            store.create_task(task_b)
            va_0 = repo.task_version(task.task_id)
            repo.save('lab_operations', 'op-b-1', {'task_id': task_b.task_id, 'cleanup_confirmed': False}, 0)
            va_1 = repo.task_version(task.task_id)
            self.assertGreater(va_1, va_0)

            repo.save('events', 'evt-move-1', {'task_id': task.task_id, 'kind': 'plan'}, 0)
            va_2 = repo.task_version(task.task_id)
            vb_2 = repo.task_version(task_b.task_id)
            repo.save('events', 'evt-move-1', {'task_id': task_b.task_id, 'kind': 'plan'}, 1)
            self.assertGreater(repo.task_version(task.task_id), va_2)
            self.assertGreater(repo.task_version(task_b.task_id), vb_2)

            # 3) Arch-B4: read_snapshot on pre-migration user_version=1 DB (without created_seq column)
            legacy_db = root / 'legacy_v1.db'
            conn = sqlite3.connect(legacy_db)
            conn.execute(
                'CREATE TABLE records (collection TEXT NOT NULL, id TEXT NOT NULL, '
                'revision INTEGER NOT NULL, body TEXT NOT NULL, PRIMARY KEY (collection, id))'
            )
            conn.execute(
                "INSERT INTO records VALUES ('events', 'evt-2', 1, ?)",
                (json.dumps({'task_id': 't-leg', 'kind': 'plan'}),),
            )
            conn.execute(
                "INSERT INTO records VALUES ('events', 'evt-10', 1, ?)",
                (json.dumps({'task_id': 't-leg', 'kind': 'plan'}),),
            )
            conn.execute('PRAGMA user_version=1')
            conn.commit()
            conn.close()
            with Repository.read_snapshot(legacy_db) as snap:
                rows = snap.list_collection('events', task_id='t-leg')
                self.assertEqual([r[0] for r in rows], ['evt-2', 'evt-10'])

            # 4) Arch-B6: IdSequencer.mint(..., timeout_s=0.05) never stalls 30s on held _lock
            seq = IdSequencer(root / 'bounded_ids.sqlite')
            self.addCleanup(seq.close)
            seq._lock.acquire()
            try:
                t0 = _time.monotonic()
                with self.assertRaises(TimeoutError):
                    seq.mint('op', timeout_s=0.05)
                self.assertLess(_time.monotonic() - t0, 0.5)
            finally:
                seq._lock.release()

    def test_report02_r07_v1_readonly_snapshot_mixed_four_col_insert_and_restore_5col(self):
        from plumb.service.facade import _seed_ids
        from plumb.service.operations import _freeze_restored
        from plumb.service.public_summary import _constrained_summary

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            # (A) Legacy v1 DB without created_seq column: evt-1 -> evt-65 (old.md) -> evt-2 (recovery)
            v1_db = root / 'v1_order.db'
            conn = sqlite3.connect(v1_db)
            conn.execute(
                'CREATE TABLE records (collection TEXT NOT NULL, id TEXT NOT NULL, '
                'revision INTEGER NOT NULL, body TEXT NOT NULL, PRIMARY KEY (collection, id))'
            )
            task_obj = Task('t-v1', 'demo', 'audit', 'scope', 'sim', status=statuses.BLOCKED)
            conn.execute(
                "INSERT INTO records VALUES ('tasks', 't-v1', 1, ?)",
                (json.dumps(task_obj.as_dict()),),
            )
            conn.execute(
                "INSERT INTO records VALUES ('events', 'evt-1', 1, ?)",
                (json.dumps({'task_id': 't-v1', 'kind': 'plan'}),),
            )
            conn.execute(
                "INSERT INTO records VALUES ('events', 'evt-65', 1, ?)",
                (json.dumps({
                    'task_id': 't-v1',
                    'kind': 'constrained_report_published',
                    'report_path': 'old.md',
                }),),
            )
            conn.execute(
                "INSERT INTO records VALUES ('events', 'evt-2', 1, ?)",
                (json.dumps({'task_id': 't-v1', 'kind': 'recovery', 'resumed': True}),),
            )
            conn.execute('PRAGMA user_version=1')
            conn.commit()
            conn.close()

            with Repository.read_snapshot(v1_db) as snap:
                ev_rows = snap.list_collection('events', task_id='t-v1')
                self.assertEqual([r[0] for r in ev_rows], ['evt-1', 'evt-65', 'evt-2'])
                union_rows = snap.list_collection(
                    'events',
                    task_id='t-v1',
                    kinds=('constrained_report_published', 'recovery', 'host_tool'),
                    tool='plumb_lab_run',
                )
                self.assertEqual([r[0] for r in union_rows], ['evt-65', 'evt-2'])
                snap_store = KernelStore(snap)
                self.assertIsNone(_constrained_summary(snap_store, 't-v1', task_obj, {}))

            # (B) Migrated DB with new -> legacy 4-col INSERT -> new mixed writes
            mixed_db = root / 'mixed.db'
            repo = Repository(mixed_db)
            store = KernelStore(repo)
            store.create_task(task_obj)
            store.append_event('evt-1', {'task_id': 't-v1', 'kind': 'plan'})
            v_before_raw = repo.task_version('t-v1')

            raw_conn = sqlite3.connect(mixed_db)
            raw_conn.execute(
                'INSERT INTO records (collection, id, revision, body) VALUES (?, ?, ?, ?)',
                ('events', 'evt-65', 1, json.dumps({
                    'task_id': 't-v1',
                    'kind': 'constrained_report_published',
                    'report_path': 'old.md',
                })),
            )
            raw_conn.commit()
            raw_conn.close()
            # Trigger must NOT double-bump task_version via UPDATE cascade when backfilling created_seq!
            self.assertEqual(repo.task_version('t-v1'), v_before_raw + 1)

            store.append_event('evt-2', {'task_id': 't-v1', 'kind': 'recovery', 'resumed': True})
            self.assertEqual([e.get('report_path') for e in store.list_events('t-v1')], [None, 'old.md', None])
            self.assertIsNone(_constrained_summary(store, 't-v1', task_obj, {}))
            repo.close()

            with Repository.read_snapshot(mixed_db) as snap2:
                self.assertEqual([r[0] for r in snap2.list_collection('events', task_id='t-v1')], ['evt-1', 'evt-65', 'evt-2'])
            reopened = Repository(mixed_db)
            self.addCleanup(reopened.close)
            self.assertIsNone(_constrained_summary(KernelStore(reopened), 't-v1', task_obj, {}))

            # (C) Pre-trigger DB with literal (1, NULL, 2) hole and schema_rev=0 heals on read_snapshot & reopen
            hole_db = root / 'hole.db'
            hconn = sqlite3.connect(hole_db)
            hconn.execute(
                'CREATE TABLE records (collection TEXT NOT NULL, id TEXT NOT NULL, '
                'revision INTEGER NOT NULL, body TEXT NOT NULL, created_seq INTEGER, '
                'PRIMARY KEY (collection, id))'
            )
            hconn.execute(
                "INSERT INTO records VALUES ('events', 'evt-1', 1, ?, 1)",
                (json.dumps({'task_id': 't-v1', 'kind': 'plan'}),),
            )
            hconn.execute(
                "INSERT INTO records VALUES ('events', 'evt-65', 1, ?, NULL)",
                (json.dumps({'task_id': 't-v1', 'kind': 'constrained_report_published', 'report_path': 'old.md'}),),
            )
            hconn.execute(
                "INSERT INTO records VALUES ('events', 'evt-2', 1, ?, 2)",
                (json.dumps({'task_id': 't-v1', 'kind': 'recovery', 'resumed': True}),),
            )
            hconn.execute('PRAGMA user_version=1')
            hconn.commit()
            hconn.close()
            with Repository.read_snapshot(hole_db) as hsnap:
                self.assertEqual([r[0] for r in hsnap.list_collection('events', task_id='t-v1')], ['evt-1', 'evt-65', 'evt-2'])
            healed = Repository(hole_db)
            self.addCleanup(healed.close)
            self.assertEqual([r[0] for r in healed.list_collection('events', task_id='t-v1')], ['evt-1', 'evt-65', 'evt-2'])

            # (D) 5-column _freeze_restored compatibility & per-prefix batch_size=64 on evt/dec
            rest_db = root / 'restore.db'
            r_repo = Repository(rest_db)
            r_store = KernelStore(r_repo)
            r_store.create_task(Task('t-run', 'demo', 'audit', 'scope', 'sim', status=statuses.RUNNING))
            seeded = _seed_ids(r_repo)
            self.addCleanup(seeded.close)
            self.assertEqual(seeded.batch_size, 1)
            self.assertEqual(seeded.prefix_batch_sizes.get('evt'), 64)
            r_repo.close()
            _freeze_restored(rest_db)
            r_after = Repository(rest_db)
            self.addCleanup(r_after.close)
            decs = r_after.list_collection('decisions', task_id='t-run')
            self.assertEqual(len(decs), 1)

    def test_report02_r08_work_order_only_delivery_and_unscoped_collections_invalidate_read_scope(self):
        from plumb.kernel.ledger import BudgetLedger
        from plumb.kernel.provider_cooldown import record_cooldown

        with tempfile.TemporaryDirectory() as tmp:
            repo = Repository(Path(tmp) / 'r08.db')
            self.addCleanup(repo.close)
            store = KernelStore(repo)
            store.create_task(Task('t', 'demo', 'audit', 'scope', 'sim', status=statuses.RUNNING))
            store.create_work_order(WorkOrder('wo-1', 't', 'write report', (), 'report_writer'))

            with store_read_scope(store, 't'):
                self.assertEqual(store.latest_deliveries_for_task('t'), {})
                g0 = repo.task_version(None)
                v0 = repo.task_version('t')
                # Bare delivery record WITHOUT task_id (only work_order_id)!
                repo.save('deliveries', 'del-1', {
                    'delivery_id': 'del-1',
                    'work_order_id': 'wo-1',
                    'attempt': 1,
                    'disposition': 'accepted',
                }, 0)
                self.assertGreater(repo.task_version(None), g0)
                self.assertGreater(repo.task_version('t'), v0)
                # MUST refresh immediately INSIDE the active store_read_scope!
                in_scope = store.latest_deliveries_for_task('t')
                self.assertIn('wo-1', in_scope)
                self.assertEqual(in_scope['wo-1']['delivery_id'], 'del-1')

                # PK-keyed collections without body.task_id (budgets) & plural provider_cooldowns
                v1 = repo.task_version('t')
                store.save_budget('t', BudgetLedger().as_dict(), 0)
                self.assertGreater(repo.task_version('t'), v1)
                v2 = repo.task_version('t')
                record_cooldown(store, 'default', 100.0, 30.0, 'sess-1')
                self.assertGreater(repo.task_version('t'), v2)

    def test_report02_m1_fast_reopen_o1_zero_ddl_and_m2_no_inproc_versions_leak(self):
        import plumb.persistence.repository as repo_mod
        from plumb.persistence.repository import register_change_listener

        self.assertFalse(hasattr(repo_mod, '_INPROC_VERSIONS'))

        def _measure_reopen(row_count: int, directory: Path) -> tuple[int, list[str]]:
            db_path = directory / f'scale_{row_count}.db'
            r = Repository(db_path)
            with r.transaction() as tx:
                for i in range(row_count):
                    tx.save('events', f'evt-{i + 1}', {'task_id': f't-{i % 10}', 'kind': 'plan'}, 0)
            r.close()

            probe = sqlite3.connect(db_path)
            sv_before = probe.execute('PRAGMA schema_version').fetchone()[0]
            probe.close()

            traced: list[str] = []
            orig_open = repo_mod._open_sqlite_connection

            def _traced_open(*args, **kwargs):
                conn = orig_open(*args, **kwargs)
                conn.set_trace_callback(traced.append)
                return conn

            with patch.object(repo_mod, '_open_sqlite_connection', side_effect=_traced_open):
                r2 = Repository(db_path)
                r2.close()

            probe2 = sqlite3.connect(db_path)
            sv_after = probe2.execute('PRAGMA schema_version').fetchone()[0]
            probe2.close()
            self.assertEqual(sv_after, sv_before)
            return sv_after - sv_before, traced

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _, sql_10 = _measure_reopen(10, root)
            _, sql_1000 = _measure_reopen(1000, root)
            joined = '\n'.join(sql_1000).upper()
            self.assertNotIn('DROP TRIGGER', joined)
            self.assertNotIn('CREATE TRIGGER', joined)
            self.assertNotIn('FROM RECORDS', joined)
            self.assertEqual(len(sql_10), len(sql_1000))

            # M2 listener notification remains intact and cleans up completely
            seen_notifications: list[frozenset[str]] = []
            notify_db = root / 'notify.db'
            r_n = Repository(notify_db)
            unreg = register_change_listener(str(notify_db), seen_notifications.append)
            r_n.save('events', 'evt-1', {'task_id': 'task-clean', 'kind': 'plan'}, 0)
            self.assertEqual(seen_notifications, [frozenset({'task-clean'})])
            unreg()
            r_n.close()
            self.assertNotIn(str(notify_db.resolve()), repo_mod._CHANGE_LISTENERS)

    def test_report03_b1_legacy_91384a2_trigger_downgrade_self_heals_and_refreshes_read_scope(self):
        import plumb.persistence.repository as repo_mod
        from plumb.service.operations import _freeze_restored

        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / 'cross_ver.db'
            # 1) Create DB on current version and store task 't' work order 'wo-1'
            repo1 = Repository(db_path)
            store1 = KernelStore(repo1)
            store1.create_task(Task('t', 'demo', 'audit', 'scope', 'sim', status=statuses.RUNNING))
            store1.create_work_order(WorkOrder('wo-1', 't', 'audit architecture', (), 'arch_analyst'))
            repo1.close()

            # 2) Simulate exact 91384a2 reopen downgrade: drops & recreates the 3 dirty triggers
            #    with old 3VL NOT(...) + all-column AFTER UPDATE, leaving schema_rev=2 & 5 trigger names intact!
            raw_db = sqlite3.connect(db_path)
            for suffix, verb, ref in (('ins', 'INSERT', 'NEW'), ('upd', 'UPDATE', 'NEW'), ('del', 'DELETE', 'OLD')):
                raw_db.execute(f'DROP TRIGGER IF EXISTS trg_records_dirty_{suffix}')
                tid_old = (
                    f"CASE WHEN {ref}.collection = 'tasks' THEN {ref}.id "
                    f"WHEN json_valid({ref}.body) AND json_type({ref}.body, '$.task_id') = 'text' "
                    f"THEN json_extract({ref}.body, '$.task_id') ELSE NULL END"
                )
                unscoped_old = (
                    f"NOT ({ref}.collection = 'tasks' OR (json_valid({ref}.body) "
                    f"AND json_type({ref}.body, '$.task_id') = 'text' "
                    f"AND json_extract({ref}.body, '$.task_id') != ''))"
                )
                raw_db.execute(
                    f"CREATE TRIGGER trg_records_dirty_{suffix} AFTER {verb} ON records "
                    f"WHEN {ref}.collection NOT IN ('session_leases', 'static_checker_blobs') BEGIN "
                    "UPDATE _repo_seq SET dirty_seq = dirty_seq + 1 WHERE id = 1; "
                    f"INSERT INTO _task_seq (task_id, seq) SELECT {tid_old}, 1 WHERE ({tid_old}) IS NOT NULL "
                    "ON CONFLICT(task_id) DO UPDATE SET seq = seq + 1; "
                    f"UPDATE _repo_seq SET unscoped_seq = unscoped_seq + 1 WHERE id = 1 AND ({unscoped_old}); "
                    "END"
                )
            raw_db.commit()
            self.assertEqual(raw_db.execute('SELECT schema_rev FROM _repo_seq WHERE id = 1').fetchone()[0], 2)
            raw_db.close()

            # 3) Reopen with new Repository: _is_schema_current MUST detect downgraded trigger SQL and heal!
            repo2 = Repository(db_path)
            store2 = KernelStore(repo2)
            with store_read_scope(store2, 't'):
                self.assertEqual(store2.latest_deliveries_for_task('t'), {})
                g_before = repo2.task_version(None)
                t_before = repo2.task_version('t')
                repo2.save('deliveries', 'del-1', {
                    'delivery_id': 'del-1',
                    'work_order_id': 'wo-1',
                    'attempt': 1,
                    'disposition': 'accepted',
                }, 0)
                g_after = repo2.task_version(None)
                t_after = repo2.task_version('t')
                self.assertEqual(g_after, g_before + 1)
                self.assertEqual(t_after, t_before + 1)
                in_scope = store2.latest_deliveries_for_task('t')
                self.assertIn('wo-1', in_scope)
            repo2.close()

            # 4) Subsequent normal reopen MUST take O(1) zero-DDL fast path!
            traced: list[str] = []
            orig_open = repo_mod._open_sqlite_connection

            def _traced(*a, **kw):
                c = orig_open(*a, **kw)
                c.set_trace_callback(traced.append)
                return c

            with patch.object(repo_mod, '_open_sqlite_connection', side_effect=_traced):
                repo3 = Repository(db_path)
                repo3.close()
            joined = '\n'.join(traced).upper()
            self.assertNotIn('DROP TRIGGER', joined)
            self.assertNotIn('CREATE TRIGGER', joined)
            self.assertNotIn('FROM RECORDS', joined)

            # 5) B9: Future schema_rev=3 MUST fail-closed on writable open & _freeze_restored without downgrading!
            fut_db = sqlite3.connect(db_path)
            fut_db.execute('UPDATE _repo_seq SET schema_rev = 3 WHERE id = 1')
            fut_db.commit()
            fut_db.close()

            with self.assertRaises(ValueError):
                Repository(db_path)
            with self.assertRaises(ValueError):
                _freeze_restored(db_path)

            verify_db = sqlite3.connect(db_path)
            self.assertEqual(verify_db.execute('SELECT schema_rev FROM _repo_seq WHERE id = 1').fetchone()[0], 3)
            verify_db.close()

            # Read-only snapshot remains safe for offline diagnostics
            with Repository.read_snapshot(db_path) as ro_snap:
                self.assertIsNotNone(ro_snap.load('work_orders', 'wo-1'))

    def test_report03_b10_predicate_orthogonality_and_file_function_line_budgets(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo = Repository(Path(tmp) / 'ortho.db')
            self.addCleanup(repo.close)
            rows = [
                ('evt-1', {'task_id': 't1', 'kind': 'note', 'epoch': 1, 'attempt': 1, 'status': 'ok', 'by': 'kernel'}),
                ('evt-2', {'task_id': 't1', 'kind': 'host_tool', 'tool': 'demo', 'epoch': 1, 'attempt': 1, 'status': 'ok', 'by': 'kernel'}),
                ('evt-3', {'task_id': 't1', 'kind': 'note', 'epoch': 2, 'attempt': 1, 'status': 'ok', 'by': 'kernel'}),
                ('evt-4', {'task_id': 't1', 'kind': 'host_tool', 'tool': 'other', 'epoch': 1, 'attempt': 1, 'status': 'ok', 'by': 'kernel'}),
                ('evt-5', {'task_id': 't1', 'kind': 'note', 'status': 'ok', 'by': 'kernel'}),
            ]
            for eid, body in rows:
                repo.save('events', eid, body, 0)

            # Exact B10 counterexample + generator kinds + stacked filters
            base_ids = [r[0] for r in repo.list_collection('events', kinds=('note', 'host_tool'), tool='demo')]
            self.assertEqual(base_ids, ['evt-1', 'evt-2', 'evt-3', 'evt-5'])

            epoch_ids = [
                r[0] for r in repo.list_collection(
                    'events', kinds=('note', 'host_tool'), tool='demo', has_epoch=True,
                )
            ]
            self.assertEqual(epoch_ids, ['evt-1', 'evt-2', 'evt-3'])

            attempt_ids = [
                r[0] for r in repo.list_collection(
                    'events', kinds=(k for k in ('note', 'host_tool')), tool='demo', has_attempt=True, task_id='t1',
                )
            ]
            self.assertEqual(attempt_ids, ['evt-1', 'evt-2', 'evt-3'])
            self.assertEqual(
                repo.count_collection('events', task_id='t1', kinds=(k for k in ('note', 'host_tool'))),
                5,
            )

            # EXPLAIN QUERY PLAN check: zero full-table SCAN records on B10 & multi-kind queries
            from plumb.persistence.repository_schema import build_collection_query

            with repo._connect(read_only=True) as db:
                for q_kw in (
                    {'task_id': 't1', 'kinds_tuple': ('note', 'host_tool'), 'tool': 'demo', 'has_epoch': True},
                    {'task_id': 't1', 'kinds_tuple': ('zero_day_exported', 'zero_day_retracted')},
                ):
                    sql, vals = build_collection_query('events', has_created_seq=True, **q_kw)
                    plan_lines = [r[3] for r in db.execute('EXPLAIN QUERY PLAN ' + sql, vals).fetchall()]
                    for pl in plan_lines:
                        self.assertNotIn('SCAN records', pl, (sql, plan_lines))

        # Section 6 readability & modularity budgets (<800 lines/file, <50 lines/fn for refactored modules)
        strict_modules = [
            (SRC_ROOT / 'contracts' / 'card_copy.py', set()),
            (SRC_ROOT / 'cli' / 'card_deck.py', set()),
            (SRC_ROOT / 'cli' / 'ui_exit_lifecycle.py', set()),
            (SRC_ROOT / 'executor' / 'process_guard.py', set()),
            (SRC_ROOT / 'executor' / 'app_server_guard.py', set()),
            (SRC_ROOT / 'executor' / 'gateway_consumers.py', set()),
            (SRC_ROOT / 'executor' / 'gateway_anthropic.py', set()),
            (SRC_ROOT / 'executor' / 'gateway_sse_assembler.py', set()),
            (SRC_ROOT / 'persistence' / 'repository.py', {'acquire'}),
            (SRC_ROOT / 'persistence' / 'repository_schema.py', set()),
        ]
        for mod_path, legacy_exempt in strict_modules:
            text = mod_path.read_text(encoding='utf-8')
            line_total = len(text.splitlines())
            self.assertLess(line_total, 800, f'{mod_path.name} exceeded 800 lines ({line_total})')
            tree = ast.parse(text)
            for node in ast.walk(tree):
                if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name not in legacy_exempt:
                    span = (node.end_lineno or node.lineno) - node.lineno + 1
                    self.assertLess(span, 50, f'{mod_path.name}:{node.name} is {span} lines (>=50)')


if __name__ == '__main__':
    unittest.main()
