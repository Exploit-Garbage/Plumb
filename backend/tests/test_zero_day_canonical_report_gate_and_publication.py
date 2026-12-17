"""Regression tests for canonical 0day report/PoC/chain L0 gates and publication closure (P0+P1+P2)."""

from __future__ import annotations

import hashlib
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from plumb.contracts.io_registry import CHAIN_INDEX_COLUMNS, PortType
from plumb.kernel import statuses
from plumb.kernel.ledger import BudgetLedger
from plumb.kernel.exit_review import _review_order
from plumb.kernel.goal_process_facts import process_facts
from plumb.kernel.ids import IdSequencer
from plumb.kernel.port_bus import build_planner_view, publish_packet
from plumb.kernel.port_gate import declarative_output_contract, validate_expert_outputs
from plumb.kernel.port_publication import (
    defer_port_disk_exports,
    promote_provisional_packets,
    publish_delivery_ports_and_ledger,
)
from plumb.kernel.product_findings import publish_product_findings
from plumb.kernel.publication_status import (
    is_blocking_packaging_diagnostic,
    publication_source_basis,
    publication_status,
    record_publication_diagnostic,
)
from plumb.kernel.records import Session, Task, WorkOrder
from plumb.kernel.report_closure import freeze_report_basis
from plumb.kernel.store import KernelStore
from plumb.kernel.vuln_ledger import VULN_LEDGER
from plumb.kernel.zero_day_exporter import _has_complete_author_triad
from plumb.persistence.evidence_store import EvidenceStore
from plumb.persistence.repository import Repository
from plumb.service.facade import build_service
from plumb.workflow import dag_engine
from plumb.workflow.conductor.lead_knowledge import role_lines
from plumb.workflow.conductor.plan_results import work_results
from plumb.workflow.constrained_state import blocking_state


def _chain_csv(rows: list[dict[str, str]], *, bom: bool = False) -> bytes:
    lines = [','.join(CHAIN_INDEX_COLUMNS)]
    for row in rows:
        lines.append(','.join(row.get(col, '') for col in CHAIN_INDEX_COLUMNS))
    text = '\n'.join(lines) + '\n'
    return text.encode('utf-8-sig' if bom else 'utf-8')


def _make_valid_poc_bundle(
    evidence: EvidenceStore,
    task_id: str,
    *,
    poc_id: str = 'poc-ch1-rce',
    chain_id: str = 'ch1-rce',
    auth_mode: str = 'unauth_rce',
    status: str = 'stable_artifact',
    stability_result: str = '3_of_3',
    script_bytes: bytes = b'import sys\nprint("RCE_OK")\n',
    bom: bool = False,
) -> tuple[list[dict], str]:
    sha = hashlib.sha256(script_bytes).hexdigest()
    replays = []
    for idx in range(1, 4):
        ref = f'rcpt-{poc_id}-{idx}'
        evidence.put(
            task_id,
            ref,
            json.dumps({
                'run_id': f'run-{idx}',
                'chain_id': chain_id,
                'poc_sha256': sha,
                'success': True,
                'environment_fingerprint': 'fp-clean',
                'command_output': 'uid=0(root)',
            }).encode('utf-8'),
            kind='staged_artifact',
        )
        replays.append({
            'run_id': f'run-{idx}',
            'chain_id': chain_id,
            'poc_sha256': sha,
            'success': True,
            'environment_fingerprint': 'fp-clean',
            'server_evidence_ref': ref,
        })
    poc_csv_text = (
        'poc_id,chain_id,auth_mode,script_path,script_sha256,stability_result,status\n'
        f'{poc_id},{chain_id},{auth_mode},poc/{auth_mode}/{chain_id}/poc.py,{sha},{stability_result},{status}\n'
    )
    ev_bytes = json.dumps({
        'poc_id': poc_id,
        'chain_id': chain_id,
        'auth_mode': auth_mode,
        'poc_sha256': sha,
        'stability_result': stability_result,
        'successful_replays': replays,
    }).encode('utf-8')
    arts = [
        {'relative_path': 'analysis_report.md', 'bytes_data': b'# PoC Report\n'},
        {'relative_path': 'poc_index.csv', 'bytes_data': poc_csv_text.encode('utf-8-sig' if bom else 'utf-8')},
        {'relative_path': f'poc/{auth_mode}/{chain_id}/poc.py', 'bytes_data': script_bytes},
        {'relative_path': f'poc/{auth_mode}/{chain_id}/repro.md', 'bytes_data': b'# Repro\n'},
        {'relative_path': f'poc/{auth_mode}/{chain_id}/evidence.json', 'bytes_data': ev_bytes},
    ]
    return arts, sha


class ZeroDayCanonicalReportGateAndPublicationTest(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp_dir = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp_dir.name)
        self.evidence = EvidenceStore(self.root / 'evidence')
        self.store = KernelStore(Repository(self.root / 'plumb.db'))
        self.ids = IdSequencer()
        self._env_patch = patch.dict(os.environ, {
            'PLUMB_0DAY_ROOT': str(self.root / '0day-out'),
        })
        self._out_patch = patch(
            'plumb.kernel.product_final_output.final_output_root',
            side_effect=lambda output_root=None: (
                Path(output_root) if output_root is not None else self.root / 'final-out'
            ),
        )
        self._env_patch.start()
        self._out_patch.start()

    def tearDown(self) -> None:
        self._out_patch.stop()
        self._env_patch.stop()
        self.store._repo.close()
        self.tmp_dir.cleanup()

    def _create_task(self, task_id: str = 'task-1', product_id: str = 'example-product') -> None:
        self.store.create_task(
            Task(task_id, product_id, 'Find unauth RCE', 'authorized', 'simulation', status=statuses.RUNNING)
        )
        self.store.save_budget(task_id, BudgetLedger().as_dict(), 0)

    def _seed_accepted_chain_and_poc(
        self,
        task_id: str,
        *,
        chain_id: str = 'ch1-unauth-fileupload-jsp-rce',
        poc_id: str = 'poc-ch1-unauth-fileupload-jsp-rce',
        auth_mode: str = 'unauth_rce',
        prefix: str = '',
    ) -> tuple[WorkOrder, WorkOrder, dict, dict]:
        wo_chain_id = f'{prefix}wo-20'
        wo_poc_id = f'{prefix}wo-21'
        sess_chain_id = f'{prefix}sess-20'
        sess_poc_id = f'{prefix}sess-21'
        del_chain_id = self.ids.mint('del')
        del_poc_id = self.ids.mint('del')

        # Chain analyst
        wo_chain = WorkOrder(
            wo_chain_id, task_id, 'Chain analysis', ('complete',), 'chain_analyst',
            status=statuses.COMPLETED, attempts=1,
        )
        self.store.create_work_order(wo_chain)
        chain_csv = _chain_csv([{
            'chain_id': chain_id,
            'family_id': 'fileupload',
            'auth_mode': auth_mode,
            'chain_status': 'complete',
            'entry_point': '/upload.jsp',
            'final_effect': 'remote_code_execution',
            'owner_experts': 'chain_analyst',
            'evidence_refs': 'obs-1',
        }])
        self.evidence.put(task_id, f'{prefix}art-chain-csv', chain_csv, kind='staged_artifact')
        self.evidence.put(task_id, f'{prefix}art-chain-md', b'# Chain Report\n', kind='staged_artifact')
        chain_arts = [
            {'relative_path': 'chain_index.csv', 'artifact_ref': f'{prefix}art-chain-csv'},
            {'relative_path': 'attack_chain_report.md', 'artifact_ref': f'{prefix}art-chain-md'},
        ]
        self.store.create_session(Session(sess_chain_id, wo_chain_id, task_id, 'expert', statuses.COMPLETED))
        self.store.append_delivery(del_chain_id, {
            'delivery_id': del_chain_id, 'work_order_id': wo_chain_id, 'session_id': sess_chain_id,
            'attempt': 1, 'disposition': 'accepted', 'reason': 'accepted', 'output': {}, 'artifacts': chain_arts,
        })
        pkt_chain = publish_packet(
            self.store, task_id=task_id, port_type=PortType.ATTACK_CHAIN_SET,
            producer_expert_id='chain_analyst', work_order_id=wo_chain_id,
            delivery_id=del_chain_id, session_id=sess_chain_id, artifacts=chain_arts,
        )

        # PoC author
        wo_poc = WorkOrder(
            wo_poc_id, task_id, 'Author PoC', ('complete',), 'poc_author',
            status=statuses.COMPLETED, attempts=1, depends_on=(wo_chain_id,),
        )
        self.store.create_work_order(wo_poc)
        poc_raw_arts, _sha = _make_valid_poc_bundle(
            self.evidence, task_id, poc_id=poc_id, chain_id=chain_id, auth_mode=auth_mode,
        )
        poc_arts = []
        for idx, item in enumerate(poc_raw_arts, 1):
            ref = f'{prefix}art-poc-{idx}'
            self.evidence.put(task_id, ref, item['bytes_data'], kind='staged_artifact')
            poc_arts.append({'relative_path': item['relative_path'], 'artifact_ref': ref})
        self.store.create_session(Session(sess_poc_id, wo_poc_id, task_id, 'expert', statuses.COMPLETED))
        self.store.append_event(self.ids.mint('evt'), {
            'kind': 'session_material_inputs_bound', 'task_id': task_id,
            'work_order_id': wo_poc_id, 'session_id': sess_poc_id,
            'slots': {'attack_chains': [pkt_chain]}, 'simulation': True,
        })
        self.store.append_delivery(del_poc_id, {
            'delivery_id': del_poc_id, 'work_order_id': wo_poc_id, 'session_id': sess_poc_id,
            'attempt': 1, 'disposition': 'accepted', 'reason': 'accepted', 'output': {}, 'artifacts': poc_arts,
        })
        pkt_poc = publish_packet(
            self.store, task_id=task_id, port_type=PortType.VERIFIED_EXPLOIT_SET,
            producer_expert_id='poc_author', work_order_id=wo_poc_id,
            delivery_id=del_poc_id, session_id=sess_poc_id, artifacts=poc_arts,
        )
        return wo_chain, wo_poc, pkt_chain, pkt_poc

    # ------------------------------------------------------------------
    # P0: PRODUCT_REPORT_BUNDLE canonical path, fail-closed & KB checks
    # ------------------------------------------------------------------
    def test_p0_report_bundle_rejects_non_canonical_paths_and_bypasses(self) -> None:
        task_id = 'task-p0'
        self._create_task(task_id)
        cid = 'ch1-unauth-fileupload-jsp-rce'
        pid = 'poc-ch1-unauth-fileupload-jsp-rce'
        canonical = f'reports/unauth_rce/{cid}/{pid}/analysis_report.md'

        # 1. Exact production failure path (staged wrong folder with space & '12-section') MUST fail at L0!
        wrong_path = f'report Writer/12-section/{cid}.md'
        errs = validate_expert_outputs('report_writer', [
            {'relative_path': 'analysis_report.md', 'bytes_data': b'# Overview\n'},
            {'relative_path': wrong_path, 'bytes_data': b'# 12-section report\n'},
            {'relative_path': 'report.json', 'bytes_data': json.dumps({
                'findings': [{
                    'poc_id': pid, 'chain_id': cid, 'auth_mode': 'unauth_rce', 'report_path': wrong_path,
                }],
            }).encode('utf-8')},
        ], self.evidence, task_id)
        self.assertTrue(any('must equal canonical' in e and canonical in e for e in errs), errs)

        # 2. Leading slash or whitespace in report_path MUST NOT silently pass via .lstrip('/')!
        errs_slash = validate_expert_outputs('report_writer', [
            {'relative_path': 'analysis_report.md', 'bytes_data': b'# Overview\n'},
            {'relative_path': canonical, 'bytes_data': b'# 12-section report\n'},
            {'relative_path': 'report.json', 'bytes_data': json.dumps({
                'findings': [{
                    'poc_id': pid, 'chain_id': cid, 'auth_mode': 'unauth_rce', 'report_path': '/' + canonical,
                }],
            }).encode('utf-8')},
        ], self.evidence, task_id)
        self.assertTrue(any('must equal canonical' in e for e in errs_slash), errs_slash)

        # 3. Leading slash in staged artifact relative_path MUST fail at L0!
        errs_rel_slash = validate_expert_outputs('report_writer', [
            {'relative_path': '/analysis_report.md', 'bytes_data': b'# Overview\n'},
        ], self.evidence, task_id)
        self.assertTrue(any('without leading slash' in e for e in errs_rel_slash), errs_rel_slash)

        # 4. Missing poc_id / chain_id / report_path / alias auth_mode MUST fail-closed (no silent skip!)
        for bad_finding, expected_substr in [
            ({'auth_mode': 'unauth_rce', 'chain_id': cid, 'report_path': canonical}, 'poc_id'),
            ({'auth_mode': 'unauth_rce', 'poc_id': pid, 'report_path': canonical}, 'chain_id'),
            ({'auth_mode': 'unauth_rce', 'poc_id': pid, 'chain_id': cid, 'report_path': ''}, 'must equal canonical'),
            ({'auth_mode': 'unauthenticated_rce', 'poc_id': pid, 'chain_id': cid, 'report_path': canonical}, 'auth_mode'),
            ({'auth_mode': 'unauth_rce', 'poc_id': 'p' * 85, 'chain_id': cid, 'report_path': canonical}, 'poc_id'),
        ]:
            bad_errs = validate_expert_outputs('report_writer', [
                {'relative_path': 'analysis_report.md', 'bytes_data': b'# Overview\n'},
                {'relative_path': canonical, 'bytes_data': b'# 12-section report\n'},
                {'relative_path': 'report.json', 'bytes_data': json.dumps({'findings': [bad_finding]}).encode('utf-8')},
            ], self.evidence, task_id)
            self.assertTrue(any(expected_substr in e for e in bad_errs), (bad_finding, bad_errs))

        # 5. Duplicate (poc_id, chain_id) inside report.json MUST fail at L0!
        dup_errs = validate_expert_outputs('report_writer', [
            {'relative_path': 'analysis_report.md', 'bytes_data': b'# Overview\n'},
            {'relative_path': canonical, 'bytes_data': b'# Report\n'},
            {'relative_path': 'report.json', 'bytes_data': json.dumps({
                'findings': [
                    {'poc_id': pid, 'chain_id': cid, 'auth_mode': 'unauth_rce', 'report_path': canonical},
                    {'poc_id': pid, 'chain_id': cid, 'auth_mode': 'unauth_rce', 'report_path': canonical},
                ],
            }).encode('utf-8')},
        ], self.evidence, task_id)
        self.assertTrue(any('duplicates' in e for e in dup_errs), dup_errs)

        # 6. Malformed report.json shape (missing findings key) MUST fail!
        shape_errs = validate_expert_outputs('report_writer', [
            {'relative_path': 'analysis_report.md', 'bytes_data': b'# Overview\n'},
            {'relative_path': 'report.json', 'bytes_data': b'{"target": {}}'},
        ], self.evidence, task_id)
        self.assertTrue(any("'findings' list" in e for e in shape_errs), shape_errs)

        # 7. Canonical path error is STILL reported in the same round even if coverage_limits.csv is empty!
        same_round_errs = validate_expert_outputs('report_writer', [
            {'relative_path': 'analysis_report.md', 'bytes_data': b'# Overview\n'},
            {'relative_path': 'coverage_limits.csv', 'bytes_data': b''},
            {'relative_path': wrong_path, 'bytes_data': b'# Wrong\n'},
            {'relative_path': 'report.json', 'bytes_data': json.dumps({
                'findings': [{'poc_id': pid, 'chain_id': cid, 'auth_mode': 'unauth_rce', 'report_path': wrong_path}],
            }).encode('utf-8')},
        ], self.evidence, task_id)
        self.assertTrue(any('must equal canonical' in e for e in same_round_errs), same_round_errs)

        # 8. Unstaged canonical report retains exact test substring 'was not staged in delivery artifacts'
        unstaged_errs = validate_expert_outputs('report_writer', [
            {'relative_path': 'analysis_report.md', 'bytes_data': b'# Overview\n'},
            {'relative_path': 'report.json', 'bytes_data': json.dumps({
                'findings': [{'poc_id': pid, 'chain_id': cid, 'auth_mode': 'unauth_rce', 'report_path': canonical}],
            }).encode('utf-8')},
        ], self.evidence, task_id)
        self.assertTrue(any('was not staged in delivery artifacts' in e for e in unstaged_errs), unstaged_errs)

        # 9. Valid canonical unauth_rce + auth_rce passes cleanly!
        auth_canonical = 'reports/auth_rce/ch2-auth/poc-ch2-auth/analysis_report.md'
        ok_errs = validate_expert_outputs('report_writer', [
            {'relative_path': 'analysis_report.md', 'bytes_data': b'# Overview\n'},
            {'relative_path': canonical, 'bytes_data': b'# Unauth RCE Report\n'},
            {'relative_path': auth_canonical, 'bytes_data': b'# Auth RCE Report\n'},
            {'relative_path': 'report.json', 'bytes_data': json.dumps({
                'findings': [
                    {'poc_id': pid, 'chain_id': cid, 'auth_mode': 'unauth_rce', 'report_path': canonical},
                    {'poc_id': 'poc-ch2-auth', 'chain_id': 'ch2-auth', 'auth_mode': 'auth_rce', 'report_path': auth_canonical},
                ],
            }).encode('utf-8')},
        ], self.evidence, task_id)
        self.assertEqual(ok_errs, [])

    def test_p0_cross_stage_poc_coverage_and_limited_report_boundary(self) -> None:
        task_id = 'task-p0-cross'
        self._create_task(task_id)
        self._seed_accepted_chain_and_poc(task_id)
        cid = 'ch1-unauth-fileupload-jsp-rce'
        pid = 'poc-ch1-unauth-fileupload-jsp-rce'

        wo_formal = WorkOrder('wo-rep', task_id, 'Write report', ('complete',), 'report_writer')
        wo_limited = WorkOrder(
            'wo-lim', task_id, 'Write limited report', ('complete',), 'report_writer',
            research_stage='host:limited_report',
        )

        # Formal report omitting report.json or returning findings=[] when accepted unauth_rce PoC exists MUST fail!
        miss_json = validate_expert_outputs(
            'report_writer', [{'relative_path': 'analysis_report.md', 'bytes_data': b'# Summary\n'}],
            self.evidence, task_id, store=self.store, work=wo_formal,
        )
        self.assertTrue(any('missing required report.json' in e for e in miss_json), miss_json)

        empty_findings = validate_expert_outputs(
            'report_writer', [
                {'relative_path': 'analysis_report.md', 'bytes_data': b'# Summary\n'},
                {'relative_path': 'report.json', 'bytes_data': b'{"findings": []}'},
            ],
            self.evidence, task_id, store=self.store, work=wo_formal,
        )
        self.assertTrue(any(pid in e and cid in e for e in empty_findings), empty_findings)

        # host:limited_report with findings=[] MUST still pass!
        self.assertEqual(
            validate_expert_outputs(
                'report_writer', [
                    {'relative_path': 'analysis_report.md', 'bytes_data': b'# Limited\n'},
                    {'relative_path': 'report.json', 'bytes_data': b'{"findings": []}'},
                ],
                self.evidence, task_id, store=self.store, work=wo_limited,
            ),
            [],
        )

    def test_p0_declarative_contract_and_exit_review_prompt(self) -> None:
        contract = declarative_output_contract('report_writer')
        self.assertIn('reports/*/*/*/analysis_report.md', contract['conditional_paths'])

        wo_rep = WorkOrder('wo-23', 'task-1', 'Write report', ('complete',), 'report_writer', attempts=1)
        review_wo = _review_order(self.ids, wo_rep, 'sess-23', 'del-31', {}, [], store=self.store)
        self.assertIn('reports/<auth_mode>/<chain_id>/<poc_id>/analysis_report.md', review_wo.goal)
        self.assertIn('严禁降级写入 open_items', review_wo.goal)

    # ------------------------------------------------------------------
    # P1: Attribution, host:limited_report isolation, projection & closure
    # ------------------------------------------------------------------
    def test_p1_exit_review_does_not_misattribute_zero_day_event_and_limited_report_isolated(self) -> None:
        task_id = 'task-p1-attr'
        self._create_task(task_id)
        _wo_c, _wo_p, _pkt_c, pkt_p = self._seed_accepted_chain_and_poc(task_id)
        cid = 'ch1-unauth-fileupload-jsp-rce'
        pid = 'poc-ch1-unauth-fileupload-jsp-rce'

        # 1. host:limited_report MUST NOT write VulnLedger, trigger export, or count in _has_complete_author_triad!
        wo_lim = WorkOrder(
            'wo-lim', task_id, 'Limited report', ('complete',), 'report_writer',
            status=statuses.COMPLETED, attempts=1, research_stage='host:limited_report',
        )
        self.store.create_work_order(wo_lim)
        lim_json = json.dumps({'findings': [{'poc_id': pid, 'chain_id': cid, 'auth_mode': 'unauth_rce'}]}).encode()
        self.evidence.put(task_id, 'art-lim-json', lim_json, kind='staged_artifact')
        lim_arts = [{'relative_path': 'report.json', 'artifact_ref': 'art-lim-json'}]
        self.store.append_delivery('del-99', {
            'delivery_id': 'del-99', 'work_order_id': 'wo-lim', 'session_id': 'sess-lim',
            'attempt': 1, 'disposition': 'accepted', 'reason': 'accepted', 'output': {}, 'artifacts': lim_arts,
        })
        self.assertFalse(_has_complete_author_triad(self.store, task_id))
        with patch('plumb.kernel.zero_day_exporter.export_zero_day_outputs') as mock_exp:
            publish_delivery_ports_and_ledger(
                self.store, self.evidence, self.ids, wo_lim, 'sess-lim', 'del-99', lim_arts, provisional=False,
            )
            mock_exp.assert_not_called()
        self.assertEqual(self.store._repo.list_collection(VULN_LEDGER, task_id=task_id), [])

        # 2. Simulate legacy/bypassed report_writer (wo-23) with bad report_path + report_compliance (wo-24)
        wo_rep = WorkOrder(
            'wo-23', task_id, 'Write report', ('complete',), 'report_writer',
            status=statuses.COMPLETED, attempts=1, depends_on=('wo-21',),
        )
        self.store.create_work_order(wo_rep)
        bad_path = f'report Writer/12-section/{cid}.md'
        rep_json = json.dumps({
            'findings': [{'poc_id': pid, 'chain_id': cid, 'auth_mode': 'unauth_rce', 'report_path': bad_path}],
        }).encode('utf-8')
        self.evidence.put(task_id, 'art-rep-json', rep_json, kind='staged_artifact')
        self.evidence.put(task_id, 'art-rep-bad', b'# Bad Path Report\n', kind='staged_artifact')
        rep_arts = [
            {'relative_path': 'report.json', 'artifact_ref': 'art-rep-json'},
            {'relative_path': bad_path, 'artifact_ref': 'art-rep-bad'},
        ]
        self.store.create_session(Session('sess-23', 'wo-23', task_id, 'expert', statuses.COMPLETED))
        self.store.append_event(self.ids.mint('evt'), {
            'kind': 'session_material_inputs_bound', 'task_id': task_id,
            'work_order_id': 'wo-23', 'session_id': 'sess-23',
            'slots': {'verified_exploits': [pkt_p]}, 'simulation': True,
        })
        self.store.append_delivery('del-31', {
            'delivery_id': 'del-31', 'work_order_id': 'wo-23', 'session_id': 'sess-23',
            'attempt': 1, 'disposition': 'accepted', 'reason': 'accepted', 'output': {}, 'artifacts': rep_arts,
        })
        wo_rev = WorkOrder(
            'wo-24', task_id, 'Review report', ('complete',), 'report_compliance',
            status=statuses.COMPLETED, attempts=1, exit_review_for='wo-23', exit_review_attempt=1,
            exit_review_delivery='del-31',
        )
        self.store.create_work_order(wo_rev)

        with defer_port_disk_exports(self.store, self.evidence, self.ids):
            # Step 1: review settles (MUST NOT queue zero_day under wo-24!)
            publish_delivery_ports_and_ledger(
                self.store, self.evidence, self.ids, wo_rev, 'sess-24', 'del-30', [], provisional=False,
            )
            # Step 2: source wo-23 is promoted -> queues zero_day under wo-23!
            promote_provisional_packets(self.store, self.evidence, self.ids, wo_rep, 'del-31')

        blocked_events = self.store.list_events(task_id, kinds=('zero_day_export_blocked',))
        self.assertEqual(len(blocked_events), 1)
        self.assertEqual(blocked_events[0]['work_order_id'], 'wo-23')
        self.assertEqual(blocked_events[0]['expert_id'], 'report_writer')
        self.assertIn('canonical finding report', blocked_events[0]['reason'])

        # 3. Planner view, Lead compact view, goal_process_facts, constrained_state, and facade.status() all see it!
        view = build_planner_view(self.store, task_id)
        self.assertEqual(view.get('publication', {}).get('status'), 'blocked')
        self.assertTrue(
            any(g.get('type') == 'zero_day_publication_blocked' and g.get('owner') == 'report_writer'
                for g in view['coverage_gaps']),
            view['coverage_gaps'],
        )
        rw_entry = next(e for e in view['experts'] if e['id'] == 'report_writer')
        self.assertFalse(rw_entry.get('done', False))  # Un-retired so Lead can dispatch replacement!

        guidance_lines = role_lines(None, ('report_writer',), store=self.store, task_id=task_id)
        self.assertTrue(any('"publication":' in line and '"blocked"' in line for line in guidance_lines), guidance_lines)

        facts = process_facts(self.store, task_id)
        self.assertEqual(facts['publication']['status'], 'blocked')

        blockers = blocking_state(self.store, task_id)['current_blockers']
        self.assertTrue(any(b['code'] == 'zero_day_publication_blocked' for b in blockers), blockers)

        service = build_service(
            db_path=self.root / 'plumb.db', evidence_root=self.root / 'evidence',
            executor=object(), product_id='example-product', with_metering=False, mount=object(),
        )
        self.addCleanup(service._store._repo.close)
        status_doc = service.status(task_id)
        self.assertEqual(status_doc['publication']['status'], 'blocked')
        self.assertNotIn('source_basis', status_doc['publication'])
        self.assertNotIn(PortType.PRODUCT_REPORT_BUNDLE.value, view['completed_singleton_ports'])

    def test_p1_dag_closure_blocks_instead_of_silent_completed_on_packaging_defect_but_allows_auth_rce_only(self) -> None:
        # Case A: Eligible unauth_rce PoC with broken report_path -> MUST NOT close as COMPLETED!
        task_bad = 'task-p1-bad'
        self._create_task(task_bad)
        self.store.append_event(self.ids.mint('evt'), {
            'task_id': task_bad, 'kind': 'product_research_registered',
            'manifest': {'artifacts': (), 'inputs': ()}, 'max_cycles': 1, 'regime': 'DAG', 'simulation': True,
        })
        _wo_c, _wo_p, _pkt_c, pkt_p = self._seed_accepted_chain_and_poc(task_bad)
        cid = 'ch1-unauth-fileupload-jsp-rce'
        pid = 'poc-ch1-unauth-fileupload-jsp-rce'
        bad_path = f'report Writer/12-section/{cid}.md'
        wo_rep = WorkOrder(
            'wo-23', task_bad, 'Write report', ('complete',), 'report_writer',
            status=statuses.COMPLETED, attempts=1, depends_on=('wo-21',),
        )
        self.store.create_work_order(wo_rep)
        rep_json = json.dumps({
            'findings': [{'poc_id': pid, 'chain_id': cid, 'auth_mode': 'unauth_rce', 'report_path': bad_path}],
        }).encode('utf-8')
        self.evidence.put(task_bad, 'art-bad-json', rep_json, kind='staged_artifact')
        self.evidence.put(task_bad, 'art-bad-md', b'# Bad\n', kind='staged_artifact')
        rep_arts = [
            {'relative_path': 'report.json', 'artifact_ref': 'art-bad-json'},
            {'relative_path': bad_path, 'artifact_ref': 'art-bad-md'},
        ]
        self.store.create_session(Session('sess-23', 'wo-23', task_bad, 'expert', statuses.COMPLETED))
        self.store.append_delivery('del-31', {
            'delivery_id': 'del-31', 'work_order_id': 'wo-23', 'session_id': 'sess-23',
            'attempt': 1, 'disposition': 'accepted', 'reason': 'accepted', 'output': {}, 'artifacts': rep_arts,
        })
        publish_packet(
            self.store, task_id=task_bad, port_type=PortType.PRODUCT_REPORT_BUNDLE,
            producer_expert_id='report_writer', work_order_id='wo-23',
            delivery_id='del-31', session_id='sess-23', artifacts=rep_arts,
        )
        self.store.append_event(self.ids.mint('evt'), {
            'kind': 'expert_exit_review_settled', 'task_id': task_bad, 'work_order_id': 'wo-23',
            'attempt': 1, 'review_work_order_id': 'wo-24', 'review_delivery_id': 'del-30',
            'source_delivery_id': 'del-31', 'accepted': True, 'reason': 'ok', 'simulation': True,
        })
        self.store.append_event(self.ids.mint('evt'), {
            'task_id': task_bad, 'kind': 'plan', 'session_id': 'lead-44',
            'stop_recommendation': True, 'rejected': False,
            'work_results': work_results(self.store, task_bad),
        })

        cleanup = {'status': 'absent', 'cleanup_confirmed': True, 'open_items': []}
        dag_engine.publish_dag_final_outputs(
            store=self.store, evidence=self.evidence, ids=self.ids, task_id=task_bad, cleanup=cleanup,
        )
        terminal = dag_engine.settle_terminal_task_status(self.store, self.ids, task_bad)
        self.assertEqual(terminal, statuses.BLOCKED)
        final_ev = self.store.list_events(task_bad, kinds=('product_final_output',))[-1]
        self.assertEqual(final_ev['status'], 'failed')
        self.assertIn('final report path is not the canonical finding report', final_ev['reason'])

        # Case B: auth_rce-only task (legitimately filtered as 'not an unauthenticated RCE PoC') closes COMPLETED!
        task_auth = 'task-p1-auth-only'
        self._create_task(task_auth)
        self.store.append_event(self.ids.mint('evt'), {
            'task_id': task_auth, 'kind': 'product_research_registered',
            'manifest': {'artifacts': (), 'inputs': ()}, 'max_cycles': 1, 'regime': 'DAG', 'simulation': True,
        })
        _wo_ca, wo_pa, _pkt_ca, _pkt_pa = self._seed_accepted_chain_and_poc(
            task_auth, chain_id='ch-auth-1', poc_id='poc-auth-1', auth_mode='auth_rce', prefix='auth-',
        )
        wo_rep_a = WorkOrder(
            'wo-23-a', task_auth, 'Write report', ('complete',), 'report_writer',
            status=statuses.COMPLETED, attempts=1, depends_on=(wo_pa.work_order_id,),
        )
        self.store.create_work_order(wo_rep_a)
        auth_rpath = 'reports/auth_rce/ch-auth-1/poc-auth-1/analysis_report.md'
        rep_a_json = json.dumps({
            'findings': [{'poc_id': 'poc-auth-1', 'chain_id': 'ch-auth-1', 'auth_mode': 'auth_rce', 'report_path': auth_rpath}],
        }).encode('utf-8')
        self.evidence.put(task_auth, 'art-a-json', rep_a_json, kind='staged_artifact')
        self.evidence.put(task_auth, 'art-a-md', b'# Auth RCE\n', kind='staged_artifact')
        rep_a_arts = [
            {'relative_path': 'report.json', 'artifact_ref': 'art-a-json'},
            {'relative_path': auth_rpath, 'artifact_ref': 'art-a-md'},
        ]
        sess_rep_a = Session('sess-23-a', 'wo-23-a', task_auth, 'expert', statuses.COMPLETED)
        self.store.create_session(sess_rep_a)
        freeze_report_basis(self.store, self.ids, wo_rep_a, sess_rep_a)
        self.store.append_delivery('del-131', {
            'delivery_id': 'del-131', 'work_order_id': 'wo-23-a', 'session_id': 'sess-23-a',
            'attempt': 1, 'disposition': 'accepted', 'reason': 'accepted', 'output': {}, 'artifacts': rep_a_arts,
        })
        publish_packet(
            self.store, task_id=task_auth, port_type=PortType.PRODUCT_REPORT_BUNDLE,
            producer_expert_id='report_writer', work_order_id='wo-23-a',
            delivery_id='del-131', session_id='sess-23-a', artifacts=rep_a_arts,
        )
        wo_rev_a = WorkOrder(
            'wo-24-a', task_auth, 'Review report', ('complete',), 'report_compliance',
            status=statuses.COMPLETED, attempts=1, exit_review_for='wo-23-a',
            exit_review_delivery='del-131', exit_review_attempt=1,
        )
        self.store.create_work_order(wo_rev_a)
        self.store.append_delivery('del-130', {
            'delivery_id': 'del-130', 'work_order_id': 'wo-24-a', 'session_id': 'sess-24-a',
            'attempt': 1, 'disposition': 'accepted', 'reason': 'ok', 'output': {}, 'artifacts': [],
        })
        self.store.append_event(self.ids.mint('evt'), {
            'kind': 'expert_exit_review_settled', 'task_id': task_auth, 'work_order_id': 'wo-23-a',
            'attempt': 1, 'review_work_order_id': 'wo-24-a', 'review_delivery_id': 'del-130',
            'source_delivery_id': 'del-131', 'accepted': True, 'reason': 'ok', 'simulation': True,
        })
        self.store.append_event(self.ids.mint('evt'), {
            'task_id': task_auth, 'kind': 'plan', 'session_id': 'lead-2',
            'stop_recommendation': True, 'rejected': False,
            'work_results': work_results(self.store, task_auth),
        })
        dag_engine.publish_dag_final_outputs(
            store=self.store, evidence=self.evidence, ids=self.ids, task_id=task_auth, cleanup=cleanup,
        )
        self.assertEqual(dag_engine.settle_terminal_task_status(self.store, self.ids, task_auth), statuses.COMPLETED)
        self.assertFalse(
            any(b['code'] == 'zero_day_publication_blocked'
                for b in blocking_state(self.store, task_auth)['current_blockers'])
        )

    # ------------------------------------------------------------------
    # P2: Upstream VERIFIED_EXPLOIT_SET & ATTACK_CHAIN_SET L0 + BOM
    # ------------------------------------------------------------------
    def test_p2_verified_exploit_set_l0_checks_and_bom(self) -> None:
        task_id = 'task-p2-poc'
        self._create_task(task_id)

        # 1. Valid bundle (even with UTF-8 BOM on poc_index.csv) passes cleanly!
        valid_arts, sha = _make_valid_poc_bundle(self.evidence, task_id, bom=True)
        self.assertEqual(validate_expert_outputs('poc_author', valid_arts, self.evidence, task_id), [])

        # 2. Leading slash in script_path rejected (no silent lstrip pass!)
        bad_slash = [dict(a) for a in valid_arts]
        bad_slash[1]['bytes_data'] = (
            'poc_id,chain_id,auth_mode,script_path,script_sha256,stability_result,status\n'
            f'poc-ch1-rce,ch1-rce,unauth_rce,/poc/unauth_rce/ch1-rce/poc.py,{sha},3_of_3,stable_artifact\n'
        ).encode('utf-8')
        errs_slash = validate_expert_outputs('poc_author', bad_slash, self.evidence, task_id)
        self.assertTrue(any('must equal canonical' in e for e in errs_slash), errs_slash)

        # 3. Empty script_sha256 rejected (no longer silently bypassed!)
        empty_sha = [dict(a) for a in valid_arts]
        empty_sha[1]['bytes_data'] = (
            'poc_id,chain_id,auth_mode,script_path,script_sha256,stability_result,status\n'
            'poc-ch1-rce,ch1-rce,unauth_rce,poc/unauth_rce/ch1-rce/poc.py,,3_of_3,stable_artifact\n'
        ).encode('utf-8')
        errs_sha = validate_expert_outputs('poc_author', empty_sha, self.evidence, task_id)
        self.assertTrue(any('non-empty script_sha256' in e for e in errs_sha), errs_sha)

        # 4. stability_result != '3_of_3' rejected!
        bad_stab = [dict(a) for a in valid_arts]
        bad_stab[1]['bytes_data'] = (
            'poc_id,chain_id,auth_mode,script_path,script_sha256,stability_result,status\n'
            f'poc-ch1-rce,ch1-rce,unauth_rce,poc/unauth_rce/ch1-rce/poc.py,{sha},3/3,stable_artifact\n'
        ).encode('utf-8')
        errs_stab = validate_expert_outputs('poc_author', bad_stab, self.evidence, task_id)
        self.assertTrue(any("must equal '3_of_3'" in e for e in errs_stab), errs_stab)

        # 5. Intra-CSV duplicate poc_id rejected!
        dup_poc = [dict(a) for a in valid_arts]
        dup_poc[1]['bytes_data'] = (
            'poc_id,chain_id,auth_mode,script_path,script_sha256,stability_result,status\n'
            f'poc-ch1-rce,ch1-rce,unauth_rce,poc/unauth_rce/ch1-rce/poc.py,{sha},3_of_3,stable_artifact\n'
            f'poc-ch1-rce,ch1-rce,unauth_rce,poc/unauth_rce/ch1-rce/poc.py,{sha},3_of_3,stable_artifact\n'
        ).encode('utf-8')
        errs_dup = validate_expert_outputs('poc_author', dup_poc, self.evidence, task_id)
        self.assertTrue(any('duplicates poc_id' in e for e in errs_dup), errs_dup)

        # 6. Invalid evidence.json (only 2 replays + missing receipt ref) rejected at L0!
        bad_ev = [dict(a) for a in valid_arts]
        bad_ev[4]['bytes_data'] = json.dumps({
            'poc_id': 'poc-ch1-rce', 'chain_id': 'ch1-rce', 'auth_mode': 'unauth_rce',
            'poc_sha256': sha, 'stability_result': '3_of_3',
            'successful_replays': [
                {'run_id': 'r1', 'server_evidence_ref': 'missing-ref', 'environment_fingerprint': 'fp-1'},
                {'run_id': 'r2', 'server_evidence_ref': 'missing-ref-2', 'environment_fingerprint': 'fp-1'},
            ],
        }).encode('utf-8')
        errs_ev = validate_expert_outputs('poc_author', bad_ev, self.evidence, task_id)
        self.assertTrue(any('exactly 3 successful_replays' in e for e in errs_ev), errs_ev)

        bad_ev_ref = [dict(a) for a in valid_arts]
        bad_ev_ref[4]['bytes_data'] = json.dumps({
            'poc_id': 'poc-ch1-rce', 'chain_id': 'ch1-rce', 'auth_mode': 'unauth_rce',
            'poc_sha256': sha, 'stability_result': '3_of_3',
            'successful_replays': [
                {'run_id': 'r1', 'server_evidence_ref': 'missing-1', 'environment_fingerprint': 'fp-1'},
                {'run_id': 'r2', 'server_evidence_ref': 'missing-2', 'environment_fingerprint': 'fp-1'},
                {'run_id': 'r3', 'server_evidence_ref': 'missing-3', 'environment_fingerprint': 'fp-2'},
            ],
        }).encode('utf-8')
        errs_ref = validate_expert_outputs('poc_author', bad_ev_ref, self.evidence, task_id)
        self.assertTrue(any('does not exist in task evidence store' in e for e in errs_ref), errs_ref)
        self.assertTrue(any('single environment_fingerprint' in e for e in errs_ref), errs_ref)

    def test_p2_attack_chain_set_l0_checks_and_bom(self) -> None:
        task_id = 'task-p2-chain'
        self._create_task(task_id)

        # 1. Valid chain_index.csv with UTF-8 BOM passes cleanly!
        ok_csv = _chain_csv([{
            'chain_id': 'ch-bom-1', 'family_id': 'deser', 'auth_mode': 'unauth_rce',
            'chain_status': 'complete', 'final_effect': 'remote_code_execution',
        }], bom=True)
        self.assertEqual(
            validate_expert_outputs('chain_analyst', [
                {'relative_path': 'attack_chain_report.md', 'bytes_data': b'# Chain\n'},
                {'relative_path': 'chain_index.csv', 'bytes_data': ok_csv},
            ], self.evidence, task_id),
            [],
        )

        # 2. Bad final_effect, bad family_id, auth_mode alias, chain_status alias, intra-CSV duplicate rejected!
        bad_csv = _chain_csv([
            {'chain_id': 'ch-1', 'family_id': 'deser', 'auth_mode': 'unauth_rce',
             'chain_status': 'complete', 'final_effect': 'Remote Command Execution (root)'},
            {'chain_id': 'ch-1', 'family_id': '../bad', 'auth_mode': 'unauthenticated_rce',
             'chain_status': 'verified', 'final_effect': 'remote_code_execution'},
        ])
        errs = validate_expert_outputs('chain_analyst', [
            {'relative_path': 'attack_chain_report.md', 'bytes_data': b'# Chain\n'},
            {'relative_path': 'chain_index.csv', 'bytes_data': bad_csv},
        ], self.evidence, task_id)
        self.assertTrue(any('final_effect' in e for e in errs), errs)
        self.assertTrue(any('duplicates chain_id' in e for e in errs), errs)
        self.assertTrue(any('family_id' in e for e in errs), errs)
        self.assertTrue(any('auth_mode' in e for e in errs), errs)

        # 3. Case/whitespace bypass on chain_status ('COMPLETE' / ' complete ') MUST fail at L0!
        for bad_status in ('COMPLETE', ' complete ', 'verified'):
            st_csv = _chain_csv([{
                'chain_id': 'ch-case-1', 'family_id': 'deser', 'auth_mode': 'unauth_rce',
                'chain_status': bad_status, 'final_effect': 'remote_code_execution',
            }])
            st_errs = validate_expert_outputs('chain_analyst', [
                {'relative_path': 'attack_chain_report.md', 'bytes_data': b'# Chain\n'},
                {'relative_path': 'chain_index.csv', 'bytes_data': st_csv},
            ], self.evidence, task_id)
            self.assertTrue(any('chain_status' in e for e in st_errs), (bad_status, st_errs))

    def test_review_remediations_goal_isolation_stale_pocs_aliases_and_partial_multi_poc(self) -> None:
        from plumb.workflow.conductor.goal_acceptance import (
            _current as goal_assessment_current,
            _facts_without_publication,
            goal_summary,
        )
        from plumb.kernel.port_bus import PORT_PACKETS, PACKET_STALE

        # 1. Non-defect live invalidations (NOT_REPRODUCED / marked stale / false_positive) NOT misclassified
        for non_defect in (
            "Upstream vulnerability 'vuln_sqli:p1' is NOT_REPRODUCED in vuln_ledger.",
            "Upstream Blackboard packet for ('ch-1', 'poc-1') is marked stale.",
            "Rejected by review_attack_validator (false_positive) on 'vuln_sqli:p1'.",
        ):
            self.assertFalse(is_blocking_packaging_diagnostic({'reason': non_defect}), non_defect)

        # 2. poc_index.csv auth_mode alias/whitespace bypass + replay chain_id/poc_sha256 mismatch
        task_alias = 'task-rev-alias'
        self._create_task(task_alias)
        valid_arts, sha = _make_valid_poc_bundle(self.evidence, task_alias)
        for bad_amode in ('unauthenticated_rce', ' unauth_rce', 'UNAUTH_RCE', 'unauth-rce'):
            arts_bad_mode = [dict(a) for a in valid_arts]
            arts_bad_mode[1]['bytes_data'] = (
                'poc_id,chain_id,auth_mode,script_path,script_sha256,stability_result,status\n'
                f'poc-ch1-rce,ch1-rce,{bad_amode},poc/unauth_rce/ch1-rce/poc.py,{sha},3_of_3,stable_artifact\n'
            ).encode('utf-8')
            m_errs = validate_expert_outputs('poc_author', arts_bad_mode, self.evidence, task_alias)
            self.assertTrue(any('auth_mode' in e for e in m_errs), (bad_amode, m_errs))

        arts_bad_replay = [dict(a) for a in valid_arts]
        ev_doc = json.loads(arts_bad_replay[4]['bytes_data'].decode('utf-8'))
        ev_doc['successful_replays'][0]['chain_id'] = 'other-chain'
        ev_doc['successful_replays'][1]['poc_sha256'] = '0' * 64
        arts_bad_replay[4]['bytes_data'] = json.dumps(ev_doc).encode('utf-8')
        r_errs = validate_expert_outputs('poc_author', arts_bad_replay, self.evidence, task_alias)
        self.assertTrue(any('successful_replays[0].chain_id' in e for e in r_errs), r_errs)
        self.assertTrue(any('successful_replays[1].poc_sha256' in e for e in r_errs), r_errs)

        # 3. Stale/withdrawn PoC MUST NOT falsely block a truthful report_writer submitting findings=[]
        task_stale = 'task-rev-stale'
        self._create_task(task_stale)
        _wc, wp, _pc, pp = self._seed_accepted_chain_and_poc(task_stale, prefix='st-')
        # Mark poc_author's packet stale (as VulnLedgerReducer._propagate_staleness does after refutation)
        for rec_id, body, rev in self.store._repo.list_collection(PORT_PACKETS, task_id=task_stale):
            if body.get('work_order_id') == wp.work_order_id:
                self.store._repo.save(PORT_PACKETS, rec_id, {**body, 'status': PACKET_STALE}, rev)
        wo_truthful = WorkOrder('wo-truth', task_stale, 'Truthful empty report', ('complete',), 'report_writer')
        self.assertEqual(
            validate_expert_outputs(
                'report_writer',
                [
                    {'relative_path': 'analysis_report.md', 'bytes_data': b'# No valid PoCs\n'},
                    {'relative_path': 'report.json', 'bytes_data': b'{"findings": []}'},
                ],
                self.evidence, task_stale, store=self.store, work=wo_truthful,
            ),
            [],
        )

        # 4. Post-Goal publication / pre-patch process_facts without 'publication' NEVER invalidate Goal settlement
        task_goal = 'task-rev-goal'
        self.store.create_task(Task(
            task_goal, 'example-product', 'Achieve Goal', 'authorized', 'simulation',
            goal_criteria=('Deliver report',), status=statuses.COMPLETED,
        ))
        self.store.save_budget(task_goal, BudgetLedger().as_dict(), 0)
        live_facts = process_facts(self.store, task_goal)
        self.assertIn('publication', live_facts)
        # Simulate pre-patch request missing 'publication' key entirely
        pre_patch_facts = {k: v for k, v in live_facts.items() if k != 'publication'}
        self.assertEqual(_facts_without_publication(pre_patch_facts), _facts_without_publication(live_facts))
        from plumb.kernel.goal_review import HOST_ID as GOAL_HOST_ID, SCOPE as GOAL_SCOPE, STAGE as GOAL_STAGE
        from plumb.workflow.conductor import goal as goal_mod
        from plumb.workflow.conductor.goal_acceptance import (
            PROTOCOL as GOAL_PROTOCOL,
            REQUESTED as GOAL_REQUESTED,
            RESULT as GOAL_RESULT,
            authority as goal_authority,
        )
        req_event = {
            'kind': GOAL_REQUESTED,
            'task_id': task_goal,
            'work_order_id': 'wo-gv-1',
            'responsibility_id': 'wo-gv-1',
            'protocol': GOAL_PROTOCOL,
            'criteria': ['Deliver report'],
            'inputs': [],
            'raw_inputs': [],
            'epoch': goal_mod._epoch(self.store, task_goal),
            'authority': goal_authority(self.store.load_task(task_goal).record),
            'source_packets': [],
            'process_facts': pre_patch_facts,
            'simulation': True,
        }
        self.store.create_work_order(WorkOrder(
            'wo-gv-1', task_goal, 'Assess goal', ('Deliver report',), GOAL_HOST_ID,
            status=statuses.COMPLETED, attempts=1, research_stage=GOAL_STAGE,
            acceptance_scope=GOAL_SCOPE, artifact_contract={'goal_verification': GOAL_PROTOCOL},
        ))
        self.store.append_delivery('del-901', {
            'delivery_id': 'del-901',
            'work_order_id': 'wo-gv-1',
            'session_id': 'sess-gv-1',
            'attempt': 1,
            'disposition': 'accepted',
            'audit_complete': True,
            'reason': 'ok',
            'artifacts': [],
            'checks': [],
            'output': {
                'goal_coverage': [{'criterion_id': 'Deliver report', 'verdict': 'met', 'evidence_ref': []}],
                'open_items': [],
                'artifacts': [],
            },
        })
        self.store.append_event(self.ids.mint('evt'), req_event)
        self.store.append_event(self.ids.mint('evt'), {
            'kind': GOAL_RESULT,
            'task_id': task_goal,
            'work_order_id': 'wo-gv-1',
            'delivery_id': 'del-901',
            'accepted': True,
            'assessment_status': 'valid',
            'assessment_current': True,
            'reason': 'ok',
            'coverage': [{'criterion_id': 'Deliver report', 'verdict': 'met', 'evidence_ref': []}],
            'open_items': [],
            'checks': [],
            'simulation': True,
        })
        self.store.append_event(self.ids.mint('evt'), {
            'kind': goal_mod.VERIFIED,
            'task_id': task_goal,
            'work_order_id': 'wo-gv-1',
            'delivery_id': 'del-901',
            'criteria': ['Deliver report'],
            'simulation': True,
        })
        self.assertTrue(goal_assessment_current(self.store, task_goal, req_event))
        # Now append a post-Goal zero_day_export_failed event (e.g., retry_publication / _publish_after_goal)
        record_publication_diagnostic(
            self.store, self.ids, task_goal, publication_source_basis(self.store, task_goal),
            status='failed', reason='disk full', diagnostics=[{'code': 'OSError', 'reason': 'disk full'}],
        )
        self.assertTrue(goal_assessment_current(self.store, task_goal, req_event))
        gs = goal_summary(self.store, task_goal)
        self.assertTrue(gs['assessment_current'])
        self.assertEqual(gs['coverage'][0]['verdict'], 'met')
        self.assertEqual(gs['open_criteria'], [])

        # 5. Multi-PoC partial packaging defect: valid PoC #1 materializes, PoC #2 defect still blocks COMPLETED!
        task_part = 'task-rev-partial'
        self._create_task(task_part)
        self.store.append_event(self.ids.mint('evt'), {
            'task_id': task_part, 'kind': 'product_research_registered',
            'manifest': {'artifacts': (), 'inputs': ()}, 'max_cycles': 1, 'regime': 'DAG', 'simulation': True,
        })
        _wc1, wp1, _pc1, pp1 = self._seed_accepted_chain_and_poc(
            task_part, chain_id='ch-ok-1', poc_id='poc-ok-1', prefix='p1-',
        )
        _wc2, wp2, _pc2, pp2 = self._seed_accepted_chain_and_poc(
            task_part, chain_id='ch-bad-2', poc_id='poc-bad-2', prefix='p2-',
        )
        wo_rep_p = WorkOrder(
            'wo-rep-part', task_part, 'Write multi-PoC report', ('complete',), 'report_writer',
            status=statuses.COMPLETED, attempts=1, depends_on=(wp1.work_order_id, wp2.work_order_id),
        )
        self.store.create_work_order(wo_rep_p)
        ok_rpath = 'reports/unauth_rce/ch-ok-1/poc-ok-1/analysis_report.md'
        bad_rpath = 'report Writer/12-section/ch-bad-2.md'
        rep_p_json = json.dumps({
            'findings': [
                {'poc_id': 'poc-ok-1', 'chain_id': 'ch-ok-1', 'auth_mode': 'unauth_rce', 'report_path': ok_rpath},
                {'poc_id': 'poc-bad-2', 'chain_id': 'ch-bad-2', 'auth_mode': 'unauth_rce', 'report_path': bad_rpath},
            ],
        }).encode('utf-8')
        self.evidence.put(task_part, 'art-part-json', rep_p_json, kind='staged_artifact')
        self.evidence.put(task_part, 'art-part-ok', b'# Valid 12-Section\n', kind='staged_artifact')
        self.evidence.put(task_part, 'art-part-bad', b'# Bad Path 12-Section\n', kind='staged_artifact')
        rep_p_arts = [
            {'relative_path': 'report.json', 'artifact_ref': 'art-part-json'},
            {'relative_path': ok_rpath, 'artifact_ref': 'art-part-ok'},
            {'relative_path': bad_rpath, 'artifact_ref': 'art-part-bad'},
        ]
        sess_p = Session('sess-rep-part', 'wo-rep-part', task_part, 'expert', statuses.COMPLETED)
        self.store.create_session(sess_p)
        self.store.append_event(self.ids.mint('evt'), {
            'kind': 'session_material_inputs_bound', 'task_id': task_part,
            'work_order_id': 'wo-rep-part', 'session_id': 'sess-rep-part',
            'slots': {'verified_exploits': [pp1, pp2]}, 'simulation': True,
        })
        freeze_report_basis(self.store, self.ids, wo_rep_p, sess_p)
        del_rep_p = self.ids.mint('del')
        self.store.append_delivery(del_rep_p, {
            'delivery_id': del_rep_p, 'work_order_id': 'wo-rep-part', 'session_id': 'sess-rep-part',
            'attempt': 1, 'disposition': 'accepted', 'reason': 'accepted', 'output': {}, 'artifacts': rep_p_arts,
        })
        publish_packet(
            self.store, task_id=task_part, port_type=PortType.PRODUCT_REPORT_BUNDLE,
            producer_expert_id='report_writer', work_order_id='wo-rep-part',
            delivery_id=del_rep_p, session_id='sess-rep-part', artifacts=rep_p_arts,
        )
        wo_rev_p = WorkOrder(
            'wo-rev-part', task_part, 'Review report', ('complete',), 'report_compliance',
            status=statuses.COMPLETED, attempts=1, exit_review_for='wo-rep-part',
            exit_review_delivery=del_rep_p, exit_review_attempt=1,
        )
        self.store.create_work_order(wo_rev_p)
        del_rev_p = self.ids.mint('del')
        self.store.append_delivery(del_rev_p, {
            'delivery_id': del_rev_p, 'work_order_id': 'wo-rev-part', 'session_id': 'sess-rev-part',
            'attempt': 1, 'disposition': 'accepted', 'reason': 'ok', 'output': {}, 'artifacts': [],
        })
        self.store.append_event(self.ids.mint('evt'), {
            'kind': 'expert_exit_review_settled', 'task_id': task_part, 'work_order_id': 'wo-rep-part',
            'attempt': 1, 'review_work_order_id': 'wo-rev-part', 'review_delivery_id': del_rev_p,
            'source_delivery_id': del_rep_p, 'accepted': True, 'reason': 'ok', 'simulation': True,
        })
        self.store.append_event(self.ids.mint('evt'), {
            'task_id': task_part, 'kind': 'plan', 'session_id': 'lead-part',
            'stop_recommendation': True, 'rejected': False,
            'work_results': work_results(self.store, task_part),
        })
        cleanup = {'status': 'absent', 'cleanup_confirmed': True, 'open_items': []}
        dag_engine.publish_dag_final_outputs(
            store=self.store, evidence=self.evidence, ids=self.ids, task_id=task_part, cleanup=cleanup,
        )
        final_ev = self.store.list_events(task_part, kinds=('product_final_output',))[-1]
        self.assertEqual(final_ev['status'], 'failed')
        self.assertEqual(final_ev['result']['finding_count'], 1)  # Valid PoC #1 was preserved!
        self.assertIn('final report path is not the canonical finding report', final_ev['reason'])
        self.assertEqual(dag_engine.settle_terminal_task_status(self.store, self.ids, task_part), statuses.BLOCKED)
        # Also verify constrained_state surfaces blocker when publication status is 'partial'
        partial_pub = {
            'status': 'partial',
            'reason': 'Some findings did not meet publication requirements.',
            'diagnostics': [{'poc_id': 'poc-bad-2', 'chain_id': 'ch-bad-2',
                             'reason': 'final report path is not the canonical finding report'}],
        }
        part_blockers = blocking_state(self.store, task_part, publication=partial_pub)['current_blockers']
        self.assertTrue(any(b['code'] == 'zero_day_publication_blocked' for b in part_blockers), part_blockers)


if __name__ == '__main__':
    unittest.main()
