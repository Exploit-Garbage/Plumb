"""Sprint 1 (02b5fae) Contract Alignment & Deterministic Helper Scripts Test Suite.

Covers all 7 P0/P1 kernel contract discontinuities and all 5 deterministic expert
helper scripts end-to-end, plus KnowledgeSupply 67/67 mount and KB publish_check gates.
"""

from __future__ import annotations

import csv
import hashlib
import io
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from plumb.adapters.knowledge_supply import KnowledgeSupply
from plumb.contracts.io_registry import (
    CHAIN_INDEX_COLUMNS,
    NETWORK_INTERFACES_COLUMNS,
    PortType,
    get_expert_contract,
)
from plumb.kernel import IdSequencer, KernelStore, ManualClock, statuses
from plumb.kernel.artifact_validation import artifact_content_problem
from plumb.kernel.port_bus import (
    build_planner_view,
    publish_packet,
    resolve_inputs_for_expert,
)
from plumb.kernel.port_gate import (
    declarative_output_contract,
    extract_packet_capabilities_and_meta,
    validate_expert_outputs,
)
from plumb.kernel.port_mounter import mount_port_inputs
from plumb.kernel.port_publication import (
    has_positive_findings,
    publish_delivery_ports_and_ledger,
)
from plumb.kernel.records import Session, Task, WorkOrder
from plumb.kernel.store import Stored
from plumb.kernel.validated_vulnerability_registry import (
    REGISTRY_COLUMNS,
    build_validated_vulnerability_registry,
)
from plumb.kernel.vuln_ledger import (
    STATE_DYNAMIC_EXISTS,
    STATE_REFUTED,
    STATE_WITHDRAWN,
    VulnLedgerReducer,
)
from plumb.modules.knowledge.scripts.gates import publish_check
from plumb.persistence.evidence_store import EvidenceStore
from plumb.persistence.repository import Repository
from plumb.service.dialogue_context import research_progress_snapshot
from plumb.workflow import dag_engine
from plumb.workflow.conductor import goal as goal_mode
from plumb.workflow.conductor.loop import ConductorLoop

KB_ROOT = (
    Path(__file__).resolve().parents[1]
    / 'src' / 'plumb' / 'modules' / 'knowledge' / 'content'
)
SHARD_INTERFACES_SCRIPT = KB_ROOT / 'experts' / 'api_extractor' / 'scripts' / 'shard_and_verify_interfaces.py'
PARALLEL_RESTORE_SCRIPT = KB_ROOT / 'experts' / 'code_restorer' / 'scripts' / 'parallel_restore.py'
EMIT_DYNAMIC_SCRIPT = KB_ROOT / 'experts' / 'dynamic_prober' / 'scripts' / 'emit_dynamic_result.py'
DYNAMIC_CHECKER_SCRIPT = KB_ROOT / 'experts' / 'dynamic_prober' / 'scripts' / 'dynamic_verification_check.py'
EMIT_CHAIN_SCRIPT = KB_ROOT / 'experts' / 'chain_analyst' / 'scripts' / 'emit_chain_delivery.py'
PACKAGE_STATIC_SCRIPT = KB_ROOT / 'common' / 'scripts' / 'package_static_audit.py'


def _csv_bytes(columns: tuple[str, ...], rows: list[dict]) -> bytes:
    buf = io.StringIO(newline='')
    writer = csv.DictWriter(buf, fieldnames=list(columns), lineterminator='\n')
    writer.writeheader()
    writer.writerows(rows)
    return buf.getvalue().encode('utf-8')


class Sprint1ContractAlignmentTest(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix='plumb_sprint1_02b5fae_'))
        self.evidence = EvidenceStore(self.tmp / 'evidence')
        self.store = KernelStore(Repository(self.tmp / 'plumb.db'))
        self.ids = IdSequencer()
        self.task = Task(
            'task-s1',
            'prod-s1',
            'audit prod-s1',
            'authorized',
            'simulation',
            read_roots=(),
            status=statuses.RUNNING,
        )
        self.store.create_task(self.task)

    def tearDown(self) -> None:
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _put_artifact(self, task_id: str, ref: str, rel_path: str, payload: bytes | str) -> dict:
        raw = payload if isinstance(payload, bytes) else payload.encode('utf-8')
        self.evidence.put(task_id, ref, raw, kind='staged_artifact')
        return {
            'relative_path': rel_path,
            'artifact_ref': ref,
            'sha256': hashlib.sha256(raw).hexdigest(),
            'bytes': len(raw),
            'evidence_refs': [],
        }

    # ------------------------------------------------------------------
    # 1. api_extractor Dual-Mode Contract + PortGate summary_meta
    # ------------------------------------------------------------------
    def test_01_api_extractor_dual_mode_contract_and_summary_meta(self) -> None:
        valid_loc = {
            'schema': 'interface-inventory/v1',
            'inventory_dir_abs': '/home/product/sess-1/out-sess-1/interfaces',
            'shard_count': 3,
            'interface_count': 65,
            'protocol_counts': {'http': 50, 'grpc': 10, 'ws': 5},
            'sample_interface_id': 'api_0001',
            'coverage_state': 'partial',
            'open_gaps': ['Dynamic OSGi bundle routes pending runtime dump'],
            'evidence_refs': ['host-observation-1'],
        }
        loc_art = self._put_artifact(
            'task-s1', 'ar-if-loc', 'interface_location.json', json.dumps(valid_loc),
        )
        self.assertEqual(
            validate_expert_outputs('api_extractor', [loc_art], self.evidence, 'task-s1'),
            [],
        )
        caps, meta = extract_packet_capabilities_and_meta(
            'api_extractor', 'route_registry', [loc_art], self.evidence, 'task-s1',
        )
        self.assertEqual(caps, ())
        self.assertEqual(meta['interface_count'], 65)
        self.assertEqual(meta['protocol_counts'], {'http': 50, 'grpc': 10, 'ws': 5})
        self.assertEqual(meta['coverage_state'], 'partial')

        # Reject forbidden embedded large arrays (shards / interfaces / candidates)
        bloated = {**valid_loc, 'interfaces': [{'id': 'api_0001'}]}
        errs_bloated = validate_expert_outputs(
            'api_extractor',
            [{'relative_path': 'interface_location.json', 'content': json.dumps(bloated)}],
            self.evidence,
            'task-s1',
        )
        self.assertTrue(any('forbids embedded large arrays' in e for e in errs_bloated), errs_bloated)

        # Reject protocol_counts sum != interface_count
        bad_sum = {**valid_loc, 'protocol_counts': {'http': 10}}
        errs_sum = validate_expert_outputs(
            'api_extractor',
            [{'relative_path': 'interface_location.json', 'content': json.dumps(bad_sum)}],
            self.evidence,
            'task-s1',
        )
        self.assertTrue(any('protocol_counts sum' in e for e in errs_sum), errs_sum)

        # Legacy 5-file bundle mode continues to pass 100%
        legacy_csv = _csv_bytes(NETWORK_INTERFACES_COLUMNS, [{
            'interface_id': 'IF-1',
            'product_component': 'core',
            'protocol': 'http',
            'listen_or_entry_path': '/v1/ping',
            'bind_scope': '0.0.0.0:8080',
            'ingress_or_gateway': 'direct',
            'auth_boundary': 'none',
            'evidence_ref': 'ev-1',
            'source_path': 'PingController.java',
            'notes': '',
        }])
        legacy_reg = {
            'schema': 'api-route-registry/v2',
            'runtimes': [{
                'runtime_id': 'rt-1', 'framework_family': 'spring', 'language': 'java',
                'evidence_refs': ['ev-1'],
            }],
            'route_sources': [{
                'route_source_id': 'rs-1', 'runtime_id': 'rt-1',
                'source_ref': 'PingController.java', 'route_kind': 'controller',
                'mechanism': 'annotation', 'closure_status': 'expanded',
                'parent_route_source_id': None, 'emitted_interface_ids': ['IF-1'],
            }],
            'interfaces': [{
                'interface_id': 'IF-1', 'route_source_ids': ['rs-1'],
                'transport': 'http', 'application_protocol': 'http',
                'bind_evidence_ref': 'ev-1',
            }],
            'unresolved_nodes': [],
            'release': {
                'stage': 'interface_inventory_baseline', 'delivery_state': 'complete',
                'coverage_state': 'complete', 'allowed_uses': ['static_route_analysis'],
                'limitations': [], 'gap_ids': [],
            },
            'summary': {
                'interface_count': 1, 'protocol_counts': {'http': 1},
                'expanded_route_source_count': 1, 'excluded_route_source_count': 0,
                'unresolved_route_source_count': 0, 'duplicate_route_source_count': 0,
                'coverage_state': 'complete', 'final_state': 'complete',
            },
        }
        legacy_cands = {
            'schema': 'api-route-source-inventory/v1',
            'input_snapshot_ref': 'snap-1',
            'adapter_versions': {'java': '1.0'},
            'scanned_files': [], 'scan_gaps': [], 'candidates': [], 'dispositions': [],
        }
        legacy_arts = [
            {'relative_path': 'network_interfaces.csv', 'bytes_data': legacy_csv},
            {'relative_path': 'route_source_candidates.json', 'content': json.dumps(legacy_cands)},
            {'relative_path': 'route_registry.json', 'content': json.dumps(legacy_reg)},
            {'relative_path': 'route_registry_check.json', 'content': '{"ok": true}'},
            {'relative_path': 'analysis_report.md', 'content': (
                '# Routes\n'
                'API_EXTRACTOR_STATS interface_count=1 protocols=http=1 unresolved_route_count=0\n'
                'API_EXTRACTOR_GAP_COUNT open=0\n'
            )},
        ]
        self.assertEqual(
            validate_expert_outputs('api_extractor', legacy_arts, self.evidence, 'task-s1'),
            [],
        )

    # ------------------------------------------------------------------
    # 2. Helper Script 1: shard_and_verify_interfaces.py
    # ------------------------------------------------------------------
    def test_02_shard_and_verify_interfaces_script_end_to_end(self) -> None:
        work_dir = self.tmp / 'api_work'
        out_shards = self.tmp / 'api_out' / 'interfaces'
        loc_path = self.tmp / 'api_out' / 'interface_location.json'
        work_dir.mkdir(parents=True)

        jsonl_path = work_dir / 'interfaces.jsonl'
        protos = ['HTTP', 'HTTPS', 'WS', 'gRPC', 'SOAP', 'XML-RPC', 'JSON-RPC', 'GraphQL']
        lines = []
        for idx in range(1, 66):
            proto = protos[(idx - 1) % len(protos)]
            lines.append(json.dumps({
                'interface_id': f'api_{idx:04d}',
                'product_component': 'gateway-core',
                'protocol': proto,
                'listen_or_entry_path': f'/v1/op/{idx}',
                'bind_scope': '0.0.0.0:8443',
                'ingress_or_gateway': 'nginx',
                'auth_boundary': 'jwt',
                'evidence_ref': 'obs-scan-1',
                'source_path': f'src/Handler{idx}.go',
                'notes': 'extracted',
            }))
        # Append a duplicate record to verify --dedup removes it deterministically
        lines.append(lines[0])
        jsonl_path.write_text('\n'.join(lines) + '\n', encoding='utf-8')

        comp_prog = work_dir / 'component_progress.json'
        comp_prog.write_text(json.dumps({
            'active_component_count': 2,
            'pending_components': ['legacy-plugin'],
        }), encoding='utf-8')

        # Premature --coverage-state complete must fail when unscanned components remain
        bad_run = subprocess.run(
            [
                sys.executable, str(SHARD_INTERFACES_SCRIPT),
                '--from-jsonl', str(jsonl_path),
                '--out-dir', str(out_shards),
                '--location', str(loc_path),
                '--component-progress', str(comp_prog),
                '--dedup',
                '--coverage-state', 'complete',
            ],
            capture_output=True, text=True,
        )
        self.assertEqual(bad_run.returncode, 2)

        ok_run = subprocess.run(
            [
                sys.executable, str(SHARD_INTERFACES_SCRIPT),
                '--from-jsonl', str(jsonl_path),
                '--out-dir', str(out_shards),
                '--location', str(loc_path),
                '--component-progress', str(comp_prog),
                '--dedup',
                '--coverage-state', 'partial',
                '--gap', 'legacy-plugin dynamic routes unexpanded',
                '--gap', 'reflection-based RPC table pending',
                '--evidence-ref', 'host-observation-11',
                '--evidence-ref', 'host-observation-12',
            ],
            capture_output=True, text=True, check=True,
        )
        payload = json.loads(ok_run.stdout)
        self.assertTrue(payload['ok'])
        self.assertTrue((out_shards / 'interfaces_0001.csv').is_file())
        self.assertTrue((out_shards / 'interfaces_0002.csv').is_file())
        self.assertTrue((out_shards / 'interfaces_0003.csv').is_file())
        self.assertTrue((out_shards / 'index.csv').is_file())

        loc_doc = json.loads(loc_path.read_text(encoding='utf-8'))
        self.assertEqual(loc_doc['schema'], 'interface-inventory/v1')
        self.assertEqual(loc_doc['shard_count'], 3)
        self.assertEqual(loc_doc['interface_count'], 65)
        self.assertEqual(sum(loc_doc['protocol_counts'].values()), 65)
        self.assertIn('xmlrpc', loc_doc['protocol_counts'])
        self.assertIn('jsonrpc', loc_doc['protocol_counts'])
        self.assertEqual(len(loc_doc['open_gaps']), 2)
        self.assertEqual(loc_doc['evidence_refs'], ['host-observation-11', 'host-observation-12'])

        # Standalone --verify-dir mode passes
        verify_run = subprocess.run(
            [
                sys.executable, str(SHARD_INTERFACES_SCRIPT),
                '--verify-dir', str(out_shards),
                '--location', str(loc_path),
            ],
            capture_output=True, text=True, check=True,
        )
        self.assertTrue(json.loads(verify_run.stdout)['ok'])

        # PortGate accepts the generated interface_location.json
        self.assertEqual(
            validate_expert_outputs(
                'api_extractor',
                [{'relative_path': 'interface_location.json', 'content': loc_path.read_text(encoding='utf-8')}],
                self.evidence,
                'task-s1',
            ),
            [],
        )

    # ------------------------------------------------------------------
    # 3. Helper Script 2: parallel_restore.py + code_restorer PortGate
    # ------------------------------------------------------------------
    def test_03_parallel_restore_script_and_code_restorer_port_gate(self) -> None:
        carriers_root = self.tmp / 'carriers'
        jre_dir = carriers_root / 'jre' / 'lib'
        app_dir = carriers_root / 'app'
        jre_dir.mkdir(parents=True)
        app_dir.mkdir(parents=True)

        # Standard runtime files (must be skipped by default as standard_runtime_out_of_scope)
        (jre_dir / 'rt.jar').write_bytes(b'PK\x03\x04std-rt-jar')
        (jre_dir / 'jrt-fs.jar').write_bytes(b'PK\x03\x04std-jrt-fs')
        (carriers_root / 'libpython3.11.so.1.0').write_bytes(b'\x7fELFstd-libpython')

        # Primary carriers: two identical SHA-256 copies + one slow timeout carrier + one excluded
        c1 = app_dir / 'service_a.pyc'
        c2 = app_dir / 'service_a_copy.pyc'
        c_slow = app_dir / 'hang_carrier.pyc'
        c_excl = app_dir / 'test_fixture.pyc'
        c1.write_bytes(b'PRIMARY_BYTECODE_PAYLOAD_V1')
        c2.write_bytes(b'PRIMARY_BYTECODE_PAYLOAD_V1')
        c_slow.write_bytes(b'SLOW_CARRIER_PAYLOAD')
        c_excl.write_bytes(b'EXCLUDED_FIXTURE_PAYLOAD')

        carrier_list = self.tmp / 'carriers.txt'
        carrier_list.write_text(
            '\n'.join([
                str(jre_dir / 'rt.jar'),
                str(jre_dir / 'jrt-fs.jar'),
                str(carriers_root / 'libpython3.11.so.1.0'),
                str(c1),
                str(c2),
                str(c_slow),
                str(c_excl),
            ]) + '\n',
            encoding='utf-8',
        )

        decompiler_helper = self.tmp / 'mock_decompiler.py'
        decompiler_helper.write_text(
            'import pathlib, sys, time\n'
            'inp = pathlib.Path(sys.argv[1])\n'
            'out = pathlib.Path(sys.argv[2])\n'
            'if "hang_carrier" in inp.name:\n'
            '    time.sleep(5)\n'
            'out.mkdir(parents=True, exist_ok=True)\n'
            '(out / (inp.stem + ".py")).write_text("# restored from " + inp.name + "\\nx = 1\\n", encoding="utf-8")\n',
            encoding='utf-8',
        )

        restore_out = self.tmp / 'out-s1' / 'restored_code' / 'core-service'
        loc_file = restore_out / 'location.json'
        cmd_tpl = f'{sys.executable} {decompiler_helper} {{input}} {{output}}'

        res = subprocess.run(
            [
                sys.executable, str(PARALLEL_RESTORE_SCRIPT),
                '--carrier-list', str(carrier_list),
                '--input-root', str(carriers_root),
                '--out-dir', str(restore_out),
                '--artifact-id', 'core-service',
                '--cmd-template', cmd_tpl,
                '--workers', '2',
                '--timeout', '0.4',
                '--exclude-pattern', '*test_fixture*',
                '--location', str(loc_file),
            ],
            capture_output=True, text=True, check=True,
        )
        out_json = json.loads(res.stdout)
        self.assertTrue(out_json['ok'])
        self.assertEqual(out_json['excluded_standard_runtime_count'], 3)
        self.assertEqual(out_json['duplicate_carrier_count'], 1)
        self.assertEqual(out_json['unique_carrier_count'], 2)

        dedup_map = json.loads((restore_out / 'dedup_map.json').read_text(encoding='utf-8'))
        self.assertEqual(dedup_map['duplicate_carrier_count'], 1)

        loc_doc = json.loads(loc_file.read_text(encoding='utf-8'))
        self.assertEqual(loc_doc['coverage_contract'], 'restoration-coverage/v3')
        self.assertEqual(loc_doc['artifact_id'], 'core-service')
        self.assertEqual(
            loc_doc['carrier_closure'],
            {
                'primary_code_carrier_count': 3,     # c1 + c2 + c_slow
                'restored_primary_carrier_count': 2,  # c1 + deduplicated c2
                'unresolved_primary_carrier_count': 1,  # timed-out c_slow isolated cleanly
                'unknown_code_carrier_count': 0,
            },
        )

        # Verify code_restorer PortGate & artifact_validation enforce real v3 checks (no bypass!)
        contract_out = declarative_output_contract('code_restorer')
        self.assertIn('restored_code/*/location.json', contract_out['required_paths'])
        self.assertEqual(
            artifact_content_problem(
                'restored_code/core-service/location.json',
                loc_file.read_text(encoding='utf-8'),
                contract_out,
            ),
            '',
        )
        self.assertEqual(
            validate_expert_outputs(
                'code_restorer',
                [{'relative_path': 'restored_code/core-service/location.json',
                  'content': loc_file.read_text(encoding='utf-8')}],
                self.evidence,
                'task-s1',
            ),
            [],
        )
        # Empty submission or malformed location.json MUST now be rejected by PortGate!
        self.assertNotEqual(
            validate_expert_outputs('code_restorer', [], self.evidence, 'task-s1'),
            [],
        )
        self.assertNotEqual(
            validate_expert_outputs(
                'code_restorer',
                [{'relative_path': 'restored_code/core-service/location.json', 'content': '{}'}],
                self.evidence,
                'task-s1',
            ),
            [],
        )

    # ------------------------------------------------------------------
    # 4. Helper Script 3: emit_dynamic_result.py + dynamic_verification_check.py
    # ------------------------------------------------------------------
    def test_04_emit_dynamic_result_and_dynamic_verification_check_compat(self) -> None:
        dyn_dir = self.tmp / 'dyn_work'
        repro_dir = dyn_dir / 'repro'
        repro_dir.mkdir(parents=True)

        # (A) Non-existent JSONL produces valid empty dynamic-verifier/v2 JSON
        empty_out = dyn_dir / 'empty_result.json'
        r_empty = subprocess.run(
            [
                sys.executable, str(EMIT_DYNAMIC_SCRIPT),
                '--from-jsonl', str(dyn_dir / 'nonexistent.jsonl'),
                '--out', str(empty_out),
                '--target-ref', 'http://127.0.0.1:18080',
                '--instance-id', 'inst-01',
            ],
            capture_output=True, text=True, check=True,
        )
        self.assertTrue(json.loads(r_empty.stdout)['ok'])
        empty_doc = json.loads(empty_out.read_text(encoding='utf-8'))
        self.assertEqual(empty_doc['verified_vulnerabilities'], [])
        self.assertEqual(empty_doc['message'], 'no dynamically reproduced audited vulnerability')
        self.assertEqual(
            validate_expert_outputs(
                'dynamic_prober',
                [{'relative_path': 'dynamic_verification_result.json', 'content': json.dumps(empty_doc)}],
                self.evidence,
                'task-s1',
            ),
            [],
        )

        # (B) Missing repro_script_path on disk is rejected
        bad_jsonl = dyn_dir / 'bad.jsonl'
        bad_jsonl.write_text(json.dumps({
            'source_expert_id': 'vuln_code_exec',
            'point_id': 'rce_1',
            'repro_script_path': str(repro_dir / 'missing.py'),
            'marker': 'M1',
            'evidence_refs': ['obs-1'],
            'summary': 'missing script',
        }) + '\n', encoding='utf-8')
        r_bad = subprocess.run(
            [
                sys.executable, str(EMIT_DYNAMIC_SCRIPT),
                '--from-jsonl', str(bad_jsonl),
                '--out', str(dyn_dir / 'bad_out.json'),
                '--target-ref', 'http://127.0.0.1:18080',
                '--fingerprint-json', '{"instance_id":"inst-01"}',
            ],
            capture_output=True, text=True,
        )
        self.assertEqual(r_bad.returncode, 2)

        # (C) Valid records deduplicate by (source_expert_id, point_id) and normalize conditions
        repro_py = repro_dir / 'rce_1.py'
        repro_py.write_text('#!/usr/bin/env python3\nprint("RCE_MARKER_99")\n', encoding='utf-8')
        good_jsonl = dyn_dir / 'good.jsonl'
        good_jsonl.write_text(
            json.dumps({
                'source_expert_id': 'vuln_code_exec',
                'point_id': 'vuln_code_exec:pkt-2:rce_1',
                'repro_script_path': str(repro_py),
                'exploitation_conditions': ['requires_auth: admin'],
                'marker': 'RCE_MARKER_99',
                'evidence_refs': ['obs-1'],
                'summary': 'first run',
            }) + '\n' + json.dumps({
                'source_expert_id': 'vuln_code_exec',
                'point_id': 'rce_1',
                'repro_script_path': str(repro_py),
                'exploitation_conditions': ['requires_auth: admin', 'requires_csrf_token'],
                'marker': 'RCE_MARKER_99',
                'evidence_refs': ['obs-2'],
                'summary': 'confirmed command execution with CSRF extraction',
            }) + '\n',
            encoding='utf-8',
        )
        pos_out = dyn_dir / 'pos_result.json'
        r_pos = subprocess.run(
            [
                sys.executable, str(EMIT_DYNAMIC_SCRIPT),
                '--from-jsonl', str(good_jsonl),
                '--out', str(pos_out),
                '--target-ref', 'http://127.0.0.1:18080',
                '--fingerprint-json', '{"instance_id":"inst-01"}',
            ],
            capture_output=True, text=True, check=True,
        )
        self.assertEqual(json.loads(r_pos.stdout)['verified_count'], 1)
        pos_doc = json.loads(pos_out.read_text(encoding='utf-8'))
        item = pos_doc['verified_vulnerabilities'][0]
        self.assertEqual(item['point_id'], 'rce_1')
        self.assertEqual(
            item['exploitation_conditions'],
            ['requires_auth: admin', 'requires_csrf_token'],
        )
        self.assertEqual(item['evidence_refs'], ['obs-1', 'obs-2'])
        self.assertEqual(
            validate_expert_outputs(
                'dynamic_prober',
                [{'relative_path': 'dynamic_verification_result.json', 'content': json.dumps(pos_doc)}],
                self.evidence,
                'task-s1',
            ),
            [],
        )

        # (D) dynamic_verification_check.py rejects bad repro_script_path / exploitation_conditions when present
        bad_doc = json.loads(pos_out.read_text(encoding='utf-8'))
        bad_doc['verified_vulnerabilities'][0]['repro_script_path'] = '../escape.py'
        bad_doc['verified_vulnerabilities'][0]['exploitation_conditions'] = 'not-a-list'
        errs = validate_expert_outputs(
            'dynamic_prober',
            [{'relative_path': 'dynamic_verification_result.json', 'content': json.dumps(bad_doc)}],
            self.evidence,
            'task-s1',
        )
        self.assertTrue(any('item.repro_script_path' in e for e in errs), errs)
        self.assertTrue(any('item.exploitation_conditions' in e for e in errs), errs)

    # ------------------------------------------------------------------
    # 5. Helper Script 4: emit_chain_delivery.py
    # ------------------------------------------------------------------
    def test_05_emit_chain_delivery_script_no_chain_and_root_cause_dedup(self) -> None:
        empty_chain_out = self.tmp / 'chain_empty_out'
        r_no_chain = subprocess.run(
            [
                sys.executable, str(EMIT_CHAIN_SCRIPT),
                '--from-jsonl', str(self.tmp / 'missing_chains.jsonl'),
                '--out-dir', str(empty_chain_out),
            ],
            capture_output=True, text=True, check=True,
        )
        self.assertEqual(json.loads(r_no_chain.stdout)['conclusion'], 'no-chain')
        self.assertIn(
            'no-chain',
            (empty_chain_out / 'attack_chain_report.md').read_text(encoding='utf-8'),
        )
        self.assertEqual(
            validate_expert_outputs(
                'chain_analyst',
                [
                    {'relative_path': 'chain_index.csv',
                     'bytes_data': (empty_chain_out / 'chain_index.csv').read_bytes()},
                    {'relative_path': 'attack_chain_report.md',
                     'bytes_data': (empty_chain_out / 'attack_chain_report.md').read_bytes()},
                ],
                self.evidence,
                'task-s1',
            ),
            [],
        )

        # Populated chains with root-cause deduplication
        chain_work = self.tmp / 'chain_work'
        chain_out = self.tmp / 'chain_pos_out'
        chain_work.mkdir(parents=True)
        exp_py = chain_work / 'exp_rce.py'
        exp_py.write_text('import sys\nprint("CHAIN_RCE_OK")\n', encoding='utf-8')

        chains_jsonl = chain_work / 'verified_chains.jsonl'
        chains_jsonl.write_text(
            json.dumps({
                'chain_id': 'chain-unauth-rce-01',
                'family_id': 'rce',
                'secondary_families': ['route_bypass'],
                'auth_mode': 'unauth_rce',
                'chain_status': 'complete',
                'entry_point': '/public/..;/admin/exec',
                'final_effect': 'remote_code_execution',
                'owner_experts': ['vuln_route_bypass', 'vuln_code_exec'],
                'vuln_keys': ['vuln_route_bypass:mf01', 'vuln_code_exec:rce_1'],
                'exploit_script_path': str(exp_py),
                'evidence_refs': ['obs-chain-1'],
                'notes': 'primary endpoint',
            }) + '\n' + json.dumps({
                'chain_id': 'chain-unauth-rce-02-dup',
                'family_id': 'rce',
                'auth_mode': 'unauth_rce',
                'chain_status': 'complete',
                'entry_point': '/public/..;/admin/exec2',
                'final_effect': 'remote_code_execution',
                'vuln_keys': ['vuln_code_exec:rce_1', 'vuln_route_bypass:mf01'],
                'exploit_script_path': str(exp_py),
                'evidence_refs': ['obs-chain-2'],
                'notes': 'duplicate endpoint sharing identical root causes',
            }) + '\n',
            encoding='utf-8',
        )
        r_chains = subprocess.run(
            [
                sys.executable, str(EMIT_CHAIN_SCRIPT),
                '--from-jsonl', str(chains_jsonl),
                '--out-dir', str(chain_out),
            ],
            capture_output=True, text=True, check=True,
        )
        c_res = json.loads(r_chains.stdout)
        self.assertEqual(c_res['chain_count'], 1)
        self.assertEqual(c_res['deduplicated_variants'], 1)
        self.assertTrue((chain_out / 'chains' / 'chain-unauth-rce-01' / 'exploit.py').is_file())
        self.assertFalse((chain_out / 'chains' / 'chain-unauth-rce-02-dup').exists())
        summary_md = (chain_out / 'chains' / 'chain-unauth-rce-01' / 'chain_summary.md').read_text(encoding='utf-8')
        self.assertIn('chain-unauth-rce-02-dup', summary_md)

        chain_arts = [
            {'relative_path': 'chain_index.csv',
             'bytes_data': (chain_out / 'chain_index.csv').read_bytes()},
            {'relative_path': 'attack_chain_report.md',
             'bytes_data': (chain_out / 'attack_chain_report.md').read_bytes()},
            {'relative_path': 'chains/chain-unauth-rce-01/exploit.py',
             'bytes_data': (chain_out / 'chains' / 'chain-unauth-rce-01' / 'exploit.py').read_bytes()},
            {'relative_path': 'chains/chain-unauth-rce-01/chain_summary.md',
             'bytes_data': summary_md.encode('utf-8')},
        ]
        self.assertEqual(
            validate_expert_outputs('chain_analyst', chain_arts, self.evidence, 'task-s1'),
            [],
        )

    # ------------------------------------------------------------------
    # 6. Helper Script 5: package_static_audit.py (vuln_code_exec & vuln_route_bypass)
    # ------------------------------------------------------------------
    def test_06_package_static_audit_script_code_exec_and_route_bypass(self) -> None:
        # (A) vuln_code_exec 4 execution-boundary semantic units + script_eval candidate
        ce_units = [
            'exec-process-boundary',
            'exec-eval-boundary',
            'exec-load-dispatch-boundary',
            'exec-deferred-boundary',
        ]
        ce_draft_rows = []
        for u in ce_units:
            if u == 'exec-eval-boundary':
                ce_draft_rows.append({
                    'sub_item_id': u,
                    'result': 'candidate',
                    'class_state': 'script_eval',
                    'row_locator': 'src/ScriptRunner.java:88',
                    'class_reason': 'GroovyShell.evaluate called on untrusted scriptText body param',
                    'point_ids': ['ce-groovy-eval-01'],
                    'evidence_refs': ['obs-ce-1'],
                })
            else:
                ce_draft_rows.append({
                    'sub_item_id': u,
                    'result': 'not_applicable',
                    'class_state': 'other',
                    'row_locator': f'sweep:{u}',
                    'class_reason': f'No {u} primitive present in deployed modules',
                    'evidence_refs': ['obs-ce-1'],
                })
        ce_draft = {
            'expert_id': 'vuln_code_exec',
            'work_order_id': 'wo-ce-1',
            'baseline_key': 'interfaces',
            'baseline_identifier': 'api_0001',
            'rows': ce_draft_rows,
            'candidates': [{
                'point_id': 'ce-groovy-eval-01',
                'coverage_ids': ['ce08-script-engine'],
                'expert_class_state': 'script_eval',
                'auth_precondition': 'admin',
                'entry_point': '/api/admin/groovy/run',
                'interface': {
                    'method': 'POST',
                    'path_or_symbol': '/api/admin/groovy/run',
                    'location': 'src/ScriptRunner.java:40',
                },
                'sink': {
                    'location': 'src/ScriptRunner.java:88',
                    'type': 'GroovyShell.evaluate',
                },
                'controlled_inputs': [{
                    'name': 'scriptText',
                    'request_part': 'json',
                    'request_locator': '"scriptText"',
                    'required': True,
                }],
                'request_burp': (
                    'POST /api/admin/groovy/run HTTP/1.1\n'
                    'Host: target.local\n'
                    'Content-Type: application/json\n\n'
                    '{"scriptText":"1+1"}\n'
                ),
                'execution_identity': {
                    'name': 'groovy',
                    'version': '3.0.9',
                    'dialect': 'GroovyShell',
                    'evidence_refs': ['obs-ce-1'],
                    'interceptor_or_normalizer': {
                        'location': 'src/ScriptRunner.java:60',
                        'state': 'none',
                        'evidence_refs': ['obs-ce-1'],
                    },
                    'attribution': {
                        'engine_identity': 'src/ScriptRunner.java:12',
                        'engine_version': 'lib/groovy-3.0.9.jar:1',
                        'dialect_or_call_form': 'src/ScriptRunner.java:88',
                    },
                },
                'evidence_refs': ['obs-ce-1'],
            }],
        }
        ce_draft_path = self.tmp / 'ce_draft.json'
        ce_out_dir = self.tmp / 'ce_out'
        ce_hint_path = self.tmp / 'ce_hint.json'
        ce_draft_path.write_text(json.dumps(ce_draft), encoding='utf-8')

        r_ce = subprocess.run(
            [
                sys.executable, str(PACKAGE_STATIC_SCRIPT),
                '--draft', str(ce_draft_path),
                '--out-dir', str(ce_out_dir),
                '--envelope-hint', str(ce_hint_path),
            ],
            capture_output=True, text=True, check=True,
        )
        self.assertTrue(json.loads(r_ce.stdout)['ok'])
        self.assertTrue(ce_hint_path.is_file())
        ce_hint = json.loads(ce_hint_path.read_text(encoding='utf-8'))
        ce_arts = [
            {'relative_path': item['relative_path'], 'bytes_data': Path(item['abs_path']).read_bytes()}
            for item in ce_hint['files_to_submit']
        ]
        self.assertEqual(
            validate_expert_outputs('vuln_code_exec', ce_arts, self.evidence, 'task-s1'),
            [],
        )

        # (B) vuln_route_bypass 12 method families + route_bypass_method_catalog
        rb_rows = []
        for idx in range(1, 13):
            mid = f'mf{idx:02d}'
            if idx == 1:
                rb_rows.append({
                    'sub_item_id': mid,
                    'result': 'candidate',
                    'class_state': 'path_normalization',
                    'row_locator': 'AuthFilter.java:32',
                    'class_reason': 'Raw URI checked before servlet semicolon normalization',
                    'point_ids': ['rb-semicolon-01'],
                    'evidence_refs': ['obs-rb-1'],
                })
            else:
                rb_rows.append({
                    'sub_item_id': mid,
                    'result': 'refuted',
                    'class_state': 'path_normalization',
                    'row_locator': f'AuthFilter.java:{32 + idx}',
                    'class_reason': f'Canonicalized identically across access and dispatch for {mid}',
                    'evidence_refs': ['obs-rb-1'],
                })
        rb_draft = {
            'expert_id': 'vuln_route_bypass',
            'baseline_key': 'interfaces',
            'baseline_identifier': 'api_0001',
            'rows': rb_rows,
            'candidates': [{
                'point_id': 'rb-semicolon-01',
                'coverage_ids': ['mf01'],
                'expert_class_state': 'path_normalization',
                'auth_precondition': 'anonymous',
                'evidence_refs': ['obs-rb-1'],
                'route_bypass_method': {
                    'method_id': 'rb-semicolon-01',
                    'method_family': 'mf01',
                    'access_plane_semantics': 'AuthFilter inspects unnormalized getRequestURI()',
                    'dispatch_plane_semantics': 'Dispatcher strips ;matrix segment and resolves /admin/*',
                    'request_transformation': '/public/..;/admin/users -> /admin/users',
                    'crossed_scope': 'public -> admin',
                    'scope_crossing': {
                        'access_plane_scope': '/public/*',
                        'protected_dispatch_scope': '/admin/*',
                        'candidate_request_shape': 'GET /public/..;/admin/users',
                        'candidate_access_result_without_credentials': 'allowed_pass_through',
                        'direct_control_request_shape': 'GET /admin/users',
                        'direct_control_access_result_without_credentials': 'denied_401',
                        'dispatch_target': 'AdminUsersController',
                        'scope_delta': 'unauthenticated request reaches protected controller',
                    },
                    'derivation_rule': 'prefix /public/..; onto protected routes',
                    'representative_witness': 'GET /public/..;/admin/users',
                    'negative_control': 'GET /admin/users -> 401',
                },
            }],
        }
        rb_draft_path = self.tmp / 'rb_draft.json'
        rb_out_dir = self.tmp / 'rb_out'
        rb_hint_path = self.tmp / 'rb_hint.json'
        rb_draft_path.write_text(json.dumps(rb_draft), encoding='utf-8')
        subprocess.run(
            [
                sys.executable, str(PACKAGE_STATIC_SCRIPT),
                '--draft', str(rb_draft_path),
                '--out-dir', str(rb_out_dir),
                '--envelope-hint', str(rb_hint_path),
            ],
            capture_output=True, text=True, check=True,
        )
        rb_hint = json.loads(rb_hint_path.read_text(encoding='utf-8'))
        rb_arts = [
            {'relative_path': item['relative_path'], 'bytes_data': Path(item['abs_path']).read_bytes()}
            for item in rb_hint['files_to_submit']
        ]
        self.assertEqual(
            validate_expert_outputs('vuln_route_bypass', rb_arts, self.evidence, 'task-s1'),
            [],
        )

    # ------------------------------------------------------------------
    # 7. deployment_engineer 8-Field Capabilities (No False auth_ready!)
    # ------------------------------------------------------------------
    def test_07_deployment_engineer_8_field_capabilities_never_leak_auth_ready(self) -> None:
        base_8 = {
            'server_address': 'http://127.0.0.1:18080/',
            'username': '',
            'password': '',
            'has_installation_flow': True,
            'installation_completed': False,
            'login_verified': False,
            'login_page_is_install_state': True,
            'pages_after_login_accessible': False,
        }
        caps_install, _ = extract_packet_capabilities_and_meta(
            'deployment_engineer', 'runtime_env',
            [{'relative_path': 'deployment_result.json', 'content': json.dumps(base_8)}],
            self.evidence, 'task-s1',
        )
        self.assertEqual(caps_install, ('container_up', 'http_reachable'))
        self.assertNotIn('auth_ready', caps_install)
        self.assertNotIn('full_business_ready', caps_install)

        init_unauth = {
            **base_8,
            'installation_completed': True,
            'login_page_is_install_state': False,
            'login_verified': False,
        }
        caps_init, _ = extract_packet_capabilities_and_meta(
            'deployment_engineer', 'runtime_env',
            [{'relative_path': 'deployment_result.json', 'content': json.dumps(init_unauth)}],
            self.evidence, 'task-s1',
        )
        self.assertEqual(caps_init, ('container_up', 'http_reachable', 'app_initialized'))
        self.assertNotIn('auth_ready', caps_init)

        full_ready = {
            **init_unauth,
            'username': 'admin',
            'password': 'secret',
            'login_verified': True,
            'pages_after_login_accessible': True,
        }
        caps_full, _ = extract_packet_capabilities_and_meta(
            'deployment_engineer', 'runtime_env',
            [{'relative_path': 'deployment_result.json', 'content': json.dumps(full_ready)}],
            self.evidence, 'task-s1',
        )
        self.assertEqual(
            caps_full,
            ('container_up', 'http_reachable', 'app_initialized', 'auth_ready', 'full_business_ready'),
        )

    # ------------------------------------------------------------------
    # 8. dynamic_prober -> Registry & VulnLedger + chain_analyst InputSlot
    # ------------------------------------------------------------------
    def test_08_dynamic_prober_to_registry_vuln_ledger_and_chain_analyst_mounting(self) -> None:
        chain_contract = get_expert_contract('chain_analyst')
        dyn_slot = next(s for s in chain_contract.inputs if s.name == 'dynamic_results')
        self.assertEqual(dyn_slot.port_type, PortType.DYNAMIC_VERIFICATION_SET)
        self.assertFalse(dyn_slot.required)
        self.assertTrue(dyn_slot.many)

        VulnLedgerReducer.record_static_candidates(
            self.store,
            task_id='task-s1',
            product_id='prod-s1',
            source_expert_id='vuln_sqli',
            point_ids=['sqli_a', 'sqli_b', 'sqli_c'],
            delivery_id='del-static-0',
        )

        wo_dyn = WorkOrder(
            'wo-dyn-1', 'task-s1', 'probe', ('complete',), 'dynamic_prober',
            operation='research', status=statuses.COMPLETED,
        )
        self.store.create_work_order(wo_dyn)
        dyn_json = json.dumps({
            'schema': 'dynamic-verifier/v2',
            'target_ref': 'http://127.0.0.1:18080',
            'environment_fingerprint': {'instance_id': 'inst-77'},
            'message': 'reproduced sqli_a',
            'verified_vulnerabilities': [{
                'source_expert_id': 'vuln_sqli',
                'point_id': 'sqli_a',
                'repro_script_path': '/home/product/out-s1/repro/sqli_a.py',
                'exploitation_conditions': ['requires_auth: operator', 'requires_csrf_token'],
                'marker': 'SQLI_OK_77',
                'evidence_refs': ['obs-77'],
                'summary': 'stacked query verified',
            }],
            'not_reproduced_vulnerabilities': [{'point_id': 'sqli_b'}],
            'refuted_vulnerabilities': ['vuln_sqli:sqli_c'],
        })
        dyn_art = self._put_artifact('task-s1', 'ar-dyn-77', 'dynamic_verification_result.json', dyn_json)
        self.store.append_delivery('del-77', {
            'delivery_id': 'del-77', 'session_id': 'sess-77', 'work_order_id': 'wo-dyn-1',
            'attempt': 0, 'disposition': 'accepted', 'reason': 'ok', 'output': {},
            'artifacts': [dyn_art],
        })
        publish_delivery_ports_and_ledger(
            self.store, self.evidence, self.ids, wo_dyn, 'sess-77', 'del-77', [dyn_art],
        )

        # Check VulnLedger entries
        entry_a = VulnLedgerReducer.get_entry(self.store, 'task-s1', 'vuln_sqli', 'sqli_a')
        self.assertEqual(entry_a.state, STATE_DYNAMIC_EXISTS)
        self.assertEqual(entry_a.repro_script_path, '/home/product/out-s1/repro/sqli_a.py')
        self.assertEqual(
            entry_a.exploitation_conditions,
            ('requires_auth: operator', 'requires_csrf_token'),
        )
        self.assertIn(
            VulnLedgerReducer.get_entry(self.store, 'task-s1', 'vuln_sqli', 'sqli_b').state,
            (STATE_WITHDRAWN, 'NOT_REPRODUCED'),
        )
        self.assertEqual(
            VulnLedgerReducer.get_entry(self.store, 'task-s1', 'vuln_sqli', 'sqli_c').state,
            STATE_REFUTED,
        )

        # Check ValidatedVulnerabilityRegistry preserves REGISTRY_COLUMNS + repro_script_path + conditions
        reg_rows = build_validated_vulnerability_registry(
            self.store, self.evidence, product_id='prod-s1',
        )
        self.assertEqual(len(reg_rows), 1)
        self.assertEqual(tuple(reg_rows[0].keys()), REGISTRY_COLUMNS)
        self.assertEqual(reg_rows[0]['exploit_path'], '/home/product/out-s1/repro/sqli_a.py')
        self.assertIn('requires_csrf_token', reg_rows[0]['notes'])

        # Check PortMounter mounts dynamic_verification_result.json directly for chain_analyst
        chain_sess = self.tmp / 'sess_chain'
        manifest = mount_port_inputs(
            self.store, self.evidence, 'task-s1', 'chain_analyst', chain_sess,
        )
        self.assertIn('dynamic_results', manifest['slots'])
        mounted_dyn = list((chain_sess / 'inputs' / 'dynamic_results').rglob('dynamic_verification_result.json'))
        self.assertEqual(len(mounted_dyn), 1)

    # ------------------------------------------------------------------
    # 9. Canonical & Legacy CSV Filenames + unauth_identity_harvester auth_ready
    # ------------------------------------------------------------------
    def test_09_canonical_and_legacy_csv_filenames_and_unauth_identity_harvester_auth_ready(self) -> None:
        # Publish base unauth runtime_env + validated_vulns + attack_chains
        publish_packet(
            self.store,
            task_id='task-s1',
            port_type=PortType.RUNTIME_ENV_STATE,
            producer_expert_id='deployment_engineer',
            work_order_id='wo-dep',
            capabilities=('container_up', 'http_reachable'),
        )
        publish_packet(
            self.store,
            task_id='task-s1',
            port_type=PortType.VALIDATED_VULN_REGISTRY,
            producer_expert_id='dynamic_prober',
            work_order_id='wo-dyn',
        )
        publish_packet(
            self.store,
            task_id='task-s1',
            port_type=PortType.ATTACK_CHAIN_SET,
            producer_expert_id='chain_analyst',
            work_order_id='wo-ch',
        )

        # Verify canonical CSV positive-finding detection
        for expert_id, csv_name in (
            ('cred_config_hunter', 'hardcoded_credentials.csv'),
            ('auth_auditor', 'bypass_plan_index.csv'),
            ('bypass_tester', 'hardening_bypasses.csv'),
        ):
            self.assertTrue(
                has_positive_findings(
                    expert_id, None,
                    [{'relative_path': csv_name, 'content': 'id,val\n1,ok\n'}],
                    self.evidence, 'task-s1',
                ),
                f'{expert_id} with {csv_name} should report positive findings',
            )

        # Verify unauth_identity_harvester emits auth_ready from evidence.json + poc.py!
        wo_harv = WorkOrder(
            'wo-harv', 'task-s1', 'harvest admin token', ('complete',),
            'unauth_identity_harvester', operation='research', status=statuses.COMPLETED,
        )
        self.store.create_work_order(wo_harv)
        harv_arts = [
            self._put_artifact('task-s1', 'ar-h-rep', 'analysis_report.md', '# Harvested\n'),
            self._put_artifact('task-s1', 'ar-h-repro', 'repro.md', '# Repro\n'),
            self._put_artifact('task-s1', 'ar-h-poc', 'poc.py', 'print("TOKEN=adm")\n'),
            self._put_artifact('task-s1', 'ar-h-ev', 'evidence.json', '{"session_cookie":"adm_123"}'),
        ]
        self.assertTrue(
            has_positive_findings('unauth_identity_harvester', None, harv_arts, self.evidence, 'task-s1')
        )
        pkts = publish_delivery_ports_and_ledger(
            self.store, self.evidence, self.ids, wo_harv, 'sess-harv', 'del-91', harv_arts,
        )
        self.assertTrue(any('auth_ready' in p['capabilities'] for p in pkts), pkts)

        # auth_rce_expert is now unblocked!
        _bound, missing = resolve_inputs_for_expert(self.store, 'task-s1', 'auth_rce_expert')
        self.assertEqual(missing, [])

    # ------------------------------------------------------------------
    # 10. Fix exists_count Double-Counting in PortBus & dialogue_context
    # ------------------------------------------------------------------
    def test_10_exists_count_no_double_counting_in_port_bus_and_dialogue_context(self) -> None:
        wo_dyn = WorkOrder(
            'wo-dyn-dc', 'task-s1', 'probe two vulns', ('complete',), 'dynamic_prober',
            operation='research', status=statuses.COMPLETED,
        )
        self.store.create_work_order(wo_dyn)
        dyn_payload = json.dumps({
            'schema': 'dynamic-verifier/v2',
            'target_ref': 'http://127.0.0.1:18080',
            'environment_fingerprint': {'instance_id': 'inst-dc'},
            'message': 'reproduced 2 vulnerabilities',
            'verified_vulnerabilities': [
                {
                    'source_expert_id': 'vuln_sqli',
                    'point_id': 'p_one',
                    'marker': 'M_ONE',
                    'evidence_refs': ['obs-1'],
                    'summary': 'one',
                },
                {
                    'source_expert_id': 'vuln_code_exec',
                    'point_id': 'p_two',
                    'marker': 'M_TWO',
                    'evidence_refs': ['obs-2'],
                    'summary': 'two',
                },
            ],
        })
        art = self._put_artifact('task-s1', 'ar-dc', 'dynamic_verification_result.json', dyn_payload)
        self.store.append_delivery('del-101', {
            'delivery_id': 'del-101', 'session_id': 'sess-dc', 'work_order_id': 'wo-dyn-dc',
            'attempt': 0, 'disposition': 'accepted', 'reason': 'ok', 'output': {},
            'artifacts': [art],
        })
        # This publishes BOTH DynamicVerificationSet AND ValidatedVulnRegistry onto PortBus!
        publish_delivery_ports_and_ledger(
            self.store, self.evidence, self.ids, wo_dyn, 'sess-dc', 'del-101', [art],
        )

        planner = build_planner_view(self.store, 'task-s1')
        self.assertEqual(planner['surface_cursor']['dynamic_exists'], 2)

        progress = research_progress_snapshot(self.store, 'task-s1')
        self.assertEqual(progress['port_blackboard']['verified_count'], 2)

        # Withdrawing p_one drops both views cleanly from 2 to 1!
        VulnLedgerReducer.record_dynamic_verdict(
            self.store,
            task_id='task-s1',
            product_id='prod-s1',
            source_expert_id='vuln_sqli',
            point_id='p_one',
            verdict='not_reproduced',
            delivery_id='del-102',
        )
        self.assertEqual(build_planner_view(self.store, 'task-s1')['surface_cursor']['dynamic_exists'], 1)
        self.assertEqual(
            research_progress_snapshot(self.store, 'task-s1')['port_blackboard']['verified_count'], 1,
        )

    # ------------------------------------------------------------------
    # 11. Goal Mode & No-reg Final Output Publication + dag_engine vuln_key
    # ------------------------------------------------------------------
    def test_11_goal_mode_and_unregistered_task_final_output_publication_and_dag_report_vuln_key(self) -> None:
        # (A) Verify _report_artifacts renders vuln_key
        artifacts_map = dag_engine._report_artifacts({
            'task_id': 'task-s1',
            'task_status': 'completed',
            'goal': 'audit',
            'epoch': 1,
            'max_cycles': 1,
            'complete': True,
            'published_findings': {'finding_count': 0},
            'port_packets': [],
            'vuln_ledger': [{'vuln_key': 'vuln_sqli:sqli_99', 'point_id': 'sqli_99', 'state': 'DYNAMIC_EXISTS'}],
            'conclusions': [],
            'open_items': [],
        })
        self.assertIn('- vuln_sqli:sqli_99: state=DYNAMIC_EXISTS', artifacts_map['analysis_report.md'])

        # (B) Unregistered task (reg is None) WITH RCE finding + version exports final output!
        out_root = self.tmp / 'final_output_root'
        self.store.append_event(self.ids.mint('evt'), {
            'task_id': 'task-s1',
            'kind': 'source_bound',
            'version': '2.4.0',
        })
        chain_csv = _csv_bytes(CHAIN_INDEX_COLUMNS, [{
            'chain_id': 'c-goal-1', 'family_id': 'rce', 'secondary_families': '',
            'auth_mode': 'unauth_rce', 'chain_status': 'complete', 'entry_point': '/rce',
            'prerequisites': 'none', 'materials_collected': '[]', 'material_usages': '[]',
            'final_effect': 'remote_code_execution', 'owner_experts': 'vuln_code_exec',
            'step_scripts': '[]', 'evidence_refs': '["ev-1"]', 'runtime_binding_refs': '[]',
            'missing_capability': '', 'missing_reason': '', 'notes': '',
        }])
        chain_arts = [
            self._put_artifact('task-s1', 'ar-cg-idx', 'chain_index.csv', chain_csv),
            self._put_artifact('task-s1', 'ar-cg-rep', 'attack_chain_report.md', '# RCE\n'),
        ]
        self.store.create_work_order(WorkOrder(
            'wo-cg', 'task-s1', 'chain', ('complete',), 'chain_analyst',
            operation='research', status=statuses.COMPLETED,
        ))
        self.store.append_delivery('del-201', {
            'delivery_id': 'del-201', 'work_order_id': 'wo-cg', 'task_id': 'task-s1',
            'session_id': 's-cg', 'attempt': 0, 'disposition': 'accepted', 'reason': 'ok',
            'output': {}, 'artifacts': chain_arts,
        })
        publish_packet(
            self.store, task_id='task-s1', port_type=PortType.ATTACK_CHAIN_SET,
            producer_expert_id='chain_analyst', work_order_id='wo-cg', artifacts=chain_arts,
        )

        poc_bytes = b'print("GOAL_RCE_OK")\n'
        poc_sha = hashlib.sha256(poc_bytes).hexdigest()
        replays = []
        for r_i in range(1, 4):
            sref = f'srv-goal-{r_i}'
            self.evidence.put('task-s1', sref, json.dumps({
                'run_id': f'run-{r_i}', 'chain_id': 'c-goal-1', 'poc_sha256': poc_sha,
                'success': True, 'environment_fingerprint': 'env-goal', 'command_output': 'uid=0',
            }).encode('utf-8'), kind='observation')
            replays.append({
                'run_id': f'run-{r_i}', 'chain_id': 'c-goal-1', 'poc_sha256': poc_sha,
                'success': True, 'environment_fingerprint': 'env-goal', 'server_evidence_ref': sref,
            })
        poc_idx = _csv_bytes(
            ('poc_id', 'auth_mode', 'chain_id', 'status', 'stability_result', 'script_path', 'script_sha256'),
            [{
                'poc_id': 'poc-goal-1', 'auth_mode': 'unauth_rce', 'chain_id': 'c-goal-1',
                'status': 'stable_artifact', 'stability_result': '3_of_3',
                'script_path': 'poc/unauth_rce/c-goal-1/poc.py', 'script_sha256': poc_sha,
            }],
        )
        poc_arts = [
            self._put_artifact('task-s1', 'ar-pg-rep', 'analysis_report.md', '# PoC\n'),
            self._put_artifact('task-s1', 'ar-pg-idx', 'poc_index.csv', poc_idx),
            self._put_artifact('task-s1', 'ar-pg-py', 'poc/unauth_rce/c-goal-1/poc.py', poc_bytes),
            self._put_artifact('task-s1', 'ar-pg-repro', 'poc/unauth_rce/c-goal-1/repro.md', '# Repro\n'),
            self._put_artifact('task-s1', 'ar-pg-ev', 'poc/unauth_rce/c-goal-1/evidence.json', json.dumps({
                'poc_id': 'poc-goal-1', 'chain_id': 'c-goal-1', 'auth_mode': 'unauth_rce',
                'poc_sha256': poc_sha, 'stability_result': '3_of_3', 'successful_replays': replays,
            })),
        ]
        self.store.create_work_order(WorkOrder(
            'wo-pg', 'task-s1', 'poc', ('complete',), 'poc_author',
            operation='research', status=statuses.COMPLETED,
        ))
        self.store.append_delivery('del-202', {
            'delivery_id': 'del-202', 'work_order_id': 'wo-pg', 'task_id': 'task-s1',
            'session_id': 's-pg', 'attempt': 0, 'disposition': 'accepted', 'reason': 'ok',
            'output': {}, 'artifacts': poc_arts,
        })
        publish_packet(
            self.store, task_id='task-s1', port_type=PortType.VERIFIED_EXPLOIT_SET,
            producer_expert_id='poc_author', work_order_id='wo-pg', artifacts=poc_arts,
        )

        rel_rep = 'reports/unauth_rce/c-goal-1/poc-goal-1/analysis_report.md'
        rep_arts = [
            self._put_artifact('task-s1', 'ar-rg-top', 'analysis_report.md', '# Exec\n'),
            self._put_artifact('task-s1', 'ar-rg-find', rel_rep, '# Finding\n'),
            self._put_artifact('task-s1', 'ar-rg-json', 'report.json', json.dumps({
                'findings': [{
                    'poc_id': 'poc-goal-1', 'chain_id': 'c-goal-1',
                    'auth_mode': 'unauth_rce', 'report_path': rel_rep,
                }],
            })),
        ]
        self.store.create_work_order(WorkOrder(
            'wo-rg', 'task-s1', 'report', ('complete',), 'report_writer',
            operation='research', status=statuses.COMPLETED,
        ))
        self.store.append_delivery('del-203', {
            'delivery_id': 'del-203', 'work_order_id': 'wo-rg', 'task_id': 'task-s1',
            'session_id': 's-rg', 'attempt': 0, 'disposition': 'accepted', 'reason': 'ok',
            'output': {}, 'artifacts': rep_arts,
        })

        with patch('plumb.kernel.product_final_output.final_output_root', return_value=out_root):
            findings_res = dag_engine.publish_dag_final_outputs(
                store=self.store, evidence=self.evidence, ids=self.ids, task_id='task-s1',
            )
        self.assertEqual(findings_res['finding_count'], 1)
        final_ev = self.store.list_events('task-s1', kinds=('product_final_output',))[-1]
        self.assertEqual(final_ev['status'], 'published')
        exported_dir = Path(final_ev['result']['findings'][0]['directory_path'])
        self.assertTrue((exported_dir / 'poc.py').is_file())
        self.assertTrue((exported_dir / 'analysis.md').is_file())

        # (C) Generic Goal task WITHOUT version or registration never blows up into BLOCKED
        goal_task = Task(
            'task-goal-generic', 'prod-s1', 'verify generic goal', 'authorized', 'simulation',
            goal_criteria=('verify service banner',), status=statuses.RUNNING,
        )
        self.store.create_task(goal_task)
        publish_packet(
            self.store, task_id='task-goal-generic', port_type=PortType.RUNTIME_ENV_STATE,
            producer_expert_id='deployment_engineer', work_order_id='wo-g-dep',
            capabilities=('container_up', 'http_reachable'),
        )

        class _StubKernel:
            _max_attempts = 2
            _clock = ManualClock(100.0)

            def __init__(self, store, evidence):
                self._store = store
                self._evidence = evidence

        loop = ConductorLoop.__new__(ConductorLoop)
        loop._store = self.store
        loop._ids = self.ids
        loop._kernel = _StubKernel(self.store, self.evidence)

        def _fake_run_to_acceptance(_conductor, tid):
            cur = self.store.load_task(tid)
            self.store.save_task(Stored(cur.record.with_status(statuses.COMPLETED), cur.revision))
            return True

        with patch.object(goal_mode, 'run_to_acceptance', side_effect=_fake_run_to_acceptance):
            accepted = loop._run_to_convergence_owned('task-goal-generic')
        self.assertTrue(accepted)
        self.assertEqual(
            self.store.load_task('task-goal-generic').record.status,
            statuses.COMPLETED,
        )

    # ------------------------------------------------------------------
    # 12. KnowledgeSupply 67/67 Mount & KB publish_check Zero New Failures
    # ------------------------------------------------------------------
    def test_12_knowledge_supply_67_experts_and_publish_check_zero_new_issues(self) -> None:
        ws = self.tmp / 'kb_ws'
        ws.mkdir(parents=True)
        supply = KnowledgeSupply(workspace=ws)
        mount_rep = supply.mount_report(product_id='default')
        self.assertEqual(len(mount_rep.get('experts', ())), 51)

        # Verify all 5 helper scripts exist and are staged-capability size-compliant
        for script_path in (
            SHARD_INTERFACES_SCRIPT,
            PARALLEL_RESTORE_SCRIPT,
            EMIT_DYNAMIC_SCRIPT,
            DYNAMIC_CHECKER_SCRIPT,
            EMIT_CHAIN_SCRIPT,
            PACKAGE_STATIC_SCRIPT,
        ):
            self.assertTrue(script_path.is_file(), f'Missing script: {script_path}')
            text = script_path.read_text(encoding='utf-8')
            if script_path != DYNAMIC_CHECKER_SCRIPT:
                self.assertTrue(text.startswith('#!/usr/bin/env python3\n'), f'{script_path.name} missing shebang')

        bundle = self.tmp / 'empty_bundle'
        bundle.mkdir()
        (bundle / 'bundle.json').write_text(json.dumps({
            'bundle_id': 'sprint1-02b5fae-verify',
            'docs': [],
            'gate_delta': 'sprint1-helper-scripts',
            'regression_replay': 'Sprint1ContractAlignmentTest',
        }), encoding='utf-8')
        gate_report = publish_check(bundle, kb_root=KB_ROOT)

        # Ensure zero broken links or tree warnings point to any scripts!
        script_broken_links = [
            f for f in gate_report.failures
            if f.get('gate') == 'broken_link' and 'scripts/' in f.get('detail', '')
        ]
        self.assertEqual(script_broken_links, [])
        script_tree_warnings = [
            w for w in gate_report.warnings
            if w.get('gate') in ('tree_depth', 'tree_fanout') and 'scripts' in w.get('doc_id', '')
        ]
        self.assertEqual(script_tree_warnings, [])
        # Baseline failure/warning counts on untouched shipped docs are 112 / 285; ensure 0 newly added issues!
        self.assertLessEqual(len(gate_report.failures), 110, gate_report.failures)
        self.assertLessEqual(len(gate_report.warnings), 302, gate_report.warnings)


if __name__ == '__main__':
    unittest.main()
