import importlib.util
import json
from pathlib import Path
import tempfile
import unittest

SCRIPT = (
    Path(__file__).resolve().parents[1]
    / 'src/plumb/modules/knowledge/content/experts/chain_analyst/scripts/emit_chain_delivery.py'
)
_SPEC = importlib.util.spec_from_file_location('emit_chain_delivery', SCRIPT)
assert _SPEC and _SPEC.loader
emit_mod = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(emit_mod)


class ChainNoChainSymmetryGateTest(unittest.TestCase):
    def test_empty_registry_allows_direct_no_chain(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            reg = root / 'validated_vulnerability_registry.csv'
            reg.write_text('point_id,row_state,chain_readiness\n', encoding='utf-8')
            empty_jsonl = root / 'verified_chains.jsonl'
            empty_jsonl.write_text('', encoding='utf-8')
            res = emit_mod.process_chains(empty_jsonl, root / 'out', registry_path=reg)
            self.assertEqual(res['conclusion'], 'no-chain')
            self.assertEqual(res['probed_domain_records'], 0)

    def test_active_registry_rejects_zero_probe_no_chain(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            reg = root / 'validated_vulnerability_registry.csv'
            reg.write_text(
                'point_id,row_state,chain_readiness\n'
                'pt-sq06-getfeaturesminbb,active,ready\n',
                encoding='utf-8',
            )
            empty_jsonl = root / 'verified_chains.jsonl'
            empty_jsonl.write_text('', encoding='utf-8')
            with self.assertRaises(emit_mod.ChainDeliveryError) as ctx:
                emit_mod.process_chains(empty_jsonl, root / 'out', registry_path=reg)
            self.assertIn('Refusing zero-probe no-chain', str(ctx.exception))

    def test_active_registry_accepts_no_chain_with_real_runtime_probing_ledger(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            reg = root / 'validated_vulnerability_registry.csv'
            reg.write_text(
                'point_id,row_state,chain_readiness\n'
                'pt-sq06-getfeaturesminbb,active,ready\n',
                encoding='utf-8',
            )
            empty_jsonl = root / 'verified_chains.jsonl'
            empty_jsonl.write_text('', encoding='utf-8')
            ledger = root / 'domain_probing_ledger.jsonl'
            ledger.write_text(
                json.dumps({
                    'point_id': 'pt-sq06-getfeaturesminbb',
                    'runtime_domain': 'database_engine',
                    'closure_evidence_ref': ['host-observation-5001'],
                    'runtime_capability_census': 'Observed low-privilege DB user with no external/OS execution privileges.',
                    'falsification_reason': 'Runtime DB session lacks privileged packages and external file/OS bridge permissions.',
                }) + '\n',
                encoding='utf-8',
            )
            res = emit_mod.process_chains(
                empty_jsonl, root / 'out', registry_path=reg, probing_ledger=ledger,
            )
            self.assertEqual(res['conclusion'], 'no-chain')
            self.assertEqual(res['probed_domain_records'], 1)
            report_md = (root / 'out' / 'attack_chain_report.md').read_text(encoding='utf-8')
            self.assertIn('host-observation-5001', report_md)
            self.assertIn('pt-sq06-getfeaturesminbb', report_md)

    def test_syntax_only_falsification_reason_is_rejected(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            reg = root / 'validated_vulnerability_registry.csv'
            reg.write_text(
                'point_id,row_state,chain_readiness\n'
                'pt-sq06-getfeaturesminbb,active,ready\n',
                encoding='utf-8',
            )
            empty_jsonl = root / 'verified_chains.jsonl'
            empty_jsonl.write_text('', encoding='utf-8')
            ledger = root / 'domain_probing_ledger.jsonl'
            ledger.write_text(
                json.dumps({
                    'point_id': 'pt-sq06-getfeaturesminbb',
                    'runtime_domain': 'database_engine',
                    'closure_evidence_ref': ['host-observation-5002'],
                    'runtime_capability_census': 'Probe returned ORA-03048 parenthesis parse error.',
                    'falsification_reason': 'ORA-03048 syntax error when putting subquery in IN list.',
                }) + '\n',
                encoding='utf-8',
            )
            with self.assertRaises(emit_mod.ChainDeliveryError) as ctx:
                emit_mod.process_chains(
                    empty_jsonl, root / 'out', registry_path=reg, probing_ledger=ledger,
                )
            self.assertIn('syntax/parse error alone is not a valid capability falsification_reason', str(ctx.exception))


class BoundedMonotonicReopenTest(unittest.TestCase):
    def test_reopen_unblocked_is_strictly_bounded_to_one_reopen_and_advances_epoch(self):
        from plumb.contracts.io_registry import PortType
        from plumb.kernel.port_bus import publish_packet
        from plumb.kernel.store import KernelStore
        from plumb.kernel.vuln_ledger import (
            STATE_CONDITION_BLOCKED,
            STATE_STATIC_CANDIDATE,
            VulnLedgerReducer,
        )
        from plumb.persistence.repository import Repository
        from plumb.workflow.dag_engine import ensure_task_port_bus, should_advance_epoch
        from plumb.kernel.ids import IdSequencer
        from plumb.persistence.evidence_store import EvidenceStore

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            store = KernelStore(Repository(root / 'plumb.db'))
            evidence = EvidenceStore(root / 'evidence')
            ids = IdSequencer()
            ensure_task_port_bus(store, evidence, ids, 'task-1', max_epochs=3)

            # Seed one CONDITION_BLOCKED point
            VulnLedgerReducer.record_static_candidates(
                store,
                task_id='task-1',
                source_expert_id='vuln_code_exec',
                point_ids=['pt-blocked-1'],
                delivery_id='del-1',
            )
            VulnLedgerReducer.record_dynamic_verdict(
                store,
                task_id='task-1',
                source_expert_id='vuln_code_exec',
                point_id='pt-blocked-1',
                verdict='condition_blocked',
                delivery_id='del-2',
                blocking_condition='missing_admin_session',
            )
            entry = VulnLedgerReducer.get_entry(store, 'task-1', 'vuln_code_exec', 'pt-blocked-1')
            self.assertEqual(entry.state, STATE_CONDITION_BLOCKED)

            # First reopen succeeds -> STATIC_CANDIDATE
            reopened1 = VulnLedgerReducer.reopen_unblocked(
                store, task_id='task-1', unlocked_by_packet_id='pkt-unlock-1',
            )
            self.assertEqual([e.point_id for e in reopened1], ['pt-blocked-1'])
            self.assertEqual(
                VulnLedgerReducer.get_entry(store, 'task-1', 'vuln_code_exec', 'pt-blocked-1').state,
                STATE_STATIC_CANDIDATE,
            )

            # If blocked again, second reopen is strictly capped (max_reopens=1 -> no loop!)
            VulnLedgerReducer.record_dynamic_verdict(
                store,
                task_id='task-1',
                source_expert_id='vuln_code_exec',
                point_id='pt-blocked-1',
                verdict='condition_blocked',
                delivery_id='del-3',
                blocking_condition='still_blocked',
            )
            reopened2 = VulnLedgerReducer.reopen_unblocked(
                store, task_id='task-1', unlocked_by_packet_id='pkt-unlock-2',
            )
            self.assertEqual(reopened2, [])

            # AttackChainSet carrying unlocked_state_count > 0 triggers should_advance_epoch
            publish_packet(
                store,
                packet_id=ids.mint('pkt'),
                task_id='task-1',
                port_type=PortType.ATTACK_CHAIN_SET,
                producer_expert_id='chain_analyst',
                work_order_id='wo-10',
                session_id='sess-10',
                delivery_id='del-10',
                slot_name='attack_chains',
                artifacts=(),
                summary_meta={'chain_count': 0, 'unlocked_state_count': 1},
                epoch=1,
            )
            reason = should_advance_epoch(store, 'task-1')
            self.assertIsNotNone(reason)
            self.assertIn('unlocked states', reason)


if __name__ == '__main__':
    unittest.main()
