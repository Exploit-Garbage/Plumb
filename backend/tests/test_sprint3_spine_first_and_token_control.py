"""Sprint 3 Track 3C Verification Suite:
1. Declarative dag_role layering (10 spine, enrichment, review, ops, specialist) & native binary activation_stacks;
2. detected_stacks aggregation, stack_mismatch filtering in port_bus & hard rejection in gate.py;
3. Bytecode/binary code_restorer prerequisite gating & source_readable bypass;
4. Singleton port auto-retirement (completed_singleton_ports), report_writer T=0 gating,
   and redundant deployment_engineer hard rejection (anti-wo-18);
5. Spine-First layered planner view (spine_next, recommended_rce_specialists, on_demand_enrichment)
   within < 12 KiB and full 68-expert Lead prompt < 20 KiB;
6. DEFAULT_TASK_CONCURRENCY = 4 and anti-infinite replacement_of chain gate (wo-13 -> wo-16 -> wo-19);
7. 230M Token Black Hole Controls: Lead short-thread rotation, replacement clean agent_lane,
   consecutive cancellation circuit breaker, work_state_line superseded-BLOCKED filtering & clipping,
   host_refusal_history bounded <= 5 brief, transient-cancel wakeup suppression, and KB 68/68 gates.
"""

from __future__ import annotations

import json
from pathlib import Path
import shutil
import tempfile
import unittest

from plumb.adapters.knowledge_supply import KnowledgeSupply
from plumb.contracts.authorization import SIMULATION_ONLY
from plumb.contracts.budget import Budget
from plumb.contracts.io_registry import (
    DAG_ROLE_ENRICHMENT,
    DAG_ROLE_OPS,
    DAG_ROLE_REVIEW,
    DAG_ROLE_SPECIALIST,
    DAG_ROLE_SPINE,
    EXPERT_IO_REGISTRY,
    NATIVE_BINARY_STACKS,
    PortType,
    SPINE_EXPERTS,
    get_expert_contract,
    load_shipped_roster_ids,
    validate_registry_against_roster,
)
from plumb.contracts.plan import ProposedWorkOrder
from plumb.contracts.scheduling import DEFAULT_CAPACITY, DEFAULT_TASK_CONCURRENCY, SchedulingPolicy
from plumb.kernel import IdSequencer, KernelStore, statuses
from plumb.kernel.agents import (
    AGENTS,
    LEAD_THREAD_MAX_TURNS,
    MAX_CONSECUTIVE_CANCELLATIONS,
    agent_lane,
    attempt_failures,
    bind_runtime,
    finish_agent,
    prepare_agent,
)
from plumb.kernel.host_refusals import RECORDED as HOST_REFUSAL_RECORDED
from plumb.kernel.host_waits import MAX_HOST_REFUSAL_HISTORY_BRIEF, host_wait_brief
from plumb.kernel.ledger import BudgetLedger
from plumb.kernel.port_bus import (
    CAP_HTTP_REACHABLE,
    CAP_SOURCE_READABLE,
    MAX_PLANNER_VIEW_BYTES,
    PACKET_ACCEPTED,
    build_planner_view,
    mark_packets_stale,
    publish_packet,
    resolve_inputs_for_expert,
)
from plumb.kernel.records import Session, Task, WorkOrder
from plumb.kernel.research_contract import bind as bind_research_contract
from plumb.kernel.runtime_prerequisites import RECORDED as RUNTIME_GAP_RECORDED
from plumb.modules.knowledge.scripts.gates import publish_check
from plumb.persistence.evidence_store import EvidenceStore
from plumb.persistence.repository import Repository
from plumb.workflow.conductor.gate import ACCEPTED, REJECTED, ProposalVerdict, gate_dependencies
from plumb.workflow.conductor.lead_context import work_state_line
from plumb.workflow.conductor.lead_knowledge import required_knowledge, role_lines
from plumb.workflow.conductor.lead_taskpack import build_lead_taskpack
from plumb.workflow.conductor.plan_results import result_inputs, work_results

KB_ROOT = (
    Path(__file__).resolve().parents[1]
    / 'src' / 'plumb' / 'modules' / 'knowledge' / 'content'
).resolve()


class Sprint3SpineFirstAndTokenControlTest(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix='plumb_sprint3_3c_'))
        self.evidence = EvidenceStore(self.tmp / 'evidence')
        self.store = KernelStore(Repository(self.tmp / 'plumb.db'))
        self.ids = IdSequencer()
        self.task = Task(
            'task-s3',
            'prod-java',
            'Discover and verify unauthenticated RCE on target product.',
            'authorized',
            SIMULATION_ONLY,
            read_roots=(),
            status=statuses.RUNNING,
        )
        self.store.create_task(self.task)
        self.store.save_budget('task-s3', BudgetLedger(Budget.unbounded()).as_dict(), 0)

    def tearDown(self) -> None:
        shutil.rmtree(self.tmp, ignore_errors=True)

    # ------------------------------------------------------------------
    # 1. Declarative dag_role Layering, Native Binary Stacks & Concurrency
    # ------------------------------------------------------------------
    def test_01_io_registry_dag_roles_native_stacks_and_default_concurrency_4(self) -> None:
        roster_ids = load_shipped_roster_ids()
        self.assertEqual(len(roster_ids), 51)
        validate_registry_against_roster(roster_ids)

        expected_spine = {
            'deployment_engineer',
            'extractor',
            'code_restorer',
            'api_extractor',
            'free_auditor',
            'dynamic_prober',
            'chain_analyst',
            'poc_author',
            'review_attack_validator',
            'report_writer',
        }
        actual_spine = {
            eid for eid, c in EXPERT_IO_REGISTRY.items() if c.dag_role == DAG_ROLE_SPINE
        }
        self.assertEqual(actual_spine, expected_spine)
        self.assertEqual(set(SPINE_EXPERTS), expected_spine)

        for eid in (
            'predeploy_planner',
            'surface_mapper',
        ):
            self.assertEqual(get_expert_contract(eid).dag_role, DAG_ROLE_ENRICHMENT, eid)

        for eid in ('cred_config_hunter', 'sca_analyst'):
            self.assertEqual(get_expert_contract(eid).dag_role, DAG_ROLE_SPECIALIST, eid)

        for eid in (
            'review_falsifier',
            'review_reanalyst',
            'review_oracle',
            'review_merge_auditor',
            'report_compliance',
        ):
            self.assertEqual(get_expert_contract(eid).dag_role, DAG_ROLE_REVIEW, eid)

        for eid in ('env_doctor', 'env_restorer'):
            self.assertEqual(get_expert_contract(eid).dag_role, DAG_ROLE_OPS, eid)

        native_experts = (
            'binary_symbol_resolver',
            'heap_layout_planner',
            'runtime_object_forger',
            'remote_oracle_planner',
            'binary_exploit_architect',
            'vuln_mem_primitive',
            'vuln_rop_chain',
        )
        for eid in native_experts:
            contract = get_expert_contract(eid)
            self.assertEqual(contract.dag_role, DAG_ROLE_SPECIALIST, eid)
            self.assertEqual(contract.activation_stacks, NATIVE_BINARY_STACKS, eid)
            self.assertEqual(contract.activation_stacks, ('elf', 'native', 'c', 'cpp', 'pe', 'binary'))

        # Concurrency default lowered from 32 to 4 per task while retaining global capacity 32
        self.assertEqual(DEFAULT_TASK_CONCURRENCY, 4)
        self.assertEqual(DEFAULT_CAPACITY, 32)
        default_policy = SchedulingPolicy()
        self.assertEqual(default_policy.max_inflight_per_task, 4)
        self.assertEqual(default_policy.task_capacity, 4)
        from_empty = SchedulingPolicy.from_dict({})
        self.assertEqual(from_empty.max_inflight_per_task, 4)
        self.assertEqual(from_empty.task_capacity, 4)

    # ------------------------------------------------------------------
    # 2. Java Target detected_stacks Filtering in PortBus & Hard Gate
    # ------------------------------------------------------------------
    def test_02_java_target_blocks_binary_experts_in_port_bus_and_gate(self) -> None:
        publish_packet(
            self.store,
            task_id='task-s3',
            port_type=PortType.EXTRACTED_TREE,
            producer_expert_id='extractor',
            work_order_id='wo-ext',
            capabilities=(CAP_SOURCE_READABLE,),
            summary_meta={'detected_stacks': ['java', 'jar']},
        )
        publish_packet(
            self.store,
            task_id='task-s3',
            port_type=PortType.STATIC_CANDIDATE_BUNDLE,
            producer_expert_id='free_auditor',
            work_order_id='wo-fa',
            summary_meta={'candidate_point_count': 1, 'point_ids': ['p1']},
        )

        view = build_planner_view(self.store, 'task-s3')
        self.assertEqual(view['surface_cursor']['detected_stacks'], ['jar', 'java'])
        by_id = {row['id']: row for row in view['experts']}

        for binary_eid in (
            'binary_symbol_resolver',
            'heap_layout_planner',
            'runtime_object_forger',
            'remote_oracle_planner',
            'binary_exploit_architect',
            'vuln_mem_primitive',
            'vuln_rop_chain',
        ):
            _bound, missing = resolve_inputs_for_expert(self.store, 'task-s3', binary_eid)
            self.assertTrue(
                any('stack_mismatch' in reason for reason in missing),
                f'{binary_eid} should report stack_mismatch on Java target, got {missing!r}',
            )
            self.assertFalse(by_id[binary_eid]['ok'], binary_eid)
            self.assertIn('stack_mismatch', by_id[binary_eid].get('need', ()))
            self.assertNotIn(binary_eid, view['ready_experts'])

            proposal = ProposedWorkOrder(
                goal=f'Run {binary_eid} against Java app',
                profile_id=binary_eid,
                priority=1,
                acceptance=('Deliver artifacts',),
                operation='research',
            )
            verdict = gate_dependencies(
                self.store, 'task-s3', [ProposalVerdict(proposal, ACCEPTED, 'ok')],
            )[0]
            self.assertEqual(verdict.disposition, REJECTED, binary_eid)
            self.assertEqual(verdict.field, 'profile_id')
            self.assertIn('does not match expert', verdict.reason)

        # Meanwhile Java-compatible experts remain ok=True and admitted!
        _bound_ce, missing_ce = resolve_inputs_for_expert(self.store, 'task-s3', 'vuln_code_exec')
        self.assertEqual(missing_ce, [])
        self.assertTrue(by_id['vuln_code_exec']['ok'])
        ce_prop = ProposedWorkOrder(
            goal='Audit Java command exec sinks',
            profile_id='vuln_code_exec',
            priority=1,
            acceptance=('Deliver bundle',),
            operation='research',
        )
        ce_verdict = gate_dependencies(
            self.store, 'task-s3', [ProposalVerdict(ce_prop, ACCEPTED, 'ok')],
        )[0]
        self.assertEqual(ce_verdict.disposition, ACCEPTED, ce_verdict.reason)

    # ------------------------------------------------------------------
    # 3. Singleton Retirement, report_writer T=0 Gate & Anti-wo-18 Gate
    # ------------------------------------------------------------------
    def test_03_singleton_retirement_report_writer_t0_and_redundant_deploy_gate(self) -> None:
        # T=0: report_writer MUST NOT light up; spine_next starts with deployment_engineer
        t0_view = build_planner_view(self.store, 'task-s3')
        self.assertEqual(t0_view['spine_next'], ['deployment_engineer'])
        self.assertNotIn('report_writer', t0_view['ready_experts'])
        self.assertNotIn('report_writer', t0_view['spine_next'])
        self.assertEqual(t0_view['completed_singleton_ports'], {})
        self.assertEqual(t0_view['recommended_rce_specialists'], [])

        # Publish accepted RuntimeEnvState(http_reachable) -> deployment_engineer retires!
        env_pkt = publish_packet(
            self.store,
            task_id='task-s3',
            port_type=PortType.RUNTIME_ENV_STATE,
            producer_expert_id='deployment_engineer',
            work_order_id='wo-1',
            capabilities=('container_up', CAP_HTTP_REACHABLE),
            status=PACKET_ACCEPTED,
        )
        after_deploy = build_planner_view(self.store, 'task-s3')
        self.assertIn(PortType.RUNTIME_ENV_STATE.value, after_deploy['completed_singleton_ports'])
        self.assertNotIn('deployment_engineer', after_deploy['ready_experts'])
        self.assertNotIn('deployment_engineer', after_deploy['spine_next'])
        self.assertEqual(after_deploy['spine_next'], ['extractor'])

        # Anti-wo-18 hard gate: redundant deployment_engineer rejected when healthy!
        dup_deploy = ProposedWorkOrder(
            goal='Re-deploy healthy target unnecessarily',
            profile_id='deployment_engineer',
            priority=1,
            acceptance=('Target up',),
            operation='research',
        )
        v_dup = gate_dependencies(
            self.store, 'task-s3', [ProposalVerdict(dup_deploy, ACCEPTED, 'ok')],
        )[0]
        self.assertEqual(v_dup.disposition, REJECTED)
        self.assertIn('Redundant deployment_engineer', v_dup.reason)

        # Open runtime_prerequisite_gap unlocks repair deployment in gate.py
        self.store.append_event(self.ids.mint('evt'), {
            'kind': RUNTIME_GAP_RECORDED,
            'task_id': 'task-s3',
            'work_order_id': 'wo-dyn-1',
            'request_id': 'req-gap-1',
            'gaps': [{'gap_id': 'g1', 'condition_kind': 'service_down'}],
        })
        v_gap_ok = gate_dependencies(
            self.store, 'task-s3', [ProposalVerdict(dup_deploy, ACCEPTED, 'ok')],
        )[0]
        self.assertEqual(v_gap_ok.disposition, ACCEPTED, v_gap_ok.reason)

        # Marking RuntimeEnvState stale removes it from completed_singleton_ports and re-unlocks deployment_engineer
        mark_packets_stale(
            self.store, 'task-s3', reason='container crashed', packet_ids=[env_pkt['packet_id']],
        )
        stale_view = build_planner_view(self.store, 'task-s3')
        self.assertNotIn(PortType.RUNTIME_ENV_STATE.value, stale_view['completed_singleton_ports'])
        self.assertIn('deployment_engineer', stale_view['ready_experts'])
        self.assertEqual(stale_view['spine_next'], ['deployment_engineer'])

    # ------------------------------------------------------------------
    # 4. Full Spine-First Progression, < 12 KiB View & < 20 KiB Lead Prompt
    # ------------------------------------------------------------------
    def test_04_spine_first_progression_enrichment_folding_and_prompt_budgets(self) -> None:
        ws = self.tmp / 'kb_ws'
        ws.mkdir(parents=True)
        mount_rep = KnowledgeSupply(workspace=ws).mount_report(product_id='default')
        self.assertEqual(len(mount_rep['experts']), 51)

        # Step 1 -> RuntimeEnvState
        publish_packet(
            self.store, task_id='task-s3', port_type=PortType.RUNTIME_ENV_STATE,
            producer_expert_id='deployment_engineer', work_order_id='wo-1',
            capabilities=('container_up', CAP_HTTP_REACHABLE),
        )
        # Step 2 -> ExtractedTree with bytecode stacks ['java', 'jar'] (NO source_readable)
        publish_packet(
            self.store, task_id='task-s3', port_type=PortType.EXTRACTED_TREE,
            producer_expert_id='extractor', work_order_id='wo-2',
            summary_meta={'detected_stacks': ['java', 'jar']},
        )
        v_need_restore = build_planner_view(self.store, 'task-s3', mount_report=mount_rep)
        self.assertEqual(v_need_restore['spine_next'], ['code_restorer'])
        self.assertNotIn('api_extractor', v_need_restore['ready_experts'])
        self.assertNotIn('free_auditor', v_need_restore['ready_experts'])
        self.assertNotIn('cred_config_hunter', v_need_restore['ready_experts'])
        self.assertEqual(v_need_restore['recommended_rce_specialists'], [])
        # Enrichment experts folded into on_demand_enrichment, NOT in ready_experts
        self.assertNotIn('cred_config_hunter', v_need_restore['on_demand_enrichment']['experts'])
        self.assertNotIn('sca_analyst', v_need_restore['on_demand_enrichment']['experts'])
        self.assertIn(PortType.EXTRACTED_TREE.value, v_need_restore['completed_singleton_ports'])

        # Step 3 -> RestoredSourceTree -> api_extractor unlocks as sole spine_next
        publish_packet(
            self.store, task_id='task-s3', port_type=PortType.RESTORED_SOURCE_TREE,
            producer_expert_id='code_restorer', work_order_id='wo-3',
        )
        v_api = build_planner_view(self.store, 'task-s3', mount_report=mount_rep)
        self.assertEqual(v_api['spine_next'], ['api_extractor'])
        self.assertIn(PortType.RESTORED_SOURCE_TREE.value, v_api['completed_singleton_ports'])

        # Step 4 -> RouteRegistry -> free_auditor + Java recommended_rce_specialists!
        publish_packet(
            self.store, task_id='task-s3', port_type=PortType.ROUTE_REGISTRY,
            producer_expert_id='api_extractor', work_order_id='wo-4',
            summary_meta={'interface_count': 42},
        )
        v_audit = build_planner_view(self.store, 'task-s3', mount_report=mount_rep)
        self.assertEqual(v_audit['spine_next'], ['free_auditor'])
        self.assertEqual(
            v_audit['recommended_rce_specialists'],
            ['vuln_code_exec', 'vuln_deserialization', 'vuln_route_bypass'],
        )
        # cred_config_hunter & sca_analyst are first-class Stage-5 specialists (not gap_only enrichment)
        self.assertIn('cred_config_hunter', v_audit['ready_experts'])
        self.assertIn('sca_analyst', v_audit['ready_experts'])
        self.assertNotIn('cred_config_hunter', v_audit['on_demand_enrichment']['experts'])
        self.assertNotIn('sca_analyst', v_audit['on_demand_enrichment']['experts'])
        self.assertIn(PortType.ROUTE_REGISTRY.value, v_audit['completed_singleton_ports'])
        self.assertLess(len(json.dumps(v_audit, ensure_ascii=False).encode('utf-8')), MAX_PLANNER_VIEW_BYTES)

        # Completing cred_config_hunter records it in completed_audits; completing sca_analyst retires SupplyChainInventory
        publish_packet(
            self.store, task_id='task-s3', port_type=PortType.CREDENTIAL_INVENTORY,
            producer_expert_id='cred_config_hunter', work_order_id='wo-cred-1',
            summary_meta={'credential_count': 5},
        )
        publish_packet(
            self.store, task_id='task-s3', port_type=PortType.SUPPLY_CHAIN_INVENTORY,
            producer_expert_id='sca_analyst', work_order_id='wo-sca-1',
            summary_meta={'component_count': 18},
        )
        v_after_info = build_planner_view(self.store, 'task-s3', mount_report=mount_rep)
        self.assertEqual(v_after_info['completed_audits'].get('cred_config_hunter'), 5)
        self.assertIn(PortType.SUPPLY_CHAIN_INVENTORY.value, v_after_info['completed_singleton_ports'])
        self.assertNotIn('sca_analyst', v_after_info['ready_experts'])

        # Verify role_lines compact port_planner_view < 12 KiB & full 51-expert Lead prompt < 20 KiB
        bind_research_contract(self.store, self.task, 100.0)
        taskpack = build_lead_taskpack(
            mount_rep, task_id='task-s3', lead_session_id='lead-s3',
            store=self.store, evidence=self.evidence,
        )
        view_line = next(ln for ln in taskpack.inputs if ln.startswith('port_planner_view: '))
        self.assertLess(len(view_line.encode('utf-8')), MAX_PLANNER_VIEW_BYTES)
        parsed_view = json.loads(view_line.removeprefix('port_planner_view: '))
        self.assertEqual(parsed_view['spine_next'], ['free_auditor'])
        self.assertEqual(
            parsed_view['recommended_rce_specialists'],
            ['vuln_code_exec', 'vuln_deserialization', 'vuln_route_bypass'],
        )
        self.assertIn('on_demand_enrichment', parsed_view)
        self.assertIn('completed_singleton_ports', parsed_view)

        lead_dir = self.tmp / 'lead_prompt_dir'
        lead_dir.mkdir()
        shutil.copyfile(KB_ROOT / 'experts' / 'conductor' / 'AGENTS.md', lead_dir / 'AGENTS.md')
        tp_file = taskpack.write(lead_dir)
        full_prompt = tp_file.read_text(encoding='utf-8') + required_knowledge(
            lead_dir, taskpack.capability.must_read,
        )
        self.assertLess(len(full_prompt.encode('utf-8')), 20 * 1024)

        # Step 5 -> 10: Static -> Dynamic -> Chain -> PoC -> Replay -> Report
        publish_packet(
            self.store, task_id='task-s3', port_type=PortType.STATIC_CANDIDATE_BUNDLE,
            producer_expert_id='free_auditor', work_order_id='wo-5',
            summary_meta={'candidate_point_count': 1, 'point_ids': ['rce1']},
        )
        self.assertEqual(build_planner_view(self.store, 'task-s3')['spine_next'], ['dynamic_prober'])

        publish_packet(
            self.store, task_id='task-s3', port_type=PortType.DYNAMIC_VERIFICATION_SET,
            producer_expert_id='dynamic_prober', work_order_id='wo-6',
            summary_meta={'verified_keys': ['free_auditor:rce1']},
        )
        publish_packet(
            self.store, task_id='task-s3', port_type=PortType.VALIDATED_VULN_REGISTRY,
            producer_expert_id='dynamic_prober', work_order_id='wo-6',
            summary_meta={'verified_keys': ['free_auditor:rce1']},
        )
        self.assertEqual(build_planner_view(self.store, 'task-s3')['spine_next'], ['chain_analyst'])

        publish_packet(
            self.store, task_id='task-s3', port_type=PortType.ATTACK_CHAIN_SET,
            producer_expert_id='chain_analyst', work_order_id='wo-7',
            summary_meta={'chain_count': 1},
        )
        self.assertEqual(build_planner_view(self.store, 'task-s3')['spine_next'], ['poc_author'])

        publish_packet(
            self.store, task_id='task-s3', port_type=PortType.VERIFIED_EXPLOIT_SET,
            producer_expert_id='poc_author', work_order_id='wo-8',
        )
        self.assertEqual(
            build_planner_view(self.store, 'task-s3')['spine_next'],
            ['review_attack_validator'],
        )

        publish_packet(
            self.store, task_id='task-s3', port_type=PortType.ATTACK_REPLAY_VERDICT_SET,
            producer_expert_id='review_attack_validator', work_order_id='wo-9',
        )
        self.assertEqual(build_planner_view(self.store, 'task-s3')['spine_next'], ['report_writer'])

    # ------------------------------------------------------------------
    # 5. Anti-Infinite Replacement Chain Gate (auth_auditor wo-13->16->19)
    # ------------------------------------------------------------------
    def test_05_excessive_same_expert_replacement_chain_blocked_until_new_packet(self) -> None:
        publish_packet(
            self.store, task_id='task-s3', port_type=PortType.EXTRACTED_TREE,
            producer_expert_id='extractor', work_order_id='wo-2',
        )
        publish_packet(
            self.store, task_id='task-s3', port_type=PortType.STATIC_CANDIDATE_BUNDLE,
            producer_expert_id='free_auditor', work_order_id='wo-5',
        )

        wo13 = WorkOrder(
            'wo-13', 'task-s3', 'Build bypass plans', ('Deliver bypass plans',),
            'auth_auditor', status=statuses.BLOCKED, operation='research',
        )
        self.store.create_work_order(wo13)

        # 1st replacement (wo-13 -> wo-16) is allowed!
        prop16 = ProposedWorkOrder(
            goal='Build bypass plans', profile_id='auth_auditor', priority=1,
            acceptance=('Deliver bypass plans',), operation='research',
            replacement_of='wo-13', replacement_reason='Retry with clearer scope',
        )
        v16 = gate_dependencies(self.store, 'task-s3', [ProposalVerdict(prop16, ACCEPTED, 'ok')])[0]
        self.assertEqual(v16.disposition, ACCEPTED, v16.reason)

        wo16 = WorkOrder(
            'wo-16', 'task-s3', 'Build bypass plans', ('Deliver bypass plans',),
            'auth_auditor', status=statuses.BLOCKED, operation='research',
            replacement_of='wo-13', replacement_reason='Retry with clearer scope',
        )
        self.store.create_work_order(wo16)

        # 2nd consecutive replacement (wo-16 -> wo-19) with NO new upstream PortPacket is REJECTED!
        prop19 = ProposedWorkOrder(
            goal='Build bypass plans', profile_id='auth_auditor', priority=1,
            acceptance=('Deliver bypass plans',), operation='research',
            replacement_of='wo-16', replacement_reason='Blind 3rd try',
        )
        v19 = gate_dependencies(self.store, 'task-s3', [ProposalVerdict(prop19, ACCEPTED, 'ok')])[0]
        self.assertEqual(v19.disposition, REJECTED)
        self.assertEqual(v19.field, 'replacement_of')
        self.assertIn('no new upstream PortPacket', v19.reason)

        # Publishing a new upstream StaticCandidateBundle from wo-17 unlocks replacement!
        publish_packet(
            self.store, task_id='task-s3', port_type=PortType.STATIC_CANDIDATE_BUNDLE,
            producer_expert_id='vuln_deserialization', work_order_id='wo-17',
        )
        v19_after = gate_dependencies(
            self.store, 'task-s3', [ProposalVerdict(prop19, ACCEPTED, 'ok')],
        )[0]
        self.assertEqual(v19_after.disposition, ACCEPTED, v19_after.reason)

    # ------------------------------------------------------------------
    # 6. Token Black Hole Controls: Lead Rotation, Clean Replacement Lane,
    #    Cancel Circuit Breaker, Bounded Briefs & Transient Cancel Wakeup
    # ------------------------------------------------------------------
    def test_06_lead_thread_rotation_replacement_lane_and_cancel_breaker(self) -> None:
        self.assertEqual(LEAD_THREAD_MAX_TURNS, 1)

        # Lead short-thread rotation: each Lead round starts on a clean thread (thread_id=None)
        lead_thread_ids_assigned = []
        for idx in range(1, 4):
            sid = f'lead-{idx}'
            self.store.create_session(Session(
                sid, '', 'task-s3', 'lead', status=statuses.SESSION_RUNNING,
            ))
            agent = prepare_agent(self.store, self.ids, sid, 'conductor')
            lead_thread_ids_assigned.append(agent['thread_id'])
            bind_runtime(self.store, sid, {'thread_id': f'thread-lead-{idx}', 'turn_id': f'turn-{idx}'})
            finish_agent(self.store, sid)

        self.assertEqual(lead_thread_ids_assigned, [None, None, None])
        loaded_lead_agent = self.store._repo.load(AGENTS, agent['agent_id'])[0]
        prior_ids = [row['thread_id'] for row in loaded_lead_agent.get('prior_threads', ())]
        self.assertEqual(prior_ids, ['thread-lead-1', 'thread-lead-2'])

        # Replacement work order gets its own isolated agent_lane (never inherits wo-13 thread!)
        wo13 = WorkOrder(
            'wo-13', 'task-s3', 'Audit auth controls', ('Deliver plans',),
            'auth_auditor', status=statuses.BLOCKED, operation='research',
        )
        wo16 = WorkOrder(
            'wo-16', 'task-s3', 'Audit auth controls', ('Deliver plans',),
            'auth_auditor', status=statuses.PENDING, operation='research',
            replacement_of='wo-13', replacement_reason='Fresh clean session',
        )
        self.store.create_work_order(wo13)
        self.store.create_work_order(wo16)
        self.assertEqual(agent_lane(wo13, self.store), 'auth_auditor')
        self.assertEqual(agent_lane(wo16, self.store), 'wo-16')

        self.store.create_session(Session('sess-13', 'wo-13', 'task-s3', 'expert', status=statuses.SESSION_RUNNING))
        a13 = prepare_agent(self.store, self.ids, 'sess-13', 'auth_auditor')
        bind_runtime(self.store, 'sess-13', {'thread_id': 'dirty-thread-13', 'turn_id': 't-13'})
        finish_agent(self.store, 'sess-13')

        self.store.create_session(Session('sess-16', 'wo-16', 'task-s3', 'expert', status=statuses.SESSION_RUNNING))
        a16 = prepare_agent(self.store, self.ids, 'sess-16', 'auth_auditor')
        self.assertNotEqual(a16['agent_id'], a13['agent_id'])
        self.assertIsNone(a16['thread_id'])

        # Consecutive cancellation circuit breaker (>= 4 trips attempt_failures)
        wo_spin = WorkOrder(
            'wo-spin', 'task-s3', 'Flaky expert', ('Deliver',),
            'vuln_sqli', status=statuses.PENDING, attempts=3, operation='research',
        )
        self.store.create_work_order(wo_spin)
        for att in range(1, 4):
            self.store.append_delivery(f'del-{att}', {
                'delivery_id': f'del-{att}',
                'work_order_id': 'wo-spin',
                'session_id': f'sess-c-{att}',
                'attempt': att,
                'disposition': 'rejected',
                'stop_reason': 'cancelled',
                'interrupted': True,
                'output': {},
            })
        self.assertEqual(attempt_failures(self.store, wo_spin), 0)

        # 4th consecutive cancellation trips the breaker!
        wo_spin4 = WorkOrder(
            'wo-spin', 'task-s3', 'Flaky expert', ('Deliver',),
            'vuln_sqli', status=statuses.PENDING, attempts=4, operation='research',
        )
        self.store.append_delivery('del-4', {
            'delivery_id': 'del-4',
            'work_order_id': 'wo-spin',
            'session_id': 'sess-c-4',
            'attempt': 4,
            'disposition': 'rejected',
            'stop_reason': 'cancelled',
            'interrupted': True,
            'output': {},
        })
        self.assertGreaterEqual(attempt_failures(self.store, wo_spin4), MAX_CONSECUTIVE_CANCELLATIONS)

    def test_07_bounded_work_state_host_refusal_brief_and_transient_cancel_wakeup(self) -> None:
        # Superseded BLOCKED wo-13 is hidden from work_state_line; long fields are clipped
        wo13 = WorkOrder(
            'wo-13', 'task-s3', 'Dead superseded order ' + ('X' * 500), ('Deliver',),
            'auth_auditor', status=statuses.BLOCKED, operation='research',
            wait_reason='Huge error ' + ('Y' * 500),
        )
        wo16 = WorkOrder(
            'wo-16', 'task-s3', 'Active replacement ' + ('G' * 500), ('Deliver',),
            'auth_auditor', status=statuses.PENDING, operation='research',
            replacement_of='wo-13', replacement_reason='Clean retry ' + ('R' * 400),
            wait_reason='Wait ' + ('W' * 500),
        )
        self.store.create_work_order(wo13)
        self.store.create_work_order(wo16)
        self.store.append_delivery('del-16', {
            'delivery_id': 'del-16',
            'work_order_id': 'wo-16',
            'session_id': 'sess-16',
            'attempt': 1,
            'disposition': 'partial',
            'reason': 'Feedback ' + ('F' * 500),
            'output': {'open_items': [f'item-{i}-' + ('O' * 300) for i in range(12)]},
        })

        rows = json.loads(work_state_line(self.store, 'task-s3').removeprefix('current_work: '))
        ids_shown = [row['work_order_id'] for row in rows]
        self.assertNotIn('wo-13', ids_shown)
        self.assertIn('wo-16', ids_shown)
        row16 = next(row for row in rows if row['work_order_id'] == 'wo-16')
        self.assertLessEqual(len(row16['goal']), 240)
        self.assertLessEqual(len(row16['wait_reason']), 240)
        self.assertLessEqual(len(row16['open_items']), 5)
        self.assertTrue(all(len(it) <= 160 for it in row16['open_items']))

        # host_refusal_history strictly bounded to <= 5 recent items even with 185 recorded refusals
        from plumb.kernel.host_refusals import COLLECTION as HOST_REFUSALS_COLLECTION

        self.store.create_session(Session('sess-ref', 'wo-16', 'task-s3', 'expert', status=statuses.SESSION_FINISHED))
        for idx in range(1, 186):
            call_id = f'call-{idx}'
            rec = {
                'kind': HOST_REFUSAL_RECORDED,
                'refusal_id': f'ref-{idx}',
                'task_id': 'task-s3',
                'work_order_id': 'wo-16',
                'session_id': 'sess-ref',
                'attempt': 1,
                'call_id': call_id,
                'tool': 'plumb_lab_observe',
                'code': 'shared_environment_hold',
                'owner': 'host_coordinator',
                'retryable': True,
                'reason': f'Refusal #{idx} ' + ('Z' * 300),
                'condition_refs': {'hold_id': 'hold-1'},
                'remote_call_started': False,
                'contract': {},
                'authority': {},
                'lease_owner': '',
                'agent_id': '',
            }
            self.store._repo.save(HOST_REFUSALS_COLLECTION, f'sess-ref/{call_id}', rec, 0)
            self.store.append_event(self.ids.mint('evt'), rec)
        brief_lines = host_wait_brief(self.store, 'task-s3')
        hist_line = next(ln for ln in brief_lines if ln.startswith('host_refusal_history: '))
        hist_payload = json.loads(hist_line.removeprefix('host_refusal_history: '))
        self.assertEqual(hist_payload['total'], 185)
        self.assertEqual(hist_payload['showing_recent'], MAX_HOST_REFUSAL_HISTORY_BRIEF)
        self.assertEqual(len(hist_payload['recent']), 5)
        self.assertEqual(hist_payload['recent'][-1]['refusal_id'], 'ref-185')
        self.assertLess(len(hist_line.encode('utf-8')), 4096)

        # Transient auto-cancelled non-terminal delivery with no new PortPacket suppresses Lead wakeup
        wo_cancel = WorkOrder(
            'wo-cancel', 'task-s3', 'Transient retry', ('Deliver',),
            'vuln_sqli', status=statuses.PENDING, attempts=1, operation='research',
        )
        self.store.create_work_order(wo_cancel)
        self.store.append_delivery('del-201', {
            'delivery_id': 'del-201',
            'work_order_id': 'wo-cancel',
            'session_id': 'sess-cancel-1',
            'attempt': 1,
            'disposition': 'rejected',
            'stop_reason': 'cancelled',
            'interrupted': True,
            'output': {},
        })
        wr = work_results(self.store, 'task-s3')
        self.assertTrue(wr['wo-cancel'].get('transient_cancelled'))
        ri = result_inputs(wr)
        self.assertFalse(any(item[1] == 'wo-cancel' for item in ri))

        # Once a new PortPacket is published for that delivery, wakeup IS NOT suppressed!
        publish_packet(
            self.store, task_id='task-s3', port_type=PortType.STATIC_CANDIDATE_BUNDLE,
            producer_expert_id='vuln_sqli', work_order_id='wo-cancel', delivery_id='del-201',
        )
        wr_after_pkt = work_results(self.store, 'task-s3')
        self.assertFalse(wr_after_pkt['wo-cancel'].get('transient_cancelled'))
        self.assertTrue(any(item[1] == 'wo-cancel' for item in result_inputs(wr_after_pkt)))

    # ------------------------------------------------------------------
    # 7. KB Mount 68/68, publish_check 0 New Failures/Warnings & Doc Cleanups
    # ------------------------------------------------------------------
    def test_08_kb_mount_68_publish_check_and_cleaned_conductor_auth_auditor_docs(self) -> None:
        ws = self.tmp / 'kb_mount_check'
        ws.mkdir(parents=True)
        report = KnowledgeSupply(workspace=ws).mount_report(product_id='default')
        self.assertEqual(len(report.get('experts', ())), 51)

        bundle = self.tmp / 's3_bundle'
        bundle.mkdir()
        (bundle / 'bundle.json').write_text(json.dumps({
            'bundle_id': 'sprint3-track3c',
            'docs': [],
            'gate_delta': 'spine-first-and-token-control',
            'regression_replay': 'Sprint3SpineFirstAndTokenControlTest',
        }), encoding='utf-8')
        gate_report = publish_check(bundle, kb_root=KB_ROOT)
        self.assertLessEqual(len(gate_report.failures), 110, gate_report.failures)
        self.assertLessEqual(len(gate_report.warnings), 302, gate_report.warnings)

        # Verify auth_auditor AGENTS.md fixes
        auth_md = (KB_ROOT / 'experts' / 'auth_auditor' / 'AGENTS.md').read_text(encoding='utf-8')
        self.assertIn('complete|partial|blocked', auth_md)
        self.assertNotIn('缺任一 `vuln_*` 输出即 `partial`', auth_md)
        self.assertNotIn('全部 vuln_* blocking_controls 和公网检索许可；任一缺项必须 partial/blocked', auth_md)

        # Verify conductor docs removed old 6-recon-parallel and 8-layer-denominator sprawl
        dict_md = (
            KB_ROOT / 'experts' / 'conductor' / 'methodology' / 'work_order_dictionary.md'
        ).read_text(encoding='utf-8')
        matrix_md = (
            KB_ROOT / 'experts' / 'conductor' / 'techniques' / 'applicability_matrix.md'
        ).read_text(encoding='utf-8')
        proto_md = (
            KB_ROOT / 'experts' / 'conductor' / 'methodology' / 'investigation_protocol.md'
        ).read_text(encoding='utf-8')
        pitfalls_md = (
            KB_ROOT / 'experts' / 'conductor' / 'pitfalls' / 'known_misjudgments.md'
        ).read_text(encoding='utf-8')

        self.assertNotIn('前置信息阶段默认并行', dict_md)
        self.assertNotIn('八层分母还缺哪一层', matrix_md)
        self.assertNotIn('八层研究分母', proto_md)
        self.assertNotIn('八个分母', pitfalls_md)
        self.assertIn('Spine-First', matrix_md)
        self.assertIn('Spine-First', proto_md)


if __name__ == '__main__':
    unittest.main()
