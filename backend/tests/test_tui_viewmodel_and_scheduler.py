"""Tests for Layer 5: plain-human-Chinese ViewModel, redline fidelity, 4-slot 3s hysteresis, and L1 pairing."""

from types import SimpleNamespace
import unittest

from plumb.cli.markdown_ft import fragments_plain_text
from plumb.cli.terminal_render import Transcript
from plumb.cli.view_model import (
    MilestoneRouter,
    SwarmSlotScheduler,
    build_research_view_model,
    compute_hud_expanded,
    render_hud_compact_line,
    render_hud_expanded_lines,
)


def _agent(agent_id, expert_id, status='running', work_order_id='wo-1', goal='check auth', wait_reason=''):
    return {
        'agent_id': agent_id,
        'expert_id': expert_id,
        'label': expert_id,
        'role': 'expert',
        'lane': work_order_id,
        'status': status,
        'current_work_id': work_order_id,
        'current_session_id': f'sess-{agent_id}' if status in ('running', 'review_running') else None,
        'work_orders': [{
            'work_order_id': work_order_id,
            'status': status,
            'goal': goal,
            'wait_reason': wait_reason,
            'attempts': 1,
            'session_ids': [f'sess-{agent_id}'],
        }],
    }


class ViewModelPlainChineseAndRedlineTest(unittest.TestCase):
    def test_view_model_uses_plain_chinese_zero_jargon_and_strict_four_way_settlement(self):
        state = {
            'task_id': 'task-1',
            'status': 'running',
            'progress_axes': {
                'work': {'spine_stage': 'dynamically_probed', 'executed_research_work_orders': 5},
                'goal': {'static_candidates': 4, 'dynamic_confirmed': 2, 'zero_days_exported': 1},
            },
            'environment': {'service_ready': False, 'needs_reverify': True, 'invalidated_reason': 'node restarted'},
            'settlement': {
                'original_goal': {'verified': False},
                'formal_report': {'status': 'present_unreviewed', 'delivery_id': 'del-9'},
                'blocked_snapshot': {'delivery_id': 'del-lim-1', 'current': True},
                'cleanup': {'status': 'confirmed', 'untracked_remote_applications': 'unknown'},
            },
            'work_orders_by_status': {
                # Real PlumbService.status() returns list[str] work order IDs!
                'cancelled': ['wo-exp', 'wo-abn', 'wo-unknown-id'],
            },
            'zero_day_outputs': [
                {'vul_name': 'demo_bug', 'directory_path': '/workspace/0day/demo_bug', 'poc_sha256': 'abc'},
            ],
            'leader_inputs': [
                {'input_id': 'msg-1', 'status': 'assessed', 'assessment': {'disposition': 'adopted'}},
            ],
        }
        ag_exp = _agent('ag-exp', 'sqli_expert', 'cancelled', 'wo-exp')
        ag_exp['work_orders'][0]['close_reason'] = 'exploratory_wait_closed_on_goal_verified'
        ag_abn = _agent('ag-abn', 'rce_expert', 'cancelled', 'wo-abn')
        ag_abn['work_orders'][0]['close_reason'] = 'unexpected_crash'
        controller = SimpleNamespace(
            task_id='task-1',
            state=state,
            agents=[_agent('ag-1', 'auth_auditor', 'running', 'wo-1'), ag_exp, ag_abn],
            working=True,
            exiting=False,
            transcript=Transcript(),
            conversation={'messages': [{'message_id': 'msg-1', 'role': 'user', 'text': 'check refresh'}]},
            state_since=100.0,
            dialogue=SimpleNamespace(reply_state_text=''),
            queued_messages=lambda: [],
        )
        vm = build_research_view_model(controller, now=130.0)
        expanded_lines = render_hud_expanded_lines(vm, width=100)
        compact_line = render_hud_compact_line(vm, width=100)
        rendered = fragments_plain_text(expanded_lines) + '\n' + ''.join(t for _s, t in compact_line)

        # Must strictly be 6 fixed lines in expanded gear
        self.assertEqual(len(expanded_lines), 6)
        # Must surface readiness gate lock and fail-closed abnormal cancellations (wo-abn + wo-unknown-id = 2)
        self.assertIn('仅静态排查', vm.stage_locked_reason)
        self.assertEqual(vm.abnormal_cancelled, 2)
        # Must preserve untracked remote unknown honesty & blocked snapshot separation
        self.assertTrue(vm.untracked_remote_unknown)
        pill_map = {p.key: p for p in vm.settlement_pills}
        self.assertEqual(pill_map['goal'].style, 'class:verdict.pending')
        self.assertIn('卡住时的现场记录（非最终结论）', pill_map['blocked_snapshot'].label)
        self.assertIn('未知', pill_map['cleanup'].label)

        # Zero jargon, zero raw internal field names, zero bureaucratic disclaimers
        for forbidden in (
            'acceptance_effect=none',
            'untracked_remote_applications',
            '工单完成不代替目标验收',
            '正在执行不代表已有结论',
            '收卷',
            '蜂群',
            '主链',
            '独审达标',
        ):
            self.assertNotIn(forbidden, rendered)

        # Causal badge for adopted user message
        self.assertIn('已采纳', vm.causal_badges['msg-1'][0])

    def test_emerald_green_exclusively_reserved_for_verified_goal_and_reviewed_report(self):
        state = {
            'task_id': 'task-ok',
            'status': 'completed',
            'settlement': {
                'original_goal': {'verified': True},
                'formal_report': {'status': 'reviewed', 'delivery_id': 'del-final'},
                'blocked_snapshot': {},
                'cleanup': {'status': 'confirmed', 'untracked_remote_applications': 'none'},
            },
        }
        controller = SimpleNamespace(
            task_id='task-ok',
            state=state,
            agents=[_agent('ag-1', 'auth_auditor', 'completed', 'wo-1')],
            working=False,
            exiting=False,
            transcript=Transcript(),
            conversation={'messages': []},
            state_since=10.0,
            dialogue=SimpleNamespace(reply_state_text=''),
            queued_messages=lambda: [],
        )
        vm = build_research_view_model(controller, now=20.0)
        pills = {p.key: p for p in vm.settlement_pills}
        self.assertEqual(pills['goal'].style, 'class:verdict.ok.pill')
        self.assertEqual(pills['report'].style, 'class:verdict.ok.pill')
        self.assertEqual(pills['cleanup'].style, 'class:work.done')

    def test_real_service_observability_exploratory_cancelled_deploying_env_and_deferred_badges(self):
        from pathlib import Path
        import tempfile

        from plumb.kernel import KernelStore, statuses
        from plumb.kernel.records import Task, WorkOrder
        from plumb.persistence.repository import Repository
        from plumb.service.task_health import build_task_observability

        with tempfile.TemporaryDirectory() as tmp:
            repo = Repository(Path(tmp) / 'plumb.sqlite3')
            store = KernelStore(repo)
            store.create_task(Task('task-obs', 'default', 'verify goal', 'scope', 'simulation_only', status=statuses.RUNNING))
            # 1. Zero-attempt waiting exploratory order normally closed after independent Goal verification
            store.create_work_order(WorkOrder(
                work_order_id='wo-exp-0',
                task_id='task-obs',
                expert_id='vuln_ssrf',
                goal='explore optional branch',
                acceptance=('c-opt',),
                status=statuses.CANCELLED,
                wait_reason=(
                    'Exploratory runtime_prerequisite_gap wait closed after independent original-Goal '
                    'verification (wo-9/del-9); branch criteria remain unresolved.'
                ),
            ))
            store.append_event('evt-exp-close', {
                'task_id': 'task-obs',
                'kind': 'exploratory_wait_closed_on_goal_verified',
                'work_order_id': 'wo-exp-0',
            })
            obs1 = build_task_observability(store, 'task-obs')
            self.assertEqual(obs1['progress_axes']['work']['abnormal_cancelled_work_orders'], [])

            # 2. Abnormally cancelled research order MUST be surfaced fail-closed
            store.create_work_order(WorkOrder(
                work_order_id='wo-abn-1',
                task_id='task-obs',
                expert_id='vuln_rce',
                goal='audit rce',
                acceptance=('c-rce',),
                status=statuses.CANCELLED,
            ))
            obs2 = build_task_observability(store, 'task-obs')
            self.assertEqual(obs2['progress_axes']['work']['abnormal_cancelled_work_orders'], ['wo-abn-1'])

            # 3. Normal deploying environment (service_ready=False, blockers=[], needs_reverify=False) must NOT show static-only lock;
            #    dependency_only cleanup must NOT masquerade as owned cleanup; deferred leader_input must NOT show adopted '✓'!
            state = {
                'task_id': 'task-obs',
                'status': 'running',
                'progress_axes': obs1['progress_axes'],
                'settlement': obs1['settlement'],
                'environment': {'status': 'running', 'service_ready': False, 'blockers': []},
                'cleanup_pending': {
                    'blocked': True,
                    'dependency_only': True,
                    'operations': [{'operation_id': 'op-other', 'task_id': 'task-other', 'operation': 'clean'}],
                    'session_ids': ['sess-other'],
                },
                'work_orders_by_status': {'cancelled': ['wo-exp-0']},
                'leader_inputs': [
                    {'input_id': 'msg-def', 'status': 'assessed', 'assessment': {'disposition': 'deferred'}},
                    {'input_id': 'msg-part', 'status': 'assessed', 'assessment': {'disposition': 'partial'}},
                ],
            }
            controller = SimpleNamespace(
                task_id='task-obs',
                state=state,
                agents=[],  # Zero-attempt cancelled order is absent from agents!
                working=True,
                exiting=False,
                transcript=Transcript(),
                conversation={'messages': [
                    {'message_id': 'msg-def', 'role': 'user', 'text': 'later idea'},
                    {'message_id': 'msg-part', 'role': 'user', 'text': 'partial idea'},
                ]},
                state_since=10.0,
                dialogue=SimpleNamespace(reply_state_text=''),
                queued_messages=lambda: [],
            )
            vm = build_research_view_model(controller, now=15.0)
            self.assertEqual(vm.abnormal_cancelled, 0)
            self.assertEqual(vm.stage_locked_reason, '')
            self.assertEqual(vm.cleanup_items, ())
            pills = {p.key: p for p in vm.settlement_pills}
            self.assertIn('其他任务', pills['cleanup'].label)
            self.assertIn('暂缓', vm.causal_badges['msg-def'][0])
            self.assertEqual(vm.causal_badges['msg-def'][1], 'class:state.warn')
            self.assertIn('部分采纳', vm.causal_badges['msg-part'][0])
            repo.close()


class SwarmSlotSchedulerAndMilestoneTest(unittest.TestCase):
    def test_four_slot_hysteresis_3s_dwell_slot_affinity_and_t0_preemption(self):
        sched = SwarmSlotScheduler(max_slots=4, dwell_s=3.0)
        rows_t0 = [
            {'agent_id': f'a{i}', 'name': f'专家{i}', 'status': 'running', 'role': '研究专家', 'work_order_id': f'wo-{i}', 'action': 'run'}
            for i in range(1, 6)
        ]
        slots1, active1, overflow1 = sched.schedule(rows_t0, now=10.0)
        self.assertEqual([s.agent_id for s in slots1], ['a1', 'a2', 'a3', 'a4'])
        self.assertEqual([s.slot_index for s in slots1], [0, 1, 2, 3])
        self.assertEqual(active1, 5)
        self.assertEqual(overflow1, 1)

        # Within 3.0s dwell lease, another T2 agent does NOT cause carousel churn
        rows_t1 = rows_t0 + [
            {'agent_id': 'a0', 'name': '专家0', 'status': 'running', 'role': '研究专家', 'work_order_id': 'wo-0', 'action': 'run'}
        ]
        slots2, _, _ = sched.schedule(rows_t1, now=11.0)
        self.assertEqual([s.agent_id for s in slots2], ['a1', 'a2', 'a3', 'a4'])

        # T0 urgent external_input preempts immediately while keeping unaffected experts at their exact slot indices!
        rows_t2 = list(rows_t0)
        rows_t2[4] = {**rows_t2[4], 'status': 'external_input'}  # a5 becomes T0
        slots3, _, _ = sched.schedule(rows_t2, now=11.5)
        ids3 = [s.agent_id for s in slots3]
        self.assertIn('a5', ids3)
        # Retained agents stay at their original slot indices (zero line-jumping!)
        for s in slots3:
            if s.agent_id in ('a1', 'a2', 'a3'):
                self.assertEqual(s.slot_index, int(s.agent_id[1]) - 1)

    def test_milestone_router_pairs_transient_fault_with_recovery_chip(self):
        router = MilestoneRouter()
        state_fault = {
            'status': 'running',
            'progress_axes': {'work': {'spine_stage': 'static_audited'}},
            'progress': [{'id': 'p1', 'phase': 'provider_retry', 'expert_id': 'auth_auditor', 'work_order_id': 'wo-2'}],
        }
        chips1 = router.update(state_fault, [], now=1700000000.0)
        self.assertTrue(any('阶段推进' in c.text for c in chips1))
        self.assertTrue(any('模型限流' in c.text for c in chips1))

        state_recover = {
            'status': 'running',
            'progress_axes': {'work': {'spine_stage': 'static_audited'}},
            'progress': [{'id': 'p2', 'phase': 'running', 'expert_id': 'auth_auditor', 'work_order_id': 'wo-2'}],
        }
        chips2 = router.update(state_recover, [], now=1700000010.0)
        self.assertTrue(any(c.icon == '✓' and '已恢复' in c.text for c in chips2))

    def test_two_gear_height_formula_and_narrow_40_col_border_integrity(self):
        from plumb.cli.markdown_ft import cell_width

        self.assertFalse(compute_hud_expanded(40, has_active_task=False, user_override=None))
        self.assertTrue(compute_hud_expanded(28, has_active_task=True, user_override=None))
        self.assertFalse(compute_hud_expanded(24, has_active_task=True, user_override=None))
        self.assertTrue(compute_hud_expanded(24, has_active_task=True, user_override=True))
        self.assertFalse(compute_hud_expanded(40, has_active_task=True, user_override=False))

        # Narrow 40-col screen with 2-cell emoji icon (✋) must NEVER overflow right border '│'
        controller = SimpleNamespace(
            task_id='task-n',
            state={'task_id': 'task-n', 'status': 'running'},
            agents=[_agent('ag-1', '认证审计专家长名称', 'external_input', 'wo-1')],
            working=True,
            exiting=False,
            transcript=Transcript(),
            conversation={'messages': []},
            state_since=1.0,
            dialogue=SimpleNamespace(reply_state_text=''),
            queued_messages=lambda: [],
        )
        vm = build_research_view_model(controller, now=5.0)
        lines = render_hud_expanded_lines(vm, width=40)
        self.assertEqual(len(lines), 6)
        for row in lines[1:5]:
            plain = ''.join(t for _s, t in row)
            self.assertEqual(cell_width(plain), 40)
            self.assertTrue(plain.startswith('│') and plain.endswith('│'))

    def test_scheduler_evicts_longest_dwelling_lowest_priority_slot(self):
        sched = SwarmSlotScheduler(max_slots=2, dwell_s=3.0)
        # Slot 0 enters at t=0, Slot 1 enters at t=2 (both T2)
        sched.schedule(
            [{'agent_id': 'old', 'name': '旧专家', 'status': 'running', 'role': '研究专家', 'work_order_id': 'wo-1'}],
            now=0.0,
        )
        sched.schedule(
            [
                {'agent_id': 'old', 'name': '旧专家', 'status': 'running', 'role': '研究专家', 'work_order_id': 'wo-1'},
                {'agent_id': 'new', 'name': '新专家', 'status': 'running', 'role': '研究专家', 'work_order_id': 'wo-2'},
            ],
            now=2.0,
        )
        # Urgent T0 arrives at t=4 -> must evict 'old' (dwelling 4s) and retain 'new' (dwelling 2s)!
        slots, _, _ = sched.schedule(
            [
                {'agent_id': 'old', 'name': '旧专家', 'status': 'running', 'role': '研究专家', 'work_order_id': 'wo-1'},
                {'agent_id': 'new', 'name': '新专家', 'status': 'running', 'role': '研究专家', 'work_order_id': 'wo-2'},
                {'agent_id': 'urg', 'name': '急专家', 'status': 'external_input', 'role': '研究专家', 'work_order_id': 'wo-3'},
            ],
            now=4.0,
        )
        ids = {s.agent_id for s in slots}
        self.assertEqual(ids, {'urg', 'new'})


if __name__ == '__main__':
    unittest.main()
