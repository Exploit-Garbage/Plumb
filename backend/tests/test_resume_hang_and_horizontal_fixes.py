"""Regression tests for /resume historical hang remediation and H1-H9 horizontal hazards."""

import asyncio
import os
from pathlib import Path
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from plumb.cli.card_deck import render_card_deck_lines
from plumb.cli.chat_ui import ChatUICore
from plumb.cli.inspector_drawer import InspectorDrawerState, MAX_ARTIFACT_PREVIEW_CHARS
from plumb.cli.markdown_ft import fragments_plain_text
from plumb.cli.sync_renderer import BEGIN_SYNC, END_SYNC, ProgressiveScrollbackCommitter
from plumb.cli.terminal_chat import ChatController
from plumb.cli.terminal_render import ChatEntry, Transcript
from plumb.executor.app_server_transport import AppServerTransport
from plumb.executor.codex import CodexError
from plumb.kernel.pause import pause_request
from plumb.kernel.records import Session, Task, WorkOrder
from plumb.kernel.store import KernelStore, Stored
from plumb.persistence.dialogue_runtime import fast_forward_dialogue_cursors
from plumb.persistence.dialogue_state import (
    TURNS,
    active_turn,
    conversation_messages,
    conversation_turns,
    frozen_task,
)
from plumb.persistence.evidence_store import EvidenceStore
from plumb.persistence.repository import Repository
from plumb.persistence.session_runtime import (
    append_jsonl_frame,
    fast_forward_stream_cursors,
    peek_jsonl_eof_seq,
)
from plumb.service.facade import build_service
from plumb.workflow.conductor.impact import admission_read_scope, dispatch_guard


class ResumeHangAndHorizontalFixesTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)

    def _make_service(self, ws_dir: Path):
        ws_dir.mkdir(parents=True, exist_ok=True)
        return build_service(
            db_path=ws_dir / 'plumb.db',
            evidence_root=ws_dir / 'evidence',
            executor=SimpleNamespace(),
            product_id='default',
        )

    def test_sqlite_conversation_and_event_partial_indexes_are_used(self):
        repo = Repository(self.root / 'idx.db')
        repo.save('conversation_messages', 'msg-1', {'conversation_id': 'conv-1', 'role': 'user', 'text': 'hi'}, 0)
        repo.save('conversation_messages', 'msg-2', {'conversation_id': 'conv-2', 'role': 'user', 'text': 'other'}, 0)
        repo.save('events', 'evt-1', {'task_id': 'task-1', 'kind': 'host_tool', 'tool': 'plumb_session_read'}, 0)
        repo.save('events', 'evt-2', {'task_id': 'task-1', 'kind': 'host_tool', 'tool': 'plumb_environment_record'}, 0)
        repo.save('events', 'evt-10', {'task_id': 'task-1', 'kind': 'dag_epoch_advanced', 'epoch': 2}, 0)
        repo.save('events', 'evt-11', {'task_id': 'task-1', 'kind': 'session_interrupted', 'session_id': 's-1', 'attempt': 1}, 0)

        store = KernelStore(repo)
        store.save_task(Stored(Task(
            task_id='task-1', product_id='default', goal='audit',
            scope='local', mode='adaptive', status='running',
        ), 0))

        with repo._connect(read_only=True) as db:
            plan_conv = ' '.join(
                str(r[-1])
                for r in db.execute(
                    "EXPLAIN QUERY PLAN SELECT id, body, revision FROM records "
                    "WHERE collection=? AND json_extract(body, '$.conversation_id')=? ORDER BY id",
                    ('conversation_messages', 'conv-1'),
                ).fetchall()
            )
            plan_epoch = ' '.join(
                str(r[-1])
                for r in db.execute(
                    "EXPLAIN QUERY PLAN SELECT id, body, revision FROM records "
                    "WHERE collection='events' AND json_type(body, '$.epoch') IS NOT NULL "
                    "AND json_extract(body, '$.task_id')=? ORDER BY id",
                    ('task-1',),
                ).fetchall()
            )
            plan_tool = ' '.join(
                str(r[-1])
                for r in db.execute(
                    "EXPLAIN QUERY PLAN SELECT id, body, revision FROM records "
                    "WHERE collection='events' AND json_extract(body, '$.kind')='host_tool' "
                    "AND json_extract(body, '$.tool')=? AND json_extract(body, '$.task_id')=? ORDER BY id",
                    ('plumb_environment_record', 'task-1'),
                ).fetchall()
            )
            plan_attempt = ' '.join(
                str(r[-1])
                for r in db.execute(
                    "EXPLAIN QUERY PLAN SELECT id, body, revision FROM records "
                    "WHERE collection='events' AND json_type(body, '$.attempt') IS NOT NULL "
                    "AND json_extract(body, '$.task_id')=? ORDER BY id",
                    ('task-1',),
                ).fetchall()
            )

        self.assertIn('records_conversation_id', plan_conv)
        self.assertIn('records_event_epoch', plan_epoch)
        self.assertIn('records_event_host_tool', plan_tool)
        self.assertIn('records_event_attempt', plan_attempt)

        # Verify exact query results through store & dialogue_state helpers
        self.assertEqual([m[0] for m in conversation_messages(store, 'conv-1')], ['msg-1'])
        self.assertEqual(frozen_task(store, 'task-1')['frozen_goal_epoch'], 2)
        self.assertEqual(
            [e['tool'] for e in store.list_events('task-1', kinds=('host_tool',), tool='plumb_environment_record')],
            ['plumb_environment_record'],
        )
        self.assertEqual([e['attempt'] for e in store.list_events('task-1', has_attempt=True)], [1])

    def test_fast_forward_eof_cursors_and_lazy_expert_hydration_on_resume(self):
        evidence = EvidenceStore(self.root / 'evidence')
        streams_dir = evidence.root / 'task-hist' / 'streams'
        # Write a settled expert stream with a >64KB tail frame to test multi-window tail seek
        exp_path = streams_dir / 'sess-exp-1.jsonl'
        for seq in range(1, 50):
            append_jsonl_frame(evidence.root, exp_path, {
                'seq': seq, 'wall': float(seq), 'kind': 'message', 'event': 'delta', 'text': f'tok-{seq} ',
            })
        append_jsonl_frame(evidence.root, exp_path, {
            'seq': 50, 'wall': 50.0, 'kind': 'message', 'event': 'completed',
            'text': 'Final expert note ' + ('x' * 70_000),
        })
        lead_path = streams_dir / 'sess-lead-1.jsonl'
        append_jsonl_frame(evidence.root, lead_path, {
            'seq': 1, 'wall': 10.0, 'kind': 'message', 'event': 'completed', 'text': 'Lead summary message',
        })

        self.assertEqual(peek_jsonl_eof_seq(exp_path), 50)
        ff = fast_forward_stream_cursors(evidence, 'task-hist', exclude_session_ids=('sess-lead-1',))
        self.assertEqual(ff, {'sess-exp-1': 50})

        # Build a real service and verify /resume skips settled expert JSONL replay until Ctrl+O hydration
        service = self._make_service(self.root / 'workspace')
        service.start(
            goal='Audit service',
            scope='local',
            read_roots=(str(self.root),),
            _task_id='task-hist',
        )
        service.pause('task-hist', source='command_pause')
        conv = service.new_conversation(title='Historical Session')
        cid = conv['conversation_id']
        store = service._store
        service.bind_conversation(cid, 'task-hist')
        store._repo.save('agents', 'agent-lead', {
            'agent_id': 'agent-lead', 'task_id': 'task-hist', 'expert_id': 'conductor',
            'role': 'lead', 'lane': 'conductor', 'status': 'idle', 'agent_dir': str(self.root / 'ag-l'),
        }, 0)
        store._repo.save('agents', 'agent-exp', {
            'agent_id': 'agent-exp', 'task_id': 'task-hist', 'expert_id': 'auth_auditor',
            'role': 'expert', 'lane': 'auth_auditor', 'status': 'idle', 'agent_dir': str(self.root / 'ag-e'),
        }, 0)
        store.save_work_order(Stored(WorkOrder(
            work_order_id='wo-1', task_id='task-hist', goal='Check auth',
            acceptance=('check auth',), expert_id='auth_auditor', status='paused',
        ), 0))
        store.save_session(Stored(Session(
            session_id='sess-lead-1', task_id='task-hist', work_order_id='wo-1',
            role='lead', status='completed', agent_id='agent-lead',
        ), 0))
        store.save_session(Stored(Session(
            session_id='sess-exp-1', task_id='task-hist', work_order_id='wo-1',
            role='expert', status='completed', agent_id='agent-exp',
        ), 0))

        # Copy stream files into service's evidence store
        svc_streams = service._evidence.root / 'task-hist' / 'streams'
        svc_streams.mkdir(parents=True, exist_ok=True)
        (svc_streams / 'sess-exp-1.jsonl').write_bytes(exp_path.read_bytes())
        (svc_streams / 'sess-lead-1.jsonl').write_bytes(lead_path.read_bytes())

        # Also create a settled dialogue stream file and a queued message (pending_reply=True)
        dlg_dir = service._evidence.conversation_path(cid, 'index').parent / 'streams'
        append_jsonl_frame(service._evidence.root, dlg_dir / 'dialogue-1.jsonl', {
            'seq': 7, 'session_id': 'dialogue-1', 'wall': 5.0, 'kind': 'status', 'text': 'completed',
        })
        self.assertEqual(fast_forward_dialogue_cursors(service._evidence, cid), {'dialogue-1': 7})
        service.post_message(cid, 'Unanswered historical question', submission_id='sub-hist-1')

        terminal = SimpleNamespace(
            _service=lambda: service,
            settings=None,
            task_id=None,
            args=SimpleNamespace(workspace=str(self.root / 'workspace'), product='default'),
        )
        ctrl = ChatController(terminal)
        ctrl.resume(cid)

        # 1. Read-only /resume: pending_reply MUST NOT auto-launch background dialogue thread!
        self.assertTrue(ctrl.dialogue.reply_paused)
        self.assertFalse(ctrl.dialogue.working)
        cards = ctrl.pending_cards()
        self.assertTrue(any(c.kind == 'reply_resume' for c in cards))

        # 2. Settled expert stream was fast-forwarded (not replayed on /resume), while Lead stream WAS loaded
        self.assertEqual(ctrl.cursors.get('sess-exp-1'), 50)
        self.assertTrue(ctrl.has_unhydrated_streams('agent-exp'))
        self.assertFalse(any(k.startswith('sess-exp-1:') for k in ctrl.transcript.entries))
        self.assertTrue(any(k.startswith('sess-lead-1:') for k in ctrl.transcript.entries))
        self.assertGreater(ctrl.synced_repo_version_for(cid), 0)

        # 3. Inspecting agent-exp in InspectorDrawer lazily hydrates sess-exp-1 on demand!
        drawer = InspectorDrawerState(ctrl)
        drawer.open_drawer(section='experts', agent_id='agent-exp')
        drawer.refresh(detail_width=80)
        self.assertFalse(ctrl.has_unhydrated_streams('agent-exp'))
        self.assertTrue(any(k.startswith('sess-exp-1:') for k in ctrl.transcript.entries))

    def test_keyboard_pause_source_and_three_step_ctrl_c_honest_local_detach(self):
        # H3: 'keyboard_pause' must be registered in kernel/pause.py:_SOURCES
        req = pause_request('task-1', 'keyboard_pause', 123.0)
        self.assertEqual(req['by'], 'operator')
        self.assertEqual(req['disposition'], 'paused')

        pause_calls = []
        service = SimpleNamespace(
            pause=lambda tid, **kw: (
                pause_calls.append((tid, kw.get('source')))
                or {
                    'task_id': tid,
                    'status': 'pausing',
                    'cleanup_pending': {
                        'blocked': True,
                        'operations': [{'operation_id': 'op-hung-99', 'operation': 'ssh stop', 'cleanup_confirmed': False}],
                        'session_ids': [],
                    },
                }
            ),
            open_conversation=lambda cid: {'conversation_id': cid, 'task_id': 'task-1', 'messages': []},
            cancel_conversation_response=lambda *a, **kw: {'cancel_requested': False},
            pending_interaction_cards=lambda *a, **kw: (),
        )
        terminal = SimpleNamespace(
            _service=lambda: service,
            settings=None,
            args=SimpleNamespace(workspace=str(self.root), product='default'),
        )
        ctrl = ChatController(terminal)
        ctrl.conversation = {'conversation_id': 'conv-1', 'task_id': 'task-1', 'messages': []}
        ctrl.state = {'task_id': 'task-1', 'status': 'running'}
        core = ChatUICore(ctrl)

        # Ctrl+C -> P (confirm_pause) must succeed cleanly
        self.assertEqual(core.handle_ctrl_c(), 'bar_opened')
        self.assertEqual(core.confirm_pause(), 'paused')
        self.assertEqual(pause_calls[-1], ('task-1', 'keyboard_pause'))

        # Simulate hung worker during exit cleanup gate -> 3rd Ctrl+C detaches honestly with exit_code=1
        ctrl.state = {
            'task_id': 'task-1',
            'status': 'pausing',
            'cleanup_pending': {
                'blocked': True,
                'operations': [{'operation_id': 'op-hung-99', 'operation': 'ssh stop', 'cleanup_confirmed': False}],
                'session_ids': [],
            },
        }
        ctrl.worker = object()  # Hung worker keeps ready_to_exit False
        self.assertEqual(core.handle_ctrl_c(), 'bar_opened')
        self.assertEqual(core.handle_ctrl_c(), 'exiting')
        self.assertTrue(core.deck.cleanup_gate_active)
        self.assertFalse(ctrl.ready_to_exit)

        # Cleanup gate UI explicitly documents the 3rd Ctrl+C honest detach option
        gate_text = fragments_plain_text(render_card_deck_lines(core.deck, core.view_model(now=5.0), width=92))
        self.assertIn('Ctrl+C', gate_text)

        # 3rd Ctrl+C detaches local UI WITHOUT fabricating cleanup_confirmed=True
        self.assertEqual(core.handle_ctrl_c(), 'force_detached')
        self.assertTrue(ctrl.force_detached_exit)
        self.assertTrue(ctrl.ready_to_exit)
        self.assertEqual(ctrl.exit_code, 1)
        self.assertEqual(ctrl.state['status'], 'pausing')
        self.assertIn('op-hung-99', ctrl.exit_message)
        self.assertIn('cleanup_confirmed=False', ctrl.exit_message)

    def test_zero_sqlite_render_ticks_hud_vm_cache_and_large_scrollback_folding(self):
        card_queries = []
        service = SimpleNamespace(
            pending_interaction_cards=lambda *a, **kw: (card_queries.append(1) or ()),
        )
        terminal = SimpleNamespace(
            _service=lambda: service,
            settings=None,
            args=SimpleNamespace(workspace=str(self.root), product='default'),
        )
        ctrl = ChatController(terminal)
        ctrl.conversation = {'conversation_id': 'conv-1', 'task_id': None, 'messages': []}
        core = ChatUICore(ctrl)
        core.banner_printed = True

        # Switch to a new Transcript with >600 lines of historical conversation
        new_transcript = Transcript()
        for idx in range(180):
            new_transcript.message({
                'message_id': f'msg-{idx}',
                'role': 'user' if idx % 2 == 0 else 'assistant',
                'text': f'Message block {idx}\n\nDetail paragraph A\n\nDetail paragraph B',
                'created_at': float(idx),
                'content_format': 'plain_text',
            })
        ctrl.transcript = new_transcript
        ctrl.poll_version += 1

        commits = core.collect_scrollback_and_tail(cols=80, rows=30, now=1.0)
        self.assertLessEqual(len(commits), core.MAX_HISTORICAL_COMMIT_LINES + 2)
        self.assertIn('已折叠更早的', fragments_plain_text(commits[:2]))
        initial_queries = len(card_queries)
        self.assertEqual(initial_queries, 1)

        # 10 consecutive render ticks + HUD height/fragments/footer checks must perform ZERO pending_cards queries
        # and ZERO _public_body re-parses on finalized entries!
        for tick in range(10):
            core.collect_scrollback_and_tail(cols=80, rows=30, now=2.0 + tick * 0.12)
            core.hud_height(30)
            core.hud_fragments(80, 30)
            core.footer_hint_fragments(80, rows=30)
        self.assertEqual(len(card_queries), 1)

        # ProgressiveScrollbackCommitter skips _public_body when finalized entry version is unchanged
        committer = ProgressiveScrollbackCommitter()
        entry = ChatEntry(
            key='asst-1', role='assistant',
            text='{"progress_narrative": "Initial plan", "next_work_orders": []}',
            created_at=10.0, label='Plumb', kind='message', streaming=False, version=3,
        )
        committer.collect([entry], width=80)
        with patch.object(committer, '_public_body', side_effect=AssertionError('must not re-parse finalized entry')):
            c2, l2 = committer.collect([entry], width=80)
            self.assertEqual(c2, [])
            self.assertEqual(l2, [])

    def test_transcript_bulk_ingest_frames_and_inspector_large_preview_cap(self):
        transcript = Transcript()
        frames = [
            {'session_id': 's-1', 'seq': 1, 'wall': 1.0, 'kind': 'message', 'item_id': 'it-1',
             'turn_id': 't-1', 'event': 'started', 'text': ''},
            *[
                {'session_id': 's-1', 'seq': i, 'wall': 1.0 + i * 0.001, 'kind': 'message',
                 'item_id': 'it-1', 'turn_id': 't-1', 'event': 'delta', 'text': 'ab'}
                for i in range(2, 1502)
            ],
            {'session_id': 's-1', 'seq': 1502, 'wall': 3.0, 'kind': 'status', 'turn_id': 't-1',
             'event': 'completed', 'text': 'completed'},
        ]
        transcript.ingest_frames(frames)
        rendered_entry = transcript.get_entry('s-1:it-1')
        self.assertIsNotNone(rendered_entry)
        self.assertEqual(len(rendered_entry.text), 3000)
        self.assertFalse(rendered_entry.streaming)
        self.assertEqual(rendered_entry.stream_outcome, 'turn_completed')

        # InspectorDrawer truncates multi-hundred-KB artifact preview while keeping raw payload intact for export
        big_text = 'A' * (MAX_ARTIFACT_PREVIEW_CHARS + 25_000)
        report_calls = []
        service = SimpleNamespace(
            agent_artifact=lambda tid, aid, ref: {'content': big_text, 'media_type': 'text/plain'},
            report=lambda tid, **kw: (
                report_calls.append(kw.get('materialize_packages'))
                or {'task_id': tid, 'status': 'paused', 'work_orders_by_status': {}}
            ),
        )
        terminal = SimpleNamespace(
            _service=lambda: service, settings=None,
            args=SimpleNamespace(workspace=str(self.root), product='default'),
        )
        ctrl = ChatController(terminal)
        ctrl.conversation = {'conversation_id': 'conv-1', 'task_id': 'task-1', 'messages': []}
        drawer = InspectorDrawerState(ctrl)
        drawer.open_drawer(section='artifacts')
        drawer.selected_agent_id = 'ag-1'
        drawer.open_artifact({'reference': 'big.txt', 'name': 'big.txt', 'status': 'accepted', 'agent_id': 'ag-1'})
        self.assertIsNotNone(drawer.artifact_preview)
        self.assertIn('预览已截断', drawer.artifact_preview[1])
        self.assertEqual(len(drawer.artifact_preview[2]), len(big_text))

        # Streaming token deltas (transcript.revision++) MUST NOT invalidate cached report view!
        drawer.select_section('report')
        drawer.refresh(detail_width=80)
        ctrl.transcript.revision += 50
        drawer.refresh(detail_width=80)
        self.assertEqual(report_calls, [False])

    def test_orphaned_dialogue_turn_and_orphaned_running_task_continue_and_pause_recovery(self):
        service = self._make_service(self.root / 'orphan_ws')
        started = service.start(
            goal='Audit target auth',
            scope='local',
            read_roots=(str(self.root),),
        )
        task_id = started['task_id']
        conv = service.new_conversation(title='Orphaned Run')
        cid = conv['conversation_id']
        service.bind_conversation(cid, task_id)

        # 1. Simulate an orphaned unstarted 'claimed' dialogue turn left by a crashed terminal
        msg = service.post_message(cid, 'Status check?', submission_id='sub-orphan-1')
        with service._store.transaction() as tx:
            tx._repo.save(TURNS, 'dialogue-99', {
                'turn_id': 'dialogue-99', 'conversation_id': cid, 'product_id': 'default',
                'task_id': task_id, 'message_ids': [msg['message_id']],
                'task_revision': 1, 'goal_epoch': None, 'status': 'claimed',
                'created_at': 1.0, 'updated_at': 1.0, 'reply_id': 'msg-999',
                'output': None, 'error': None, 'cleanup_confirmed': None,
                'owner_id': 'dead-cli', 'cancel_requested': False,
            }, 0)
        self.assertIsNotNone(active_turn(service._store, cid))

        # 2. Simulate an orphaned RUNNING task with zombie 'running' dispatch-1 and dead SESSION_RUNNING
        # (with confirmed process-finished receipt and free flock)
        zombie_disp_id = service._ids.mint('dispatch')
        service._store._repo.save('dispatch_requests', zombie_disp_id, {
            'invocation_id': zombie_disp_id, 'task_id': task_id, 'product_id': 'default',
            'mode': 'adaptive', 'options': {}, 'status': 'running', 'simulation': True,
        }, 0)
        wo = WorkOrder(
            work_order_id='wo-orphan-1', task_id=task_id, goal='Analyze target',
            acceptance=('analyze',), expert_id='surface_mapper', status='running',
        )
        service._store.save_work_order(Stored(wo, 0))
        service._store.save_session(Stored(Session(
            session_id='sess-orphan-1', task_id=task_id, work_order_id=wo.work_order_id,
            role='analysis', status='running', lease_expires_at=0.0,
        ), 0))
        service._evidence.put(
            task_id,
            'sess-orphan-1-process-finished',
            b'{"cleanup_confirmed": true, "event": "finished"}',
            kind='runtime',
        )

        # Calling request_conversation_action('continue') must reconcile BOTH the unstarted dialogue turn
        # AND the orphaned RUNNING task + zombie dispatch-1 so a fresh 'queued' dispatch is created!
        act_res = service.request_conversation_action(
            cid,
            action='continue',
            settings={'read_roots': [str(self.root)]},
        )
        self.assertEqual(act_res['status'], 'applied', act_res)
        self.assertIsNone(active_turn(service._store, cid))
        old_dispatch = service._store._repo.load('dispatch_requests', zombie_disp_id)[0]
        self.assertEqual(old_dispatch['status'], 'interrupted')
        enqueued = service.enqueue_conversation_action(act_res['action_id'])
        self.assertEqual(enqueued['status'], 'queued')
        self.assertNotEqual(enqueued['invocation_id'], zombie_disp_id)

        # 3. Redline 2 check: if an uncleaned lab_operation exists (cleanup_confirmed=False),
        # orphaned RUNNING continuation MUST refuse to resume and fence honestly!
        service._store._repo.save('lab_operations', 'labop-unclean-1', {
            'operation_id': 'labop-unclean-1',
            'task_id': task_id,
            'cleanup_confirmed': False,
            'status': 'running',
        }, 0)
        zombie_disp_2 = service._ids.mint('dispatch')
        service._store._repo.save('dispatch_requests', zombie_disp_2, {
            'invocation_id': zombie_disp_2, 'task_id': task_id, 'product_id': 'default',
            'mode': 'adaptive', 'options': {}, 'status': 'running', 'simulation': True,
        }, 0)
        with self.assertRaises(ValueError):
            service.continue_task(task_id)
        fenced_task = service._store.load_task(task_id).record
        self.assertIn(fenced_task.status, ('pausing', 'cancelling'))
        unclean_op = service._store._repo.load('lab_operations', 'labop-unclean-1')[0]
        self.assertIs(unclean_op['cleanup_confirmed'], False)

    def test_dialogue_waiting_backoff_stops_infinite_1hz_thread_storm(self):
        service = SimpleNamespace(
            open_conversation=lambda cid: {
                'conversation_id': cid, 'task_id': 'task-1', 'pending_reply': True,
                'response_status': 'queued', 'messages': [],
            },
            conversation_stream=lambda cid, cursors=None: {'events': [], 'cursors': {}},
            pending_interaction_cards=lambda *a, **kw: (),
        )
        terminal = SimpleNamespace(
            _service=lambda: service, settings=None,
            args=SimpleNamespace(workspace=str(self.root), product='default'),
        )
        ctrl = ChatController(terminal)
        ctrl.conversation = {
            'conversation_id': 'conv-wait', 'task_id': 'task-1',
            'pending_reply': True, 'response_status': 'queued', 'messages': [],
        }
        for _ in range(3):
            ctrl.dialogue.result = {'status': 'waiting', 'reason': 'Waiting for active research Lead.'}
            ctrl.dialogue.error = None
            ctrl.dialogue._settled(service)
        # After 3 waiting attempts with no live local worker, auto-retry pauses cleanly instead of spinning at 1Hz!
        self.assertTrue(ctrl.dialogue.retry_required)
        self.assertTrue(ctrl.dialogue.reply_paused)

    def test_write_scrollback_always_closes_dec2026_on_error_and_app_server_write_times_out(self):
        # 1. AppServerTransport.write must time out cleanly instead of hanging forever on a full pipe
        r_fd, w_fd = os.pipe()
        self.addCleanup(lambda: os.close(r_fd))
        stdin_file = os.fdopen(w_fd, 'wb', buffering=0)
        self.addCleanup(stdin_file.close)
        transport = AppServerTransport((), SimpleNamespace(session_dir=str(self.root), resource_lock_fd=None))
        transport.process = SimpleNamespace(stdin=stdin_file)
        with self.assertRaises(CodexError):
            transport.write({'blob': 'X' * (2 * 1024 * 1024)}, timeout=0.6)

        # 2. _write_scrollback_sync MUST always emit END_SYNC in finally even on BlockingIOError / exception,
        # and chunk large scrollback commits across slices
        events = []

        class _Filter:
            def __init__(self, fn=lambda: True):
                self.fn = fn
            def __and__(self, other):
                return _Filter(lambda: self.fn() and other.fn())
            def __or__(self, other):
                return _Filter(lambda: self.fn() or other.fn())

        class _Hook:
            def __iadd__(self, _cb):
                return self

        class _Buf:
            def __init__(self):
                self.text = ''
                self.cursor_position = 0
                self.complete_state = None
                self.on_text_changed = _Hook()
            def reset(self):
                self.text = ''
            def append_to_history(self):
                pass

        class _TA:
            def __init__(self, **_kw):
                self.buffer = _Buf()
            @property
            def text(self):
                return self.buffer.text
            @text.setter
            def text(self, v):
                self.buffer.text = v

        class _KB:
            def add(self, *_k, filter=None):
                return lambda fn: fn

        class _Out:
            def get_size(self):
                return SimpleNamespace(rows=30, columns=80)
            def write_raw(self, data):
                events.append(('raw', data))
            def flush(self):
                events.append(('flush', None))

        class _Rend:
            full_screen = False
            def erase(self, leave_alternate_screen=True):
                events.append(('erase', leave_alternate_screen))
            def reset(self):
                events.append(('reset', None))

        class _App:
            def __init__(self, **kw):
                self.output = _Out()
                self.renderer = _Rend()
                self.style = kw.get('style')
                self.color_depth = kw.get('color_depth')
                self.input = SimpleNamespace()
                self.is_done = False
                self.layout = SimpleNamespace(focus=lambda _e: None, has_focus=lambda _e: True)
            def _redraw(self):
                events.append(('redraw', None))
            def invalidate(self):
                pass

        def _boom_print(*_a, **_kw):
            raise BlockingIOError('PTY buffer full')

        pt_modules = {
            'prompt_toolkit': SimpleNamespace(),
            'prompt_toolkit.application': SimpleNamespace(Application=_App),
            'prompt_toolkit.completion': SimpleNamespace(Completer=object, Completion=object),
            'prompt_toolkit.filters': SimpleNamespace(Condition=_Filter, has_focus=lambda _e: _Filter()),
            'prompt_toolkit.history': SimpleNamespace(InMemoryHistory=lambda: object()),
            'prompt_toolkit.key_binding': SimpleNamespace(KeyBindings=_KB),
            'prompt_toolkit.layout': SimpleNamespace(
                ConditionalContainer=lambda content, filter=None: SimpleNamespace(content=content),
                Float=lambda **kw: SimpleNamespace(**kw),
                FloatContainer=lambda **kw: SimpleNamespace(**kw),
                HSplit=lambda c: SimpleNamespace(children=c),
                Layout=lambda container, focused_element=None: SimpleNamespace(container=container),
                VSplit=lambda c: SimpleNamespace(children=c),
                Window=lambda *a, **kw: SimpleNamespace(),
            ),
            'prompt_toolkit.layout.controls': SimpleNamespace(
                FormattedTextControl=type('FTC', (), {'__init__': lambda self, *a, **kw: None}),
            ),
            'prompt_toolkit.layout.menus': SimpleNamespace(CompletionsMenu=lambda **kw: SimpleNamespace()),
            'prompt_toolkit.output.color_depth': SimpleNamespace(
                ColorDepth=SimpleNamespace(DEPTH_24_BIT='24', DEPTH_8_BIT='8', DEPTH_4_BIT='4', DEPTH_1_BIT='1'),
            ),
            'prompt_toolkit.renderer': SimpleNamespace(print_formatted_text=_boom_print),
            'prompt_toolkit.styles': SimpleNamespace(Style=SimpleNamespace(from_dict=lambda d: d)),
            'prompt_toolkit.widgets': SimpleNamespace(TextArea=_TA),
        }

        with patch.dict(sys.modules, pt_modules):
            sys.modules.pop('plumb.cli.composer', None)
            from plumb.cli.chat_ui import ChatUI

            ctrl = ChatController(SimpleNamespace(
                _service=lambda: SimpleNamespace(pending_interaction_cards=lambda *a, **kw: ()),
                settings=None,
                args=SimpleNamespace(workspace=str(self.root), product='default'),
            ))
            ui = ChatUI(ctrl)
            asyncio.run(ui._write_scrollback_sync([[('class:text.primary', 'line 1')]]))
            self.assertEqual(events[0], ('raw', BEGIN_SYNC))
            self.assertIn(('raw', END_SYNC), events)

    def test_admission_read_scope_preserves_exact_dispatch_guard_decisions(self):
        repo = Repository(self.root / 'adm.db')
        store = KernelStore(repo)
        store.save_task(Stored(Task(
            task_id='task-a', product_id='default', goal='g',
            scope='local', mode='adaptive', status='running',
        ), 0))
        wo1 = WorkOrder(
            work_order_id='wo-a1', task_id='task-a', goal='g1',
            acceptance=('g1',), expert_id='surface_mapper', status='pending',
        )
        wo2 = WorkOrder(
            work_order_id='wo-a2', task_id='task-a', goal='g2',
            acceptance=('g2',), expert_id='auth_auditor', status='pending',
        )
        store.save_work_order(Stored(wo1, 0))
        store.save_work_order(Stored(wo2, 0))

        uncached = (dispatch_guard(store, wo1), dispatch_guard(store, wo2))
        with admission_read_scope(store, 'task-a'):
            scoped = (dispatch_guard(store, wo1), dispatch_guard(store, wo2))
        self.assertEqual(scoped, uncached)

    def test_redline4_environment_invalidation_on_orphaned_pause_and_local_detach_continue(self):
        from plumb.contracts.environment import COLLECTION as ENV_COLLECTION, environment_for

        service = self._make_service(self.root / 'redline4_ws')
        started = service.start(
            goal='Audit target service',
            scope='local',
            read_roots=(str(self.root),),
        )
        task_id = started['task_id']
        store = service._store

        def _seed_ready_env():
            loaded_task = store.load_task(task_id)
            if loaded_task is not None and loaded_task.record.status != 'running':
                store.save_task(Stored(loaded_task.record.with_status('running'), loaded_task.revision))
            existing = store._repo.load(ENV_COLLECTION, task_id)
            rev = existing[1] if existing else 0
            store._repo.save(ENV_COLLECTION, task_id, {
                'task_id': task_id,
                'stage': 'readiness',
                'status': 'ready',
                'generation': 1,
                'material_generation': 1,
                'material': None,
                'plan': None,
                'plan_work_order_id': None,
                'verification': {'status': 'ready', 'generation': 1, 'checks': [], 'evidence_ids': []},
                'material_ready': True,
                'material_preparation': None,
                'compatibility': None,
                'deployment_failure': None,
                'evidence_ids': [],
                'blockers': [],
                'needs_reverify': False,
            }, rev)

        # Case A: Orphaned environment-changing expert session (deployment_engineer) + service.pause() -> takeover(resume=False)
        _seed_ready_env()
        wo_mut1 = WorkOrder(
            work_order_id='wo-mut-1', task_id=task_id, goal='Adjust container env',
            acceptance=('deploy',), expert_id='deployment_engineer', status='running',
        )
        store.save_work_order(Stored(wo_mut1, 0))
        store.save_session(Stored(Session(
            session_id='sess-mut-1', task_id=task_id, work_order_id='wo-mut-1',
            role='expert', status='running', lease_expires_at=0.0,
        ), 0))
        service._evidence.put(
            task_id, 'sess-mut-1-process-finished',
            b'{"cleanup_confirmed": true, "event": "finished"}', kind='runtime',
        )

        paused = service.pause(task_id, source='keyboard_pause')
        self.assertEqual(paused['status'], 'paused')
        env_after_pause = environment_for(store, task_id)
        self.assertTrue(env_after_pause.get('needs_reverify'))
        self.assertNotEqual(env_after_pause.get('status'), 'ready')

        # Resume back to RUNNING, re-seed ready environment, and test 3rd-Ctrl+C detach_local_exit -> continue_task
        service.continue_task(task_id)
        _seed_ready_env()
        wo_mut2 = WorkOrder(
            work_order_id='wo-mut-2', task_id=task_id, goal='Repair runtime config',
            acceptance=('repair',), expert_id='env_doctor', status='running',
        )
        store.save_work_order(Stored(wo_mut2, 0))
        store.save_session(Stored(Session(
            session_id='sess-mut-2', task_id=task_id, work_order_id='wo-mut-2',
            role='expert', status='running', lease_expires_at=0.0,
        ), 0))
        service._evidence.put(
            task_id, 'sess-mut-2-process-finished',
            b'{"cleanup_confirmed": true, "event": "finished"}', kind='runtime',
        )

        ctrl = ChatController(SimpleNamespace(
            _service=lambda: service,
            settings=None,
            args=SimpleNamespace(workspace=str(self.root / 'redline4_ws'), product='default'),
        ))
        ctrl.conversation = {'conversation_id': 'conv-r4', 'task_id': task_id, 'messages': []}
        ctrl.state = {'task_id': task_id, 'status': 'running'}
        ctrl.detach_local_exit()
        self.assertEqual(store.load_task(task_id).record.status, 'pausing')
        env_after_detach = environment_for(store, task_id)
        self.assertTrue(env_after_detach.get('needs_reverify'))
        self.assertNotEqual(env_after_detach.get('status'), 'ready')

        service.continue_task(task_id)
        env_after_continue = environment_for(store, task_id)
        self.assertTrue(env_after_continue.get('needs_reverify'))
        self.assertNotEqual(env_after_continue.get('status'), 'ready')

    def test_ui_nonblocking_under_held_io_lock_busy_input_preservation_and_hydrate_guards(self):
        import threading
        import time

        from plumb.persistence.session_runtime import _CACHE_LOCK, _JSONL_OFFSET_CACHE

        # 1. Composable has_epoch + has_attempt & malformed trailing line in peek_jsonl_eof_seq
        repo = Repository(self.root / 'comp.db')
        repo.save('events', 'evt-both', {'task_id': 't1', 'kind': 'x', 'epoch': 1, 'attempt': 2}, 0)
        repo.save('events', 'evt-epoch-only', {'task_id': 't1', 'kind': 'x', 'epoch': 1}, 0)
        store = KernelStore(repo)
        both = store.list_events('t1', has_epoch=True, has_attempt=True)
        self.assertEqual([row['attempt'] for row in both], [2])

        malformed_tail = self.root / 'malformed_tail.jsonl'
        malformed_tail.write_bytes(
            b'{"seq": 9, "kind": "message", "text": "ok"}\n'
            b'{"not_seq": true}\n'
        )
        self.assertEqual(peek_jsonl_eof_seq(malformed_tail), 9)
        with _CACHE_LOCK:
            self.assertNotIn((str(malformed_tail), 9), _JSONL_OFFSET_CACHE)

        # 2. hydrate_agent_streams preserves unhydrated sessions on transient error & mismatched expected_task_id
        stream_attempts = {'n': 0}

        def _flaky_stream(tid, cursors=None, only_session_ids=None):
            stream_attempts['n'] += 1
            if stream_attempts['n'] == 1:
                raise RuntimeError('transient disk error')
            return {
                'events': [{'session_id': 's-lazy', 'seq': 1, 'wall': 1.0, 'kind': 'message', 'text': 'hydrated'}],
                'cursors': {'s-lazy': 1},
            }

        ctrl = ChatController(SimpleNamespace(
            _service=lambda: SimpleNamespace(
                stream=_flaky_stream,
                pending_interaction_cards=lambda *a, **kw: (),
            ),
            settings=None,
            args=SimpleNamespace(workspace=str(self.root), product='default'),
        ))
        ctrl.conversation = {'conversation_id': 'c-1', 'task_id': 'task-live', 'messages': []}
        ctrl._unhydrated_agent_sessions = {'ag-1': {'s-lazy'}}

        self.assertFalse(ctrl.hydrate_agent_streams('ag-1', expected_task_id='task-stale'))
        self.assertTrue(ctrl.has_unhydrated_streams('ag-1'))
        self.assertFalse(ctrl.hydrate_agent_streams('ag-1', expected_task_id='task-live'))
        self.assertTrue(ctrl.has_unhydrated_streams('ag-1'))
        self.assertTrue(ctrl.hydrate_agent_streams('ag-1', expected_task_id='task-live'))
        self.assertFalse(ctrl.has_unhydrated_streams('ag-1'))

        # 3. Main asyncio thread render ticks, fast UI commands, busy preservation, and detach timeout
        lock_ready = threading.Event()
        release_lock = threading.Event()

        def _hold_io_lock():
            with ctrl._io_lock:
                lock_ready.set()
                release_lock.wait(timeout=5.0)

        holder = threading.Thread(target=_hold_io_lock, daemon=True)
        holder.start()
        self.addCleanup(release_lock.set)
        self.assertTrue(lock_ready.wait(timeout=2.0))

        # notice() bumps poll_version while _io_lock is held by background worker
        ctrl.notice('background busy')
        self.assertFalse(ctrl.try_poll())

        class _Filter:
            def __init__(self, fn=lambda: True):
                self.fn = fn
            def __and__(self, other):
                return _Filter(lambda: self.fn() and other.fn())
            def __or__(self, other):
                return _Filter(lambda: self.fn() or other.fn())

        class _Hook:
            def __iadd__(self, _cb):
                return self

        class _Buf:
            def __init__(self):
                self.text = ''
                self.cursor_position = 0
                self.complete_state = None
                self.on_text_changed = _Hook()
            def reset(self):
                self.text = ''
            def append_to_history(self):
                pass

        class _TA:
            def __init__(self, **_kw):
                self.buffer = _Buf()
            @property
            def text(self):
                return self.buffer.text
            @text.setter
            def text(self, v):
                self.buffer.text = v

        handlers = []

        class _KB:
            def add(self, *keys, filter=None):
                def _reg(fn):
                    handlers.append((keys, fn))
                    return fn
                return _reg

        class _App:
            def __init__(self, **kw):
                self.output = SimpleNamespace(
                    get_size=lambda: SimpleNamespace(rows=30, columns=80),
                    write_raw=lambda _d: None,
                    flush=lambda: None,
                )
                self.renderer = SimpleNamespace(full_screen=False, erase=lambda **_k: None, reset=lambda: None)
                self.style = kw.get('style')
                self.color_depth = kw.get('color_depth')
                self.input = SimpleNamespace()
                self.is_done = False
                self.layout = SimpleNamespace(focus=lambda _e: None, has_focus=lambda _e: True)
            def _redraw(self):
                pass
            def invalidate(self):
                pass

        pt_modules = {
            'prompt_toolkit': SimpleNamespace(),
            'prompt_toolkit.application': SimpleNamespace(Application=_App),
            'prompt_toolkit.completion': SimpleNamespace(Completer=object, Completion=object),
            'prompt_toolkit.filters': SimpleNamespace(Condition=_Filter, has_focus=lambda _e: _Filter()),
            'prompt_toolkit.history': SimpleNamespace(InMemoryHistory=lambda: object()),
            'prompt_toolkit.key_binding': SimpleNamespace(KeyBindings=_KB),
            'prompt_toolkit.layout': SimpleNamespace(
                ConditionalContainer=lambda content, filter=None: SimpleNamespace(content=content),
                Float=lambda **kw: SimpleNamespace(**kw),
                FloatContainer=lambda **kw: SimpleNamespace(**kw),
                HSplit=lambda c: SimpleNamespace(children=c),
                Layout=lambda container, focused_element=None: SimpleNamespace(container=container),
                VSplit=lambda c: SimpleNamespace(children=c),
                Window=lambda *a, **kw: SimpleNamespace(),
            ),
            'prompt_toolkit.layout.controls': SimpleNamespace(
                FormattedTextControl=type('FTC', (), {'__init__': lambda self, *a, **kw: None}),
            ),
            'prompt_toolkit.layout.menus': SimpleNamespace(CompletionsMenu=lambda **kw: SimpleNamespace()),
            'prompt_toolkit.output.color_depth': SimpleNamespace(
                ColorDepth=SimpleNamespace(DEPTH_24_BIT='24', DEPTH_8_BIT='8', DEPTH_4_BIT='4', DEPTH_1_BIT='1'),
            ),
            'prompt_toolkit.renderer': SimpleNamespace(print_formatted_text=lambda *a, **kw: None),
            'prompt_toolkit.styles': SimpleNamespace(Style=SimpleNamespace(from_dict=lambda d: d)),
            'prompt_toolkit.widgets': SimpleNamespace(TextArea=_TA),
        }

        with patch.dict(sys.modules, pt_modules):
            sys.modules.pop('plumb.cli.composer', None)
            from plumb.cli.chat_ui import ChatUI

            ui = ChatUI(ctrl)
            t0 = time.monotonic()
            ui.core.collect_scrollback_and_tail(cols=80, rows=30)
            # Fast /report command must not block on held _io_lock!
            ui.input.text = '/report'
            ui._submit_composer()
            elapsed = time.monotonic() - t0
            self.assertLess(elapsed, 0.1)
            self.assertTrue(ui.core.inspector.open)
            self.assertEqual(ui.core.inspector.section, 'report')
            ui._close_inspector()

            # While _exit_cleanup_inflight is True, _needs_lifecycle_poll must be False
            ctrl.exiting = True
            ctrl._exit_cleanup_inflight = True
            self.assertFalse(ui._needs_lifecycle_poll())
            ctrl._exit_cleanup_inflight = False
            ctrl.exiting = False

            # When _ui_action_busy is True, _submit_composer preserves draft & edit_id, and picker stays intact!
            ui._ui_action_busy = True
            ui.core.ui_busy_label = '正在打开历史会话'
            ui.input.text = 'unsent important draft'
            ui.composer.edit_id = 'msg-q1'
            ui._submit_composer()
            self.assertEqual(ui.input.text, 'unsent important draft')
            self.assertEqual(ui.composer.edit_id, 'msg-q1')

            ui.core.deck.open_resume_picker([{'conversation_id': 'conv-2', 'title': 'Old'}])
            deck_enter_fns = [fn for keys, fn in handlers if keys == ('enter',) and fn.__name__ == '_deck_enter']
            self.assertEqual(len(deck_enter_fns), 1)
            deck_enter_fns[0](SimpleNamespace())
            self.assertEqual(len(ui.core.deck.resume_items), 1)
            self.assertTrue(ui.core.deck.focused)

            # reset_for_context resets inspector selection & caches
            ui.core.inspector.selected_agent_id = 'ag-old'
            ui.core.inspector._async_report_cache = (('task-old', 1), [{'key': 'r', 'markdown': 'old'}])
            ui.core.reset_for_context()
            self.assertIsNone(ui.core.inspector.selected_agent_id)
            self.assertIsNone(ui.core.inspector._async_report_cache)

        release_lock.set()
        holder.join(timeout=1.0)

        # 4. Contended SQLite write transaction must NOT block detach_local_exit for 30s!
        tx_held = threading.Event()
        tx_release = threading.Event()
        store.save_task(Stored(Task(
            task_id='task-lock', product_id='default', goal='g',
            scope='local', mode='adaptive', status='running',
        ), 0))

        def _hold_sqlite_tx():
            with store.transaction() as tx:
                tx.save_task(Stored(Task(
                    task_id='task-lock', product_id='default', goal='g',
                    scope='local', mode='adaptive', status='running',
                ), 1))
                tx_held.set()
                tx_release.wait(timeout=5.0)

        tx_thread = threading.Thread(target=_hold_sqlite_tx, daemon=True)
        tx_thread.start()
        self.addCleanup(tx_release.set)
        self.assertTrue(tx_held.wait(timeout=2.0))

        ctrl_locked = ChatController(SimpleNamespace(
            _service=lambda: SimpleNamespace(_store=store),
            settings=None,
            args=SimpleNamespace(workspace=str(self.root), product='default'),
        ))
        ctrl_locked.conversation = {'conversation_id': 'c-lock', 'task_id': 'task-lock', 'messages': []}
        ctrl_locked.state = {'task_id': 'task-lock', 'status': 'running'}
        t_det = time.monotonic()
        ctrl_locked.detach_local_exit()
        self.assertLess(time.monotonic() - t_det, 0.6)
        self.assertTrue(ctrl_locked.force_detached_exit)
        self.assertEqual(ctrl_locked.exit_code, 1)
        tx_release.set()
        tx_thread.join(timeout=1.0)


if __name__ == '__main__':
    unittest.main()
