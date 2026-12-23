"""Tests for Layer 1-3: ui_stream contracts, repo/JSONL wakeups, native_text_v3, and external_input."""

import ast
import asyncio
from pathlib import Path
import tempfile
import threading
import unittest

from plumb.contracts.ui_stream import (
    NATIVE_TEXT_FORMATS,
    RESPONSE_FORMAT_NATIVE_V2,
    RESPONSE_FORMAT_NATIVE_V3,
    STREAM_CHANNEL_FINAL,
    STREAM_CHANNEL_THINKING,
    UpdateCursor,
)
from plumb.kernel import KernelStore, statuses
from plumb.kernel.records import Task, WorkOrder
from plumb.persistence.dialogue_runtime import DialogueRuntime
from plumb.persistence.evidence_store import EvidenceStore
from plumb.persistence.repository import Repository, register_change_listener
from plumb.persistence.session_runtime import append_jsonl_frame, register_stream_listener
from plumb.service.facade import PlumbService, build_service


REPO_ROOT = Path(__file__).resolve().parents[2]


class UiStreamContractRedlineTest(unittest.TestCase):
    def test_contracts_ui_stream_has_zero_reverse_imports(self):
        source = (REPO_ROOT / 'backend' / 'src' / 'plumb' / 'contracts' / 'ui_stream.py').read_text(encoding='utf-8')
        tree = ast.parse(source)
        forbidden = ('plumb.workflow', 'plumb.service', 'plumb.persistence', 'plumb.cli')
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    self.assertFalse(alias.name.startswith(forbidden), alias.name)
            elif isinstance(node, ast.ImportFrom) and node.module:
                self.assertFalse(node.module.startswith(forbidden), node.module)

    def test_update_cursor_normalization_and_validation(self):
        cursor = UpdateCursor(
            repo_version=3,
            conversation_id='conv-1',
            task_id='task-1',
            dialogue_cursors={'turn-2': 5, 'turn-1': 2},
            research_cursors={'sess-b': 9, 'sess-a': 1},
        )
        self.assertEqual(cursor.dialogue_cursors, (('turn-1', 2), ('turn-2', 5)))
        self.assertEqual(cursor.research_map(), {'sess-a': 1, 'sess-b': 9})
        with self.assertRaises(ValueError):
            UpdateCursor(repo_version=-1, conversation_id='conv-1')


class PersistenceWakeupAndNativeV3Test(unittest.TestCase):
    def test_repository_and_stream_listeners_fire_immediately_and_unregister(self):
        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / 'plumb.sqlite3'
            repo = Repository(db_path)
            repo_events = []
            unreg_repo = register_change_listener(repo._resolved_key, lambda tasks: repo_events.append(tasks))
            try:
                repo.save('tasks', 'task-1', {'task_id': 'task-1', 'status': 'running'}, 0)
                self.assertEqual(len(repo_events), 1)
                self.assertIn('task-1', repo_events[0])
            finally:
                unreg_repo()
            repo.save('tasks', 'task-2', {'task_id': 'task-2', 'status': 'running'}, 0)
            self.assertEqual(len(repo_events), 1)

            ev_root = Path(tmp) / 'evidence'
            ev_root.mkdir()
            stream_events = []
            unreg_stream = register_stream_listener(ev_root, lambda path: stream_events.append(path))
            try:
                stream_file = ev_root / 'conversations' / 'conv-1' / 'streams' / 'turn-1.jsonl'
                append_jsonl_frame(ev_root, stream_file, {'seq': 1, 'kind': 'message', 'text': 'hi'})
                self.assertEqual(len(stream_events), 1)
                self.assertEqual(stream_events[0], stream_file)
            finally:
                unreg_stream()
            append_jsonl_frame(ev_root, stream_file, {'seq': 2, 'kind': 'message', 'text': 'again'})
            self.assertEqual(len(stream_events), 1)
            repo.close()

    def test_native_text_v3_isolates_thinking_and_guarantees_monotonic_final_answer(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo = Repository(Path(tmp) / 'plumb.sqlite3')
            store = KernelStore(repo)
            evidence = EvidenceStore(Path(tmp) / 'evidence')
            runtime = {
                'turn_id': 'turn-1',
                'conversation_id': 'conv-1',
                'task_id': None,
                'product_id': 'default',
                'reply_id': 'msg-reply-1',
                'message_ids': ['msg-1'],
            }
            repo.save('dialogue_runtimes', 'turn-1', {**runtime, 'status': 'running'}, 0)
            dr = DialogueRuntime(evidence, runtime, store)
            dr.set_response_format(RESPONSE_FORMAT_NATIVE_V3)

            # 1. Pre-tool commentary -> thinking channel (never part of final answer)
            dr.publish({
                'phase': 'stream-1',
                'kind': 'message',
                'event': 'delta',
                'thread_id': 'th-1',
                'turn_id': 't-1',
                'item_id': 'item-think',
                'message_phase': 'commentary',
                'text': 'Checking local evidence first...',
            })
            dr.publish({
                'phase': 'stream-2',
                'kind': 'message',
                'event': 'completed',
                'thread_id': 'th-1',
                'turn_id': 't-1',
                'item_id': 'item-think',
                'message_phase': 'commentary',
                'text': 'Checking local evidence first...',
            })
            # 2. Final answer streamed monotonically across two deltas
            dr.publish({
                'phase': 'stream-3',
                'kind': 'message',
                'event': 'delta',
                'thread_id': 'th-1',
                'turn_id': 't-1',
                'item_id': 'item-final',
                'message_phase': 'final_answer',
                'text': 'First paragraph.\n\n',
            })
            dr.publish({
                'phase': 'stream-4',
                'kind': 'message',
                'event': 'delta',
                'thread_id': 'th-1',
                'turn_id': 't-1',
                'item_id': 'item-final',
                'message_phase': 'final_answer',
                'text': 'Second paragraph.',
            })
            dr.publish({
                'phase': 'stream-5',
                'kind': 'message',
                'event': 'completed',
                'thread_id': 'th-1',
                'turn_id': 't-1',
                'item_id': 'item-final',
                'message_phase': 'final_answer',
                'text': 'First paragraph.\n\nSecond paragraph.',
            })

            self.assertEqual(dr.answer_text(), 'First paragraph.\n\nSecond paragraph.')
            self.assertNotIn('Checking local evidence', dr.answer_text())
            self.assertEqual(dr.reply_text(), 'First paragraph.\n\nSecond paragraph.')
            self.assertEqual(dr.message_channels[('th-1', 't-1', 'item-think')], STREAM_CHANNEL_THINKING)
            self.assertEqual(dr.message_channels[('th-1', 't-1', 'item-final')], STREAM_CHANNEL_FINAL)
            self.assertIn(RESPONSE_FORMAT_NATIVE_V2, NATIVE_TEXT_FORMATS)
            self.assertIn(RESPONSE_FORMAT_NATIVE_V3, NATIVE_TEXT_FORMATS)

            # 3. Real Codex 'final' phase + multi-item tool roundtrip parity under native_text_v3
            runtime2 = {**runtime, 'turn_id': 'turn-2', 'reply_id': 'msg-reply-2'}
            repo.save('dialogue_runtimes', 'turn-2', {**runtime2, 'status': 'running'}, 0)
            dr2 = DialogueRuntime(evidence, runtime2, store)
            dr2.set_response_format(RESPONSE_FORMAT_NATIVE_V3)
            dr2.publish({
                'phase': 's1', 'kind': 'message', 'event': 'completed',
                'thread_id': 'th-2', 'turn_id': 't-2', 'item_id': 'i-pre',
                'message_phase': None, 'text': 'Unphased opening.',
            })
            dr2.publish({
                'phase': 's2', 'kind': 'message', 'event': 'completed',
                'thread_id': 'th-2', 'turn_id': 't-2', 'item_id': 'i-post',
                'message_phase': 'final', 'text': 'Phased final conclusion.',
            })
            self.assertEqual(dr2.answer_text(), 'Unphased opening.\n\nPhased final conclusion.')
            repo.close()


class ServiceUiStreamAndExternalInputTest(unittest.TestCase):
    def _build_service(self, root: Path) -> PlumbService:
        return build_service(
            db_path=root / 'plumb.sqlite3',
            evidence_root=root / 'evidence',
            executor=object(),
            product_id='default',
        )

    def test_async_subscribe_updates_wakes_immediately_on_post_message(self):
        with tempfile.TemporaryDirectory() as tmp:
            service = self._build_service(Path(tmp))
            conv = service.new_conversation(title='stream test')
            conv_id = conv['conversation_id']

            async def _run():
                stop = asyncio.Event()
                batches = []
                gen = service.async_subscribe_updates(conv_id, poll_fallback_s=2.0, stop_event=stop)
                first = await anext(gen)
                batches.append(first)

                def _mutate():
                    service.post_message(conv_id, 'hello async push')

                t = threading.Thread(target=_mutate)
                t.start()
                second = await asyncio.wait_for(anext(gen), timeout=1.0)
                t.join()
                batches.append(second)
                stop.set()
                await gen.aclose()
                return batches

            batches = asyncio.run(_run())
            self.assertEqual(len(batches), 2)
            self.assertTrue(batches[1].conversation_changed)
            self.assertEqual(batches[1].wake_reason, 'repo_write')
            service._store._repo.close()

    def test_pending_cards_and_fulfill_external_input_preserve_kernel_authority(self):
        with tempfile.TemporaryDirectory() as tmp:
            service = self._build_service(Path(tmp))
            conv = service.new_conversation(title='ext test')
            conv_id = conv['conversation_id']
            task = Task('task-ext', 'default', 'audit app', 'scope', 'simulation_only', status=statuses.RUNNING)
            service._store.create_task(task)
            service.bind_conversation(conv_id, 'task-ext')
            wo = WorkOrder(
                work_order_id='wo-ext-1',
                task_id='task-ext',
                expert_id='auth_auditor',
                goal='verify login flow',
                acceptance=('c1',),
                status=statuses.WAITING,
                waiting_for='external_input',
                wait_reason='Need staging credentials',
            )
            service._store.create_work_order(wo)
            service._store.append_event('evt-ext-1', {
                'task_id': 'task-ext',
                'kind': 'external_input_requested',
                'work_order_id': 'wo-ext-1',
                'request_id': 'req-42',
                # Intentionally omit expert_id to match real kernel/external_input.py event schema!
                'requests': [
                    {
                        'criterion_ids': ['c1'],
                        'exit_gate_item_ids': ['g1'],
                        'reason': 'Staging portal requires a test account',
                        'required_input': 'Provide test username and password',
                        'evidence_refs': ['ev-1'],
                    },
                    {
                        'criterion_ids': ['c1'],
                        'exit_gate_item_ids': ['g2'],
                        'reason': 'MFA seed also required',
                        'required_input': 'Provide TOTP secret',
                        'evidence_refs': ['ev-2'],
                    },
                ],
            })

            cards = service.pending_interaction_cards(conv_id)
            ext_cards = [c for c in cards if c.kind == 'external_input']
            self.assertEqual(len(ext_cards), 1)
            self.assertEqual(ext_cards[0].metadata['expert_id'], 'auth_auditor')
            self.assertIn('auth_auditor', ext_cards[0].title)
            self.assertIn('Provide TOTP secret', ext_cards[0].summary)
            self.assertEqual(ext_cards[0].metadata['work_order_id'], 'wo-ext-1')
            self.assertEqual(ext_cards[0].metadata['request_id'], 'req-42')

            receipt = service.fulfill_external_input(conv_id, 'wo-ext-1', 'req-42', 'user=demo pass=secret')
            self.assertEqual(receipt['status'], 'recorded')
            msg_id = receipt['message']['message_id']
            # Strictly preserves kernel authority: work order stays WAITING & no premature ghost decision before dialogue claim!
            self.assertEqual(service._store.load_work_order('wo-ext-1').record.status, statuses.WAITING)
            self.assertEqual(service._store.list_decisions('task-ext', author='operator'), [])
            # Duplicate external_input card is suppressed immediately while user supplement is queued for evaluation!
            self.assertEqual([c for c in service.pending_interaction_cards(conv_id) if c.kind == 'external_input'], [])

            # Withdrawing queued message before dialogue claim cleanly restores the card with zero ghost decisions!
            service.withdraw_queued_message(conv_id, msg_id)
            self.assertEqual(len([c for c in service.pending_interaction_cards(conv_id) if c.kind == 'external_input']), 1)

            # Re-submit and route through route_supplement -> durable leader_input decision recorded & card stays suppressed
            receipt2 = service.fulfill_external_input(conv_id, 'wo-ext-1', 'req-42', 'user=demo pass=secret totp=123456')
            from plumb.service.conversation_messages import route_supplement

            with service._store.transaction() as tx_store:
                route_supplement(service, tx_store, receipt2['message'])
            decisions = service._store.list_decisions('task-ext', author='operator')
            self.assertTrue(any('wo-ext-1/req-42' in row.get('note', '') for row in decisions))
            self.assertEqual([c for c in service.pending_interaction_cards(conv_id) if c.kind == 'external_input'], [])

            # Stopped task must neither show ghost external_input card nor accept fulfillment
            service.stop('task-ext')
            self.assertEqual([c for c in service.pending_interaction_cards(conv_id) if c.kind == 'external_input'], [])
            with self.assertRaises(ValueError):
                service.fulfill_external_input(conv_id, 'wo-ext-1', 'req-42', 'too late')
            service._store._repo.close()

    def test_async_subscribe_stop_event_breaks_immediately_and_transcript_delta_is_idempotent(self):
        from plumb.cli.terminal_render import Transcript

        tr = Transcript()
        frame = {'session_id': 's1', 'seq': 7, 'kind': 'message', 'event': 'delta', 'item_id': 'i1', 'text': 'hello '}
        tr.frame(frame)
        tr.frame(frame)  # Replayed seq must not double text!
        self.assertEqual(tr.get_entry('s1:i1').text, 'hello ')

        with tempfile.TemporaryDirectory() as tmp:
            service = self._build_service(Path(tmp))
            conv = service.new_conversation(title='stop-fast')
            conv_id = conv['conversation_id']

            async def _run():
                stop = asyncio.Event()
                gen = service.async_subscribe_updates(conv_id, poll_fallback_s=5.0, stop_event=stop)
                await anext(gen)
                loop = asyncio.get_running_loop()
                loop.call_later(0.05, stop.set)
                rest = [item async for item in gen]
                return rest

            rest = asyncio.run(asyncio.wait_for(_run(), timeout=1.0))
            self.assertEqual(rest, [])
            service._store._repo.close()


if __name__ == '__main__':
    unittest.main()
