"""Stream boundary, terminal state and metering regressions."""

import io
import json
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from plumb.executor import gateway_sse_assembler as sse
from plumb.executor.gateway_consumers import (
    consume_anthropic_response,
    validate_upstream_inference_payload,
)


def _frame(kind, **body):
    payload = json.dumps({'type': kind, **body})
    return f'event: {kind}\ndata: {payload}\n\n'.encode()


class ResponsesProbeTest(unittest.TestCase):
    item = {'type': 'message', 'status': 'incomplete', 'content': [{'type': 'output_text', 'text': 'Hi'}]}
    truncated = {'status': 'incomplete', 'incomplete_details': {'reason': 'max_output_tokens'}, 'output': [item]}

    def _verified(self, raw, *, probe=True):
        return validate_upstream_inference_payload(
            'responses', 'text/event-stream', raw, allow_max_tokens_incomplete=probe,
        )[0]

    def test_partial_item_can_precede_an_explicit_probe_token_limit(self):
        done = _frame('response.output_item.done', item=self.item)
        end = _frame('response.incomplete', response=self.truncated)
        self.assertTrue(self._verified(end))
        self.assertTrue(self._verified(done + end))
        self.assertFalse(self._verified(done + end, probe=False))
        self.assertFalse(self._verified(done))
        completed = _frame('response.completed', response={'status': 'completed', 'output': []})
        self.assertFalse(self._verified(done + completed))
        for details in (None, {}, {'reason': 'content_filter'}):
            terminal = dict(self.truncated, incomplete_details=details)
            self.assertFalse(self._verified(done + _frame('response.incomplete', response=terminal)))

    def test_probe_token_limit_does_not_excuse_invalid_done_frames(self):
        end = _frame('response.incomplete', response=self.truncated)
        for status in ('failed', 'in_progress', 'queued'):
            done = _frame('response.output_item.done', item=dict(self.item, status=status))
            self.assertFalse(self._verified(done + end), status)
        malformed = _frame('response.output_item.done', item=dict(self.item, content=[None]))
        self.assertFalse(self._verified(malformed + end))

    def test_sentinel_cannot_hide_a_buffered_failure(self):
        completed = _frame('response.completed', response={'status': 'completed', 'output': []})
        sentinel = b'data: [DONE]\n\n'
        self.assertTrue(self._verified(completed + sentinel))
        self.assertFalse(self._verified(sentinel + completed))
        self.assertFalse(self._verified(completed + sentinel + _frame('response.failed')))


def _anthropic_forms(**fields):
    text = {'type': 'text', 'text': 'hello'}
    body = dict(content=[text], stop_reason='end_turn', **fields)
    yield 'application/json', json.dumps(body).encode()
    yield 'text/event-stream', (
        _frame('message_start', message=fields)
        + _frame('content_block_start', index=0, content_block=text)
        + _frame('content_block_stop', index=0)
        + _frame('message_delta', delta={'stop_reason': 'end_turn'})
        + _frame('message_stop')
    )


def _anthropic_response(ctype, data):
    assembler = sse.ResponsesSSEAssembler(model='demo', want_json=True)
    result = consume_anthropic_response(io.BytesIO(data), ctype, assembler, None, want_json=True)
    return json.loads(result)


class AnthropicUsageTest(unittest.TestCase):
    def test_malformed_usage_fails_in_json_and_sse(self):
        for usage in ('bad', [], False, 0, {'input_tokens': 'bad'}, {'output_tokens': -1}):
            for ctype, data in _anthropic_forms(usage=usage):
                result = _anthropic_response(ctype, data)
                self.assertEqual(result['error']['code'], 'malformed_upstream_content', (usage, ctype))

    def test_missing_counts_and_measured_zero_are_distinct(self):
        for fields in ({}, {'usage': None}, {'usage': {}}, {'usage': {'input_tokens': 1}}):
            for ctype, data in _anthropic_forms(**fields):
                result = _anthropic_response(ctype, data)
                self.assertEqual(result['status'], 'completed')
                self.assertIsNone(result['usage'])
        for ctype, data in _anthropic_forms(usage={'input_tokens': 0, 'output_tokens': 0}):
            self.assertEqual(_anthropic_response(ctype, data)['usage']['total_tokens'], 0)

    def test_counts_can_arrive_in_separate_frames(self):
        initial = {'input_tokens': 3, 'cache_read_input_tokens': 2, 'cache_creation_input_tokens': 1}
        usage = self._with_delta(initial, {'output_tokens': 4})['usage']
        self.assertEqual(usage['total_tokens'], 10)
        self.assertEqual(usage['input_tokens_details']['cached_tokens'], 2)
        revised = self._with_delta(initial, {'input_tokens': 1, 'output_tokens': 4})['usage']
        self.assertEqual(revised['total_tokens'], 8)

    def test_counts_only_in_tail_are_checked_and_recorded(self):
        result = self._with_delta({}, {'input_tokens': 3, 'output_tokens': 4})
        self.assertEqual(result['usage']['total_tokens'], 7)
        invalid = self._with_delta({}, {'input_tokens': 'bad', 'output_tokens': 4})
        self.assertEqual(invalid['error']['code'], 'malformed_upstream_content')

    def _with_delta(self, initial, final):
        raw = (
            _frame('message_start', message={'usage': initial})
            + _frame('message_delta', delta={'stop_reason': 'end_turn'}, usage=final)
            + _frame('message_stop')
        )
        return _anthropic_response('text/event-stream', raw)


class SSELineTest(unittest.TestCase):
    def _frames(self, chunks):
        source = iter(chunks)
        stream = SimpleNamespace(read1=lambda size: next(source, b''))
        return [frame.data for frame in sse.iter_sse_frames(stream)]

    def test_limit_counts_each_line_in_bytes_across_reads(self):
        line = 'data: {"text":"字"}'.encode()
        raw = b'\xef\xbb\xbf' + (line + b'\r\n\r\n') * 2
        expected = [{'text': '字'}] * 2
        single_bytes = [raw[i:i+1] for i in range(len(raw))]
        with patch.object(sse, 'MAX_SSE_LINE_BUFFER_BYTES', len(line)):
            self.assertEqual(self._frames([raw]), expected)
            self.assertEqual(self._frames(single_bytes), expected)
        with patch.object(sse, 'MAX_SSE_LINE_BUFFER_BYTES', len(line) - 1):
            for chunks in ([raw], single_bytes):
                with self.assertRaises(sse.UpstreamStreamError) as error:
                    self._frames(chunks)
                self.assertEqual(error.exception.code, 'upstream_payload_too_large')

    def test_eof_rejects_truncated_text_and_invalid_utf8(self):
        for tail, code in ((b'{}', 'upstream_stream_truncated'), (b'\xe5', 'invalid_upstream_utf8')):
            with self.assertRaises(sse.UpstreamStreamError) as error:
                self._frames([b'data: ', tail])
            self.assertEqual(error.exception.code, code)
