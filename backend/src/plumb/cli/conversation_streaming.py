"""Distinguish observed text from a reply that can be committed to native history."""

from plumb.contracts.ui_stream import NATIVE_TEXT_FORMATS, STREAM_CHANNEL_THINKING


def temporary_entry(entry):
    if entry.kind == 'tool':
        return False
    if getattr(entry, 'stream_channel', None) == STREAM_CHANNEL_THINKING:
        return True
    if entry.streaming:
        return True
    # Native answer items are absorbed by the durable reply. Publishing them first
    # would force an append-only terminal to repeat the eventual multi-item answer.
    return (entry.response_format in NATIVE_TEXT_FORMATS and bool(entry.reply_id)
            and entry.message_phase not in ('commentary', 'partial_answer')
            and entry.stream_outcome not in ('failed', 'interrupted', 'not_in_final'))


def temporary_label(entry):
    if getattr(entry, 'stream_channel', None) == STREAM_CHANNEL_THINKING:
        return 'Plumb 正在思考与整理回答…'
    if not entry.streaming:
        return '回复即将完成…'
    return 'Plumb 正在回复…'
