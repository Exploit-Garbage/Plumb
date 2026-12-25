"""Append-only display receipts; the terminal owns scrolling and historical line wrapping."""

import json
import re

from plumb.cli.i18n import tr
from plumb.cli.terminal_render import (
    entry_title, public_excerpt, public_fragments, short_expert_title, tool_action, tool_failed, tool_name, tool_text,
)
from plumb.contracts.ui_stream import NATIVE_TEXT_FORMATS

_NEEDS_SANITIZE_RE = re.compile(r'[\x00-\x08\x0b-\x1f\x7f-\x9f\ud800-\udfff]')


def display_text(text):
    if not isinstance(text, str):
        text = str(text)
    if not _NEEDS_SANITIZE_RE.search(text):
        return text
    text = text.encode('utf-8', 'backslashreplace').decode('utf-8')
    return ''.join(character if character in '\n\t' or ord(character) >= 32
                   and ord(character) != 127 else repr(character)[1:-1] for character in text)


class ScrollbackTranscript:
    def __init__(self):
        self.fragments = {}
        self.receipts = {}
        self.tools = {}
        self.versions = {}
        self.failures = {}
        self.failure_groups = {}
        self.native_items = {}
        self.active = None
        self.flush = False

    def render(self, entries, *, expanded=False, flush=False, dirty_keys=None):
        self.flush = flush
        blocks = []
        for entry in entries:
            is_expanded = expanded if entry.kind == 'tool' else False
            entry_version = getattr(entry, 'version', 0)
            if entry_version > 0:
                version = (entry_version, flush, is_expanded)
            else:
                item_sig = (id(entry.item), len(entry.item)) if isinstance(entry.item, dict) else entry.item
                version = (0, hash(entry.text), len(entry.text), entry.streaming, entry.status,
                           entry.command, entry.exit_code, item_sig, entry.reply_status, flush,
                           entry.response_format, entry.reply_id, entry.message_phase,
                           entry.stream_outcome, is_expanded)
            if dirty_keys is not None and entry.key not in dirty_keys and self.versions.get(entry.key) == version:
                continue
            if self.versions.get(entry.key) == version:
                continue
            self.versions[entry.key] = version
            self._merge_native_reply(entry)
            if entry.kind == 'tool':
                blocks.extend(self._tool(entry, expanded))
            else:
                blocks.extend(self._message(entry))
        if flush and not expanded:
            blocks.extend(self._repeated_failures())
        return ''.join(blocks)

    @staticmethod
    def _projected_entry_text(entry) -> str:
        raw = entry.text or ''
        if entry.kind == 'dialogue_error':
            from plumb.contracts.card_copy import localize_dialogue_error_text

            return localize_dialogue_error_text(
                raw,
                partial_reply_text=getattr(entry, 'partial_reply_text', None),
                error_reason=getattr(entry, 'error_reason', None),
            )
        return raw

    def _merge_native_reply(self, entry):
        if entry.response_format not in NATIVE_TEXT_FORMATS:
            return
        if entry.reply_id:
            self.native_items[entry.key] = (entry.reply_id, entry.message_phase)
            return
        key = (entry.key, ('prefix',))
        if key in self.fragments or entry.kind not in ('dialogue_reply', 'dialogue_error'):
            return
        entry_text = self._projected_entry_text(entry)
        sources = [source for source, (reply, phase) in self.native_items.items()
                   if reply == entry.key and (entry.kind == 'dialogue_error'
                                             or phase not in ('commentary', 'partial_answer'))]
        printed = [self.fragments.get((source, ('prefix',)), '') for source in sources]
        previous = '\n\n'.join(part for part in printed if part)
        if entry.kind != 'dialogue_error' and not entry_text.startswith(previous):
            previous = next((part for part in reversed(printed) if part and entry_text.startswith(part)), '')
        # A durable native answer may contain several completed items. Carry their combined
        # printed prefix when it matches, or the authoritative final item alone.
        # Scrollback cannot erase prior lines. Carry a matching printed prefix across the
        # durable reply identity; a changed final snapshot remains an explicit update.
        if previous and entry_text.startswith(previous):
            self.fragments[key] = previous
            if self.active and self.active[0] in sources:
                self.active = key

    def _message(self, entry):
        from plumb.cli.conversation_streaming import temporary_entry

        if temporary_entry(entry):
            return []
        if entry.kind == 'status' and entry.text.startswith(('本轮模型回复已结束；', 'Model reply turn finished')):
            return []
        if entry.kind == 'leader_input':
            return self._leader_receipt(entry)
        entry_text = self._projected_entry_text(entry)
        parts = (public_fragments(entry_text, streaming=entry.streaming or bool(entry.stream_outcome))
                 if entry.role == 'assistant' and entry.kind == 'message'
                 and entry.content_format != 'plain_text' else [(('prefix',), entry_text)])
        if entry.label in ('', 'conductor', 'Plumb'):
            parts = [(path, text) for path, text in parts if path[0] != 'next_work_orders']
        blocks = [self._fragment(entry, path, text) for path, text in parts]
        if entry.role == 'user' and (entry.audience != 'lead' or entry.reply_status):
            previous = self.receipts.get(entry.key)
            state = entry.reply_status or entry.status
            if previous is not None and previous != state:
                blocks.append(tr(
                    f'\n{entry_title(entry)} · 消息 {entry.key}\n',
                    f'\n{entry_title(entry)} · message {entry.key}\n',
                ))
            self.receipts[entry.key] = state
        return blocks

    def _leader_receipt(self, entry):
        key = (entry.key, 'assessment')
        if self.receipts.get(key) == entry.text:
            return []
        self.receipts[key] = entry.text
        self.active = None
        return ['\n**Leader**\n\n' + display_text(entry.text) + '\n\n']

    def _fragment(self, entry, path, text):
        key = (entry.key, path)
        previous = self.fragments.get(key, '')
        if text == previous:
            return ''
        if not text:
            return ''
        # A completed item can receive a later authoritative snapshot. Native
        # history cannot join a suffix back into an already printed paragraph.
        changed = bool(previous)
        self.fragments[key] = text
        actor = entry_title(entry).removesuffix(' · 正在回复').removesuffix(' · replying')
        same_message = self.active is not None and self.active[0] == entry.key
        title = '' if same_message and not changed else f'\n**{actor}**\n\n'
        if same_message and self.active != key:
            title += '\n'
        self.active = key
        body = (tr('回复更新：\n', 'Updated reply:\n') if changed else '') + display_text(text)
        return title + body + ('\n' if body.endswith('\n') else '\n\n')

    def _tool(self, entry, expanded):
        if not expanded:
            return self._tool_failure(entry) if tool_failed(entry) else []
        if entry.streaming:
            return []
        details = tool_text(entry, expanded=True)
        if self.tools.get((entry.key, 'details')) == details:
            return []
        self.tools[entry.key, 'details'] = details
        self.active = None
        fence = '`' * max(3, max((len(run) for run in re.findall(r'`+', details)), default=0) + 1)
        return [tr(
            f'\n**{entry_title(entry)} · 工具详情**\n\n{fence}text\n',
            f'\n**{entry_title(entry)} · Tool Details**\n\n{fence}text\n',
        ) + display_text(details) + f'\n{fence}\n\n']

    def _tool_failure(self, entry):
        reason = _tool_error(entry.item) if entry.item else ''
        reason = reason or _failure_reason(entry.text)
        signature = (entry.agent_id or entry.label, tool_action(entry), reason)
        previous = self.failures.get(entry.key)
        if previous == signature or (previous is not None and not reason):
            return []
        owner = short_expert_title(entry.label) + (f' · {entry.agent_id}' if entry.agent_id else '')
        action = tr(f'{owner}的「{_failure_action(entry)}」', f'{owner} [{_failure_action(entry)}]')
        self.failures[entry.key] = signature
        group = self._failure_group(signature, action, previous)
        if previous is not None:
            if previous[2] == reason:
                return []
            # Output completion can precede the host's precise error. Append the new
            # reason without rewriting scrollback or counting this call a second time.
            summary = action + tr('失败原因补充：', ' failure details: ') + public_excerpt(reason)
        elif group['count'] > 1:
            return []
        else:
            summary = action + tr('未成功。', ' failed. ')
            summary += (
                tr(f'原因：{public_excerpt(reason)}', f'Reason: {public_excerpt(reason)}')
                if reason
                else tr('具体回执保留在工具详情。', 'Full receipt preserved in tool details.')
            )
        self.active = None
        return [
            tr('\n**工具回执**\n\n', '\n**Tool Receipt**\n\n')
            + display_text(summary)
            + tr(' 完整回执保留在过程详情与原证据中。\n\n', ' Full receipt preserved in trace details & evidence.\n\n')
        ]

    def _failure_group(self, signature, action, previous):
        if previous is not None:
            group = self.failure_groups[previous]
            group['count'] -= 1
            group['reported'] = min(group['reported'], group['count'])
            if not group['count']:
                del self.failure_groups[previous]
        group = self.failure_groups.setdefault(signature, {'action': action, 'count': 0, 'reported': 1})
        group['count'] += 1
        return group

    def _repeated_failures(self):
        blocks = []
        for group in self.failure_groups.values():
            if group['count'] <= group['reported']:
                continue
            group['reported'] = group['count']
            blocks.append(
                tr('\n**工具回执**\n\n', '\n**Tool Receipt**\n\n')
                + display_text(group['action'])
                + tr(
                    f'因同一原因累计失败 {group["count"]} 次；逐次回执保留在过程详情与原证据中。\n\n',
                    f' failed {group["count"]} times for the same reason; individual receipts preserved in trace details & evidence.\n\n',
                )
            )
        return blocks


def _failure_action(entry):
    if entry.item or entry.command.startswith('lab '):
        return public_excerpt(tool_action(entry), 100)
    if entry.command.startswith('plumb_') and not any(char.isspace() for char in entry.command):
        return tool_name({'type': 'dynamicToolCall', 'tool': entry.command})
    return tr('命令执行', 'command execution') if entry.command else tr('工具调用', 'tool call')


def _tool_error(item):
    error = item.get('error')
    if error:
        return str(error.get('message') or error) if isinstance(error, dict) else str(error)
    result = item.get('result')
    if isinstance(result, dict) and result.get('error'):
        return str(result['error'])
    for key in ('stderr', 'aggregatedOutput'):
        if item.get(key):
            return _failure_reason(item[key])
    # App-server leaves contentItems null when a tool fails before returning content.
    for content in item.get('contentItems') or []:
        reason = _failure_reason(content.get('text') or '')
        if reason:
            return reason
    return ''


def _failure_reason(text):
    text = text.strip()
    if not text.startswith(('{', '[')):
        return _error_lines(text)
    try:
        body = json.loads(text)
    except ValueError:
        return ''
    if not isinstance(body, dict):
        return ''
    error = body.get('error', '')
    reason = str((error.get('message') if isinstance(error, dict) else error) or '')
    reason = reason or _error_lines(body.get('stderr') or body.get('stdout') or '')
    validation = body.get('validation')
    guidance = (validation.get('guidance') or validation.get('message', '')) if isinstance(validation, dict) else ''
    if not isinstance(guidance, str):
        guidance = ''
    return reason + (tr('\n下一步：', '\nNext step: ') + guidance if guidance and guidance != reason else '')


def _error_lines(text):
    lines = text.splitlines()
    errors = [line for line in lines if re.search(
        r'error|failed|not permitted|permission denied|no such file|not found|无法|失败|错误',
        line, re.IGNORECASE)]
    return '\n'.join(errors[-3:] or lines[-3:])
