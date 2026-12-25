"""Complete public expert records, projected for reading without changing their meaning."""

import json
import re
from datetime import datetime

from plumb.cli.expert_history import context_blocks, session_heading
from plumb.cli.expert_delivery_history import delivery_history_blocks
from plumb.cli.i18n import is_en, tr
from plumb.cli.terminal_render import tool_action
from plumb.cli.streaming_text import object_start, string_prefixes, without_fence
from plumb.executor.structured_output import parse_object_with_span


_LABELS = {
    'work_order_id': '工单', 'status': '状态', 'step': '步骤', 'findings': '研究观察',
    'open_items': '未决事项', 'goal_coverage': '目标逐项说明', 'criterion_id': '验收项',
    'criterion_ids': '相关验收项', 'verdict': '专家自检判断', 'reason': '说明',
    'evidence_ref': '证据引用', 'evidence_refs': '证据引用', 'evidence_id': '证据编号',
    'evidence_produced': '提交的原始观察', 'kind': '类型', 'content': '正文',
    'material_dependencies': '材料依赖', 'artifact_paths': '所需文件',
    'exit_gate_coverage': '准出逐项说明', 'gate_id': '准出门', 'item_id': '检查项',
    'artifacts': '提交文件', 'artifact_refs': '提交的暂存引用', 'artifact_ref': '产物引用',
    'relative_path': '文件名', 'media_type': '内容类型', 'bytes': '字节数',
    'progress_narrative': '公开进展', 'next_work_orders': '后续工作建议',
    'path': '路径', 'text': '正文', 'document': '文档', 'material': '材料',
    'documents': '文档', 'validation': '验证结果', 'metadata': '附加信息',
    'command': '命令', 'cwd': '工作目录', 'stdout': '标准输出', 'stderr': '错误输出',
    'aggregatedOutput': '输出', 'exit_code': '退出码', 'exitCode': '退出码',
    'offset': '本页起点', 'limit': '请求上限', 'next_offset': '下一页起点',
    'truncated': '来源是否截断', 'has_more': '来源是否还有内容', 'error': '错误',
    'staging_status': '暂存状态', 'simulation': '仿真标记', 'read_receipt': '读取回执',
    'host_observation_id': '宿主观测编号', 'environment_generation': '环境代次',
}
_LABELS_EN = {
    'work_order_id': 'WorkOrder', 'status': 'Status', 'step': 'Step', 'findings': 'Findings',
    'open_items': 'Open Items', 'goal_coverage': 'Goal Coverage', 'criterion_id': 'Criterion',
    'criterion_ids': 'Criteria', 'verdict': 'Self-Check Verdict', 'reason': 'Reason',
    'evidence_ref': 'Evidence Ref', 'evidence_refs': 'Evidence Refs', 'evidence_id': 'Evidence ID',
    'evidence_produced': 'Submitted Observations', 'kind': 'Kind', 'content': 'Content',
    'material_dependencies': 'Material Dependencies', 'artifact_paths': 'Required Files',
    'exit_gate_coverage': 'Exit Gate Coverage', 'gate_id': 'Exit Gate', 'item_id': 'Check Item',
    'artifacts': 'Submitted Files', 'artifact_refs': 'Staged Refs', 'artifact_ref': 'Artifact Ref',
    'relative_path': 'Filename', 'media_type': 'Media Type', 'bytes': 'Bytes',
    'progress_narrative': 'Public Progress', 'next_work_orders': 'Proposed Next Orders',
    'path': 'Path', 'text': 'Text', 'document': 'Document', 'material': 'Material',
    'documents': 'Documents', 'validation': 'Validation', 'metadata': 'Metadata',
    'command': 'Command', 'cwd': 'Working Dir', 'stdout': 'Stdout', 'stderr': 'Stderr',
    'aggregatedOutput': 'Output', 'exit_code': 'Exit Code', 'exitCode': 'Exit Code',
    'offset': 'Page Offset', 'limit': 'Limit', 'next_offset': 'Next Offset',
    'truncated': 'Source Truncated', 'has_more': 'Has More', 'error': 'Error',
    'staging_status': 'Staging Status', 'simulation': 'Simulation', 'read_receipt': 'Read Receipt',
    'host_observation_id': 'Host Observation ID', 'environment_generation': 'Env Generation',
}
_STAGES = {'staged': '已暂存，尚未提交验收', 'submitted': '已提交，是否接纳以验收记录为准',
           'accepted': '已接纳的交付文件'}
_STAGES_EN = {'staged': 'Staged, not yet submitted for verification', 'submitted': 'Submitted; acceptance determined by host gate',
              'accepted': 'Accepted delivery files'}
_RAW_FIELDS = {'stdout', 'stderr', 'aggregatedOutput', 'command'}
_TOOL_LITERAL_FIELDS = _RAW_FIELDS | {'text', 'content'}
_TOOL_STATES = {'succeeded': '成功', 'failed': '失败', 'blocked': '受阻', 'cancelled': '已取消',
                'completed': '已返回', 'pending': '等待中', 'running': '执行中',
                'in_progress': '执行中', 'inProgress': '执行中', 'started': '执行中', 'delta': '执行中'}
_TOOL_STATES_EN = {'succeeded': 'Succeeded', 'failed': 'Failed', 'blocked': 'Blocked', 'cancelled': 'Cancelled',
                   'completed': 'Returned', 'pending': 'Pending', 'running': 'Running',
                   'in_progress': 'Running', 'inProgress': 'Running', 'started': 'Running', 'delta': 'Running'}


def _label(key: str) -> str:
    return (_LABELS_EN if is_en() else _LABELS).get(key, key)


def _stage_desc(stage: str) -> str:
    return (_STAGES_EN if is_en() else _STAGES)[stage]


def _tool_state_map() -> dict[str, str]:
    return _TOOL_STATES_EN if is_en() else _TOOL_STATES


def timeline_blocks(agent, entries, expanded=(), *, agents=()):
    """Stable keys let the reader retain its place while an item receives more text."""
    expanded = set(expanded)
    own = [entry for entry in entries if entry.agent_id == agent['agent_id']]
    blocks = context_blocks(agent, agents, expanded)
    blocks.extend(delivery_history_blocks(agent, expanded))
    if agent.get('evidence_references'):
        blocks.append(_evidence_block(agent['agent_id'], agent['evidence_references']))
    seen = set()
    for entry in sorted(own, key=lambda row: row.created_at):
        if (entry.item or {}).get('type') in ('reasoning', 'userMessage'):
            continue
        if heading := session_heading(agent, entry, seen):
            blocks.append(heading)
        rows = _entry_blocks(entry, expanded)
        if rows:
            stamp = (
                datetime.fromtimestamp(entry.created_at).strftime('%H:%M:%S')
                if entry.created_at
                else tr('时间未记录', 'time unrecorded')
            )
            rows[0]['markdown'] = '*' + stamp + '*\n\n' + rows[0]['markdown']
        blocks.extend(rows)
    for work in agent.get('work_orders', []):
        artifacts = [row for row in work.get('artifacts', ()) if row.get('artifact_ref')]
        if artifacts:
            blocks.append(_artifact_group('accepted:' + work['work_order_id'], artifacts, 'accepted'))
    return blocks


def _block(key, kind, markdown, *, expandable=False, expanded=False, artifacts=()):
    return {'key': key, 'kind': kind, 'markdown': markdown, 'expandable': expandable,
            'expanded': expanded, 'artifacts': list(artifacts)}


def _entry_blocks(entry, expanded):
    if entry.kind == 'plan':
        return _plan_blocks(entry)
    if entry.kind == 'tool':
        result = _tool_result(entry)
        blocks = [_tool_block(entry, result, entry.key in expanded)]
        if isinstance(result, dict) and result.get('staging_status') == 'staged':
            artifacts = _staged_artifacts(result)
            if artifacts:
                blocks.append(_artifact_group(entry.key + ':artifact', artifacts, 'staged'))
        return blocks
    if entry.kind not in ('message', 'error', 'status', 'summary') or not entry.text:
        return []
    if entry.kind != 'message':
        return [_block(entry.key, 'status', tr('**运行记录**\n\n', '**Runtime Log**\n\n') + entry.text)]
    parsed = _structured_reply(entry)
    if parsed is None:
        return [_block(entry.key, 'message', _streaming_reply(entry) or entry.text)]
    body, start, end = parsed
    blocks = [_block(entry.key, 'message', _reply_markdown(entry.text, body, start, end))]
    references = body.get('artifact_refs', [])
    artifacts = [{'artifact_ref': ref} for ref in (references if isinstance(references, list) else [])
                 if isinstance(ref, str)]
    if artifacts:
        blocks.append(_artifact_group(entry.key + ':artifacts', artifacts, 'submitted'))
    return blocks


def _plan_blocks(entry):
    plan = (entry.item or {}).get('plan')
    if not entry.text and not plan:
        return []
    parts = [tr('### 公开计划', '### Public Plan'), entry.text]
    if plan is not None:
        parts.append(_value(plan))
    return [_block(entry.key, 'message', '\n\n'.join(part for part in parts if part))]


def _structured_reply(entry):
    if entry.message_phase == 'commentary':
        return None
    try:
        body, start, end = parse_object_with_span(entry.text)
    except ValueError:
        # An incomplete or malformed public reply remains readable as received.
        return None
    if not any(key in body for key in ('work_order_id', 'progress_narrative', 'next_work_orders')):
        return None
    return body, start, end


def _reply_markdown(source, body, start=None, end=None):
    if start is None or end is None:
        try:
            _, start, end = parse_object_with_span(source)
        except ValueError:
            start, end = 0, len(source)
    prefix, suffix = without_fence(source[:start]), without_fence(source[end:])
    label = tr('研究交付', 'Research Delivery') if 'work_order_id' in body else tr('公开规划', 'Public Plan')
    parts = [prefix, '### ' + label, _fields(body), suffix]
    if 'work_order_id' in body:
        parts.append(tr(
            '此处为专家提交内容；交付接纳与目标验收由宿主记录确定。',
            'Specialist submission shown; delivery acceptance and Goal verification are determined by host records.',
        ))
    return '\n\n'.join(part for part in parts if part)


def _streaming_reply(entry):
    if not entry.streaming or entry.message_phase == 'commentary':
        return None
    source, start = object_start(entry.text)
    if start is None:
        return None
    fields = list(string_prefixes(source[start:]))
    if any(not path or any(not isinstance(key, (str, int)) for key in path) for path, _ in fields):
        return None
    roots = {path[0] for path, _ in fields if path}
    if entry.message_phase not in ('final', 'final_answer') and not roots.intersection({
            'work_order_id', 'progress_narrative', 'next_work_orders', 'findings', 'artifact_refs'}):
        return None
    parts = [
        without_fence(source[:start]),
        tr('**结构化交付接收中，字段可能尚未完整。**', '**Receiving structured delivery; fields may be incomplete.**'),
    ]
    for path, value in fields:
        label = ' / '.join(
            tr(f'第{key + 1}项', f'Item {key + 1}') if isinstance(key, int) else _label(key)
            for key in path
        )
        parts.append('**' + label + '**\n\n' + value)
    parts.append(tr(
        '以上是已收到的公开文本；其他字段在交付接收完整后呈现，尚不表示验收通过。',
        'Received public text shown; remaining fields appear upon completion and do not imply acceptance.',
    ))
    return '\n\n'.join(part for part in parts if part)


def _fields(body):
    return '\n\n'.join(_field(key, value) for key, value in body.items())


def _field(key, value):
    label = _label(key)
    if key in _RAW_FIELDS and isinstance(value, str):
        return '**' + label + '**\n\n' + _fence(value, 'sh' if key == 'command' else '')
    body = _value(value)
    sep = '**\n\n' if '\n' in body or isinstance(value, (dict, list)) else tr('：** ', ':** ')
    return '**' + label + sep + body


def _value(value):
    if isinstance(value, dict):
        return _fields(value) if value else tr('（空）', '(empty)')
    if isinstance(value, list):
        return '\n\n'.join(f'{index}. ' + _value(row).replace('\n', '\n   ')
                           for index, row in enumerate(value, 1)) if value else tr('无', 'none')
    if value is None:
        return tr('未提供', 'not provided')
    if isinstance(value, bool):
        return tr('是', 'yes') if value else tr('否', 'no')
    return str(value)


def _fence(text, language=''):
    longest = max((len(row) for row in re.findall(r'`+', text)), default=0)
    fence = '`' * max(3, longest + 1)
    return fence + language + '\n' + text + ('\n' if not text.endswith('\n') else '') + fence


def _decoded(value):
    if not isinstance(value, str):
        return value
    try:
        return json.loads(value)
    except ValueError:
        return value


def _tool_result(entry):
    item = entry.item or {}
    if 'result' in item:
        return _decoded(item['result'])
    if item.get('contentItems'):
        contents = [_decoded(row['text']) if isinstance(row.get('text'), str) else row
                    for row in item['contentItems']]
        return contents[0] if len(contents) == 1 else contents
    fields = {key: value for key, value in item.items()
              if key not in ('id', 'callId', 'origin', 'type', 'tool', 'name', 'arguments',
                             'command', 'status', 'contentItems')}
    if fields:
        return fields
    return _decoded(entry.text) if entry.text else None


def _tool_block(entry, result, expanded):
    item = entry.item or {}
    parts = ['**' + tool_action(entry) + ' · ' + _tool_state(entry, result) + '**']
    arguments = _decoded(item.get('arguments'))
    if arguments is not None:
        parts.append(_tool_value(arguments))
    command = item.get('command') or (entry.command if not item else '')
    if command:
        parts.append(tr('**命令**\n\n', '**Command**\n\n') + _fence(command, 'sh'))
    output = _result_text(entry, result)
    long = len(output) > 1200 or sum(bool(line.strip()) for line in output.splitlines()) > 24
    if output:
        parts.append(output if expanded or not long else _preview(output))
    elif entry.streaming:
        parts.append(tr('等待工具返回。', 'Awaiting tool return.'))
    else:
        parts.append(tr('本条记录没有返回正文。', 'No body returned in this record.'))
    if long:
        paging = _paging(result)
        if paging and not expanded:
            parts.append(tr('**来源读取范围**\n\n', '**Source Read Range**\n\n') + '\n'.join(paging))
        parts.append(
            tr('按 Enter 收起输出。', 'Press Enter to collapse output.')
            if expanded
            else tr(
                '按 Enter 展开全部已获取内容；来源分页或截断信息按原回执显示。',
                'Press Enter to expand full captured output; source pagination/truncation shown verbatim.',
            )
        )
    block = _block(entry.key, 'tool', '\n\n'.join(parts), expandable=long, expanded=expanded and long)
    block['search_text'] = '\n\n'.join([*parts, output])
    block['raw_record'] = {key: getattr(entry, key) for key in (
        'key', 'agent_id', 'created_at', 'command', 'text', 'item', 'status', 'exit_code', 'streaming')}
    return block


def _tool_state(entry, result):
    tstates = _tool_state_map()
    status = result.get('status') if isinstance(result, dict) else None
    status = status if isinstance(status, str) and status else None
    fallback = (
        tstates.get(entry.status, entry.status)
        if entry.status
        else (tr('执行中', 'Running') if entry.streaming else tr('已返回', 'Returned'))
    )
    state = tstates.get(status, status) if status else fallback
    failure = tstates.get(entry.status) if entry.status in ('failed', 'blocked', 'cancelled') else None
    failure = tr('失败', 'Failed') if any(code not in (None, 0) for code in [entry.exit_code, *_returned_codes(result)]) else failure
    if failure and state != failure:
        return tr(f'{failure}（状态回执：{state}）', f'{failure} (status receipt: {state})') if status else failure
    return state


def _result_text(entry, result):
    shown = result
    if isinstance(result, dict) and isinstance(result.get('status'), str) and result['status']:
        shown = {key: value for key, value in result.items() if key != 'status'}
    parts = [] if shown is None or shown == {} else [_tool_value(shown)]
    if entry.text and result is None:
        parts.append(_fence(entry.text))
    if entry.text and result is not None and not _contains_output(result, entry.text):
        if _decoded(entry.text) != result:
            parts.append(tr('**执行输出**\n\n', '**Execution Output**\n\n') + _fence(entry.text))
    codes = _returned_codes(result)
    if entry.exit_code is not None and (not codes or any(code != entry.exit_code for code in codes)):
        label = tr('过程观测退出码', 'Observed Exit Code') if codes else tr('退出码', 'Exit Code')
        parts.append('**' + label + tr('：** ', ':** ') + str(entry.exit_code))
    return '\n\n'.join(parts)


def _returned_codes(result):
    return [result[key] for key in ('exit_code', 'exitCode') if key in result] if isinstance(result, dict) else []


def _tool_value(value):
    if isinstance(value, str):
        return _fence(value)
    if isinstance(value, list):
        return '\n\n'.join(_tool_value(row) for row in value) if value else tr('无', 'none')
    if isinstance(value, dict):
        return _compact_fields(value) if value else tr('（空）', '(empty)')
    return _value(value)


def _compact_fields(body):
    tstates = _tool_state_map()
    chunks, lines = [], []
    for key, value in body.items():
        label = _label(key)
        simple = not isinstance(value, (dict, list)) and '\n' not in _value(value) and key not in _TOOL_LITERAL_FIELDS
        if simple:
            text = tstates.get(value, value) if key == 'status' and isinstance(value, str) else _value(value)
            lines.append('**' + label + tr('：** ', ':** ') + text)
            continue
        if lines:
            chunks.append('  \n'.join(lines))
            lines = []
        rendered = _tool_value(value) if isinstance(value, (dict, list)) else _value(value)
        if key in _TOOL_LITERAL_FIELDS and isinstance(value, str):
            rendered = _fence(value, 'sh' if key == 'command' else '')
        chunks.append(rendered if key == 'text' else '**' + label + '**\n' + rendered)
    if lines:
        chunks.append('  \n'.join(lines))
    return '\n\n'.join(chunks)


def _contains_output(value, text):
    if value == text:
        return True
    if isinstance(value, dict):
        combined = ''.join(value.get(key) or '' for key in ('stdout', 'stderr') if isinstance(value.get(key), str))
        return text == combined or any(_contains_output(row, text) for row in value.values())
    if isinstance(value, list):
        return any(_contains_output(row, text) for row in value)
    return False


def _paging(value, path=''):
    if isinstance(value, list):
        return [line for index, row in enumerate(value, 1) for line in _paging(row, f'{path}{index}.')]
    if not isinstance(value, dict):
        return []
    rows = []
    for key, item in value.items():
        label = path + _label(key)
        if key in ('offset', 'limit', 'next_offset', 'truncated', 'has_more'):
            rows.append('- ' + label + tr('：', ': ') + _value(item))
        elif isinstance(item, (dict, list)):
            rows.extend(_paging(item, label + ' / '))
    return rows


def _preview(text):
    lines, length, fence = [], 0, None
    for line in text.splitlines():
        if len(lines) >= 16 or length + len(line) > 900:
            if len(lines) < 16 and length < 900:
                lines.append(line[:900 - length] + '…')
            break
        lines.append(line)
        length += len(line) + 1
        marker = re.match(r'^\s*(`{3,}|~{3,})', line)
        if marker:
            token = marker.group(1)
            fence = None if token == fence else token if fence is None else fence
    if not lines:
        return _fence(text[:900] + '\n…')
    if fence:
        lines.append(fence)
    return '\n'.join(lines) + tr('\n\n…（部分展示）', '\n\n… (partial preview)')


def _artifact_block(key, artifact, stage):
    reference = artifact['artifact_ref']
    name = artifact.get('relative_path') or reference
    action = {'reference': reference, 'name': name, 'media_type': artifact.get('media_type'), 'status': stage}
    text = (
        tr('### 文件 · ', '### File · ') + name + '\n\n'
        + _stage_desc(stage) + tr('。\n\n按 Enter 阅读全文。', '.\n\nPress Enter to read full file.')
    )
    return _block(key, 'artifact', text, artifacts=[action])


def _artifact_group(key, artifacts, stage):
    actions = [{'reference': row['artifact_ref'], 'name': row.get('relative_path') or row['artifact_ref'],
                'media_type': row.get('media_type'), 'status': stage} for row in artifacts]
    text = (
        tr(f'### 产物 · {len(actions)} 份\n\n', f'### Artifacts · {len(actions)}\n\n')
        + _stage_desc(stage) + tr('。\n\n', '.\n\n')
    )
    text += '\n'.join('- ' + row['name'] for row in actions)
    text += tr('\n\nEnter 选择并阅读；a 查看本专家全部可读产物。', '\n\nEnter to read; a to view all readable artifacts.')
    return _block(key, 'artifact', text, artifacts=actions)


def _evidence_block(agent_id, references):
    text = tr('### 原始证据与已分配材料\n\n', '### Raw Evidence & Assigned Materials\n\n')
    text += '\n'.join('- ' + row['reference'] + ' · ' + row['source'] for row in references)
    text += tr(
        '\n\nEnter 选择读取原文；可读不表示交付或目标已验收。',
        '\n\nEnter to read source; readability does not imply delivery or Goal acceptance.',
    )
    return _block('evidence:' + agent_id, 'evidence', text, artifacts=references)


def _staged_artifacts(result):
    if result.get('artifact_ref'):
        return [result]
    artifacts = [row for row in result.get('artifacts', ()) if row.get('artifact_ref')]
    if artifacts:
        return artifacts
    return [{'artifact_ref': ref} for ref in result.get('artifact_refs', ()) if isinstance(ref, str)]
