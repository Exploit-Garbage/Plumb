"""Project durable reply and action decisions so reopening keeps recovery controls visible."""


ACTION_LABELS = {
    'proposed': '等待执行', 'needs_authorization': '等待授权', 'applying': '正在应用请求',
    'applied': '请求已应用', 'rejected': '请求未应用', 'uncertain': '执行结果待确认',
    'dismissed': '请求已跳过',
    'superseded': '新输入已取代旧请求，等待重新理解', 'needs_clarification': '执行意图需要澄清',
}


def pending_authorization(messages, selected=None):
    rows = [row for row in messages if row.get('action_status') == 'needs_authorization']
    if not rows:
        return None
    row = next((row for row in rows if row['message_id'] == (selected or {}).get('message_id')), rows[-1])
    proposal = row['action_proposal']
    return {'action': proposal['action'], 'text': proposal.get('goal', ''),
            'criteria': tuple(proposal.get('acceptance', ())), 'message_id': row['message_id'],
            'proposal_turn_id': row.get('dialogue_turn_id')}


def action_for_message(messages, identifier=''):
    rows = [row for row in messages if row.get('action_status') in ('proposed', 'needs_authorization', 'applied')]
    row = next((row for row in rows if row['message_id'] == identifier), None) if identifier else next(iter(rows[-1:]), None)
    if row is None:
        raise ValueError('没有可执行的请求，请指定待处理请求的消息 ID。')
    proposal = row['action_proposal']
    return {'action': proposal['action'], 'text': proposal.get('goal', ''),
            'criteria': tuple(proposal.get('acceptance', ())), 'message_id': row['message_id'],
            'proposal_turn_id': row.get('dialogue_turn_id')}


def project_dialogue_receipts(transcript, messages, *, emit_system_notices=False):
    """Project settled edit/withdraw markers; pending decisions belong in the non-hijacking CardDeck."""
    if not emit_system_notices:
        return
    for row in messages:
        if row['role'] != 'user':
            continue
        action = row.get('action_status')
        reply = row.get('reply_status')
        identifier = row['message_id']
        queue_action = row.get('queue_action')
        settling = not action and not queue_action and reply not in ('failed', 'needs_clarification')
        if settling and not transcript.has_entry('receipt:' + identifier):
            continue
        task = row.get('frozen_task_id')
        lines = [f'消息 {identifier}' + (f' · 输入时任务 {task}' if task else ' · 输入时尚无研究任务')]
        if queue_action:
            lines.append('已在认领前编辑，由 ' + row['replacement_message_id'] + ' 取代；原文保留。'
                         if queue_action == 'edited' else '已在认领前撤回；原文保留，未对研究生效。')
        elif action:
            lines.append(ACTION_LABELS.get(action, action) + '：' + (row.get('action_reason') or ''))
            if action in ('proposed', 'needs_authorization'):
                lines.append(f'/apply {identifier} 重试执行 · /dismiss {identifier} 忽略请求')
            if action == 'uncertain' and reply != 'dismissed':
                lines.append(f'/dismiss {identifier} 忽略本条输入；旧动作结果仍需核对，实际研究不会被撤销。')
            if action == 'needs_authorization':
                lines.append('/configure 配置研究授权；现在仍可继续讨论。')
            if action == 'needs_clarification':
                lines.append(f'请继续补充明确意图，或 /dismiss {identifier} 忽略请求。')
            if action == 'applied' and row.get('action_proposal', {}).get('action') in ('start', 'continue'):
                lines.append(f'/apply {identifier} 检查并补全该请求的启动回执')
        elif reply in ('failed', 'needs_clarification'):
            lines.append(row.get('reply_error') or row.get('reason') or 'Leader 需要补充信息。')
            lines.append(f'可继续补充消息，或 /retry {identifier} 重试 · /dismiss {identifier} 忽略')
        else:
            # Native scrollback cannot erase an old warning; publish its current resolution.
            lines.append(_settled_receipt(reply))
        transcript.message({'message_id': 'receipt:' + identifier, 'role': 'system',
                            'kind': 'dialogue_receipt', 'text': '\n'.join(lines),
                            'status': 'recorded', 'created_at': row.get('created_at', 0)})


def _settled_receipt(reply):
    return {'queued': '已重新排队，等待回复；此前的待处理状态已更新。',
            'answering': '正在重新回复；此前的待处理状态已更新。',
            'waiting': '正在等待 Leader 回复；此前的待处理状态已更新。',
            'answered': '本条输入已回复；此前的待处理状态已结束。',
            'dismissed': '本条输入已忽略；此前的待处理状态已结束。'}.get(reply, '此前的待处理状态已结束。')
