"""Project durable reply and action decisions so reopening keeps recovery controls visible."""


from plumb.cli.i18n import is_en, tr

ACTION_LABELS = {
    'proposed': '等待执行', 'needs_authorization': '等待授权', 'applying': '正在应用请求',
    'applied': '请求已应用', 'rejected': '请求未应用', 'uncertain': '执行结果待确认',
    'dismissed': '请求已跳过',
    'superseded': '新输入已取代旧请求，等待重新理解', 'needs_clarification': '执行意图需要澄清',
}
ACTION_LABELS_EN = {
    'proposed': 'Pending execution', 'needs_authorization': 'Awaiting authorization', 'applying': 'Applying request',
    'applied': 'Request applied', 'rejected': 'Request rejected', 'uncertain': 'Outcome unconfirmed',
    'dismissed': 'Request skipped',
    'superseded': 'Superseded by newer input', 'needs_clarification': 'Clarification needed',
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
        raise ValueError(tr(
            '没有可执行的请求，请指定待处理请求的消息 ID。',
            'No executable request found; specify the pending message ID.',
        ))
    proposal = row['action_proposal']
    return {'action': proposal['action'], 'text': proposal.get('goal', ''),
            'criteria': tuple(proposal.get('acceptance', ())), 'message_id': row['message_id'],
            'proposal_turn_id': row.get('dialogue_turn_id')}


def project_dialogue_receipts(transcript, messages, *, emit_system_notices=False):
    """Project settled edit/withdraw markers; pending decisions belong in the non-hijacking CardDeck."""
    if not emit_system_notices:
        return
    labels = ACTION_LABELS_EN if is_en() else ACTION_LABELS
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
        lines = [
            tr(f'消息 {identifier}', f'Message {identifier}')
            + (tr(f' · 输入时任务 {task}', f' · task at input {task}') if task else tr(' · 输入时尚无研究任务', ' · no task bound at input'))
        ]
        if queue_action:
            lines.append(
                tr(
                    '已在认领前编辑，由 ' + row['replacement_message_id'] + ' 取代；原文保留。',
                    'Edited before claim, superseded by ' + row['replacement_message_id'] + '; original preserved.',
                )
                if queue_action == 'edited'
                else tr(
                    '已在认领前撤回；原文保留，未对研究生效。',
                    'Withdrawn before claim; original preserved and not applied to research.',
                )
            )
        elif action:
            from plumb.contracts.card_copy import translate_system_text

            lines.append(labels.get(action, action) + tr('：', ': ') + translate_system_text(row.get('action_reason') or ''))
            if action in ('proposed', 'needs_authorization'):
                lines.append(tr(
                    f'/apply {identifier} 重试执行 · /dismiss {identifier} 忽略请求',
                    f'/apply {identifier} retry · /dismiss {identifier} dismiss',
                ))
            if action == 'uncertain' and reply != 'dismissed':
                lines.append(tr(
                    f'/dismiss {identifier} 忽略本条输入；旧动作结果仍需核对，实际研究不会被撤销。',
                    f'/dismiss {identifier} dismiss input; prior action outcome still needs verification and active research is unchanged.',
                ))
            if action == 'needs_authorization':
                lines.append(tr('/configure 配置研究授权；现在仍可继续讨论。', '/configure set authorization scope; discussion remains open.'))
            if action == 'needs_clarification':
                lines.append(tr(
                    f'请继续补充明确意图，或 /dismiss {identifier} 忽略请求。',
                    f'Clarify your intent or run /dismiss {identifier} to dismiss.',
                ))
            if action == 'applied' and row.get('action_proposal', {}).get('action') in ('start', 'continue'):
                lines.append(tr(
                    f'/apply {identifier} 检查并补全该请求的启动回执',
                    f'/apply {identifier} verify and complete launch receipt',
                ))
        elif reply in ('failed', 'needs_clarification'):
            from plumb.contracts.card_copy import translate_system_text

            raw_err = row.get('reply_error') or row.get('reason')
            lines.append(translate_system_text(raw_err) if raw_err else tr('Leader 需要补充信息。', 'Leader needs more information.'))
            lines.append(tr(
                f'可继续补充消息，或 /retry {identifier} 重试 · /dismiss {identifier} 忽略',
                f'Send follow-up or run /retry {identifier} · /dismiss {identifier}',
            ))
        else:
            # Native scrollback cannot erase an old warning; publish its current resolution.
            lines.append(_settled_receipt(reply))
        transcript.message({'message_id': 'receipt:' + identifier, 'role': 'system',
                            'kind': 'dialogue_receipt', 'text': '\n'.join(lines),
                            'status': 'recorded', 'created_at': row.get('created_at', 0)})


def _settled_receipt(reply):
    if is_en():
        return {
            'queued': 'Re-queued awaiting reply; prior pending status updated.',
            'answering': 'Retrying reply; prior pending status updated.',
            'waiting': 'Awaiting Leader reply; prior pending status updated.',
            'answered': 'Input answered; prior pending status closed.',
            'dismissed': 'Input dismissed; prior pending status closed.',
        }.get(reply, 'Prior pending status closed.')
    return {'queued': '已重新排队，等待回复；此前的待处理状态已更新。',
            'answering': '正在重新回复；此前的待处理状态已更新。',
            'waiting': '正在等待 Leader 回复；此前的待处理状态已更新。',
            'answered': '本条输入已回复；此前的待处理状态已结束。',
            'dismissed': '本条输入已忽略；此前的待处理状态已结束。'}.get(reply, '此前的待处理状态已结束。')
