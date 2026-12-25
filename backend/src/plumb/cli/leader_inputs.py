"""Project persisted Leader assessments without treating delivery as acceptance."""


from plumb.cli.i18n import is_en, tr
from plumb.contracts.card_copy import translate_system_text

DISPOSITIONS = {'accepted': '采纳', 'partial': '部分采纳', 'deferred': '暂缓', 'rejected': '未采纳'}
DISPOSITIONS_EN = {'accepted': 'Accepted', 'partial': 'Partially Accepted', 'deferred': 'Deferred', 'rejected': 'Rejected'}
INPUT_STATES = {'queued': '已记录，等待 Leader 评估', 'recorded': '仅记录',
                'cancelled': '任务已停止，未处理的建议已取消'}
INPUT_STATES_EN = {'queued': 'Recorded, awaiting Leader assessment', 'recorded': 'Recorded only',
                   'cancelled': 'Task stopped; unprocessed input cancelled'}


def leader_input_text(row, *, details=False):
    assessment = row.get('assessment')
    disp_map = DISPOSITIONS_EN if is_en() else DISPOSITIONS
    state_map = INPUT_STATES_EN if is_en() else INPUT_STATES
    status = (disp_map[assessment['disposition']] if row['status'] == 'assessed'
              else state_map[row['status']])
    lines = [tr(f'对你的补充 {row["input_id"]} · {status}', f'Follow-up {row["input_id"]} · {status}')]
    if details:
        lines.append(tr('建议原文：', 'Original input: ') + row['text'])
    if row.get('reason'):
        lines.append(tr('说明：', 'Note: ') + translate_system_text(row['reason']))
    if row['status'] == 'assessed':
        lines.extend((
            tr('理由：', 'Reason: ') + assessment['reason'],
            tr('下一步：', 'Next step: ') + assessment['next_step'],
        ))
    return '\n\n'.join(lines)


def project_leader_inputs(transcript, rows, now):
    for row in rows:
        identifier = 'leader-input:' + row['input_id']
        prior = transcript.get_entry(identifier)
        # Keep the first display position stable as durable assessment receipts arrive.
        created_at = prior.created_at if prior else now
        transcript.message({'message_id': identifier, 'role': 'assistant', 'kind': 'leader_input',
                            'text': leader_input_text(row), 'created_at': created_at,
                            'status': row['status']})
