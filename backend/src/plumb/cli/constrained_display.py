"""Render the same current responsibilities and continuation facts as the report API."""

from plumb.cli.i18n import human_owner_label, tr


def constrained_lines(summary):
    lines = []
    snapshot = summary.get('constrained_report')
    if snapshot:
        goal_state = (
            tr('已独立验收', 'independently verified')
            if snapshot.get('original_goal_achieved')
            else tr('尚未独立验收', 'pending independent verification')
        )
        lines.append(
            tr(
                '[受限阻塞快照] 仅保存受阻现场供排障，不计入正式结论。正式报告复核：',
                '[Blocked Snapshot] Captures blocked state for troubleshooting only (not a finding). Formal report: ',
            )
            + str(snapshot.get('formal_report_review_status', 'unknown'))
            + tr('；原目标：', '; Original Goal: ')
            + goal_state
        )
        if not snapshot.get('artifact_snapshot_current'):
            lines.append(tr(
                '已发布快照早于最新状态；以下按当前待办显示。',
                'Published snapshot predates current state; showing live action items below.',
            ))
        lines.extend(snapshot[key] for key in ('report_path', 'coverage_limits_path', 'continuation_contract_path')
                     if snapshot.get(key))
    blockers = summary.get('current_blockers') or []
    if blockers:
        lines.append(
            tr('当前待解除阻塞与下一步：\n', 'Active blockers & next action:\n')
            + '\n'.join(_blocker(row) for row in blockers)
        )
    if (snapshot or blockers) and (continuation := summary.get('continuation')):
        lines.append(tr('恢复指引：', 'To continue: ') + continuation['reason'])
    return lines


def _blocker(row):
    owner = human_owner_label(row['owner'])
    req = tr('必要', 'required') if row['required'] else tr('可选', 'optional')
    work_label = row['work_order_id'] or tr('任务', 'task')
    return (
        f"- {work_label} · {owner} · {req}"
        f"{tr('：', ': ')}{row['reason']}"
        f"{tr('；解除条件：', '; unblock via: ')}{row['resume_condition']}"
    )
