"""Publish immutable host facts; report acceptance and Goal acceptance stay independent."""

import csv
import io
import json
from pathlib import Path

from plumb.workflow.constrained_state import blocking_state


def materialize(store, ids, task_id, report):
    task = store.load_task(task_id).record
    if task.status not in ('blocked', 'paused', 'pausing', 'cancelled', 'cancelling') or not store.sessions_root:
        return None
    state = blocking_state(store, task_id)
    payload = _payload(store, task, report, state)
    previous = None
    for ev in store.list_events(
        task_id,
        kinds=('constrained_report_published', 'recovery', 'task.resumed', 'task_resumed'),
    ):
        kind = ev.get('kind')
        if kind in ('task.resumed', 'task_resumed') or (kind == 'recovery' and ev.get('resumed') is True):
            previous = None
        elif kind == 'constrained_report_published':
            previous = ev
    if previous and previous.get('publication_basis') == payload:
        return _summary(previous)
    identifier = ids.mint('evt')
    directory = (Path(store.sessions_root) / 'deliverables' / task.product_id / task_id
                 / 'constrained_report' / identifier)
    directory.mkdir(parents=True, exist_ok=True)
    paths = {'report_path': str(directory / 'analysis_report.md'),
             'coverage_limits_path': str(directory / 'coverage_limits.csv'),
             'continuation_contract_path': str(directory / 'continuation_contract.json')}
    published = {**payload, **paths}
    Path(paths['report_path']).write_text(_markdown(published), encoding='utf-8')
    Path(paths['coverage_limits_path']).write_text(_coverage(published), encoding='utf-8')
    Path(paths['continuation_contract_path']).write_text(
        json.dumps(published, ensure_ascii=False, indent=2) + '\n', encoding='utf-8')
    event = {'kind': 'constrained_report_published', 'simulation': True,
             **published, 'publication_basis': payload}
    store.append_event(identifier, event)
    return _summary(event)


def _summary(event):
    return {key: value for key, value in event.items()
            if key not in ('kind', 'publication_basis', 'id')}


def _payload(store, task, report, state):
    closure = report.get('closure_contract') or {}
    blockers = state['current_blockers']
    packets = list(report.get('port_packets') or ())
    partial = [row for row in report.get('expert_deliveries', ())
               if row.get('partial_artifact_usability') == 'archived_unaccepted']
    reuse = [row for row in store.list_decisions(task.task_id, author='kernel')
             if row.get('action_kind') == 'reuse_existing_work']
    return {'schema': 'continuation-contract/v1', 'simulation': True,
        'report_kind': 'host_constrained_snapshot', 'acceptance_effect': 'none',
        'formal_report_review_status': closure.get('formal_report_review_status', 'absent'),
        'formal_report_writer_delivery_id': closure.get('formal_report_writer_delivery_id'),
        'original_goal_achieved': closure.get('original_goal_achieved', False),
        'task_id': task.task_id, 'product_id': task.product_id, 'goal': task.goal,
        'task_status': task.status, 'task_revision': state['task_revision'],
        'completed_ports': sorted({row['port_type'] for row in packets}),
        'port_packets': packets, 'vuln_ledger_count': len(report.get('vuln_ledger') or ()),
        'open_blockers': [_blocker_text(row) for row in blockers],
        'hard_blockers': [row['resume_condition'] for row in blockers if row['required']],
        'optional_controller_config_gaps': _optional_gaps(blockers),
        'external_input_waits': _external_waits(blockers),
        'partial_archived_deliveries': partial, 'plan_reuse_records': reuse,
        'convergence_audit': closure.get('convergence_audit'),
        'cleanup': report.get('cleanup', {'status': 'unknown', 'cleanup_confirmed': None}),
        'publication_status': report.get('final_output') or {},
        'state_basis': state, **state}


def _optional_gaps(blockers):
    return [{**row, **row['condition_refs'], 'consumer_work_order_id': row['work_order_id'],
             'blocker_scope': 'controller_config', 'blocker_code': row['code'],
             'optional_for_degraded_progress': True, 'repairable_by_expert': False}
            for row in blockers if row['category'] == 'controller_config_optional']


def _external_waits(blockers):
    return [{**row, **row['condition_refs'], 'dependency_scope': row['category'],
             'waiting_for': 'external_input'} for row in blockers if row['code'] == 'external_input']


def _blocker_text(row):
    scope = row['work_order_id'] or 'task'
    return f"{scope} [{row['category']}/{row['code']}] ({row['owner']}): {row['reason']}"


def _markdown(payload):
    lines = [f"# {payload['product_id']} ({payload['task_id']}) — 宿主受限事实快照", '',
        '## 1. 执行摘要',
        '- `simulation=true`；`report_kind=host_constrained_snapshot`；`acceptance_effect=none`。',
        f"- 任务状态：`{payload['task_status']}`；目标：{payload['goal']}",
        f"- 正式报告独审状态：`{payload['formal_report_review_status']}`。",
        f"- 原 Goal 独立结算：`original_goal_achieved={str(payload['original_goal_achieved']).lower()}`。",
        '- 事实快照不创建 accepted Delivery；未执行保持未覆盖，不能写为阴性研究结果。', '',
        '## 2. 已记录成果与覆盖边界',
        *[f'- 已登记端口类型：`{port}`。' for port in payload['completed_ports']],
        f"- 漏洞账本记录数：{payload['vuln_ledger_count']}；此数量不表示已确认结论。",
        *[f"- 部分归档：`{row['work_order_id']}` / `{row.get('latest_delivery_id')}`；`semantic_accepted=false`。"
          for row in payload['partial_archived_deliveries']], '',
        '## 3. 当前阻塞、责任与解除条件']
    lines.extend(_blocker_lines(payload['current_blockers']))
    lines.extend(['', '## 4. 历史承接与审核',
        *[f"- `{row['work_order_id']}` 已交给当前承接者 `{row['current_work_order_id']}`；原记录保留为历史。"
          for row in payload['historical_work']],
        *[f"- 历史审核 `{row['work_order_id']}` 不判定当前作者提交。"
          for row in payload['historical_reviews']], '',
        '## 5. 接续合同', payload['continuation']['reason'],
        '- `automatic_resume=false`；快照不会解除暂停、授权、材料或清理门。',
        *[f'- 必要条件：{condition}' for condition in payload['resume_conditions']], '',
        '## 6. 收口与发布事实',
        f"- 清理状态：`{payload['cleanup'].get('status', 'unknown')}`；仅依据已有归属回执。",
        f"- 产品成果包发布记录：`{payload['publication_status'].get('status', 'absent')}`。",
        f"- 产品成果包发布原因：{payload['publication_status'].get('reason', '')}",
        '- 正式报告质量、原 Goal 与资源清理分别结算；详情保留在同目录 JSON。', ''])
    return '\n'.join(lines)


def _blocker_lines(blockers):
    if not blockers:
        return ['- 当前无登记阻塞；这不构成原 Goal 的验收。']
    return [f"- {_blocker_text(row)}；{'必要' if row['required'] else '可选'}解除条件：{row['resume_condition']}"
            for row in blockers]


def _coverage(payload):
    buffer = io.StringIO(newline='')
    writer = csv.writer(buffer)
    writer.writerow(['limit_id', 'scope', 'category', 'reason', 'owner', 'resume_condition', 'code', 'required'])
    for index, row in enumerate(payload['current_blockers'], 1):
        writer.writerow([f'lim-{index}', row['work_order_id'] or payload['task_id'], row['category'],
                         row['reason'], row['owner'], row['resume_condition'], row['code'], row['required']])
    return buffer.getvalue()
