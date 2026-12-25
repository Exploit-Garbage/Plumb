"""Render recorded expert calls without inferring timings or causal links."""

from plumb.cli.i18n import is_en, tr
from plumb.cli.terminal_render import status_label


_EXECUTION = {'observed': '已观察执行', 'not_started': '确认未启动', 'unknown': '是否执行未确认'}
_EXECUTION_EN = {'observed': 'observed execution', 'not_started': 'confirmed unstarted', 'unknown': 'execution unconfirmed'}
_SOURCES = {'session_accounting': '会话结算', 'runtime_result': '执行回执',
            'runtime_registered': '会话登记', 'delivery': '交付记录',
            'runtime_failure': '故障记录', 'session_event': '会话事件'}
_SOURCES_EN = {'session_accounting': 'session accounting', 'runtime_result': 'runtime receipt',
               'runtime_registered': 'session registry', 'delivery': 'delivery record',
               'runtime_failure': 'failure record', 'session_event': 'session event'}
_ROLES = {'lead': 'Leader', 'expert': '研究或复核', 'analysis': '固定分析',
          'experiment': '固定实验', 'deployment': '固定部署'}
_ROLES_EN = {'lead': 'Leader', 'expert': 'Research / Review', 'analysis': 'Fixed Analysis',
             'experiment': 'Fixed Experiment', 'deployment': 'Fixed Deployment'}
_INVOCATIONS = {'model': '模型会话', 'mechanical': '机械执行'}
_INVOCATIONS_EN = {'model': 'Model Session', 'mechanical': 'Mechanical Run'}
_RELATIONS = {
    'planned': '规划派单', 'reused': '规划复用', 'observed_result': '规划参考结果',
    'depends_on': '工单依赖', 'review_of': '独立复核', 'replacement_of': '显式替代',
    'parent_delivery': '源交付', 'repair_of': '交付纠正',
    'attempt_of': '执行尝试', 'review_delivery': '复核交付',
}
_RELATIONS_EN = {
    'planned': 'planned dispatch', 'reused': 'plan reuse', 'observed_result': 'observed result',
    'depends_on': 'depends on', 'review_of': 'independent review', 'replacement_of': 'replacement of',
    'parent_delivery': 'parent delivery', 'repair_of': 'format repair',
    'attempt_of': 'attempt of', 'review_delivery': 'review delivery',
}
_ENTITIES = {'session': '会话', 'work_order': '工单', 'delivery': '交付'}
_ENTITIES_EN = {'session': 'Session', 'work_order': 'WorkOrder', 'delivery': 'Delivery'}
_DISPOSITIONS = {'accepted': '已接纳', 'partial': '部分满足', 'blocked': '已阻塞',
                 'review_required': '等待独立复核'}
_DISPOSITIONS_EN = {'accepted': 'Accepted', 'partial': 'Partial', 'blocked': 'Blocked',
                    'review_required': 'Awaiting Review'}


def trace_text(trace):
    summary = trace['summary']
    lines = [
        tr(
            f'任务 {trace["task_id"]} · {status_label(trace["task_status"])} · 专家调用链路',
            f'Task {trace["task_id"]} · {status_label(trace["task_status"])} · Specialist Call Trace',
        ),
        trace['scope_note'],
        trace['timing_note'],
        tr(
            f'共 {summary["call_count"]} 次会话登记：'
            f'{summary["observed_execution_count"]} 次已观察执行，'
            f'{summary["unstarted_count"]} 次确认未启动，'
            f'{summary["unknown_start_count"]} 次是否执行未确认。',
            f'{summary["call_count"]} registered session(s): '
            f'{summary["observed_execution_count"]} observed, '
            f'{summary["unstarted_count"]} confirmed unstarted, '
            f'{summary["unknown_start_count"]} unconfirmed.',
        ),
        tr('已记录执行耗时累计：', 'Cumulative recorded runtime: ') + _duration(summary['known_elapsed_s_sum']) + tr(
            f'；{summary["elapsed_missing_count"]} 次耗时未知。',
            f'; {summary["elapsed_missing_count"]} with unknown duration.',
        ),
        tr(
            '\n按专家汇总（累计执行耗时，不能相加为任务墙钟时间）：',
            '\nPer-specialist totals (cumulative runtime; not additive to wall-clock time):',
        ),
    ]
    lines[3:3] = _research_timing_lines(trace.get('research_timing'))
    for expert in summary['expert_totals']:
        lines.append(tr(
            f'- {_identity(expert)} · {expert["call_count"]} 次 · '
            + _duration(expert['known_elapsed_s_sum'])
            + f' · {expert["elapsed_missing_count"]} 次耗时未知',
            f'- {_identity(expert)} · {expert["call_count"]} call(s) · '
            + _duration(expert['known_elapsed_s_sum'])
            + f' · {expert["elapsed_missing_count"]} unknown duration',
        ))
    lines.append(tr(
        '\n逐次调用（会话登记顺序，不代表串行执行）：',
        '\nIndividual calls (registration order; does not imply serial execution):',
    ))
    if not trace['calls']:
        lines.append(tr('尚无会话登记。', 'No registered sessions yet.'))
    for index, call in enumerate(trace['calls'], 1):
        lines.extend(_call_lines(index, call))
    lines.append(tr('\n工单记录：', '\nWork Orders:'))
    for work in trace['work_orders']:
        lines.extend(_work_lines(work))
    lines.append(tr(
        '\n已记录关系（箭头方向按关系类型解释）：',
        '\nRecorded relations (arrow direction follows relation type):',
    ))
    lines.extend(_relation_line(row) for row in trace['relations'])
    if not trace['relations']:
        lines.append(tr('尚无明确的关系记录。', 'No explicit relations recorded yet.'))
    lines.append(tr('\n导出完整 JSON：plumb --workspace WORKSPACE trace ', '\nExport full JSON: plumb --workspace WORKSPACE trace ') + trace['task_id'])
    return '\n'.join(lines)


def _call_lines(index, call):
    en = is_en()
    inv_map = _INVOCATIONS_EN if en else _INVOCATIONS
    exec_map = _EXECUTION_EN if en else _EXECUTION
    disp_map = _DISPOSITIONS_EN if en else _DISPOSITIONS
    attempt = str(call['attempt']) if call['attempt'] is not None else tr('未知', 'unknown')
    lines = [
        f'{index}. {_identity(call)} · {inv_map[call["invocation_kind"]]} · {call["session_id"]}',
        tr(
            f'   工单：{call["work_order_id"] or "无"} · 尝试：{attempt}'
            + (f'（{_source(call["attempt_source"])}）' if call['attempt_source'] else ''),
            f'   WorkOrder: {call["work_order_id"] or "none"} · Attempt: {attempt}'
            + (f' ({_source(call["attempt_source"])})' if call['attempt_source'] else ''),
        ),
        tr(
            f'   会话状态：{status_label(call["status"])} · {exec_map[call["execution_state"]]}',
            f'   Session status: {status_label(call["status"])} · {exec_map[call["execution_state"]]}',
        ),
        tr('   执行耗时：', '   Duration: ') + _duration(call['elapsed_s'])
        + (tr(f'（来源：{_source(call["elapsed_source"])}）', f' (source: {_source(call["elapsed_source"])})') if call['elapsed_source'] else ''),
    ]
    if call['repair_of_session_id']:
        lines.append(tr('   纠正来源会话：', '   Repair of session: ') + call['repair_of_session_id'])
    for delivery in call['deliveries']:
        disposition = delivery.get('disposition', '')
        lines.append(tr(
            f'   交付 {delivery["delivery_id"]}：',
            f'   Delivery {delivery["delivery_id"]}: ',
        ) + disp_map.get(disposition, disposition or tr('处置未知', 'unknown disposition')))
        if delivery.get('reason'):
            lines.append(tr('   原因：', '   Reason: ') + delivery['reason'])
    if call['failure']:
        lines.append(tr('   故障：', '   Failure: ') + call['failure']['reason'])
    return lines


def _work_lines(work):
    lines = [
        f'- {work["work_order_id"]} · {work["expert_id"]} · {status_label(work["status"])}',
        tr('  目标：', '  Goal: ') + work['goal'],
    ]
    if work['research_stage']:
        lines.append(tr('  阶段：', '  Stage: ') + work['research_stage'])
    if work['depends_on']:
        sep = tr('、', ', ')
        lines.append(tr('  依赖工单：', '  Depends on: ') + sep.join(work['depends_on']))
    lines.append(tr('  规划来源会话：', '  Planned by session: ') + (work['planned_by_session_id'] or tr('未记录', 'unrecorded')))
    return lines


def _relation_line(relation):
    en = is_en()
    ent_map = _ENTITIES_EN if en else _ENTITIES
    rel_map = _RELATIONS_EN if en else _RELATIONS
    sep = ': ' if en else '：'
    return (f'- {ent_map[relation["source_type"]]} {relation["source_id"]} → '
            f'{ent_map[relation["target_type"]]} {relation["target_id"]}{sep}'
            + rel_map.get(relation['kind'], relation['kind']))


def _source(source):
    return (_SOURCES_EN if is_en() else _SOURCES).get(source, source)


def _identity(row):
    role = row['role']
    fallback = tr('专家身份未知', 'Unknown specialist') if role in ('lead', 'expert') else tr('宿主固定流程', 'Host fixed pipeline')
    role_map = _ROLES_EN if is_en() else _ROLES
    return (row['expert_id'] or fallback) + ' · ' + role_map.get(role, role)


def _duration(seconds):
    if seconds is None:
        return tr('未知', 'unknown')
    hours, remainder = divmod(seconds, 3600)
    minutes, remainder = divmod(remainder, 60)
    if is_en():
        prefix = (f'{int(hours)}h ' if hours else '') + (f'{int(minutes)}m ' if minutes else '')
        return prefix + f'{remainder:.3f}s'
    prefix = (f'{int(hours)} 小时 ' if hours else '') + (f'{int(minutes)} 分 ' if minutes else '')
    return prefix + f'{remainder:.3f} 秒'


def _research_timing_lines(timing):
    if not timing or not timing['enabled']:
        return []
    status_zh = {'met': '有据达标', 'missed': '有据未达标', 'unknown': '尚不能判定'}
    status_en = {'met': 'Met (evidenced)', 'missed': 'Missed (evidenced)', 'unknown': 'Indeterminate'}
    status = status_en if is_en() else status_zh
    start, result = timing['research_delay_s'], timing['result_delay_s']
    return [
        tr('研究启动（目标材料可读后 30 分钟）：', 'Research launch (30 min after materials readable): ') + status[start['status']],
        tr('可证开始等待区间：', 'Provable launch delay interval: ') + _interval(start),
        tr('首份可复查候选成果等待区间：', 'First reviewable candidate interval: ') + _interval(result),
        timing['note'],
    ]


def _interval(row):
    if row['lower'] is None or row['upper'] is None:
        return tr('未知', 'unknown')
    return _duration(row['lower']) + tr(' 至 ', ' to ') + _duration(row['upper'])
