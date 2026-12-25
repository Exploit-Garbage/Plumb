"""Describe recorded usage without treating missing receipts as free execution."""


from plumb.cli.i18n import is_en, tr

_REASON_LABELS = {
    'missing_total': '未取得当前累计计数',
    'missing_baseline': '未取得计数基线',
    'baseline_unknown': '恢复基线未确认（仅由本轮用量推导）',
    'child_usage_uncovered': '已观察子线程活动未被用量覆盖',
    'stopped': '执行器结果记录停止',
    'counter_below_baseline': '当前计数低于基线',
    'observed_counter_decrease': '已观察累计计数下降',
    'missing_turn_usage': '部分已知轮次缺用量记录',
    'forced_shutdown_invalidation': '强制关闭后完整性被标为未确认',
    'no_completed_turn_usage': '未观察到完成轮次的用量回执',
    'incomplete_turn_usage_categories': '已完成轮次的用量类别不完整',
    'executor_error_invalidation': '执行器错误路径将完整性标为未确认',
}
_REASON_LABELS_EN = {
    'missing_total': 'Current cumulative total unavailable',
    'missing_baseline': 'Baseline counter unavailable',
    'baseline_unknown': 'Resume baseline unconfirmed (inferred from current turn only)',
    'child_usage_uncovered': 'Observed child thread activity not covered by usage',
    'stopped': 'Executor result recording stopped',
    'counter_below_baseline': 'Current counter below baseline',
    'observed_counter_decrease': 'Observed cumulative counter decreased',
    'missing_turn_usage': 'Some known turns missing usage receipts',
    'forced_shutdown_invalidation': 'Completeness invalidated after forced shutdown',
    'no_completed_turn_usage': 'No completed-turn usage receipts observed',
    'incomplete_turn_usage_categories': 'Incomplete usage categories on completed turns',
    'executor_error_invalidation': 'Completeness invalidated on executor error path',
}


def _unit_label(unit: str) -> str:
    if not is_en():
        return unit
    return {'会话': 'session(s)', '回复轮次': 'reply turn(s)'}.get(unit, unit)


def usage_text(usage: dict | None, *, unit='会话') -> str:
    usage = usage or {}
    u = _unit_label(unit)
    lines = [_token_text(usage, u)]
    if role_line := _role_text(usage, u):
        lines.append(role_line)
    if usage.get('cached_input_sessions'):
        lines.append(tr(
            f'缓存输入：{usage["cached_input_tokens"]:,} token（包含在输入中，不重复加计）。',
            f'Cached input: {usage["cached_input_tokens"]:,} tokens (included in input total, not double-counted).',
        ))
    if missing := usage.get('missing_receipt_sessions'):
        lines.append(tr(
            f'另有 {missing} 个{unit}尚无用量回执，未计入以上完整性。',
            f'{missing} additional {u} have no usage receipt yet and are excluded from completeness.',
        ))
    lines.append(_cost_text(usage))
    lines.extend(_diagnostic_lines(usage, u))
    return '\n'.join(lines)


def _role_text(usage, u):
    by_role = usage.get('by_role')
    if not isinstance(by_role, dict):
        return ''
    parts = []
    for key, label in (('lead', 'Leader'), ('expert', tr('专家与复核', 'Specialists & Review'))):
        bucket = by_role.get(key)
        if not isinstance(bucket, dict) or not bucket.get('sessions'):
            continue
        prefix = 'token ' if bucket.get('complete') else tr('token 下界 ', 'tokens >= ')
        parts.append(tr(
            f'{label} {bucket["sessions"]} 个{u}（{prefix}{bucket.get("observed_total_tokens", 0):,}）',
            f'{label} {bucket["sessions"]} {u} ({prefix}{bucket.get("observed_total_tokens", 0):,})',
        ))
    return (tr('角色拆分：', 'By role: ') + ' · '.join(parts) + tr('。', '.')) if parts else ''


def dialogue_usage_text(usage: dict) -> str:
    lines = [
        tr('独立对话用量（本对话全部回复轮次，不含研究任务）：', 'Dialogue usage (all reply turns in this conversation, excluding research tasks):'),
        tr('以下仅统计归属已确认的结算回执。', 'Only attributed settled receipts are counted below.'),
        usage_text(usage, unit='回复轮次'),
    ]
    if usage.get('missing_receipt_sessions'):
        lines.append(tr('尚无用量回执不代表未执行或未消费。', 'Missing receipts do not imply zero execution or zero cost.'))
    if unmatched := usage.get('unattributed_accounting_records'):
        lines.append(tr(
            f'另有 {unmatched} 条对话账本记录归属无法确认，未计入以上用量；相关用量仍未知。',
            f'{unmatched} unattributed dialogue ledger record(s) excluded; their usage remains unknown.',
        ))
    return '\n'.join(lines)


def _token_text(usage, u):
    count = usage.get('total_sessions', 0)
    if not count:
        return tr('用量：暂无已结算回执，token 总量未知。', 'Usage: no settled receipts yet; total tokens unknown.')
    total = usage.get('observed_total_tokens')
    if total is None:
        amount = tr('token 总量未知', 'total tokens unknown')
    else:
        amount = ('token ' if usage['complete'] else tr('token 下界 ', 'tokens >= ')) + f'{total:,}'
    incomplete = usage.get('incomplete_sessions', 0)
    unknown = usage.get('unknown_sessions', 0)
    return tr(
        f'用量（仅已结算回执）：{count} 个{u}，{amount}；'
        f'{incomplete} 条不完整，{unknown} 条 token 全未知。尚无回执的{u}未计入。',
        f'Usage (settled receipts only): {count} {u}, {amount}; '
        f'{incomplete} incomplete, {unknown} unknown tokens. Unsettled {u} excluded.',
    )


def _cost_text(usage):
    if usage.get('actual_cost_usd') is not None:
        return tr(
            f'已结算回执费用：${usage["actual_cost_usd"]:g}（已报告）。',
            f'Settled receipt cost: ${usage["actual_cost_usd"]:g} (reported).',
        )
    if usage.get('observed_cost_usd') is not None:
        return tr(
            f'已结算回执费用下界：${usage["observed_cost_usd"]:g}；仍有费用未知。',
            f'Settled receipt cost lower bound: ${usage["observed_cost_usd"]:g}; remaining cost unknown.',
        )
    return tr('费用：未取得账单。', 'Cost: billing unavailable.')


def _diagnostic_lines(usage, u):
    incomplete = usage.get('incomplete_sessions', 0)
    if not incomplete:
        return []
    lines = [tr(
        f'用量诊断（执行器返回时的记录，仅限已结算的不完整{u}）：',
        f'Usage diagnostics (executor return records, settled incomplete {u} only):',
    )]
    diagnostics = usage.get('diagnostics')
    if diagnostics is None:
        return [*lines, tr(
            f'原因未知：{incomplete} 个{u}（未提供可用诊断）。',
            f'Unknown cause: {incomplete} {u} (no diagnostics recorded).',
        )]
    lines.append(tr(
        f'可用诊断：{diagnostics["diagnostic_sessions"]}/{incomplete} 个{u}。',
        f'Diagnostics available: {diagnostics["diagnostic_sessions"]}/{incomplete} {u}.',
    ))
    counts = diagnostics['reason_counts']
    reason_map = _REASON_LABELS_EN if is_en() else _REASON_LABELS
    lines.extend(
        tr(f'  {label}：{counts[code]} 个{u}。', f'  {label}: {counts[code]} {u}.')
        for code, label in reason_map.items() if counts.get(code)
    )
    if unknown := diagnostics['unknown_reason_sessions']:
        lines.append(tr(
            f'原因未知或仍有未识别部分：{unknown} 个{u}。',
            f'Unknown or partially unclassified cause: {unknown} {u}.',
        ))
    if changed := diagnostics['executor_settlement_mismatch_sessions']:
        lines.append(tr(
            f'执行器记录完整、最终结算不完整：{changed} 个{u}；结算阶段原因未知。',
            f'Complete at executor, incomplete at settlement: {changed} {u}; settlement cause unknown.',
        ))
    lines.append(tr(
        f'各项可在同一{u}重叠，不能相加；最终完整性以结算为准。',
        f'Causes may overlap within the same {u} and are not additive; final completeness is authoritative at settlement.',
    ))
    return lines
