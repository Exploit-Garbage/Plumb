"""A planner fault and live expert execution are independent, observable conditions."""


from plumb.cli.i18n import tr


def planning_text(state):
    planning = state.get('planning')
    if not planning or planning['state'] != 'blocked':
        return ''
    active = planning['active_expert_count']
    continuation = (
        tr(f'；仍有 {active} 位专家执行', f'; {active} specialist(s) still active')
        if active
        else tr('；当前没有专家执行', '; no specialists currently active')
    )
    kind = planning.get('failure_kind')
    if kind == 'empty_model_output':
        prefix = tr('模型空响应受阻', 'Blocked on empty model output')
    elif kind == 'malformed_model_output':
        prefix = tr('模型格式损坏受阻', 'Blocked on malformed model output')
    else:
        prefix = tr('规划受阻', 'Planning blocked')
    return prefix + continuation + tr('。原因：', '. Reason: ') + planning['reason']
