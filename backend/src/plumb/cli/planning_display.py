"""A planner fault and live expert execution are independent, observable conditions."""


def planning_text(state):
    planning = state.get('planning')
    if not planning or planning['state'] != 'blocked':
        return ''
    active = planning['active_expert_count']
    continuation = f'；仍有 {active} 位专家执行' if active else '；当前没有专家执行'
    kind = planning.get('failure_kind')
    if kind == 'empty_model_output':
        prefix = '模型空响应受阻'
    elif kind == 'malformed_model_output':
        prefix = '模型格式损坏受阻'
    else:
        prefix = '规划受阻'
    return prefix + continuation + '。原因：' + planning['reason']
