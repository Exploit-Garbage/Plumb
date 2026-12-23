"""Persist the control entrypoint without inferring who generated a terminal key."""

_SOURCES = {
    'conversation': ('operator', '收到对话中的明确暂停请求。'),
    'command_pause': ('operator', '收到 /pause 命令。'),
    'command_exit': ('operator', '收到退出命令；退出前暂停并清理研究。'),
    'keyboard_escape': ('operator', '主界面收到 Esc 暂停输入。'),
    'keyboard_pause': ('operator', '快捷控制栏收到暂停请求。'),
    'keyboard_interrupt': ('operator', '收到中断输入（Ctrl-C 或 SIGINT）。'),
    'keyboard_eof': ('operator', '收到 Ctrl-D 退出输入；退出前暂停并清理研究。'),
    'terminal_eof': ('kernel', '终端输入已关闭；暂停并清理研究。'),
    'terminal_error': ('kernel', '终端异常退出；暂停并清理研究。'),
    'terminal_return': ('kernel', '终端界面已结束；暂停并清理研究。'),
    'observer_error': ('kernel', '终端状态读取异常；暂停并清理研究。'),
    'worker_shutdown': ('kernel', '当前宿主正在关闭；暂停其负责的研究。'),
    'coordinator_interrupted': ('kernel', '协调器中断并暂停在途研究以执行安全清理。'),
    'coordinator_error': ('kernel', '协调器捕获不可局部隔离的内部异常，触发安全暂停以保护共享状态。'),
    'session_exception': ('kernel', '会话执行发生不可局部隔离异常，触发任务暂停并清理在途会话。'),
    'lead_error': ('kernel', 'Lead 编排发生异常，触发任务暂停并清理在途会话。'),
    'provider_quota_exhausted': ('kernel', '模型服务商配额已耗尽，自动暂停研究等待配额重置或切换服务商。'),
    'lab_cleanup_unconfirmed': ('kernel', '实验节点命令清理回执未确认，内核自动挂起任务并保留执行归属等待清理核对。'),
    'service': ('kernel', '调用方未提供暂停触发来源。'),
}


def pause_request(task_id, source, created_at, error_type=None, *,
                  reason=None, session_id=None, failure_id=None, extra=None):
    if source not in _SOURCES:
        raise ValueError('Unknown pause source: ' + str(source))
    actor, default_reason = _SOURCES[source]
    body = {
        'by': actor,
        'task_id': task_id,
        'disposition': 'paused',
        'source': source,
        'created_at': created_at,
        'reason': reason if isinstance(reason, str) and reason.strip() else default_reason,
    }
    if error_type:
        body['error_type'] = error_type
    if session_id:
        body['session_id'] = session_id
    if failure_id:
        body['failure_id'] = failure_id
    if isinstance(extra, dict):
        for key, value in extra.items():
            if key not in body and value is not None:
                body[key] = value
    return body


def pause_details(store, task):
    if task.status not in ('pausing', 'paused'):
        return None
    paused_rows = [
        (idx, row) for idx, row in enumerate(store.list_decisions(task.task_id))
        if row.get('disposition') == 'paused'
    ]
    if not paused_rows:
        return {'source': 'unrecorded', 'created_at': None,
                'reason': '历史记录未保存暂停触发来源，无法判断具体入口。'}
    # Compare by recorded timestamp first so cross-prefix IDs (e.g. 'op-1' vs 'dec-42')
    # never invert chronological order.
    _idx, request = max(
        paused_rows,
        key=lambda item: (
            float(item[1]['created_at']) if isinstance(item[1].get('created_at'), (int, float)) else -1.0,
            item[0],
        ),
    )
    if 'source' not in request:
        return {'source': 'unrecorded', 'created_at': None,
                'reason': '历史记录未保存暂停触发来源，无法判断具体入口。'}
    return {key: request[key] for key in ('source', 'created_at', 'reason', 'error_type',
                                          'session_id', 'failure_id')
            if key in request}
