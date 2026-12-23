"""An interrupted control request is visible uncertainty, never permission to replay it."""

from plumb.persistence.session_runtime import execution_lock
from plumb.persistence.source_runtime import RuntimeBusy


def action_lock(service, conversation_id):
    return execution_lock(service._store.sessions_root / '.actions' / (conversation_id + '.lock'))


def reconcile_action_claims(service, conversation_id):
    try:
        with action_lock(service, conversation_id):
            with service._store.transaction() as store:
                try:
                    rows = store._repo.list_collection(
                        'conversation_actions', conversation_id=conversation_id, status='applying',
                    )
                except TypeError:
                    rows = store._repo.list_collection('conversation_actions')
                for identifier, body, revision in rows:
                    if body['conversation_id'] == conversation_id and body['status'] == 'applying':
                        _uncertain(store, identifier, body, revision)
    except RuntimeBusy:
        return


def _uncertain(store, identifier, body, revision):
    reason = '动作处理进程已退出，执行结果尚未确认；请先查看任务现状，再明确下一步。'
    store._repo.save('conversation_actions', identifier, {
        **body, 'status': 'uncertain', 'reason': reason, 'run_required': False}, revision)
    message, message_revision = store._repo.load('conversation_messages', body['message_id'])
    store._repo.save('conversation_messages', body['message_id'], {
        **message, 'action_status': 'uncertain', 'action_reason': reason,
        'routing_state': 'needs_clarification', 'reply_status': 'needs_clarification'}, message_revision)
