"""Unread conversation intent fences new research without cancelling healthy experts."""

from plumb.persistence.dialogue_state import (
    pending_dialogue_inputs,
    turn_owns_execution,
    unresolved_input,
)
from plumb.persistence.leader_inputs import list_leader_inputs


def active_dialogues(store):
    return [body for _, body, _ in store._repo.list_collection('dialogue_runtimes')
            if body['status'] in ('running', 'cleanup_pending')]


def input_wait_reason(store, task_id):
    if pending_dialogue_inputs(store, task_id):
        return '等待 Lead 处理新消息；现有专家继续，未解决的输入可重试或忽略。'
    return None


def input_snapshot(store, task_id):
    # Soft Fence: benign settled Q&A ('discussion' / 'dismissed') never invalidates planning basis
    # or discards an in-flight Lead plan; only unclassified arrivals, supplements, and proposals do.
    return tuple((identifier, revision) for identifier, body, revision
                 in store._repo.list_collection('conversation_messages', task_id=task_id)
                 if body.get('routing_state') is not None
                 and body.get('routing_state') not in ('discussion', 'dismissed'))


def lead_wait_reason(store, task_id):
    conversations = [body for _, body, _ in store._repo.list_collection('conversations')
                     if task_id in linked_tasks(body)]
    linked = {task_id}
    for conversation in conversations:
        linked.update(linked_tasks(conversation))
    owners = {row['conversation_id'] for row in conversations}
    # A question posted before the first task keeps its null task binding after that task starts.
    if any(row['task_id'] in linked or row['conversation_id'] in owners
           for row in active_dialogues(store)):
        return 'Waiting for this conversation\'s active Lead reply or confirmed cleanup.'
    if any(row.record.role == 'lead' and row.record.task_id in linked
           for row in store.list_inflight_sessions()):
        return 'Waiting for this conversation\'s active research Lead.'
    return None


def linked_tasks(conversation):
    return {row['task_id'] for row in conversation.get('linked_tasks', ())} | {conversation.get('task_id')}


def _task_is_active_or_untracked(store, task_id: str | None) -> bool:
    if not task_id:
        return False
    if hasattr(store, 'load_task'):
        loaded = store.load_task(task_id)
        if loaded is not None and loaded.record.status != 'running':
            return False
    return True


def _conversation_has_pending_dialogue(store, conversation_id: str | None) -> bool:
    if not conversation_id or not hasattr(store, '_repo'):
        return False
    turn_rows = store._repo.list_collection('conversation_turns', conversation_id=conversation_id)
    if any(isinstance(body, dict) and turn_owns_execution(body) for _id, body, _rev in turn_rows):
        return True
    msg_rows = store._repo.list_collection('conversation_messages', conversation_id=conversation_id)
    for _id, body, _rev in msg_rows:
        if (
            isinstance(body, dict)
            and body.get('role') == 'user'
            and (unresolved_input(body) or body.get('reply_status') == 'queued')
        ):
            return True
    return False


def _task_needs_interactive_slot(store, task_id: str | None, *, conversations=None) -> bool:
    """Return True only when this specific task has pending dialogue, queued leader supplement, or sticky Lead demand."""
    if not task_id or not hasattr(store, '_repo'):
        return False
    if pending_dialogue_inputs(store, task_id):
        return True
    convs = (
        conversations
        if conversations is not None
        else [body for _, body, _ in store._repo.list_collection('conversations')]
    )
    for conv in convs:
        if task_id in linked_tasks(conv) and _conversation_has_pending_dialogue(store, conv.get('conversation_id')):
            return True
    if not _task_is_active_or_untracked(store, task_id):
        return False
    demand = store._repo.load('scheduling_demands', task_id)
    if demand and isinstance(demand[0], dict) and (
        demand[0].get('lead_waiting') or demand[0].get('role') == 'lead'
    ):
        return True
    if hasattr(store, 'list_decisions') and any(
        row.get('status') == 'queued' for row in list_leader_inputs(store, task_id)
    ):
        return True
    return False


_task_needs_lead_slot = _task_needs_interactive_slot


def _workspace_needs_interactive_slot(store, conversations, *, provider_id: str | None = None) -> bool:
    """Check workspace-wide interactive/Lead slot demand (including task_id=None / linked_tasks conversations)."""
    if not hasattr(store, '_repo'):
        return False
    for conv in conversations:
        if _conversation_has_pending_dialogue(store, conv.get('conversation_id')):
            return True
    for _id, demand, _rev in store._repo.list_collection('scheduling_demands'):
        if not isinstance(demand, dict):
            continue
        if not (demand.get('lead_waiting') or demand.get('role') == 'lead'):
            continue
        other_tid = demand.get('task_id')
        if not _task_is_active_or_untracked(store, other_tid):
            continue
        if provider_id is not None and demand.get('provider_id') not in (provider_id, 'default', 'unknown', None, ''):
            continue
        return True
    seen_tids: set[str] = set()
    for conv in conversations:
        for tid in linked_tasks(conv):
            if not tid or tid in seen_tids:
                continue
            seen_tids.add(tid)
            if pending_dialogue_inputs(store, tid):
                return True
            if not _task_is_active_or_untracked(store, tid):
                continue
            if provider_id is not None:
                d_row = store._repo.load('scheduling_demands', tid)
                if d_row and isinstance(d_row[0], dict) and d_row[0].get('provider_id') not in (
                    provider_id, 'default', 'unknown', None, '',
                ):
                    continue
            if hasattr(store, 'list_decisions') and any(
                row.get('status') == 'queued' for row in list_leader_inputs(store, tid)
            ):
                return True
    return False


def reserved_capacity_reason(store, task_id, policy, sessions, dialogues, provider_capacity):
    conversations = [body for _, body, _ in store._repo.list_collection('conversations')]
    global_interactive = bool(dialogues) or _workspace_needs_interactive_slot(store, conversations)
    provider_interactive = (
        any(row.get('provider_id') in (policy.provider_id, 'default', 'unknown') for row in dialogues)
        or _workspace_needs_interactive_slot(store, conversations, provider_id=policy.provider_id)
    )
    task_interactive = _task_needs_interactive_slot(store, task_id, conversations=conversations)
    if not global_interactive and not provider_interactive and not task_interactive:
        return None
    lead_active = any(row.role == 'lead' for row in sessions) or bool(dialogues)
    if global_interactive and not lead_active and policy.max_inflight > 1 and len(sessions) >= policy.max_inflight - 1:
        return 'Waiting for expert capacity; one configured slot is reserved for Lead responses.'
    provider_sessions = [row for row in sessions if row.provider_id in (policy.provider_id, 'default', 'unknown')]
    provider_lead = any(row.role == 'lead' for row in provider_sessions) or any(
        row.get('provider_id') in (policy.provider_id, 'default', 'unknown') for row in dialogues)
    if provider_interactive and not provider_lead and provider_capacity > 1 and len(provider_sessions) >= provider_capacity - 1:
        return 'Waiting for provider expert capacity; one configured slot is reserved for Lead responses.'
    owned = [row for row in sessions if row.task_id == task_id]
    if (task_interactive
            and policy.max_inflight_per_task > 1
            and len(owned) >= policy.max_inflight_per_task - 1
            and not any(row.role == 'lead' for row in owned)
            and not any(row.get('task_id') == task_id for row in dialogues)):
        return 'Waiting for task expert capacity; one configured slot is reserved for its Lead.'
    return None
