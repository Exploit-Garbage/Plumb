"""Bind native execution to an authorized author work order and a confirmed pause."""

from dataclasses import replace

from plumb.contracts.executor import CapabilityRequest, FeatureSet
from plumb.kernel import statuses
from plumb.kernel.agents import AGENTS


def attach_native_goal(store, session, request, *, work=None):
    task = store.load_task(session.task_id).record
    if (
        not task.goal_criteria
        or request.role != 'expert'
        or session.repair_of_session_id
        or (request.capability_request and 'subagents' in request.capability_request.features.required)
    ):
        return request
    if work is None:
        work = store.load_work_order(session.work_order_id).record
    if not _is_author(store, work):
        return request
    objective = (
        f'Complete authorized Plumb work order {work.work_order_id} for task {work.task_id}. '
        'The current taskpack contains the full immutable goal, acceptance criteria and scope. '
        'Produce a candidate Delivery supported by evidence; Plumb independently decides acceptance. '
        'Do not set a token budget. Report unresolved requirements honestly.'
    )
    capability = request.capability_request or CapabilityRequest()
    features = capability.features
    requested = FeatureSet(required=(*features.required, 'native_goal'), optional=features.optional,
                           parameters=(*features.parameters, ('native_goal_objective', objective)))
    saved = _resumable_goal(store, session)
    return replace(request,
        capability_request=replace(capability, transport='app-server', features=requested),
        native_goal_resume=saved,
        thread_id=saved['thread_id'] if saved else request.thread_id,
        prior_tool_contract=saved['tool_contract'] if saved else request.prior_tool_contract,
        native_goal_pause_requested=lambda: store.load_task(session.task_id).record.status
            in (statuses.PAUSING, statuses.PAUSED))


def _is_author(store, work):
    if (work.exit_review_for or work.expert_id.startswith('review_')
            or work.research_stage.endswith(':challenge')):
        return False
    return not any(row.get('kind') == 'goal_verification_requested'
                   and row.get('work_order_id') == work.work_order_id
                   for row in store.list_events(work.task_id, kinds=('goal_verification_requested',)))


def _resumable_goal(store, session):
    if session.agent_id is None:
        return None
    agent = store._repo.load(AGENTS, session.agent_id)[0]
    saved = agent.get('native_goals', {}).get(session.work_order_id)
    if not saved or saved['work_order_id'] != session.work_order_id:
        return None
    if saved['action'] != 'paused' or not saved['cleanup_confirmed']:
        return None
    previous = store.load_session(saved['source_session_id']).record
    if previous.status not in (statuses.SESSION_FINISHED, statuses.SESSION_BLOCKED):
        return None
    return saved


def record_native_goal(store, session_id, event):
    with store.transaction() as transaction:
        session = transaction.load_session(session_id).record
        if session.agent_id is None:
            return
        agent, revision = transaction._repo.load(AGENTS, session.agent_id)
        if agent.get('active_session_id') != session_id:
            return
        saved = {key: event[key] for key in ('action', 'thread_id', 'goal', 'tool_contract',
                                            'cleanup_confirmed', 'usage_total', 'usage_complete') if key in event}
        saved.update(work_order_id=session.work_order_id, source_session_id=session_id)
        # Shared experts may visit another work order while this one's goal remains paused.
        goals = {**agent.get('native_goals', {}), session.work_order_id: saved}
        transaction._repo.save(AGENTS, session.agent_id, {**agent, 'native_goals': goals}, revision)
