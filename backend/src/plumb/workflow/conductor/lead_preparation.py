"""Freeze one planning brief with its input identities before attaching callback tools."""

from dataclasses import replace

from plumb.contracts.environment import environment_for
from plumb.contracts.research_experts import task_dispatchable_roster
from plumb.kernel import statuses
from plumb.kernel.dialogue_admission import input_snapshot
from plumb.kernel.expert_policy import expert_policy, bounded_budget
from plumb.kernel.taskpack_builder import find_expert_entry
from plumb.workflow.conductor.external_input import resolution_available
from plumb.workflow.conductor.goal import REVIEWER
from plumb.workflow.conductor.impact import freeze_turn, turn_for
from plumb.workflow.conductor.lab_admission import planning_brief
from plumb.workflow.conductor.lead_format import lead_schema
from plumb.workflow.conductor.lead_knowledge import required_knowledge
from plumb.workflow.conductor.lead_taskpack import CONDUCTOR_EXPERT_ID, build_lead_taskpack
from plumb.workflow.conductor.leader_inputs import REVIEW_ONLY_BRIEF, product_phase_line
from plumb.workflow.conductor.plan_correction import correction_brief
from plumb.workflow.conductor.plan_results import planning_results
from plumb.workflow.conductor.repair_resolution import repair_candidates
from plumb.workflow.conductor.supervision import planning_context
from plumb.workflow.conductor.planning_inputs import remember_inputs
from plumb.workflow.conductor.planning_protocol import freeze_choices, choice_brief
from plumb.workflow.conductor.tool_protocol_recovery import recovery_brief, recovery_context


def prepare_lead(conductor, report, task_id, session_id, descriptor, research_inputs, feedback, review_only):
    kernel = conductor._kernel
    entry = find_expert_entry(report, CONDUCTOR_EXPERT_ID)
    policy = expert_policy(entry)
    with kernel.preparing_session(task_id, session_id):
        # Agent/workspace preparation writes through the root store, before the snapshot lock.
        directory = kernel.prepare_session(entry, task_id, session_id)
        with conductor._store.transaction() as store:
            context = _context(conductor, store, session_id, review_only)
            pack, suffix, schema = _brief(conductor, store, report, context,
                                         bool(research_inputs), feedback)
            freeze_turn(store, conductor._ids, context['session'], now=context['now'],
                        interval_s=conductor._supervision_interval_s)
            remember_inputs(store, context['session'], review_only=context['review_only'])
        pack = replace(pack, budget=bounded_budget(pack.budget, policy))
        path = pack.write(directory)
        prompt = path.read_text(encoding='utf-8') + suffix
        if not context['session'].repair_of_session_id:
            prompt += required_knowledge(directory, pack.capability.must_read)
        request = kernel.session_request(task_id, session_id, directory, path, role='lead',
            prompt=prompt, output_schema=schema, resource_lock_fd=descriptor, limits=policy['budget'])
        if recovery_context(conductor._store, context['session']) is not None:
            request = replace(request, thread_id=None, prior_tool_contract=None)
        return request, context


def _context(conductor, store, session_id, review_only):
    session = store.load_session(session_id).record
    task_id, now = session.task_id, conductor._kernel._clock.now()
    notes, advice, input_ids, count, review_only = conductor._lead_input_snapshot(
        task_id, session, review_only, store=store)
    context = {'session': session, 'now': now, 'results': planning_results(store, session),
        'choices': freeze_choices(store, session, evidence=getattr(conductor._kernel, '_evidence', None)),
        'supervision': planning_context(store, session, now, conductor._supervision_interval_s),
        'dialogue': input_snapshot(store, task_id),
        'generation': (environment_for(store, task_id) or {}).get('generation'),
        'completed': tuple(row.record.work_order_id for row in store.list_work_orders(task_id)
                           if row.record.status == statuses.COMPLETED),
        'notes': notes, 'advice': advice, 'input_ids': input_ids,
        'note_count': count, 'review_only': review_only}
    original = turn_for(store, task_id, session.repair_of_session_id) if session.repair_of_session_id else None
    if original:
        context['generation'] = original['basis']['environment_generation']
        context['dialogue'] = tuple(tuple(row) for row in original['basis']['dialogue'])
    return context


def _brief(conductor, store, report, context, immutable, feedback):
    session, review_only = context['session'], context['review_only']
    task_id, input_ids = session.task_id, context['input_ids']
    pack = build_lead_taskpack(report, task_id=task_id, lead_session_id=session.session_id,
        store=store, notes=context['notes'], host_capabilities=not immutable,
        scheduling=conductor._kernel.scheduling, leader_inputs=context['advice'],
        evidence=conductor._kernel._evidence, supervision_now=context['now'],
        supervision_interval_s=conductor._supervision_interval_s,
        supervision_context=context['supervision'])
    if review_only:
        pack = replace(pack, inputs=(*pack.inputs, REVIEW_ONLY_BRIEF, product_phase_line(store, task_id)))
    if feedback:
        _recovery_prefixes = (
            'Host Lead execution recovery:',
            'Host Lead empty-output recovery:',
            'Host Lead malformed-output recovery:',
        )
        prefix = '' if feedback.startswith(_recovery_prefixes) else 'Previous planning output was rejected; correct its format: '
        pack = replace(pack, inputs=(*pack.inputs, prefix + feedback))
    pack = replace(pack, delivery_contract_version=session.delivery_contract_version)
    if context['choices'] is not None:
        pack = replace(pack, inputs=tuple(line for line in pack.inputs
            if not line.startswith('plan_contract: use declared plan/v1 keys only')))
    suffix = (correction_brief(store, task_id, evidence=conductor._kernel._evidence,
                              version=session.delivery_contract_version) + planning_brief(store, task_id)
              + recovery_brief(store, session) + choice_brief(context['choices']))
    if immutable:
        operation = ('the host supplies operation="research"' if session.delivery_contract_version >= 5
                     else 'use operation="research"')
        suffix += ('\nResearch proposals use targets=[]; ' + operation + '. Experts receive '
                   'authorized immutable artifact and observation inputs; keep those references fixed.')
    task = store.load_task(task_id).record
    roster = task_dispatchable_roster(
        report,
        goal=task.goal,
        goal_criteria=task.goal_criteria,
        goal_reviewer=REVIEWER,
    )
    schema = lead_schema(session, input_ids=input_ids, review_only=review_only, roster=roster,
        planning_choices=context['choices'],
        input_resolutions_allowed=not immutable and not review_only
        and resolution_available(store, task_id, input_ids),
        repair_resolutions_allowed=not immutable and not review_only
        and bool(repair_candidates(store, task_id, evidence=conductor._kernel._evidence)))
    return pack, suffix, schema
