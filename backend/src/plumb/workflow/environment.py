"""Deterministic preparation work shares the normal kernel dispatch and delivery gates."""

from dataclasses import replace

from plumb.contracts.environment import (
    ENVIRONMENT_EXPERTS, DYNAMIC_EXPERTS, environment_for, preparation_pending, work_purpose,
    research_order_reason,
)
from plumb.kernel.environment_dispatch import dispatch_ready
from plumb.contracts.host_tools import grant_for
from plumb.contracts.preparation_evidence import material_observation_current
from plumb.contracts.deployment_compatibility import (
    checkpoint_complete, compatibility_status, environment_phase, has_compatibility_plan, plan_review_reason,
)
from plumb.contracts.deployment_policy import (
    isolated_planning, lead_managed, policy_for,
)
from plumb.kernel import statuses
from plumb.kernel.records import WorkOrder
from plumb.persistence.environment_state import initialize, save


def ensure_preparation(store, ids, task_id):
    grant = grant_for(store, task_id)
    if not grant or not grant.get('environment_workflow'):
        return
    with store.transaction() as transaction:
        task = transaction.load_task(task_id).record
        if task.status != statuses.RUNNING:
            return
        state = environment_for(transaction, task_id) or initialize(transaction, ids, task_id)
        if lead_managed(state):
            return
        if _preparation_request_owned(transaction, task_id):
            return
        previous = [row.record for row in transaction.list_work_orders(task_id)
                    if work_purpose(row.record) == 'environment'
                    and row.record.research_stage != 'lab:environment:prerequisite']
        previous.sort(key=lambda work: int(work.work_order_id.rsplit('-', 1)[1]))
        failure = state['deployment_failure'] or {}
        _prior = previous[-1] if previous else None
        _verify_failure = (
            failure.get('tool') == 'plumb_lab_verify'
            and failure.get('failure_class') == 'readiness_not_met'
        )
        repair_failure = (
            failure.get('tool') in ('plumb_lab_run', 'plumb_lab_prepare')
            or (_verify_failure and _prior is not None and _prior.status == statuses.COMPLETED)
        )
        repair_deployment = bool(_prior and repair_failure
                                 and failure.get('work_order_id') == _prior.work_order_id
                                 and environment_phase(_prior, state) == 'deployment')
        if (state['status'] == 'static_only'
                or state['status'] == 'blocked' and not repair_deployment
                or state['status'] == 'ready'
                and (isolated_planning(state) or state['material_ready']
                and has_compatibility_plan(state) and not plan_review_reason(transaction, state))):
            return
        if state.get('stage') == 'readiness' and state.get('status') == 'running':
            owner_wo = str(state.get('active_verify_work_order_id') or '').strip()

            def _owns_active_probe(sess_rec) -> bool:
                if sess_rec.task_id != task_id or sess_rec.status != statuses.SESSION_RUNNING:
                    return False
                if owner_wo:
                    return sess_rec.work_order_id == owner_wo
                if sess_rec.role == 'lead' or not sess_rec.work_order_id:
                    return False
                loaded_wo = transaction.load_work_order(sess_rec.work_order_id)
                return loaded_wo is not None and work_purpose(loaded_wo.record) == 'environment'

            live_probe = any(
                _owns_active_probe(s.record) for s in transaction.list_inflight_sessions()
            )
            if live_probe:
                return
            # Crash/orphan guard: status='running' with 0 live probe sessions must not wedge
            # preparation; reconcile back to planned with needs_reverify=True (service_ready=False).
            state = {
                **state,
                'status': 'planned',
                'verification': None,
                'needs_reverify': True,
                'invalidated_reason': state.get('invalidated_reason') or 'readiness_probe_orphaned',
                'active_verify_work_order_id': None,
                'generation': state['generation'] + 1,
            }
            save(transaction, ids, state,
                 text='检测到中断的就绪检查孤儿状态，已回退为待重新核验（service_ready=False）。')
        phase = _preparation_step(state)[0]
        relevant = [work for work in previous if _blocks_step(work, state, phase)]
        if any(row.status == statuses.RUNNING or row.status in
               (statuses.PENDING, statuses.PAUSED, statuses.WAITING) and dispatch_ready(transaction, row)
               for row in relevant):
            return
        if relevant and relevant[-1].status == statuses.BLOCKED and not repair_deployment:
            text = ('隔离部署主线未完成；保留具体阶段阻塞，尚未进入目标服务验证。' if isolated_planning(state) else
                    '环境准备未完成；已有材料的静态研究可以继续，动态研究等待修复。'
                    if state['material_ready'] else '材料准备未完成；研究任务等待材料问题解决。')
            save(transaction, ids, {**state, 'status': 'blocked', 'generation': state['generation'] + 1,
                 'verification': None, 'blockers': ['环境准备工单未通过交付门禁。']},
                 text=text)
            return
        _create_order(transaction, ids, task, state)


def _preparation_request_owned(store, task_id):
    from plumb.contracts.prerequisite import COLLECTION
    from plumb.workflow.prerequisites import current

    for _, request, _ in store._repo.list_collection(COLLECTION, task_id=task_id):
        if request.get('superseded_by') or not current(store, request):
            continue
        consumer = store.load_work_order(request['consumer_work_order_id']).record
        if (work_purpose(consumer) == 'environment'
                and consumer.status in (statuses.PENDING, statuses.RUNNING, statuses.WAITING)
                and request['status'] in ('queued', 'running', 'awaiting_resume', 'satisfied')):
            return True
    return False


def _blocks_step(work, state, phase):
    current = environment_phase(work, state)
    if current == 'identification' and checkpoint_complete(work, state):
        return False  # A legacy narrow identification contract must not veto a later full plan.
    if phase in ('planner', 'planning', 'material_preparation') and checkpoint_complete(work, state):
        return False
    if phase == 'material_preparation' and current != 'material_preparation':
        return False  # The planner must be able to hand unreadable materials to env_doctor.
    return work.status != statuses.COMPLETED


def _create_order(store, ids, task, state):
    phase, expert, goal, criterion = _preparation_step(state)
    goal += '\n用户研究目标：' + task.goal
    work_id = ids.mint('wo')
    dependencies = ((state['plan_work_order_id'],) if isolated_planning(state)
                    and phase in ('compatibility', 'deployment')
                    and state['plan_work_order_id'] else ())
    store.create_work_order(WorkOrder(
        work_id, task.task_id, goal, (criterion,), expert, targets=task.read_roots,
        operation='research', research_stage='lab:environment:' + phase, depends_on=dependencies))
    store.append_decision(ids.mint('dec'), {'by': 'kernel', 'task_id': task.task_id,
        'disposition': 'accepted', 'work_order_id': work_id, 'profile_id': expert,
        'goal': goal, 'reason': 'Required environment preparation before dynamic research.'})
    stages = {'planner': 'material_identification', 'identification': 'material_identification', 'planning': 'install_docs',
              'material_preparation': 'material_preparation', 'compatibility': 'compatibility',
              'deployment': 'deployment'}
    summaries = {'planner': '预部署专家先识别材料，材料可读后在同一角色工单中完成安装规划。',
                 'identification': '先确认安装包版本、平台与现有材料。',
                 'material_preparation': '材料需要准备；环境专家将按需解包，并确认实际文件可读取。',
                 'planning': '材料已经可读；预部署专家将查阅安装资料，制定安装或复用方案。',
                 'compatibility': '运行环境尚未确认兼容；环境专家将按产品要求诊断和准备，重新核对实际观测。',
                 'deployment': '安装方案已记录；部署专家将执行方案，再检查服务是否真正就绪。'}
    if isolated_planning(state):
        summaries[phase] = ('部署专家直接在唯一授权云服务器完成制品处理、安装启动、'
                           'deployment_spec 登记与 plumb_lab_verify，未 ready 不进入下游研究。')
    save(store, ids, {**state, 'stage': stages[phase], 'status': 'planned',
                      'generation': state['generation'] + 1, 'verification': None,
                      'active_verify_work_order_id': None},
         phase='planned', text=summaries[phase],
         expert_id=expert, work_order_id=work_id)


def _preparation_step(state):
    if isolated_planning(state):
        from plumb.contracts.carrier_preparation import preparation_step

        return preparation_step(state)
    if state['material'] is None:
        return ('planner', 'predeploy_planner',
                '确认材料、版本及远程平台，读取随包说明。记录 identified；已有可读文件可直接复用，'
                '否则标记 needs_preparation 并交接材料准备专家，材料可读后继续本单。'
                '识别与材料可读仅为中间检查点；继续读取安装资料并记录 documented 安装或复用方案，'
                '包括运行方式、六类兼容性、服务健康检查和清理方式。'
                '完整角色结束前按原 AGENTS 准出门交付配方；本单不运行安装器。',
                '用宿主证据确认材料与平台，并记录有资料与环境证据的安装或复用方案，或明确具体阻塞。')
    if not state['material_ready']:
        return ('material_preparation', 'env_doctor',
                '修复当前实例的材料不可读阻塞：检查现有目录，按需安装解包工具，将安装包及嵌套包展开到'
                '单独工作目录，保留原包。仅使用固定 prerequisite 请求及其执行子单；不得自由执行准备命令。'
                '读取展开后的实际文件，记录 material_ready 和 readable_paths。此步不运行产品安装器。',
                '提供准备后的可读文件及宿主读取证据，或记录有证据的具体材料阻塞。')
    if not has_compatibility_plan(state) or not state.get('plan_work_order_id'):
        return ('planning', 'predeploy_planner',
                '根据已识别平台和可读材料查阅安装说明，必要时检索对应版本官方资料。'
                '记录 documented 安装或复用方案，包括所选运行方式、产品要求、实际环境兼容性、'
                '服务、健康检查与清理方式。分别核对平台、架构、包管理依赖、实际运行库、服务管理和资源权限。'
                '无法确认的项明确 unknown，缺条件标 needs_preparation；不要重做已完成的材料准备。',
                '记录有文档与宿主环境证据的安装或复用方案，或明确无法运行的具体原因。')
    if compatibility_status(state) != 'compatible':
        return ('compatibility', 'env_doctor',
                '依据已记录的运行方式和产品要求，通过已授权 SSH 诊断并按需准备兼容运行环境。'
                '分别复查发行版、架构、包管理依赖、实际运行库、服务管理和资源权限；动态库可加载不等于'
                '包管理依赖满足。最后取得新宿主观测，并用原要求记录 compatible；不能用 blocked 表示已修好。'
                '不改变目标节点，不改写原安装包以绕过检查。无法支持的形态明确 blocked/static_only。',
                '用新宿主观测确认原计划的兼容性要求，或记录有证据的具体兼容性阻塞。')
    return ('deployment', 'deployment_engineer',
            '通过 SSH 执行已记录的安装或复用方案；已有服务避免重装。'
            '执行 plumb_lab_verify 确认实际服务就绪，失败时记录具体原因和下一步。',
            '取得宿主验证的服务就绪结果，或记录有证据的部署阻塞。')


def gate_environment(store, task_id, verdicts):
    from plumb.workflow.conductor.gate import ACCEPTED, REJECTED, ProposalVerdict

    state = environment_for(store, task_id)
    if state is None:
        return verdicts
    outcomes = []
    for verdict in verdicts:
        reason = proposal_reason(store, state, verdict.proposal)
        outcomes.append(ProposalVerdict(verdict.proposal, REJECTED, reason)
                        if verdict.disposition == ACCEPTED and reason else verdict)
    return outcomes


def proposal_reason(store, state, proposal):
    if lead_managed(state):
        return ''
    purpose = proposal.purpose
    if not purpose:
        if proposal.profile_id in ENVIRONMENT_EXPERTS:
            purpose = 'environment'
        elif proposal.profile_id in DYNAMIC_EXPERTS:
            purpose = 'dynamic'
        else:
            purpose = 'static'
    if purpose not in ('environment', 'static', 'dynamic'):
        return 'This task requires explicit purpose=environment, static, or dynamic.'
    if purpose == 'environment' and proposal.profile_id not in ENVIRONMENT_EXPERTS:
        return 'Environment work requires predeploy_planner, deployment_engineer or env_doctor.'
    if proposal.profile_id in DYNAMIC_EXPERTS and purpose != 'dynamic':
        return 'A dynamic expert cannot bypass readiness by relabeling its work.'
    if proposal.profile_id == 'api_extractor' and purpose != 'static':
        return 'Interface extraction is static; assign target requests and runtime validation to dynamic_prober.'
    if reason := research_order_reason(state, purpose):
        return reason
    if purpose == 'dynamic' and state['status'] != 'ready':
        return 'Dynamic research waits for host-verified process, port and applicable HTTP readiness.'
    if (purpose == 'environment' and proposal.profile_id == 'deployment_engineer'
            and not isolated_planning(state)
            and compatibility_status(state) != 'compatible'):
        return 'Deployment waits for an evidence-backed compatible execution environment.'
    if ((purpose == 'dynamic' or (purpose == 'environment'
         and proposal.profile_id == 'deployment_engineer'))
            and not isolated_planning(state)
            and (reason := plan_review_reason(store, state))):
        return reason
    if purpose == 'environment' and state['status'] not in ('blocked', 'ready', 'static_only'):
        return 'The host already owns the required preparation work; avoid duplicate deployment.'
    return ''


def constrain_stop(store, task_id, plan):
    return replace(plan, stop_recommendation=False) if preparation_pending(store, task_id) else plan


def delivery_problem(store, work):
    state = environment_for(store, work.task_id)
    if state is None or work_purpose(work) != 'environment':
        return None
    phase = environment_phase(work, state)
    if phase == 'prerequisite':
        from plumb.workflow.prerequisites import worker_request

        request = worker_request(store, work)
        return (None if request and request['status'] in ('satisfied', 'blocked', 'stale', 'cancelled')
                else 'Assigned prerequisite still lacks a fixed-operation result.')
    if lead_managed(state):
        return None  # The original expert delivery and independent review decide completion.
    if phase == 'identification':
        complete = state['material'] is not None or state['status'] == 'blocked'
    elif phase == 'material_preparation':
        complete = state['material_ready'] or state['status'] == 'blocked'
    elif phase in ('planner', 'planning'):
        complete = has_compatibility_plan(state) or state['status'] in ('blocked', 'static_only')
    elif phase == 'compatibility':
        complete = compatibility_status(state) == 'compatible' or state['status'] in ('blocked', 'static_only')
    else:
        failure = state['deployment_failure'] or {}
        complete = (state['status'] in ('ready', 'blocked', 'static_only')
                    or failure.get('work_order_id') == work.work_order_id)
    return None if complete else 'Required environment checkpoint has not been recorded by host tools.'


def checkpoint_wait(store, work, output):
    """A valid staged handoff defers the role without accepting or publishing its delivery."""
    state = environment_for(store, work.task_id)
    if lead_managed(state) or isolated_planning(state):
        return None  # New plans wait only on explicit needed prerequisites, never a global source-extraction phase.
    if (state is None or work.exit_review_for or state['material'] is None or state['material_ready']
            or state['status'] in ('blocked', 'static_only')
            or environment_phase(work, state) not in ('planner', 'planning', 'identification')
            or output.get('status') not in ('partial', 'blocked')):
        return None
    refs = {ref for row in output.get('goal_coverage', ()) for ref in row.get('evidence_ref', ())}
    for _, call, _ in store._repo.list_collection('host_tool_calls', task_id=work.task_id):
        if (call.get('work_order_id') != work.work_order_id
                or call.get('reused_from')
                or call['name'] != 'plumb_environment_record' or call['status'] != 'finished'):
            continue
        result, args = call['result'], call['arguments']
        if (result.get('status') == 'succeeded' and args['stage'] == 'identified'
                and result['evidence_ids'][-1] in refs
                and material_observation_current(call, state)
                and args['details'].get('material_access') == 'needs_preparation'
                and result['environment']['material'] == state['material']):
            return '材料识别已记录；等待 env_doctor 准备可读文件，再继续原规划工单和完整专家准出。'
    return None
