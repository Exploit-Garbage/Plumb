"""Task-bound preparation facts and the capabilities that consume them."""

from plumb.contracts.deployment_compatibility import (
    compatibility_status, environment_phase, has_compatibility_plan, plan_review_reason,
)
from plumb.contracts.deployment_policy import (
    is_deployment_execution_work, isolated_planning, lead_managed,
)

COLLECTION = 'lab_environments'
ENVIRONMENT_EXPERTS = frozenset({'predeploy_planner', 'deployment_engineer', 'env_doctor'})
DYNAMIC_EXPERTS = frozenset({'dynamic_prober'})
RUNTIME_SENSITIVE_EXPERTS = frozenset({
    'surface_mapper',
    'dynamic_prober',
    'bypass_tester',
    'chain_analyst',
    'unauth_identity_harvester',
    'auth_rce_expert',
    'poc_author',
    'env_restorer',
    'review_attack_validator',
    'deployment_engineer',
})


def new_work_purpose(profile_id, purpose=''):
    if not purpose and profile_id in ENVIRONMENT_EXPERTS:
        return 'environment'
    return purpose


def environment_for(store, task_id):
    row = store._repo.load(COLLECTION, task_id)
    if not row:
        return None
    state = {'material_ready': False, 'material_preparation': None, 'compatibility': None,
             'plan_work_order_id': None,
             'deployment_failure': None, **row[0]}
    if 'material_generation' not in state:
        state['material_generation'] = _legacy_material_generation(store, task_id)
    return state


def _legacy_material_generation(store, task_id):
    # Old checkpoints incremented generation without changing files. Keep those reads, while
    # retaining setup attempts and legacy readiness invalidations (including shared-node changes).
    calls = (row for _, row, _ in store._repo.list_collection('host_tool_calls', task_id=task_id)
             if not row.get('reused_from') and row['name'] in
             ('plumb_lab_run', 'plumb_lab_prepare', 'plumb_lab_upload'))
    changes = [row['environment_generation'] for row in calls
               if row.get('environment_generation') is not None
               and row.get('result', {}).get('operation_id')]
    changes.extend(event['generation'] for event in store.list_events(task_id, kinds=('environment_progress',))
                   if event.get('kind') == 'environment_progress' and event.get('stage') == 'readiness')
    return max(changes, default=0)


def work_purpose(work):
    return work.research_stage.split(':')[1] if work.research_stage.startswith('lab:') else ''


def material_ready(store, task_id):
    state = environment_for(store, task_id)
    return bool(state and state['material_ready'])


def research_order_reason(state, purpose, *, work=None):
    if not (isolated_planning(state) and state['deployment_policy']['research_order'] == 'deployment_first'):
        return ''
    if state['status'] == 'ready':
        return ''
    gated_purpose = purpose in ('static', 'dynamic')
    if not gated_purpose and work is not None:
        stage = str(getattr(work, 'research_stage', '') or '')
        if (
            not getattr(work, 'exit_review_for', '')
            and getattr(work, 'expert_id', '') not in ENVIRONMENT_EXPERTS
            and stage.startswith('dag:')
        ):
            gated_purpose = True
    if not gated_purpose:
        return ''
    # Once materials have been extracted (second stage), a runtime invalidation
    # (e.g., needs_reverify after unconfirmed lab cleanup) must still gate live
    # runtime-sensitive work (dynamic_prober, poc_author, etc.) until plumb_lab_verify
    # passes again, while allowing pure static source/review work to continue.
    if state.get('material_ready') is True:
        expert_id = str(getattr(work, 'expert_id', '') or '') if work is not None else ''
        tags = set(getattr(work, 'effective_tags', ()) or ()) if work is not None else set()
        stage = str(getattr(work, 'research_stage', '') or '') if work is not None else ''
        is_runtime_work = (
            purpose == 'dynamic'
            or expert_id in RUNTIME_SENSITIVE_EXPERTS
            or bool({'runtime_dependent', 'environment_changing'} & tags)
            or stage.startswith('lab:dynamic')
            or stage.endswith(('dynamic_analysis', ':auto_verify'))
        )
        is_explicit_static = (
            work is not None
            and not is_runtime_work
            and (
                purpose == 'static'
                or bool({'static_material_dependent', 'public_intelligence_only'} & tags)
                or (bool(expert_id) and expert_id not in RUNTIME_SENSITIVE_EXPERTS)
            )
        )
        if is_explicit_static:
            return ''
        if state.get('needs_reverify'):
            reason = str(state.get('invalidated_reason') or '').strip()
            detail = f'（{reason}）' if reason else ''
            return (
                f'运行环境需重新核验{detail}；'
                '动态探测与 PoC 验证等待清理确认及宿主就绪复验（plumb_lab_verify）。'
            )
    return '本任务先完成隔离部署与宿主就绪验证；普通研究等待部署主线，环境前置和独立审核继续。'


def preparation_pending(store, task_id):
    state = environment_for(store, task_id)
    if lead_managed(state):
        return False
    if isolated_planning(state):
        return bool(state and state['status'] not in ('ready', 'blocked', 'static_only'))
    return bool(state and (state['status'] not in ('ready', 'blocked', 'static_only')
                           or state['status'] == 'ready' and
                           (not state['material_ready'] or not has_compatibility_plan(state)
                            or plan_review_reason(store, state))))


def has_unplanned_environment(store, task_id):
    state = environment_for(store, task_id)
    if state is None or lead_managed(state):
        return False
    plans = [
        row for row in store.list_events(task_id, kinds=('plan',))
        if row.get('kind') == 'plan' and not row.get('review_only')
    ]
    if isolated_planning(state):
        if state['status'] not in ('ready', 'blocked', 'static_only'):
            return False
        if any(
            not row.record.exit_review_for
            and (work_purpose(row.record) == 'environment' or is_deployment_execution_work(row.record))
            and row.record.status in ('pending', 'running')
            for row in store.list_work_orders(task_id)
        ):
            return False
    elif plans and state['status'] == 'running':
        running_env_work_ids = {
            row.record.work_order_id
            for row in store.list_work_orders(task_id)
            if not row.record.exit_review_for
            and (work_purpose(row.record) == 'environment' or is_deployment_execution_work(row.record))
            and row.record.status == 'running'
        }
        current_gen = state.get('generation')
        prev_gen = plans[-1].get('environment_generation')
        prev_gen = prev_gen if isinstance(prev_gen, int) and not isinstance(prev_gen, bool) else -1
        if (running_env_work_ids and isinstance(current_gen, int)
                and not isinstance(current_gen, bool) and current_gen > prev_gen):
            delta_events = [
                ev for ev in store.list_events(task_id, kinds=('environment_progress',))
                if ev.get('kind') == 'environment_progress'
                and isinstance(ev.get('generation'), int)
                and not isinstance(ev.get('generation'), bool)
                and ev['generation'] > prev_gen
            ]
            if (delta_events
                    and any(ev['generation'] == current_gen for ev in delta_events)
                    and all(
                        ev.get('work_order_id') in running_env_work_ids and ev.get('phase') == 'running'
                        for ev in delta_events
                    )):
                return False
    return not plans or plans[-1].get('environment_generation') != state['generation']


def tool_names_for(grant, work):
    """Expose every tool available to the Task rather than an expert-role command allowlist.

    A grant still controls which concrete tools exist (for example whether ``allow_setup`` exists).
    Review-only roles are narrowed inside the adaptive tool contract. Research authors, including
    read-side specialists, therefore receive the same non-mutating, mutating, preparation and
    runtime tools when the task grant supplies them.
    """
    from plumb.contracts.adaptive_environment import tool_names

    return tool_names(grant or {'services': []}, work)


def preparation_next_action(state, work):
    if work.research_stage == 'lab:environment:prerequisite':
        return {'action': 'execute_prerequisite',
                'message': '仅执行本工单明确的 plumb_prerequisite_execute(request_id)，然后完成原角色报告；勿识别/安装产品。'}
    if lead_managed(state):
        return {'action': 'follow_work_order',
                'message': '按 Lead 本工单目标与原专家准出执行；必要顺序由显式依赖表达。'}
    if isolated_planning(state):
        if state['status'] == 'ready':
            return {'action': 'research', 'message': '云服务器目标服务已通过 plumb_lab_verify；继续授权研究。'}
        return {'action': 'deploy_and_verify',
                'message': '直接在唯一授权云服务器部署并启动目标；记录 deployment_spec 后执行 plumb_lab_verify。'}
    if state['status'] in ('blocked', 'static_only'):
        return {'action': 'report_blocker', 'message': '保留具体阻塞和覆盖限制，按原专家准出门交付。'}
    if state['material'] is None:
        return {'action': 'identify', 'message': '先读取材料与平台证据并记录 identified。'}
    if not state['material_ready']:
        if environment_phase(work, state) == 'material_preparation':
            return {'action': 'prepare_material',
                    'message': '按授权准备或解包材料，保留原包；实际读取展开文件后记录 material_ready。'}
        return {'action': 'wait_material_preparation',
                'message': '识别检查点已保存；用该回执引用提交 partial/blocked 阶段交接，'
                           '宿主安排 env_doctor，材料可读后继续原规划工单；尚未通过专家准出。'}
    if environment_phase(work, state) == 'identification':
        return {'action': 'finish_identification',
                'message': '旧识别工单的检查点已保存，勿重复读取；仍须按原合同完成准出。'
                           '宿主另外安排完整安装规划，不改写本单原合同。'}
    if (not has_compatibility_plan(state)
            or environment_phase(work, state) in ('planner', 'planning')
            and state.get('plan_work_order_id') != work.work_order_id):
        if environment_phase(work, state) == 'material_preparation':
            return {'action': 'finish_material_preparation',
                    'message': '材料可读检查点已保存，宿主唤醒原规划工单；本专家仍按原准出门完成准备交付。'}
        return {'action': 'document_plan',
                'message': '材料已可读，勿再次 identified/material_ready；复用已有事实与方案，读取安装资料并记录 documented，'
                           '之后按原 AGENTS 完整准出门提交配方。'}
    if compatibility_status(state) != 'compatible':
        return {'action': 'prepare_compatibility',
                'message': '安装方案已记录；完整角色交付仍须原门核验，环境专家按方案准备兼容条件。'}
    if state['status'] != 'ready':
        return {'action': 'deploy_and_verify',
                'message': '兼容性已记录；待完整角色交付核验后执行安装或复用，再用 plumb_lab_verify 检查就绪。'}
    return {'action': 'research', 'message': '宿主就绪检查已通过，继续已授权研究。'}


def preparation_prompt(state, work):
    import json

    prompt = 'environment_state: ' + json.dumps(state, ensure_ascii=False) + '\n'
    prompt += environment_instructions(state) + '\n'
    prompt += 'next_action: ' + json.dumps(preparation_next_action(state, work), ensure_ascii=False) + '\n'
    if lead_managed(state) or isolated_planning(state):
        return prompt
    prompt += ('Missing concrete host observations or readable material can be requested with '
               'plumb_prerequisite_request. Cite the original acceptance IDs and source receipts. '
               'A validated request suspends only its blocked criteria; stage receipts are not '
               'accepted research and never waive the complete original role gate. Helpers use '
               'only plumb_prerequisite_execute; do not request arbitrary commands or installers. '
               'If supplied prerequisite results contain required prepared files, read their exact paths '
               'with plumb_lab_read and record material_ready; do not wait again for the completed request.\n')
    if environment_phase(work, state) == 'identification' and state['material']:
        prompt += ('This legacy identification work retains its original goal, acceptance and exit gate. '
                   'The recorded checkpoint releases a separate planning work order; it does not approve '
                   'this expert delivery. Finish the original exit checks using the recorded originals. '
                   'Do not repeat identification to repair a delivery.\n')
    if environment_phase(work, state) == 'planner':
        prompt += ('This role continues from identification to a documented installation plan in the same '
                   'work order. If materials need preparation, cite the identified host_observation_id '
                   'in goal_coverage and return partial/blocked with that dependency. A checkpoint '
                   'handoff publishes no research: findings, evidence_produced and artifacts must be []. The host will '
                   'resume this work after preparation without treating the handoff as completion. '
                   'Use documentation search only after identifying the product and version.\n')
    return prompt


def environment_instructions(grant):
    if lead_managed(grant):
        from plumb.contracts.adaptive_environment import INSTRUCTIONS

        return INSTRUCTIONS
    if isolated_planning(grant):
        from plumb.contracts.carrier_preparation import DIRECT_INSTRUCTIONS

        return DIRECT_INSTRUCTIONS
    return ENVIRONMENT_INSTRUCTIONS


ENVIRONMENT_INSTRUCTIONS = (
    'Environment preparation is a persisted host workflow. Use purpose="environment", "static", '
    'or "dynamic" on every proposal. The host seeds predeploy_planner and deployment_engineer work. '
    'Read supplied material, README/INSTALL and manifests first. Use plumb_lab_material for package '
    'metadata, archive listings and selected bundled documentation without running installers. '
    'Identify the actual product, version, '
    'package format and platform. If instructions are insufficient, search version-matched official '
    'installation documentation with web_search and read source URLs with plumb_docs_read to obtain '
    'citable document evidence. Web search actions alone are not proof of document contents. '
    'After identification, request fixed preparation actions for unreadable materials. Material '
    'preparation uses plumb_prerequisite_request and assigned helpers use plumb_prerequisite_execute; '
    'raw run/prepare, generic package installation and target scripts are unavailable in this phase. Preserve supplied '
    'archives; do not run the product installer in that step. Read the resulting files and record '
    'material_ready with their absolute readable_paths and host read evidence. An existing readable '
    'source tree or service configuration can be reused during identification with '
    'material_access=readable and the same read evidence; otherwise use needs_preparation. '
    'The predeploy_planner role covers identification through documented installation planning. '
    'identified and material_ready are intermediate checkpoints, not completed expert deliveries. '
    'When material_access=readable, proceed directly to documented without repeating material_ready. '
    'When material is unreadable, cite the successful identified checkpoint in a partial/blocked '
    'handoff and wait for env_doctor; resume the original planner work once material is ready. '
    'The complete original expert exit gate still applies when the role finishes. '
    'Use plumb_environment_record for identified/material_ready/documented/compatible/blocked/static_only observations. '
    'A documented plan needs installation/reuse steps, a managed service identity, health criteria '
    'and teardown instructions, plus execution_environment {mode,description,rationale} and compatibility '
    '{status,checks}. The selected environment always stays on the task-bound node; a mode never grants '
    'another machine or broader permissions. Each check has aspect,requirement,observed,status,evidence_ids. '
    'Cover platform/distribution, architecture, package_dependencies, runtime_dependencies, '
    'service_management and resources_permissions. Package-manager dependency satisfaction and actual '
    'runtime library/interpreter availability are separate checks; loading a library does not satisfy '
    'a package dependency. Cite captured product documentation and actual current host observations. '
    'Do not hard-code any product, distribution, dependency name or installation method. '
    'predeploy_planner cannot execute installers. If diagnostics or dependencies are missing, record '
    'needs_preparation or unknown; request fixed observations before completing the plan. Only after '
    'the complete plan passes its original gate and independent review may env_doctor use authorized '
    'SSH commands to prepare the planned environment, then record compatible with all requirements checked against '
    'new host observations. This means installation may proceed, never that the service is ready. '
    'After a failed deployment, do not retry its unchanged assumptions or commands: establish new '
    'compatibility evidence or revise the plan. Preserve material and the original package. '
    'Unsupported execution or verification modes remain blocked/static_only; do not rewrite an installer '
    'or replace host system components just to suppress compatibility checks. '
    'Deployment stays on the dedicated ECS via host SSH tools. Use systemd, Docker or an existing '
    'managed service: the temporary SSH runner cleans its command process group, so app & or nohup '
    'is not a persistent service strategy. Reuse existing running products after verification. '
    'Only plumb_lab_verify can mark readiness from actual process, TCP and configured HTTP checks. '
    'Static work starts when material_ready is recorded, without waiting for service startup. '
    'A package header or archive listing alone does not establish readable application material. '
    'Dynamic work waits for verified '
    'readiness. Missing docs/tools/licenses must remain explicit blockers; decompilation produces '
    'reconstructed code, not guaranteed original source. Do not invent deployment success.'
)
