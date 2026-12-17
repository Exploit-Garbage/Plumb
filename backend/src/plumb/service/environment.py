"""Host-observed preparation checkpoints and fixed readiness probes over the task's SSH lab."""

import json

from plumb.contracts.environment import environment_for, preparation_next_action
from plumb.contracts.deployment_compatibility import (
    compatibility_status, environment_phase, has_compatibility_plan, plan_review_reason,
)
from plumb.contracts.lab import remote_path
from plumb.contracts.deployment_policy import lead_managed, isolated_planning
from plumb.contracts.preparation_evidence import readable_evidence_gap, PreparationEvidenceError
from plumb.contracts.material_identity import require_material_identity
from plumb.contracts.host_tools import grant_for
from plumb.kernel.execution import execution_block_reason
from plumb.persistence import environment_state as state_store
from plumb.service.environment_compatibility import (
    assessment, execution_environment, require_changed_attempt, require_service_mode, require_planned_handoff,
    require_ready_blueprint,
)
from plumb.service.lab_resources import LabCallContext
from plumb.service import adaptive_environment
from plumb.service.operation_progress import operation_details
from plumb.service import readiness_result


class EnvironmentService:
    def __init__(self, store, ids, lab):
        self.store, self.ids, self.lab = store, ids, lab

    def record(self, task_id, work, *, stage, summary, evidence_ids, details=None):
        if stage not in ('identified', 'material_ready', 'documented', 'compatible', 'deployment_spec',
                         'blocked', 'static_only'):
            raise ValueError('Only host verification may establish readiness; invalid environment stage.')
        if not isinstance(summary, str) or not summary.strip():
            raise ValueError('An environment observation needs a public summary.')
        details = {} if details is None else dict(details)
        with self.store.transaction() as store:
            state = environment_for(store, task_id)
            if state is None:
                raise ValueError('This task has no environment workflow grant.')
            if lead_managed(state):
                return self._record_fact(store, state, work, stage, summary, evidence_ids, details)
            self._require_record_owner(stage, work)
            if stage == 'documented' and environment_phase(work, state) not in ('planner', 'planning'):
                raise ValueError('Documented plans require a full planning work order; legacy identification retains its scope.')
            if stage == 'deployment_spec':
                self._require_deployment_spec_owner(store, state, work)
            observations = state_store.observations(store, task_id, evidence_ids,
                                                   successful=stage not in ('blocked', 'documented'),
                                                   generation=state['generation'])
            if stage == 'material_ready' or stage == 'identified' and details.get('material_access') == 'readable':
                self._require_readable(store, details, observations, state)
            state = self._transition(state, stage, summary, details, observations)
            if stage == 'documented':
                state['plan_work_order_id'] = work.work_order_id
            state['evidence_ids'] = list(dict.fromkeys([*state['evidence_ids'], *evidence_ids]))
            state_store.save(store, self.ids, state, text=summary,
                             phase='completed' if stage in ('identified', 'material_ready', 'documented', 'compatible',
                                                           'deployment_spec')
                             else state['status'],
                             expert_id=work.expert_id, work_order_id=work.work_order_id,
                             evidence_ids=evidence_ids)
        return {'status': 'succeeded', 'environment': state,
                'next_action': preparation_next_action(state, work)}

    @staticmethod
    def _require_record_owner(stage, work):
        if stage in ('identified', 'documented') and work.expert_id != 'predeploy_planner':
            raise ValueError('Material identification and installation plans belong to predeploy_planner.')
        if stage == 'compatible' and work.expert_id != 'env_doctor':
            raise ValueError('Environment compatibility preparation belongs to env_doctor.')
        if stage == 'deployment_spec' and work.expert_id != 'deployment_engineer':
            raise ValueError('The concrete service and readiness specification belongs to deployment_engineer.')

    def _record_fact(self, store, state, work, stage, summary, evidence_ids, details):
        if reason := execution_block_reason(store, work.task_id):
            raise ValueError(reason)
        observations = (state_store.observations(store, work.task_id, evidence_ids, generation=state['generation'])
                        if stage in ('identified', 'material_ready') else
                        adaptive_environment.fact_observations(store, work.task_id, evidence_ids))
        if not observations and stage != 'deployment_spec':
            raise ValueError('An environment fact needs an original host observation from this task.')
        if stage == 'identified':
            self._require_material(details, observations)
        if stage == 'material_ready' or stage == 'identified' and details.get('material_access') == 'readable':
            self._require_readable(store, details, observations, state)
        state = adaptive_environment.record_fact(state, stage, details, summary, evidence_ids, work.work_order_id)
        state_store.save(store, self.ids, state, text=summary, phase='observed',
                         expert_id=work.expert_id, work_order_id=work.work_order_id, evidence_ids=evidence_ids)
        return {'status': 'succeeded', 'environment': state,
                'next_action': {'action': 'lead_decides',
                                'message': '事实已记录；由 Lead 结合目标安排下一步，本记录不代表任务达成。'}}

    def _transition(self, state, stage, summary, details, observations):
        if stage == 'identified':
            return self._identified(state, details, observations)
        if stage == 'blocked':
            if not observations:
                raise ValueError('A preparation blocker needs an actual host observation, including failed reads.')
            return {**state, 'status': 'blocked', 'verification': None, 'blockers': [summary],
                    'generation': state['generation'] + 1}
        if stage == 'deployment_spec' and isolated_planning(state):
            return self._deployment_spec(state, details, observations)
        if not state['material']:
            raise ValueError('Identify the supplied material with host observations first.')
        if stage == 'material_ready':
            if state['material_ready']:
                return {**state, 'material_preparation': details}
            return {**state, 'stage': 'material_preparation', 'status': 'planned',
                    'material_ready': True, 'material_preparation': details, 'blockers': [],
                    'plan': None, 'plan_work_order_id': None, 'compatibility': None, 'verification': None,
                    'generation': state['generation'] + 1}
        if stage == 'static_only':
            if not observations or not state['material_ready']:
                raise ValueError('A static-only decision needs evidence and an explicit runtime limitation.')
            return {**state, 'stage': 'research', 'status': 'static_only',
                    'verification': None, 'blockers': [summary], 'generation': state['generation'] + 1}
        if not state['material_ready'] and not state.get('deployment_policy'):
            raise ValueError('Prepare and read the supplied material before recording the installation plan.')
        if stage == 'compatible':
            return self._compatible(state, details, observations)
        if stage == 'deployment_spec':
            return self._deployment_spec(state, details, observations)
        return self._documented(state, details, observations)

    def _documented(self, state, details, observations):
        policy = state.get('deployment_policy')
        details['execution_environment'] = execution_environment(details, policy=policy)
        if policy:
            grant = grant_for(self.store, state['task_id'])
            require_planned_handoff(details, observations, node_id=grant['node']['node_id'])
        else:
            self._require_plan(details, observations)
        compatibility = assessment(details, observations, state)
        if policy and compatibility['status'] == 'compatible':
            require_ready_blueprint(details)
        elif not policy:
            require_service_mode(details, compatibility)
        status = 'blocked' if compatibility['status'] == 'unsupported' else 'planned'
        blocker = ('所选载体不受支持；需修订隔离方案或明确阻塞。' if policy
                   else '所选运行方式不受支持，保留静态研究。')
        return {**state, 'stage': 'install_docs', 'plan': details,
                'compatibility': compatibility, 'status': status,
                'generation': state['generation'] + 1, 'verification': None,
                **({'deployment_spec': None} if policy else {}),
                'blockers': [blocker] if status == 'blocked' else []}

    @staticmethod
    def _compatible(state, details, observations):
        if not has_compatibility_plan(state):
            raise ValueError('Record a plan with execution environment and compatibility requirements first.')
        if set(details) != {'compatibility'}:
            raise ValueError('A compatibility repair may only recheck details.compatibility; revise the plan separately.')
        compatibility = assessment(details, observations, state, expected=state['plan']['compatibility'])
        if compatibility['status'] != 'compatible':
            raise ValueError('Unresolved compatibility must stay blocked/static_only, not compatible.')
        if state.get('deployment_policy'):
            require_ready_blueprint(state['plan'])
        else:
            require_service_mode(state['plan'], compatibility)
        compatibility['resolves'] = (state.get('deployment_failure') or {}).get('evidence_ids', [])
        return {**state, 'stage': 'compatibility', 'status': 'planned', 'compatibility': compatibility,
                'generation': state['generation'] + 1, 'verification': None, 'blockers': []}

    def _require_deployment_spec_owner(self, store, state, work):
        if not state.get('deployment_policy') or environment_phase(work, state) != 'deployment':
            raise ValueError('This checkpoint requires the versioned deployment workflow.')
        if not isolated_planning(state):
            self._require_execution_compatibility(store, state, 'deployment')

    @staticmethod
    def _deployment_spec(state, details, observations):
        from plumb.contracts.deployment_spec import runtime_spec
        from plumb.contracts.preparation_evidence import material_observation_current

        details = runtime_spec(details)
        host_tools = {'plumb_lab_inspect', 'plumb_lab_read', 'plumb_lab_material', 'plumb_lab_run',
                      'plumb_lab_prepare', 'plumb_lab_upload', 'plumb_prerequisite_execute', 'plumb_prerequisite_request'}
        if not any(row['name'] in host_tools and material_observation_current(row, state) for row in observations):
            raise ValueError('Concrete deployment checks require current successful host observations.')
        if not isolated_planning(state):
            require_service_mode(state['plan'], state['compatibility'], readiness=details['readiness'])
        return {**state, 'stage': 'deployment', 'status': 'planned', 'deployment_spec': details,
                'generation': state['generation'] + 1, 'verification': None, 'blockers': []}

    def _identified(self, state, details, observations):
        self._require_material(details, observations)
        access = details.get('material_access', 'needs_preparation')
        reusable = access == 'readable'
        identity = ('product', 'version', 'material_kind', 'remote_directory')
        same = state['material'] and all(state['material'].get(key) == details.get(key) for key in identity)
        if same and state['material_ready'] and reusable:
            return {**state, 'material': details}
        return {**state, 'stage': 'material_identification', 'status': 'running',
                'material': details, 'material_ready': reusable,
                'material_preparation': details if reusable else None,
                'plan': None, 'plan_work_order_id': None, 'compatibility': None, 'verification': None,
                'blockers': [], 'generation': state['generation'] + 1}

    @staticmethod
    def _require_readable(store, details, observations, state):
        paths = details.get('readable_paths')
        if not isinstance(paths, list) or not paths:
            raise ValueError('Material readiness needs readable_paths containing actual remote file paths.')
        paths = list(dict.fromkeys(remote_path(path) for path in paths))
        refs = {row['result']['evidence_ids'][-1] for row in observations}
        calls = state_store.host_observations(store, state['task_id'])
        if error := readable_evidence_gap(paths, refs, calls, state['generation'],
                                         material_generation=state['material_generation']):
            raise error

    @staticmethod
    def _require_material(details, observations):
        require_material_identity(details)
        if not any(row['name'] in ('plumb_lab_inspect', 'plumb_lab_read', 'plumb_lab_material', 'plumb_lab_upload')
                   for row in observations):
            raise PreparationEvidenceError(
                'Material identification needs actual lab inspection, reading or upload evidence.',
                code='material_observation_missing', action='observe_remote_material',
                invalid_refs=[row['result']['evidence_ids'][-1] for row in observations],
                message='会话方法文档或工具库存不能证明目标材料；提交 lab inspect/read/material/upload 的原始回执。')
        if details.get('remote_directory'):
            remote_path(details['remote_directory'])

    @staticmethod
    def _require_plan(details, observations):
        from plumb.contracts.lab_verify import validation

        for field in ('steps', 'service_identity', 'health_checks', 'teardown'):
            if not isinstance(details.get(field), str) or not details[field].strip():
                raise ValueError('A plan needs steps, service_identity, health_checks and teardown text.')
        if not any(row['result'].get('status') == 'succeeded' and
                   (row['name'] in ('plumb_docs_read', 'plumb_lab_read') or
                    row['name'] == 'plumb_lab_material' and row['result'].get('material', {}).get('member'))
                   for row in observations):
            raise ValueError('An installation plan needs captured bundled or online document contents.')
        details['readiness'] = validation(details.get('readiness'))
        if details.get('runtime') not in ('http', 'tcp'):
            raise ValueError('A deployment plan must declare runtime=http or tcp; otherwise record static_only.')
        if details['runtime'] == 'http' and 'http' not in details['readiness']:
            raise ValueError('An HTTP product requires its actual application health endpoint in the plan.')

    def begin_change(self, task_id, action, work, *, arguments=None):
        with self.store.transaction() as store:
            state = environment_for(store, task_id)
            if state is None:
                return
            if lead_managed(state):
                if reason := execution_block_reason(store, task_id):
                    raise ValueError(reason)
                state = adaptive_environment.begin_execution(state, action)
                state_store.save(store, self.ids, state, text='正在执行已授权操作；结果作为事实交给 Lead。',
                                 expert_id=work.expert_id, work_order_id=work.work_order_id, evidence_ids=[])
                return state['generation']
            phase = environment_phase(work, state)
            preparing = phase == 'material_preparation'
            if preparing and state['material'] is None:
                raise ValueError('Identify the supplied material before preparing or unpacking it.')
            direct = isolated_planning(state)
            if action != 'upload' and not preparing and not state['plan'] and not direct:
                raise ValueError('Read installation instructions and record a documented plan before executing setup.')
            if action != 'upload' and not preparing and not direct:
                self._require_execution_compatibility(store, state, phase)
            if state['status'] == 'ready':
                # The begin change call is the other half of the fixed-ready rule in
                # observe_result: an auxiliary run must not transiently demote the only
                # accepted readiness fact. Explicit environment records or a new verify
                # receipt remain the supported way to reopen the gate.
                return state['generation']
            if phase == 'compatibility' and action in ('run', 'prepare'):
                require_changed_attempt(store, state, action, arguments)
            stage = phase
            if preparing:
                state = {**state, 'material_ready': False, 'material_preparation': None,
                         'plan': None, 'plan_work_order_id': None, 'compatibility': None}
            if phase == 'compatibility':
                state = {**state, 'compatibility': {**(state['compatibility'] or {}), 'status': 'needs_preparation'}}
            if action == 'upload' and not direct:
                stage = 'material_identification'
                state = {**state, 'material': None, 'material_ready': False,
                         'material_preparation': None, 'plan': None, 'plan_work_order_id': None,
                         'compatibility': None}
            state = {**state, 'stage': stage, 'status': 'running', 'verification': None,
                     'generation': state['generation'] + 1,
                     'material_generation': state['generation'] + 1, 'blockers': []}
            text = ('通过 SSH 准备可读材料；完成后查阅安装资料。' if preparing
                    else '通过 SSH 执行安装或复用方案；命令完成后仍需实际验证服务就绪。')
            if direct:
                text = '部署专家处理制品并执行云服务器直接部署；命令完成仍需登记 spec 和宿主验证。'
            elif phase == 'compatibility':
                text = '通过 SSH 诊断或准备已选运行环境；完成后重新记录兼容性，尚不代表服务就绪。'
            state_store.save(store, self.ids, state, text=text,
                             expert_id=work.expert_id, work_order_id=work.work_order_id, evidence_ids=[])
            return state['generation']

    @staticmethod
    def _require_execution_compatibility(store, state, phase):
        if isolated_planning(state):
            return
        if not state['material_ready'] and not state.get('deployment_policy'):
            raise ValueError('Read and confirm the current material before preparing compatibility or installing.')
        if not has_compatibility_plan(state):
            raise ValueError('The documented plan needs product requirements and environment compatibility first.')
        if reason := plan_review_reason(store, state):
            raise ValueError(reason)
        if phase == 'compatibility':
            return
        if compatibility_status(state) != 'compatible':
            raise ValueError('Installation/reuse waits for compatible; diagnose and prepare the environment first.')

    def observe_result(self, task_id, work, name, result, evidence_id, generation, *, store=None, arguments=None):
        if name not in ('plumb_lab_run', 'plumb_lab_prepare', 'plumb_lab_upload'):
            return
        with (store or self.store).transaction() as store:
            state = environment_for(store, task_id)
            if not state or state['generation'] != generation:
                return
            if lead_managed(state):
                state = adaptive_environment.finish_execution(state, work.work_order_id, name, result, evidence_id)
                state_store.save(store, self.ids, state, text='操作结果已记录；由 Lead 结合实际回执决定后续工作。',
                                 phase=result['status'], expert_id=work.expert_id, work_order_id=work.work_order_id,
                                 evidence_ids=[evidence_id], operation=operation_details(name, arguments or {}, result))
                return
            if state['status'] == 'ready':
                # Readiness is a fixed probe fact. A later generic run/prepare/upload result
                # is an auxiliary observation and cannot demote the host-verified environment.
                # Only a new plumb_lab_verify receipt or an explicit environment record can
                # reopen this state, which prevents a post-ready command from creating a
                # duplicate deployment repair work order.
                return
            if name == 'plumb_lab_upload' or result.get('status') not in ('failed', 'cancelled'):
                return
            if environment_phase(work, state) not in ('deployment', 'compatibility'):
                return
            retry = (result['status'] == 'failed' and result.get('cleanup_confirmed') is True
                     and environment_phase(work, state) == 'deployment'
                     and not execution_block_reason(store, task_id))
            failure = {'work_order_id': work.work_order_id, 'evidence_ids': [evidence_id],
                       'generation': generation, 'tool': name}
            text = '环境执行失败；需要新的兼容性观测或修订方案，不能原样重试部署。'
            state = {**state, 'stage': 'compatibility', 'status': 'planned' if retry else 'blocked',
                     'compatibility': {**(state['compatibility'] or {}), 'status': 'needs_preparation'},
                     'deployment_failure': failure, 'generation': generation + 1,
                     'verification': None, 'blockers': [text],
                     'evidence_ids': list(dict.fromkeys([*state['evidence_ids'], evidence_id]))}
            state_store.save(store, self.ids, state, text=text, phase='failed',
                             expert_id=work.expert_id, work_order_id=work.work_order_id,
                             evidence_ids=[evidence_id], operation=operation_details(name, arguments or {}, result))

    def verify(self, task_id, work, spec, *, wait=None, cancelled=None, on_output=None, context=None):
        owner = context or LabCallContext(task_id, work.work_order_id)
        if owner.resource_held:
            return self._verify(task_id, work, spec, cancelled, on_output, owner, wait)
        with self.lab.resource(task_id, exclusive=True, context=owner, cancelled=cancelled) as held:
            return self._verify(task_id, work, spec, cancelled, on_output, held, wait)

    @staticmethod
    def readiness_spec(state):
        source = state.get('deployment_spec') if state.get('deployment_policy') else state.get('plan')
        if not source or not source.get('readiness'):
            raise ValueError('The deployment expert must record the concrete service readiness specification first.')
        return source['readiness']

    def _verify(self, task_id, work, spec, cancelled, on_output, context, wait=None):
        from plumb.adapters.lab_readiness import command
        from plumb.contracts.lab_verify import validation, validate_wait

        spec = validation(spec)
        wait = validate_wait(wait)
        with self.store.transaction() as store:
            state = environment_for(store, task_id)
            if lead_managed(state):
                if reason := execution_block_reason(store, task_id):
                    raise ValueError(reason)
                state = adaptive_environment.bind_probe(state, spec)
            else:
                if state is None or (not state['plan'] and not isolated_planning(state)):
                    raise ValueError('Readiness requires an identified target and a documented installation/reuse plan.')
                if isolated_planning(state) and not state.get('deployment_spec'):
                    raise ValueError('The direct deployment expert must register deployment_spec before verification.')
                self._require_execution_compatibility(store, state, 'deployment')
                if spec != self.readiness_spec(state):
                    raise ValueError('Verify the exact service and health checks in the recorded installation plan; '
                                     'the responsible expert must record a revised specification first.')
            generation = state['generation'] + 1
            state_store.save(store, self.ids, {**state, 'stage': 'readiness', 'status': 'running',
                                             'generation': generation, 'verification': None,
                                             'active_verify_work_order_id': work.work_order_id},
                             text='正在检查实际服务进程、监听端口和配置的健康接口。',
                             expert_id=work.expert_id, work_order_id=work.work_order_id, evidence_ids=[])
        node = grant_for(self.store, task_id)['node']
        from plumb.service.lab_effects import operation_effect
        readiness_effect = operation_effect('plumb_lab_verify', {'spec': spec})
        try:
            result = self.lab.run(task_id, command(node['python'], spec, wait=wait), cwd='/',
                                  cancelled=cancelled, on_output=on_output, context=context,
                                  effect=readiness_effect)
            checks = self._probe_result(result, spec)
            return self._settle_verification(task_id, work, generation, spec, result, checks)
        except BaseException:
            # Crash/exception guard: never leave environment_state wedged in status='running';
            # keep service_ready=False and needs_reverify=True until a real probe passes.
            with self.store.transaction() as store:
                cur = environment_for(store, task_id)
                if cur is not None and cur.get('generation') == generation and cur.get('status') == 'running':
                    rollback_status = 'observed' if lead_managed(cur) else 'planned'
                    state_store.save(
                        store, self.ids,
                        {**cur, 'stage': 'readiness', 'status': rollback_status,
                         'generation': generation + 1, 'verification': None,
                         'needs_reverify': True,
                         'invalidated_reason': cur.get('invalidated_reason') or 'readiness_probe_interrupted',
                         'active_verify_work_order_id': None},
                        text='服务就绪检查异常中断，环境状态保持未就绪并等待重新核验。',
                        expert_id=work.expert_id, work_order_id=work.work_order_id, evidence_ids=[],
                    )
            raise

    @staticmethod
    def _probe_result(result, spec):
        return readiness_result.probe_result(result, spec)

    def _settle_verification(self, task_id, work, generation, spec, result, checks):
        with self.store.transaction() as store:
            state = environment_for(store, task_id)
            if state['generation'] != generation:
                store.append_event(self.ids.mint('evt'), {'task_id': task_id,
                    'kind': 'environment_verification_superseded', 'generation': generation,
                    'evidence_ids': result.get('evidence_ids', [])})
                checks = readiness_result.rejected(checks, 'A newer environment observation superseded this check.',
                                                   superseded=True)
                return readiness_result.tool_result(result, checks, state)
            if reason := execution_block_reason(store, task_id):
                checks = readiness_result.rejected(checks, reason, stop_reason='not_accepted')
            ready = checks['ready']
            if lead_managed(state):
                state = {**adaptive_environment.finish_probe(state, spec, checks, result, accepted=ready),
                         'active_verify_work_order_id': None}
                text = ('本次服务与端口探针通过；研究目标仍须独立验收。' if ready else
                        '本次服务探针未通过：' + checks['error'])
                state_store.save(store, self.ids, state, text=text,
                                 expert_id=work.expert_id, work_order_id=work.work_order_id,
                                 evidence_ids=result.get('evidence_ids', []))
                return readiness_result.tool_result(result, checks, state)
            state, text = self._verified_state(state, work, spec, checks, result)
            state = {**state, 'active_verify_work_order_id': None}
            state_store.save(store, self.ids, state, text=text,
                             expert_id=work.expert_id, work_order_id=work.work_order_id,
                             evidence_ids=result.get('evidence_ids', []))
        return readiness_result.tool_result(result, checks, state)

    @staticmethod
    def _verified_state(state, work, spec, checks, result):
        ready = checks['ready']
        assertion_mismatch = checks.get('probe_assertion_failed') is True
        if ready:
            text = '服务就绪检查通过；可以开始动态研究。'
        elif assertion_mismatch:
            text = ('Fixed probe assertion did not match the recorded access contract; '
                    'classify the redirect and revise or complete the access validation before retrying. '
                    'This is not a product-started/dead conclusion. Reason: ' + checks['error'])
        else:
            text = ('Service readiness check did not pass; dynamic research remains waiting. Reason: '
                    + checks['error'])
        verification = {'spec': spec, 'checks': checks, 'generation': state['generation'],
                        'evidence_ids': result.get('evidence_ids', [])}
        if not ready:
            compatibility = state.get('compatibility')
            if not assertion_mismatch or not isinstance(compatibility, dict):
                compatibility = {**(compatibility or {}), 'status': 'needs_preparation'}
            state = {**state, 'compatibility': compatibility,
                     'deployment_failure': {'work_order_id': work.work_order_id,
                                            'evidence_ids': verification['evidence_ids'],
                                            'generation': state['generation'], 'tool': 'plumb_lab_verify',
                                            'failure_class': ('probe_assertion_mismatch' if assertion_mismatch
                                                              else 'readiness_not_met'),
                                            'probe_assertion_failed': assertion_mismatch}}
        return {**state, 'stage': 'readiness', 'status': 'ready' if ready else 'blocked',
                'verification': verification, 'blockers': [] if ready else [text],
                **({'needs_reverify': False, 'invalidated_reason': None,
                    'deployment_failure': None} if ready else {}),
                'evidence_ids': list(dict.fromkeys([*state['evidence_ids'], *verification['evidence_ids']]))}, text
