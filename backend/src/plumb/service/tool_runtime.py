"""Task-bound host tools. Credentials never enter the model's workspace or arguments."""

import json
import stat
import time
from contextlib import contextmanager
from dataclasses import replace
from pathlib import Path

from plumb.adapters.captcha import YesCaptcha
from plumb.adapters.search_counts import SearchCounts
from plumb.adapters.external_http import ExternalServiceError
from plumb.executor.base import ExecutorError
from plumb.executor.request_context import project_host_constraints
from plumb.kernel.execution import execution_block_reason
from plumb.kernel.research_contract import enabled
from plumb.kernel.review_scope import assigned_evidence_review
from plumb.contracts.host_tools import COLLECTION, ssh_instructions, grant_for, tool_specs, session_read_spec
from plumb.contracts.scope import read_targets
from plumb.contracts.research_target import remote_location
from plumb.contracts.environment import environment_for, work_purpose, tool_names_for
from plumb.kernel.environment_dispatch import dispatch_ready
from plumb.contracts.deployment_policy import lead_managed
from plumb.contracts.preparation_evidence import PreparationEvidenceError
from plumb.adapters.documentation import DocumentationError, DocumentationReader
from plumb.persistence.environment_state import initialize, invalidate
from plumb.persistence.write_gate import RepositoryBusy
from plumb.service.lab_resources import LabCallContext
from plumb.service.lab_effects import SOURCE_READ, operation_effect
from plumb.service.tool_arguments import validate_arguments
from plumb.service.tool_completion import assert_call_intent, finish_call
from plumb.service.artifact_batch import read_batch_plan, receive_and_stage_batch
from plumb.contracts.tool_errors import ToolArgumentError
from plumb.service.environment_changes import ActionAdmissionError
from plumb.kernel.artifact_staging import (
    artifact_batch_submit_spec, artifact_submit_spec, batch_replay,
    can_stage_artifacts, stage_artifact)

TOOL_PERSISTENCE_ATTEMPTS = 3
LOCAL_READING_INSTRUCTIONS = (
    '\nUse plumb_session_read(path=".") to list this Session; directory+query discovers filenames '
    'and file+query searches text. Read capability.must_read document IDs directly as path: '
    'the host resolves the current expert\'s authorized docs/common. Do not search parent directories '
    'or guess experts/<name> paths. inputs/_index.json gives assigned original/derived paths and '
    'media types; a report can be Markdown, not JSON. Use the read_action returned by a live '
    'observation query: new evidence is not necessarily a local snapshot file.\n'
    'Knowledge-authored scripts under docs/scripts/ or common/scripts/ are not in the remote '
    'target tree. Read such a script with plumb_session_read when you need its text; if you '
    'must execute it, use plumb_lab_stage_capability(path=...), then use the returned '
    'remote_path with plumb_lab_run. Do not search the remote node for a knowledge script. '
    'Target product files are different: continue to discover and read '
    'real remote source, configuration, runtime and material files with plumb_lab_inspect, '
    'plumb_lab_read, plumb_lab_material or authorized plumb_lab_run.\n'
)


class HostTools:
    def __init__(self, config, store, evidence, ids, *, lab=None, search=None, captcha=None):
        from plumb.service.lab import LabService
        from plumb.service.environment import EnvironmentService
        from plumb.service.prerequisites import PrerequisiteService

        self.config, self.store, self.evidence, self.ids = config, store, evidence, ids
        self.lab = lab or LabService(store=store, evidence=evidence, ids=ids,
                                     node_resolver=config.compute_node)
        self.search = search or SearchCounts(config)
        self.captcha = captcha or YesCaptcha(config)
        self.documentation = DocumentationReader()
        self.environment = EnvironmentService(store, ids, self.lab)
        self.prerequisites = PrerequisiteService(store, ids, evidence, self.lab,
            trusted_tools=self._trusted_tools_for_node)

    def _trusted_tools_for_node(self, node_id):
        in_mem = getattr(self.config, 'compute', {}).get('nodes', {}).get(
            node_id, {}).get('preparation_tools', {})
        workspace = getattr(self.config, 'workspace', None)
        if workspace is not None:
            cfg_file = Path(workspace) / 'plumb.json'
            if cfg_file.is_file():
                try:
                    raw = json.loads(cfg_file.read_text(encoding='utf-8'))
                    disk_tools = (
                        (raw.get('compute') or {}).get('nodes') or {}
                    ).get(node_id, {}).get('preparation_tools')
                    if isinstance(disk_tools, dict):
                        if hasattr(self.config, 'compute') and isinstance(self.config.compute, dict):
                            node_cfg = (self.config.compute.get('nodes') or {}).get(node_id)
                            if isinstance(node_cfg, dict):
                                node_cfg['preparation_tools'] = dict(disk_tools)
                        return dict(disk_tools)
                except (OSError, ValueError, TypeError):
                    pass
        return dict(in_mem) if isinstance(in_mem, dict) else {}

    def _verified_tools_for_node(self, task_id, node_id):
        _ = task_id
        configured = self._trusted_tools_for_node(node_id)
        if not configured:
            return []
        open_transport = getattr(self.lab, '_open_transport', None)
        resolve_node = getattr(self.config, 'compute_node', None)
        if not callable(open_transport) or not callable(resolve_node):
            return sorted(configured.keys())
        try:
            node = resolve_node(node_id)
        except Exception:
            return sorted(configured.keys())
        if node is None:
            return sorted(configured.keys())
        verified: list[str] = []
        transport_opened = False
        try:
            with open_transport(node) as transport:
                transport_opened = True
                for name, spec in sorted(configured.items()):
                    tool_path = spec.get('path') if isinstance(spec, dict) else None
                    if not isinstance(tool_path, str) or not tool_path.startswith('/'):
                        continue
                    try:
                        res = transport.inspect(tool_path)
                    except Exception:
                        # Isolate per-tool probe failure so earlier confirmed-missing tools never become available.
                        continue
                    if isinstance(res, dict):
                        if res.get('status') not in (None, 'succeeded'):
                            continue
                        insp = res.get('inspection')
                        mode = insp.get('mode') if isinstance(insp, dict) else res.get('mode')
                    else:
                        mode = getattr(res, 'st_mode', None)
                    if isinstance(mode, int) and not stat.S_ISREG(mode):
                        continue
                    verified.append(name)
        except Exception:
            if not transport_opened:
                # Offline/mocked unit-test node where live transport is not openable: keep configured keys
                return sorted(configured.keys())
        return verified

    def validate_start(self, goal, *, lab_observation=None):
        if lab_observation is not None:
            from plumb.service.observation_binding import validate_binding

            validate_binding(self.config, lab_observation)
            return
        if remote_location(goal) is None:
            return
        node = self.config.compute_node_public()
        config_path = self.config.workspace / 'plumb.json'
        if not node:
            raise ValueError(f'远程研究需要 ECS：请在 {config_path} 设置 compute.default '
                             '（或 research.default_node）并配置对应 compute.nodes；不会改查本地副本。')
        if not node['dedicated'] or not node['authorized']:
            raise ValueError(f'远程研究需要专用 ECS 授权：请在 {config_path} 的 '
                             f'compute.nodes.{node["node_id"]} 设置 dedicated=true、authorized=true。')
        try:
            self.config.compute_node()
        except ValueError as error:
            raise ValueError(f'ECS 凭据不可用，请检查 {config_path} 的节点 auth 配置：{error}') from None

    def bind(self, task_id, *, goal=None, scope=None):
        task = self.store.load_task(task_id).record
        if task.lab_observation is not None:
            from plumb.service.observation_binding import bind_observation

            return bind_observation(self, task)
        node = self.config.compute_node_public()
        node = node if node and node['dedicated'] and node['authorized'] else None
        from plumb.contracts.research_target import remote_scope_target, scoped_remote_path
        scope_target = remote_scope_target(scope, node) if node else None
        services = self.config.research.get('external_services', [])
        for name in services:
            service = self.config.service(name)
            if service is None or not service.enabled:
                raise ValueError(f'Authorized service {name} is not enabled in plumb.json.')
        original = self.store.load_task(task_id).record.goal
        location = scope_target
        if location is None:
            location = remote_location(goal or original)
        if location is None and node and not task.read_roots and node.get('product_dir'):
            prod_dir = node.get('product_dir')
            orig_loc = scoped_remote_path(original, prod_dir)
            goal_loc = scoped_remote_path(goal, prod_dir) if goal else None
            if orig_loc and goal_loc and orig_loc != goal_loc:
                raise ValueError(
                    f'Conflicting remote paths between original goal ({orig_loc}) '
                    f'and resolved goal ({goal_loc}).'
                )
            location = orig_loc or goal_loc
        target = None if location is None else {'path': location or node.get('product_dir')}
        if node:
            paths = (target['path'],) if target and target['path'] else ()
            self.lab.authorize(task_id, node_id=node['node_id'], allow_setup=node['allow_setup'],
                               remote_paths=paths)
        grant = {'task_id': task_id, 'node': node, 'services': list(services),
                 'tool_result_projection': 'structured_read_v1',
                 'network_access': True, 'documentation_search': True,
                 'captcha_allowed_origins': self.config.research.get('captcha_allowed_origins', [])}
        if goal and goal != original:
            grant['resolved_goal'] = goal
        if node:
            from plumb.contracts.deployment_policy import policy_from_config

            grant.update(
                environment_workflow=True,
                deployment_policy=policy_from_config(self.config.research.get('deployment')),
                configured_preparation_tools=self._verified_tools_for_node(task_id, node['node_id']),
            )
        if target is not None:
            grant['remote_target'] = target
        self.store._repo.save(COLLECTION, task_id, grant, 0)
        if node:
            initialize(self.store, self.ids, task_id)

    def attach(self, request):
        request = project_host_constraints(request, self.config)
        grant = grant_for(self.store, request.task_id)
        if attached := self._attach_host_protocol(request, grant):
            return attached
        if request.role != 'expert':
            return request
        work = self._work(request)
        if work.operation not in ('read', 'research'):
            return request
        if not grant or assigned_evidence_review(self.store, work):
            return self._attach_local_reader(request)
        # A resumed expert thread keeps its tool schema. Every invocation still checks the
        # current work order's operation and current task state before accessing a resource.
        prompt = request.prompt + '\nHost tools follow task authorization, not the read/research method label. '
        prompt += ('Local shell is read-write on every task-authorized host path; laboratory tools execute on the explicitly '
                   'authorized dedicated node. Returned evidence_ids are already stored host originals. '
                   'Cite them directly in goal_coverage[].evidence_ref and return evidence_produced: [] '
                   'when no new raw observations were produced outside these tools. Never copy or '
                   'summarize a host receipt into evidence_produced, including under a new ID. Do not invent '
                   'deployment success. Preparation checkpoints accept only host_observation_id values '
                   '(last evidence_ids item in legacy replies), not every lab intent/receipt ID. '
                   'Use validation.matching_current_refs to repair missing references without rereading; '
                   'read again only when no successful current-generation receipt matches the path. '
                   'When resuming this Agent, reuse its partial results and stored receipts. Do not '
                   'automatically repeat completed changes; observe changed state and revise the plan first. '
                   'Explain actions and observed progress to the user.\n')
        prompt += LOCAL_READING_INSTRUCTIONS
        if grant.get('node'):
            prompt += self._lab_instructions(request)
        if (grant.get('deployment_policy') or {}).get('version') in (2, 3):
            prompt += ('For read-only checks (tool availability, listening ports, container/process '
                       'status, disk space, authorized archive inspection, and batch Python scanning), '
                       'use plumb_lab_run directly instead of repeatedly calling plumb_prerequisite_request. '
                       'Reserve plumb_prerequisite_request strictly for installing missing system '
                       'dependencies or mutating shared lab state outside your private session directory. '
                       'Missing tools, inactive services, and false access checks are observations, '
                       'not command failures.\n')
        if state := environment_for(self.store, request.task_id):
            from plumb.contracts.environment import preparation_prompt

            prompt += preparation_prompt(state, work)
        prompt += json.dumps(grant, ensure_ascii=False)
        return replace(request, prompt=prompt, dynamic_tools=self._specs(grant, work, self._session(request)),
                       tool_result_projection=grant.get('tool_result_projection', 'full'),
                       documentation_search=bool(grant.get('documentation_search')),
                       call_tool=self.session_reader(request))

    def session_reader(self, request):
        from plumb.service.session_read_reuse import SessionReader

        return SessionReader(self, request)

    def _attach_host_protocol(self, request, grant):
        from plumb.kernel.goal_review import is_goal_review, restrict_request
        from plumb.service.observation_binding import attach_observation

        if request.role == 'expert' and is_goal_review(self._work(request)):
            return self._attach_local_reader(restrict_request(request))
        return attach_observation(self, request, grant)

    def _attach_local_reader(self, request):
        work, session = self._work(request), self._session(request)
        return replace(request, dynamic_tools=self._specs({'services': []}, work, session),
                       prompt=request.prompt + '\nWhen available in this thread, use plumb_session_read '
                       'for assigned local files and JSON fields without shell interpreters. Older threads '
                       'may retain their previous tools; use their read-only shell if this tool is absent. '
                       'The reader accesses this Session and its explicitly authorized expert docs/common. '
                       'This session has only assigned-evidence tools; research method labels do not grant '
                       'new task capabilities or expand an independent audit into another investigation. '
                       'Cite the original IDs assigned in taskpack.inputs and dependency_inputs, '
                       'not this reader\'s new host_observation_id: retrieval is not new research evidence.\n'
                       + LOCAL_READING_INSTRUCTIONS,
                       documentation_search=False,
                       call_tool=self.session_reader(request))

    def _lab_instructions(self, request):
        grant, _node = self.lab._grant(request.task_id)
        directory = grant.session_directory(Path(request.session_dir).name)
        return (ssh_instructions(grant_for(self.store, request.task_id))
                + '\nYour private remote runtime directory is ' + directory
                + '. Commands default to its work/ directory; read product material by its supplied '
                'path or explicit cwd. Write generated files to PLUMB_SESSION_OUT, scratch files to '
                'PLUMB_SESSION_WORK, and temporary files to TMPDIR. Command logs belong to this '
                'attempt. These paths do not restrict an arbitrary shell command: shared changes '
                'are serialized by the host. Do not write another expert runtime directory.\n')

    def _session(self, request):
        return self.store.load_session(Path(request.session_dir).name).record

    def _work(self, request):
        session = self._session(request)
        return self.store.load_work_order(session.work_order_id).record

    def _specs(self, grant, work, session):
        from plumb.kernel.limited_report import request_for_work

        limited_report = (
            hasattr(self.store, 'list_events')
            and request_for_work(self.store, work) is not None
        )
        if assigned_evidence_review(self.store, work):
            specs = [session_read_spec()]
        elif grant.get('lab_observation'):
            specs = list(tool_specs(grant))
        else:
            names = tool_names_for(grant, work)
            specs = [spec for spec in tool_specs(grant) if names is None or spec['name'] in names]
        if can_stage_artifacts(self.store, work, session):
            spec = artifact_submit_spec()
            if grant.get('lab_observation') or limited_report:
                from plumb.contracts.observation_tools import inline_artifact_spec

                spec = inline_artifact_spec(spec)
            specs.append(spec)
            if (work.artifact_contract.get('static_audit')
                    and not grant.get('lab_observation') and not limited_report):
                specs.append(artifact_batch_submit_spec())
        return tuple(specs)

    def recheck_environment(self, work, *, session=None, cancelled=None):
        state = environment_for(self.store, work.task_id)
        if lead_managed(state):
            return dispatch_ready(self.store, work)
        if work_purpose(work) != 'dynamic' or not state or state['status'] != 'ready':
            return dispatch_ready(self.store, work)
        owner = LabCallContext(work.task_id, work.work_order_id,
                               session.agent_id if session else None, session.session_id if session else None)
        try:
            with self._owned_resource(owner, 'plumb_lab_verify', True, cancelled) as context:
                state = environment_for(self.store, work.task_id)
                if not state or state['status'] != 'ready':
                    return False
                result = self.environment.verify(work.task_id, work, self.environment.readiness_spec(state),
                                                  context=context, cancelled=cancelled)
                if result.get('cleanup_confirmed') is False:
                    raise ExecutorError('Readiness execution cleanup is unconfirmed.', cleanup_confirmed=False)
        except InterruptedError:
            return False  # No model started; the kernel records a deferred or paused attempt.
        return result['status'] == 'succeeded'

    def call(self, request, name, args, call_id, *, reader=None):
        if name == 'plumb_artifact_submit':
            return self._stage_artifact(request, args, call_id)
        if name == 'plumb_artifact_submit_batch':
            return self._stage_artifact_batch(request, args, call_id)
        key = f'{request.session_dir}:{call_id}'
        owner = self._owner(request)
        effect = self._effective_effect(request, name, args, owner)
        execution_id = self.ids.mint('host-execution')

        admitted = self._prepare_call(request, name, args, call_id, key, owner, effect, execution_id)
        if 'refusal' in admitted:
            return admitted['refusal']
        if 'blocked' in admitted:
            return {'status': 'blocked', 'error': admitted['blocked'], 'cleanup_confirmed': True,
                    **{key: admitted[key] for key in ('cause', 'validation') if key in admitted}}
        if 'replay' in admitted:
            return admitted['replay']
        grant, reused, generation = (admitted['grant'], admitted['reused'],
                                      admitted['generation'])
        if reused is not None:
            self._raise_node_dependency(reused)
            return reused
        acquired = False
        try:
            with self._resource(request, grant, name, owner, effect) as context:
                acquired = True
                return self._call_owned(request, grant, name, args, call_id, key, context,
                                         effect, execution_id, reader=reader)
        except InterruptedError as error:
            result = {'status': 'cancelled', 'error': str(error), 'cleanup_confirmed': True,
                      'billing_status': 'not_started', 'external_cost_usd': 0}
            return self._finish_call(request, name, args, call_id, key, generation, result, False,
                                     effect, execution_id)
        except ExecutorError as error:
            if acquired:
                raise
            if error.diagnostics.get('error_kind') == 'repository_busy':
                raise
            result = self._resource_failure(error)
            return self._finish_call(request, name, args, call_id, key, generation, result, False,
                                      effect, execution_id)

    def _effective_effect(self, request, name, args, owner):
        effect = operation_effect(name, args, context=owner, store=self.store)
        if (name == 'plumb_lab_run'
                and effect.shared_or_unknown
                and not (isinstance(args, dict) and args.get('cleanup_paths'))):
            from plumb.kernel.effective_tags import (
                ENVIRONMENT_CHANGING_EXPERTS,
                STATIC_MATERIAL_DEPENDENT,
                effective_tags_for,
            )
            from plumb.service.environment_changes import is_environment_changing
            from plumb.service.lab_effects import EFFECT_VERSION, PRIVATE_PROCESSING, LabEffect

            try:
                work = self._work(request)
            except Exception:
                work = None
            if (
                work is not None
                and not is_environment_changing(work)
                and getattr(work, 'expert_id', '') not in ENVIRONMENT_CHANGING_EXPERTS
                and (
                    STATIC_MATERIAL_DEPENDENT in effective_tags_for(work)
                    or getattr(work, 'expert_id', '') in ('dynamic_prober', 'chain_analyst', 'poc_author')
                )
            ):
                # Static experts execute inside their isolated session work/out directories, and
                # target-probing experts are serialized per target instance by target_lanes.
                # Using PRIVATE_PROCESSING (shared node lock) prevents long Python scans from
                # starving sibling parallel experts on node-wide LOCK_EX.
                return LabEffect(EFFECT_VERSION, PRIVATE_PROCESSING, ('session_private_run',))
        return effect

    def _prepare_call(self, request, name, args, call_id, key, owner, effect, execution_id):
        from plumb.service.tool_admission import prepare_call

        return prepare_call(self, request, name, args, call_id, key, owner, effect, execution_id)

    @staticmethod
    def _resource_failure(error):
        diagnostics = error.diagnostics
        if diagnostics.get('error_kind') != 'lab_cleanup_dependency':
            return {'status': 'blocked', 'error': str(error), 'cleanup_confirmed': False}
        return {'status': 'blocked', 'error': str(error),
                'cleanup_confirmed': error.cleanup_confirmed,
                'blocker_code': 'lab_cleanup_dependency', 'remote_call_started': False,
                'cleanup_dependencies': diagnostics['cleanup_dependencies']}

    def _stage_artifact(self, request, args, call_id):
        from plumb.kernel.artifact_staging import normalize_submit_args
        from plumb.kernel.host_refusals import replay_refusal

        original_args, args = args, normalize_submit_args(args)
        try:
            with self.store.transaction() as store:
                if reply := replay_refusal(store, Path(request.session_dir).name, 'plumb_artifact_submit', args, call_id):
                    return reply
                self._record_defaulted_evidence_refs(store, request, original_args, 'plumb_artifact_submit', call_id)
                grant = self._authorize(request, 'plumb_artifact_submit', args, store)
                if store._repo.load('host_tool_calls', f'{request.session_dir}:{call_id}'):
                    raise ValueError('This call ID already identifies another host tool.')

            def receive(source):
                if not grant.get('node'):
                    raise ToolArgumentError('This task has no authorized lab node for file submission.', field='source')
                return self.lab.receive_artifact(request.task_id, source, context=self._owner(request),
                                                 cancelled=request.is_cancelled)

            return stage_artifact(self.store, self.evidence, self.ids, self._session(request), args, call_id,
                                  resolve_source=receive)
        except ToolArgumentError as error:
            return error.result()
        except ActionAdmissionError as error:
            return self._artifact_refusal(request, 'plumb_artifact_submit', args, call_id, error)
        except InterruptedError as error:
            return {'status': 'cancelled', 'error': str(error), 'cleanup_confirmed': True}
        except ValueError as error:
            return {'status': 'failed', 'error': str(error)}

    def _stage_artifact_batch(self, request, args, call_id):
        from plumb.kernel.artifact_staging import normalize_submit_args
        from plumb.kernel.host_refusals import replay_refusal

        original_args, args = args, normalize_submit_args(args)
        try:
            with self.store.transaction() as store:
                if reply := replay_refusal(store, Path(request.session_dir).name, 'plumb_artifact_submit_batch', args, call_id):
                    return reply
                self._record_defaulted_evidence_refs(store, request, original_args, 'plumb_artifact_submit_batch', call_id)
                self._authorize(request, 'plumb_artifact_submit_batch', args, store)
            items = read_batch_plan(self, request, args['source'])
            replay = batch_replay(self.store, self.evidence, self._session(request), args,
                                  call_id, len(items), plan_items=items)
            if replay is not None:
                return replay
            return receive_and_stage_batch(self, request, args, call_id, items)
        except ToolArgumentError as error:
            return error.result()
        except ActionAdmissionError as error:
            return self._artifact_refusal(request, 'plumb_artifact_submit_batch', args, call_id, error)
        except InterruptedError as error:
            return {'status': 'cancelled', 'error': str(error), 'cleanup_confirmed': True,
                    'artifact_refs': [], 'count': 0, 'bytes': 0}
        except ValueError as error:
            return {'status': 'failed', 'error': str(error), 'artifact_refs': [],
                    'count': 0, 'bytes': 0}

    def _record_defaulted_evidence_refs(self, store, request, original_args, name, call_id):
        if not isinstance(original_args, dict) or 'evidence_refs' in original_args:
            return
        if any(event.get('kind') == 'artifact_evidence_refs_normalized'
               and event.get('tool') == name and event.get('call_id') == call_id
               for event in store.list_events(request.task_id, kinds=('artifact_evidence_refs_normalized',))):
            return
        store.append_event(self.ids.mint('evt'), {
            'kind': 'artifact_evidence_refs_normalized', 'task_id': request.task_id,
            'session_id': Path(request.session_dir).name, 'tool': name,
            'call_id': call_id, 'simulation': True,
            'default': [], 'audit_note': 'Provider omitted the required field; no evidence was inferred.',
        })

    def _artifact_refusal(self, request, name, args, call_id, error):
        from plumb.service.tool_admission import refused

        return self._retry_persistence(lambda store: refused(self, store, self._owner(request),
            name, args, call_id, error.cause), phase='artifact_admission_refusal',
            execution_started=False, completion_observed=False)

    def _owner(self, request):
        session = self.store.load_session(Path(request.session_dir).name).record
        return LabCallContext(request.task_id, session.work_order_id, session.agent_id, session.session_id)

    @contextmanager
    def _resource(self, request, grant, name, owner, effect):
        needs_node = name.startswith('plumb_lab_') or name in (
            'plumb_environment_record', 'plumb_prerequisite_request', 'plumb_prerequisite_execute')
        if not grant.get('node') or not needs_node:
            yield owner
            return
        with self._owned_resource(owner, name, effect.requires_exclusive_node, request.is_cancelled,
                                  on_wait=lambda: self._resource_wait(request, name)) as context:
            yield context

    @contextmanager
    def _owned_resource(self, owner, name, exclusive, cancelled, on_wait=None):
        waited = False

        def waiting():
            nonlocal waited
            waited = True
            self._resource_state(owner, name, 'waiting', waited=True)
            if on_wait:
                on_wait()
        try:
            with self.lab.resource(owner.task_id, exclusive=exclusive, context=owner,
                                   cancelled=cancelled, on_wait=waiting) as context:
                self._resource_state(owner, name, 'acquired', waited=waited)
                yield context
        except InterruptedError:
            try:
                self._resource_state(owner, name, 'cancelled', waited=waited, best_effort=True)
            except Exception:
                pass
            raise
        except BaseException:
            try:
                self._resource_state(owner, name, 'blocked', waited=waited, best_effort=True)
            except Exception:
                pass
            raise
        else:
            self._resource_state(owner, name, 'released', waited=waited)

    @staticmethod
    def _resource_wait(request, name):
        if request.publish_runtime:
            request.publish_runtime({'phase': 'host-output', 'wall': time.time(), 'kind': 'status',
                                     'event': 'waiting', 'command': name,
                                     'text': '等待其他专家释放共享实验资源。'})

    def _resource_state(self, owner, name, status, *, waited=False, best_effort=False):
        if owner.session_id is None:
            return  # Operator probes can predate a claimed Session.
        if status != 'waiting' and not waited:
            # Skip persisting acquired/released/blocked/cancelled when the lock was acquired
            # immediately without waiting and no prior active wait row needs clearing.
            existing = self.store._repo.load('session_resource_waits', owner.session_id)
            if existing is None or existing[0].get('status') not in ('waiting', 'acquired'):
                return
        row = {**owner.ownership(), 'tool': name, 'status': status, 'updated_at': time.time(),
               'resource': 'laboratory_node'}

        def persist(store):
            existing = store._repo.load('session_resource_waits', owner.session_id)
            store._repo.save('session_resource_waits', owner.session_id, row, existing[1] if existing else 0)
            store.append_event(self.ids.mint('evt'), {'kind': 'session_resource_wait', **row})

        if best_effort:
            try:
                with self.store.transaction(timeout_s=1.0) as store:
                    persist(store)
            except Exception:
                pass
            return

        # A resource-state callback cannot prove whether a failed body submitted its
        # external action. Only pre-entry states establish that execution has not begun.
        started = False if status in ('waiting', 'acquired') else None
        observed = True if status == 'released' else False if started is False else None
        self._retry_persistence(persist, phase='host_tool_resource_state',
                                execution_started=started,
                                completion_observed=observed)

    def _call_owned(self, request, grant, name, args, call_id, key, context, effect,
                    execution_id, *, reader=None):
        # Admission and environment observations use the same resource window as SSH execution.
        generation = (environment_for(self.store, request.task_id) or {}).get('generation')
        invoked = False
        completion_observed = False
        observed_at = None
        try:
            if request.is_cancelled and request.is_cancelled():
                result = {'status': 'cancelled', 'billing_status': 'not_started', 'external_cost_usd': 0}
            else:
                generation = self._admit_invocation(request, name, args, call_id, effect=effect)
                generation = self._begin_change(request, name, args, generation, effect)
                from plumb.service.research_timing import begin_invocation

                self._retry_persistence(lambda store: begin_invocation(store, key, time.time()),
                                        phase='host_tool_clock', execution_started=False,
                                        completion_observed=False)
                invoked = True
                result = (reader.read(grant, args, call_id) if reader else
                          self._invoke(request, grant, name, args, call_id, context, effect=effect))
                observed_at = time.time()
                completion_observed = True
        except RepositoryBusy as error:
            raise ExecutorError(
                str(error), cleanup_confirmed=(False if invoked else True), diagnostics={
                    'error_kind': 'repository_busy',
                    'phase': 'host_tool_after_invoke' if invoked else 'host_tool_before_invoke',
                    'external_tool_started': invoked,
                    'completion_observed': completion_observed,
                }) from error
        except PreparationEvidenceError as error:
            if not invoked and enabled(self.store, request.task_id):
                return self._finish_refusal(request, name, args, call_id, key, effect, execution_id, error)
            result = {'status': 'failed', 'error': str(error), 'validation': error.validation}
        except ActionAdmissionError as error:
            return self._finish_refusal(request, name, args, call_id, key, effect, execution_id, error)
        except ToolArgumentError as error:
            result = {**error.result(), 'cleanup_confirmed': True, 'remote_call_started': False}
        except (ValueError, OSError, ExternalServiceError) as error:
            from plumb.service.lab import LabPreExecutionValidationError

            if isinstance(error, LabPreExecutionValidationError):
                if not invoked and enabled(self.store, request.task_id):
                    return self._finish_refusal(request, name, args, call_id, key, effect, execution_id, error)
                result = {'status': 'failed', 'error': str(error),
                          'cleanup_confirmed': True, 'remote_call_started': False}
            else:
                if not invoked and enabled(self.store, request.task_id):
                    return self._finish_refusal(request, name, args, call_id, key, effect, execution_id, error)
                result = {'status': 'failed', 'error': str(error)}
        return self._finish_call(request, name, args, call_id, key, generation, result, invoked,
                                  effect, execution_id, observed_at=observed_at)

    def _admit_invocation(self, request, name, args, call_id, effect=None):
        from plumb.service.environment_changes import record_change_admission

        def admission(store):
            _, diagnostic = self._authorize(request, name, args, store, call_id=call_id,
                                            require_repair_hold=True, return_intent=True,
                                            effect=effect)
            session = store.load_session(Path(request.session_dir).name).record
            record_change_admission(store, self.ids, store.load_work_order(session.work_order_id).record,
                name, args, call_id, session_id=session.session_id, fixed_diagnostic=diagnostic,
                effect=effect)
            return (environment_for(store, request.task_id) or {}).get('generation')

        return self._retry_persistence(admission, phase='host_tool_preinvoke',
                                       execution_started=False, completion_observed=False)

    def _finish_refusal(self, request, name, args, call_id, key, effect, execution_id, error):
        from plumb.service.tool_admission import domain_refusal, finish_refusal

        cause = error.cause if isinstance(error, ActionAdmissionError) else domain_refusal(error)
        return finish_refusal(self, request, name, args, call_id, key, effect, execution_id, cause)

    def _retry_persistence(self, action, *, phase, execution_started=None,
                           completion_observed=None, completion_result=None):
        """Retry repository admission only; callers never repeat external work."""
        last_error = None
        for _attempt in range(TOOL_PERSISTENCE_ATTEMPTS):
            try:
                with self.store.transaction() as store:
                    return action(store)
            except RepositoryBusy as error:
                last_error = error

        observed_text = ('completion result has been observed' if completion_observed
                          else 'executed tool has no observed completion result'
                          if completion_observed is False else 'completion phase is unknown')
        cleanup_confirmed = None
        if isinstance(completion_result, dict):
            cleanup_confirmed = completion_result.get('cleanup_confirmed')
        elif execution_started is False and completion_observed is False:
            cleanup_confirmed = True
        raise ExecutorError(
            f'Repository write admission stayed busy during {phase}; {observed_text}.',
            cleanup_confirmed=cleanup_confirmed,
            diagnostics={'error_kind': 'repository_busy', 'phase': phase,
                         'external_tool_started': execution_started,
                         'completion_observed': completion_observed,
                         'attempts': TOOL_PERSISTENCE_ATTEMPTS,
                         'last_error': str(last_error)},
        ) from last_error

    def _begin_change(self, request, name, args, generation, effect):
        if effect.parallel_read_side:
            # Host-proved read-only, runtime-observation, and session-private operations
            # can neither invalidate material nor hold another consumer.
            return generation
        if name not in ('plumb_lab_run', 'plumb_lab_prepare', 'plumb_lab_upload'):
            return generation
        work = self._work(request)
        from plumb.kernel.effective_tags import ENVIRONMENT_CHANGING_EXPERTS

        state = environment_for(self.store, request.task_id)
        if (state and state.get('status') == 'ready'
                and name != 'plumb_lab_prepare'
                and getattr(work, 'expert_id', '') not in ENVIRONMENT_CHANGING_EXPERTS):
            return generation
        if lead_managed(grant_for(self.store, request.task_id)) or work_purpose(work) == 'environment':
            generation = self.environment.begin_change(request.task_id, name.removeprefix('plumb_lab_'), work,
                                                        arguments=args)
        self._invalidate_other_environments(request.task_id)
        return generation

    def _invalidate_other_environments(self, task_id):
        """Invalidate only tasks explicitly held on the mutated shared resource.

        Same host/port is not by itself an environment lineage. A historical, blocked, or
        otherwise inactive task must not be invalidated just because another task changed
        the shared node. The durable environment-change hold is the authoritive scope.
        """
        from plumb.service.environment_changes import active_holds

        node = grant_for(self.store, task_id)['node']
        resource = (node['host'], node['port'])
        held_task_ids = set()
        for hold in active_holds(self.store):
            hold_node = hold.get('node') or {}
            if (hold_node.get('host'), hold_node.get('port')) != resource:
                continue
            held_task_ids.add(hold.get('task_id'))
            held_task_ids.update(other.get('task_id') for other in hold.get('affected_consumers', ()))
        held_task_ids.discard(task_id)
        for _key, grant, _revision in self.store._repo.list_collection(COLLECTION):
            other = grant.get('node')
            if grant['task_id'] == task_id or not other or (other['host'], other['port']) != resource:
                continue
            if grant['task_id'] not in held_task_ids:
                continue
            invalidate(self.store, self.ids, grant['task_id'],
                       '共享实验节点的环境由另一任务修改；材料和动态就绪须重新检查。',
                       material_changed=True)

    _assert_call_intent = staticmethod(assert_call_intent)

    def _finish_call(self, request, name, args, call_id, key, generation, result, invoked, effect,
                     execution_id=None, *, observed_at=None):
        return finish_call(self, request, name, args, call_id, key, generation, result, invoked,
                           effect, execution_id, observed_at=observed_at)

    @staticmethod
    def _raise_node_dependency(result):
        if result.get('blocker_code') != 'lab_cleanup_dependency':
            return
        # A persisted refusal must also end replayed calls. Returning it as an ordinary
        # tool result invites retries against a node this session cannot recover.
        raise ExecutorError(result['error'], cleanup_confirmed=result['cleanup_confirmed'],
                            diagnostics={'error_kind': 'lab_cleanup_dependency',
                                         'remote_call_started': False,
                                         'cleanup_dependencies': result['cleanup_dependencies']})

    def _authorize(self, request, name, args, store, *, call_id='', require_repair_hold=False,
                   check_repair=True, return_intent=False, effect=None):
        if request.role != 'expert' or execution_block_reason(store, request.task_id):
            raise ValueError('Host tools require an active, authorized expert task.')
        session = store.load_session(Path(request.session_dir).name).record
        agent = store._repo.load('agents', request.agent_id)[0]
        if (agent['active_session_id'] != session.session_id or session.agent_id != request.agent_id
                or session.task_id != request.task_id):
            raise ValueError('This expert attempt is no longer active.')
        work = store.load_work_order(session.work_order_id).record
        is_substantive = False
        if session.repair_of_session_id:
            loaded_fmt = store._repo.load('delivery_formats', session.logical_delivery_id)
            is_substantive = bool(
                loaded_fmt and isinstance(loaded_fmt[0], dict)
                and loaded_fmt[0].get('mode') == 'substantive_finalization'
            )
        if (session.status != 'running'
                or (session.repair_of_session_id and not is_substantive)
                or work.operation not in ('read', 'research')):
            raise ValueError('This work order does not authorize this host tool.')
        if is_substantive:
            from plumb.kernel.session_requests import SUBSTANTIVE_FINALIZATION_ALLOWED_TOOLS

            if name not in SUBSTANTIVE_FINALIZATION_ALLOWED_TOOLS:
                raise ValueError(
                    f'Tool {name} is disabled during substantive_finalization; '
                    'only read-only verification and artifact staging are allowed.'
                )
        # A failed installation invalidates compatibility while this session still owns its
        # report. Let it read or replay observations; begin_change/verify gate further execution.
        executing = name in ('plumb_lab_run', 'plumb_lab_prepare', 'plumb_lab_upload', 'plumb_lab_verify')
        grant = grant_for(store, request.task_id)
        if (executing and not lead_managed(grant) and work_purpose(work) != 'environment'
                and not dispatch_ready(store, work)):
            raise ValueError('Dynamic tools require a current host-verified environment; preparation must finish first.')
        specs = {item['name']: item for item in self._specs(grant or {'services': []}, work, session)}
        if name not in specs:
            raise ValueError('Unknown or unauthorized host tool.')
        validate_arguments(specs[name]['inputSchema'], args)
        self._reject_local_controller_path_for_ssh_lab(request, grant, store, name, args)
        from plumb.workflow.conductor.impact import action_refusal
        from plumb.service.environment_changes import repair_action_refusal

        if cause := action_refusal(store, work, session.session_id):
            raise ActionAdmissionError(cause)
        diagnostic = self._fixed_diagnostic(store, work, session.session_id, name, args) if check_repair else False
        if check_repair and (cause := repair_action_refusal(store, work, name, args, call_id,
                session_id=session.session_id, require_hold=require_repair_hold, fixed_diagnostic=diagnostic,
                effect=effect, action_checked=True)):
            raise ActionAdmissionError(cause)
        if grant and grant.get('lab_observation'):
            from plumb.contracts.observation_tools import authorize_observation_call

            authorize_observation_call(grant['lab_observation'], name, args)
        result = grant or {'services': []}
        return (result, diagnostic) if return_intent else result

    def _reject_local_controller_path_for_ssh_lab(self, request, grant, store, name, args):
        from pathlib import PurePosixPath

        if name not in ('plumb_lab_run', 'plumb_lab_read', 'plumb_lab_inspect', 'plumb_lab_material'):
            return
        node = (grant or {}).get('node') if isinstance(grant, dict) else None
        if not isinstance(node, dict) or node.get('transport') != 'ssh':
            return
        field = 'cwd' if name == 'plumb_lab_run' else 'path'
        raw_val = args.get(field) if isinstance(args, dict) else None
        if not isinstance(raw_val, str) or not raw_val.strip() or not raw_val.startswith('/'):
            return
        target = PurePosixPath(raw_val.strip())
        local_roots: list[PurePosixPath] = []
        for candidate in (
            getattr(request, 'session_dir', None),
            getattr(store, 'sessions_root', None),
            getattr(self.config, 'workspace', None),
        ):
            if candidate:
                local_roots.append(PurePosixPath(str(candidate)))
                try:
                    local_roots.append(PurePosixPath(str(Path(candidate).resolve())))
                except OSError:
                    pass
        if not any(target == root or target.is_relative_to(root) for root in local_roots):
            return

        remote_roots: list[PurePosixPath] = []
        for rem in (node.get('product_dir'), node.get('remote_root'), node.get('workdir')):
            if isinstance(rem, str) and rem.startswith('/'):
                remote_roots.append(PurePosixPath(rem))
        lab_auth = store._repo.load('lab_authorizations', request.task_id)
        if lab_auth and isinstance(lab_auth[0], dict):
            from plumb.contracts.lab import LabAuthorization

            try:
                remote_roots.append(PurePosixPath(LabAuthorization.from_dict(lab_auth[0]).workdir))
            except (KeyError, TypeError, ValueError):
                workdir = lab_auth[0].get('workdir')
                if isinstance(workdir, str) and workdir.startswith('/'):
                    remote_roots.append(PurePosixPath(workdir))
            for rpath in lab_auth[0].get('remote_paths') or ():
                if isinstance(rpath, str) and rpath.startswith('/'):
                    remote_roots.append(PurePosixPath(rpath))
        if any(target == rroot or target.is_relative_to(rroot) for rroot in remote_roots):
            return
        node_id = node.get('node_id', 'lab')
        hint = (
            'Omit cwd to run in your remote session work directory, or pass an authorized remote lab path.'
            if field == 'cwd'
            else 'Use plumb_session_read for local controller session files, or pass an authorized remote lab path.'
        )
        raise ToolArgumentError(
            f'Local controller path {raw_val!r} in {field!r} cannot be accessed on remote SSH lab node '
            f'{node_id!r}. {hint}',
            field=field,
            actual=raw_val,
        )

    def _fixed_diagnostic(self, store, work, session_id, name, args):
        from plumb.service.prerequisite_intent import fixed_diagnostic

        # Earlier contracts have no shared hold. Their original fixed-action
        # invocation keeps its existing rejection/receipt boundary.
        if not enabled(store, work.task_id):
            return False
        session = store.load_session(session_id).record
        return fixed_diagnostic(self.prerequisites, store, self.evidence, work, session, name, args)

    def _invoke(self, request, grant, name, args, call_id, context, *, effect=None):
        task_id = request.task_id
        if name == 'plumb_session_read':
            return self._read_session(request, grant, args)
        if name == 'plumb_observations':
            from plumb.context.observations import query_observations

            return query_observations(self.store, self.evidence, task_id, work=self._work(request), **args)
        if name == 'plumb_environment_record':
            return self.environment.record(task_id, self._work(request), **args)
        if name in ('plumb_prerequisite_request', 'plumb_prerequisite_execute'):
            return self._prerequisite_call(request, name, args, call_id, context)
        if name == 'plumb_docs_read':
            try:
                return self.documentation.read(args['url'], cancelled=request.is_cancelled)
            except DocumentationError as error:
                return error.result()
        if name.startswith('plumb_lab_'):
            return self._lab_call(request, name.removeprefix('plumb_lab_'), args, call_id, context, effect=effect)
        if name == 'plumb_exposure_count':
            if args['provider'] not in grant['services']:
                raise ValueError('Search provider is outside this task grant.')
            return self.search.count(args['provider'], args['query'], authorized=True)
        if name == 'plumb_captcha_create':
            reply = self.captcha.create_task(args['task'], authorized=True,
                                             allowed_origins=grant['captcha_allowed_origins'])
            self.store._repo.save('captcha_tasks', reply.task_id, {
                **context.ownership(), 'endpoint': self._captcha_endpoint()}, 0)
        else:
            owner = self.store._repo.load('captcha_tasks', args['task_id'])
            if owner is None or owner[0]['task_id'] != task_id:
                raise ValueError('Captcha result belongs to another task or was not created here.')
            if owner[0]['endpoint'] != self._captcha_endpoint():
                raise ValueError('Captcha endpoint changed; restore the endpoint used to create this task.')
            reply = self.captcha.get_task_result(args['task_id'], authorized=True)
        return {**reply.public(), 'solution': reply.solution}

    def _stage_capability(self, request, args, context):
        from plumb.service.capability_stage import stage_capability

        return stage_capability(self.lab, request, args['path'], context)

    def _captcha_endpoint(self):
        return self.config.service('yescaptcha').options.get('base_url', 'https://api.yescaptcha.com').rstrip('/')

    def _prerequisite_call(self, request, name, args, call_id, context):
        from plumb.service.prerequisite_intent import request_spec
        from plumb.service.prerequisite_inline import request_inline

        session, work = self._session(request), self._work(request)
        if name == 'plumb_prerequisite_request':
            return request_inline(self.prerequisites, request.task_id, work, request_spec(work, session, args),
                logical_delivery_id=session.logical_delivery_id, context=context, call_id=call_id,
                cancelled=request.is_cancelled,
                on_output=lambda kind, text: self._output(request, call_id, 'prerequisite', kind, text))
        return self.prerequisites.execute(request.task_id, work, args['request_id'],
            cancelled=request.is_cancelled, context=context,
            on_output=lambda kind, text: self._output(request, call_id, 'prerequisite', kind, text))

    def _read_session(self, request, grant, args):
        from plumb.context.observations import observation_read_action, observation_records
        from plumb.service.session_read import SessionPointerError, read_session_file

        try:
            result = read_session_file(request.session_dir, **args,
                                       allowed_read_roots=request.allowed_read_roots,
                                       denied_read_paths=request.denied_read_paths)
        except SessionPointerError as error:
            return error.result(args['path'])
        path = Path(args['path'])
        if (result.get('code') != 'session_file_missing' or path.parent.as_posix() != 'context/originals'
                or not grant.get('node')):
            return result
        work = self._work(request)
        if work.operation != 'research' or assigned_evidence_review(self.store, work):
            return result
        # Only already-authorized raw host observations can suggest a live lookup. Audits
        # stay on their assigned snapshots and cannot discover other experts' private work.
        if any(ref == path.stem for ref, _ in observation_records(self.store, request.task_id)):
            result.update(code='not_in_session_snapshot', read_action=observation_read_action(path.stem),
                          guidance='The original exists in this task evidence store, not this local snapshot. '
                                   'Execute read_action; do not reread the remote file.')
        return result

    def _lab_call(self, request, action, args, call_id, context, *, effect=None):
        task_id = request.task_id
        work = self._work(request)
        callbacks = {'cancelled': request.is_cancelled, 'context': context,
                     'on_output': lambda kind, text: self._output(request, call_id, action, kind, text)}
        if action == 'observe':
            return self.lab.observe(task_id, **args, **callbacks)
        if action == 'verify':
            return self.environment.verify(task_id, work, **args, **callbacks)
        if action == 'read':
            return self.lab.read(task_id, **args, **callbacks)
        if action == 'material':
            return self.lab.material(task_id, **args, **callbacks)
        if action == 'run':
            import math
            from plumb.adapters.lab_runner import MIN_EXECUTION_TIMEOUT_SECONDS
            from plumb.executor.host_calls import active_tool_budget_hook
            from plumb.service.lab import DEFAULT_LAB_EXECUTION_TIMEOUT_SECONDS

            run_args = dict(args)
            run_callbacks = dict(callbacks)
            remaining_s, soft_cutoff, total_soft_s, has_soft = active_tool_budget_hook()
            budget_cutoff_triggered = False
            if remaining_s is not None:
                if has_soft:
                    min_start_s = (60.0 if (total_soft_s is None or total_soft_s >= 300.0)
                                   else min(5.0, float(total_soft_s) * 0.15))
                    if remaining_s <= min_start_s:
                        return {
                            'status': 'failed',
                            'error_code': 'slice_budget_exhausted',
                            'timeout_source': 'session_budget_cutoff',
                            'error': (
                                f'Remaining execution-slice soft budget ({max(0.0, remaining_s):.1f}s) is below '
                                'the minimum window required to start a new plumb_lab_run command.'
                            ),
                            'instruction': (
                                'Stop starting new lab commands now; stage any finished outputs in '
                                'PLUMB_SESSION_OUT via plumb_artifact_submit and emit your final Delivery JSON.'
                            ),
                            'cleanup_confirmed': True,
                            'simulation': True,
                        }
                raw_req_timeout = run_args.get('execution_timeout_s')
                if (raw_req_timeout is None or isinstance(raw_req_timeout, bool)
                        or not isinstance(raw_req_timeout, (int, float))
                        or not math.isfinite(float(raw_req_timeout))
                        or float(raw_req_timeout) <= 0):
                    requested_timeout = float(DEFAULT_LAB_EXECUTION_TIMEOUT_SECONDS)
                else:
                    requested_timeout = float(raw_req_timeout)
                run_args['execution_timeout_s'] = max(
                    MIN_EXECUTION_TIMEOUT_SECONDS,
                    min(requested_timeout, max(MIN_EXECUTION_TIMEOUT_SECONDS, float(remaining_s))),
                )
                base_cancelled = callbacks.get('cancelled')

                def _budget_aware_cancelled():
                    nonlocal budget_cutoff_triggered
                    if base_cancelled and base_cancelled():
                        return True
                    if soft_cutoff and soft_cutoff():
                        budget_cutoff_triggered = True
                        return True
                    return False

                run_callbacks['cancelled'] = _budget_aware_cancelled
            if effect is not None:
                run_result = self.lab.run(task_id, **run_args, **run_callbacks, effect=effect)
            else:
                run_result = self.lab.run(task_id, **run_args, **run_callbacks)
            if (budget_cutoff_triggered
                    and isinstance(run_result, dict)
                    and run_result.get('status') == 'cancelled'
                    and not (request.is_cancelled and request.is_cancelled())):
                run_result = {
                    **run_result,
                    'status': 'failed',
                    'timed_out': True,
                    'error_code': 'session_budget_cutoff',
                    'timeout_source': 'session_budget_cutoff',
                    'error': 'Lab command stopped because the session execution-slice soft budget expired.',
                }
            return run_result
        if action == 'inspect':
            return self.lab.inspect(task_id, **args, **callbacks)
        if action == 'process':
            # Compact accepted artifacts may be restoration manifests that point to full
            # source trees on this task's lab node. Project only those provenance-bound
            # remote roots into the fixed processor; never infer broad node access from
            # a product name, framework, or model-guessed historical path.
            declared = tuple(scope for requirement in work.material_requirements
                             if requirement.get('access') == 'direct'
                             for scope in requirement.get('source_scope', ()))
            from plumb.kernel.restoration_roots import (
                material_process_roots, mounted_process_roots, process_source_roots,
            )

            grant = grant_for(self.store, task_id)
            roots = list(material_process_roots(declared, grant=grant))
            session_dir = getattr(request, 'session_dir', None)
            if session_dir:
                roots.extend(mounted_process_roots(session_dir, grant=grant))
            roots = tuple(dict.fromkeys(roots))
            if 'output_name' not in args:
                args = {**args, 'output_name': self.ids.mint('process-output') + '.jsonl'}
            source_paths = process_source_roots(args.get('source_path'), grant=grant,
                                                 allowed_roots=roots)
            from plumb.adapters.lab_runner import MIN_EXECUTION_TIMEOUT_SECONDS
            from plumb.executor.host_calls import active_tool_budget_hook
            from plumb.service.lab import DEFAULT_LAB_EXECUTION_TIMEOUT_SECONDS

            proc_kwargs = dict(callbacks)
            remaining_s, soft_cutoff, _total_soft_s, _has_soft = active_tool_budget_hook()
            if remaining_s is not None:
                proc_kwargs['execution_timeout_s'] = max(
                    MIN_EXECUTION_TIMEOUT_SECONDS,
                    min(float(DEFAULT_LAB_EXECUTION_TIMEOUT_SECONDS), max(MIN_EXECUTION_TIMEOUT_SECONDS, float(remaining_s))),
                )
                base_cancelled = callbacks.get('cancelled')
                proc_kwargs['cancelled'] = lambda: bool(
                    (base_cancelled and base_cancelled()) or (soft_cutoff and soft_cutoff())
                )
            return self.lab.process(task_id, args, source_roots=roots,
                                    source_paths=source_paths, **proc_kwargs)
        if action == 'stage_capability':
            return self._stage_capability(request, args, context)
        if action == 'upload':
            source = Path(args['local_path']).resolve()
            session = self.store.load_session(Path(request.session_dir).name).record
            work = self.store.load_work_order(session.work_order_id).record
            read_targets((str(source),), work.targets)
            denied = [Path(path).resolve() for path in self.config.secret_paths()]
            if any(path == source or path.is_relative_to(source) for path in denied):
                raise ValueError('Upload includes host credentials or configuration; select product files only.')
            return self.lab.upload(task_id, **args, **callbacks)
        return self.lab.prepare(task_id, **callbacks)

    @staticmethod
    def _output(request, call_id, action, kind, text):
        if request.publish_runtime:
            request.publish_runtime({'phase': 'host-output', 'wall': time.time(), 'kind': 'output',
                                     'event': 'delta', 'item_id': call_id, 'text': text,
                                     'command': f'lab {action} · {kind}'})

    @staticmethod
    def _complete_output(request, call_id, action, result):
        if request.publish_runtime:
            text = ''.join(result.get(kind) or '' for kind in ('stdout', 'stderr'))
            text += result.get('error') or ''
            request.publish_runtime({'phase': 'host-output', 'wall': time.time(), 'kind': 'output',
                                     'event': 'completed', 'item_id': call_id, 'text': text,
                                     'command': f'lab {action}', 'status': result['status'],
                                     'exit_code': result.get('exit_code'), 'validation': result.get('validation')})

    def _record(self, task_id, name, args, result, *, owner, call_id, generation, effect,
                observation_id, timing=None):
        result = {**result, 'host_observation_id': observation_id,
                  'environment_generation': generation}
        state = environment_for(self.store, task_id)
        if state and state.get('deployment_policy'):
            result['material_generation'] = state['material_generation']
            if name in ('plumb_lab_run', 'plumb_lab_prepare', 'plumb_lab_upload',
                       'plumb_lab_process'):
                result['mutation_scope'] = effect.classification
        if name == 'plumb_lab_material':
            from plumb.service.material_recovery import inspection_recovery

            work = self.store.load_work_order(owner['work_order_id']).record
            result = inspection_recovery(result, work, environment_for(self.store, task_id))
        if name == 'plumb_lab_read':
            document = result.get('document', {})
            result['read_receipt'] = {'path': args['path'],
                                     **{key: document.get(key) for key in ('offset', 'bytes', 'next_offset')},
                                     'text_captured': isinstance(document.get('text'), str)}
        body = {**owner, 'call_id': call_id, 'tool': name, 'arguments': args,
                'environment_generation': generation, 'result': result, **(timing or {})}
        self.evidence.put(task_id, observation_id,
                          json.dumps(body, ensure_ascii=False).encode(),
                          kind='host-tool-observation')
        event = {
            **owner, 'call_id': call_id, 'kind': 'host_tool', 'tool': name,
            'status': result.get('status', 'completed'), 'evidence_id': observation_id,
            'arguments': args, 'environment_generation': generation,
            **(timing or {}),
        }
        return observation_id, result, event

    @staticmethod
    def _replay(prior, name, args):
        if prior['name'] != name or prior['arguments'] != args:
            raise ValueError('A host tool call ID cannot be reused for different arguments.')
        if prior['status'] != 'finished':
            raise ExecutorError('Previous host tool call has no completion receipt.', cleanup_confirmed=False)
        result = prior['result']
        HostTools._raise_node_dependency(result)
        if result.get('cleanup_confirmed') is False:
            raise ExecutorError('Previous laboratory cleanup is unconfirmed.', cleanup_confirmed=False)
        return result
