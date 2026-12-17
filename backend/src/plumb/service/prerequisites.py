"""Persistent prerequisite requests and bounded execution, separate from research acceptance."""

import base64
import importlib.util
import json
from contextlib import nullcontext
from pathlib import PurePosixPath

from plumb.adapters.lab_ssh import LEGACY_OPTIONAL_LAB_DEPENDENCY_ERROR
from plumb.contracts.prerequisite import COLLECTION, PHASE, DIAGNOSTICS, REPRESENTATIONS
from plumb.contracts.deployment_policy import lead_managed, policy_for
from plumb.kernel.execution import execution_block_reason
from plumb.kernel.records import WorkOrder
from plumb.service.lab_resources import LabCallContext
from plumb.service.prerequisite_admission import admit, derived_sources, source_scope, source_root
from plumb.service.preparation_constraints import archive_limit_issue, preparation_limits
from plumb.persistence.environment_state import host_observations
from plumb.workflow.prerequisites import current, environment_epoch, source_revision


class PrerequisiteService:
    def __init__(self, store, ids, evidence, lab, *, trusted_tools=None):
        self.store, self.ids, self.evidence, self.lab = store, ids, evidence, lab
        self.trusted_tools = trusted_tools or (lambda _node_id: {})

    def request(self, task_id, work, spec, *, logical_delivery_id='', host_call=None):
        with self.store.transaction() as store:
            spec, grant = admit(store, self.evidence, task_id, work, spec)
            signature = {key: spec[key] for key in ('source_refs', 'action_kind', 'parameters')}
            replacing = self._replacement(store, work, spec, grant)
            if replacing is None:
                replacing = next(
                    (
                        (row, revision)
                        for _, row, revision in store._repo.list_collection(COLLECTION, task_id=task_id)
                        if row['consumer_work_order_id'] == work.work_order_id
                        and row.get('signature') == signature
                        and not row.get('superseded_by')
                        and row.get('status') == 'stale'
                        and row.get('blocker_code') == 'capability_provisioned'
                    ),
                    None,
                )
            existing = [row for _, row, _ in store._repo.list_collection(COLLECTION, task_id=task_id)
                        if row.get('signature') == signature and current(store, row)
                        and not (row.get('status') == 'stale' and row.get('blocker_code') == 'capability_provisioned')
                        and not row.get('superseded_by') and not replacing]
            own = next((row for row in existing if row['consumer_work_order_id'] == work.work_order_id
                        and row['consumer_criterion_ids'] == spec['criterion_ids']), None)
            if own:
                return self._reply(own)
            row = self._new_request(store, work, spec, grant, logical_delivery_id, signature)
            if host_call is not None:
                row.update(execution_mode='host', request_session_id=host_call['session_id'],
                           request_call_id=host_call['call_id'])
            if replacing:
                prior, revision = replacing
                store._repo.save(COLLECTION, prior['request_id'], {**prior, 'superseded_by': row['request_id']}, revision)
            if existing:
                self._share(row, existing[0])
            elif issue := archive_limit_issue(spec, row['source_snapshot']):
                row.update(status='blocked', blocker_code=issue['code'], constraint_issue=issue,
                           resume_condition=issue['message'])
            elif issue := self._missing_trusted_tool(spec['action_kind'], self.trusted_tools(grant.node['node_id'])):
                guidance = self._restored_tree_guidance(store, work, spec['action_kind'])
                row.update(
                    status='blocked',
                    blocker_code='capability_missing',
                    blocker_scope='controller_config',
                    repairable_by_expert=False,
                    optional_for_degraded_progress=(spec['action_kind'] in ('cfr', 'cfr_batch', 'ilspy')),
                    resume_condition=(issue + (' ' + guidance if guidance else '')),
                    **({'guidance': guidance} if guidance else {}),
                )
            elif host_call is None:
                self._create_worker(store, row, work)
            store._repo.save(COLLECTION, row['request_id'], row, 0)
            self._event(store, row)
        return self._reply(row)

    def _replacement(self, store, work, spec, grant):
        identifier = spec.get('replaces_request_id')
        if not identifier:
            return None
        loaded = store._repo.load(COLLECTION, identifier)
        if (not loaded or loaded[0]['task_id'] != work.task_id
                or loaded[0]['consumer_work_order_id'] != work.work_order_id):
            raise ValueError('Replacement must identify this consumer original prerequisite.')
        row = loaded[0]
        remeasure = (lead_managed({'deployment_policy': policy_for(store, work.task_id)})
                     and row['status'] == 'satisfied' and row['action_kind'] in DIAGNOSTICS
                     and spec['action_kind'] in DIAGNOSTICS)
        safe_stale = not current(store, row) and row['status'] in ('satisfied', 'queued')
        if row['status'] not in ('blocked', 'stale', 'cancelled') and not safe_stale and not remeasure:
            raise ValueError('Only terminal requests permit explicit replacements.')
        if row.get('blocker_code') in ('operation_result_unknown', 'cleanup_pending'):
            raise ValueError('Unknown operation results must be reconciled, never replayed as replacements.')
        unchanged = (current(store, row) and row['action_kind'] == spec['action_kind']
                     and row['validated_parameters'] == spec['parameters']
                     and row.get('source_snapshot') == self._source_snapshot(store, work.task_id, spec['source_refs'])
                     and row.get('tool_configuration') == self.trusted_tools(grant.node['node_id']))
        if row.get('blocker_code') in ('runtime_dependency_missing', 'operation_result_missing'):
            if (not unchanged or row['source_refs'] != spec['source_refs']
                    or tuple(row.get('consumer_criterion_ids', ())) != tuple(spec.get('criterion_ids', ()))):
                raise ValueError('Replacement must preserve the original request identity.')
            if not row.get('cleanup_confirmed'):
                raise ValueError('The terminal operation cleanup is not confirmed; reconcile it first.')
            if row.get('blocker_code') == 'runtime_dependency_missing':
                self._require_recovered_local_dependency(row)
            return loaded
        unstarted = (row.get('blocker_code') == 'operation_not_started'
                     and not store._repo.load('lab_operations', row['shared_operation_id']))
        if unchanged and not remeasure and not unstarted:
            raise ValueError('Recovery conditions are unchanged; reuse the recorded blocker instead of retrying.')
        return loaded

    def reconcile_provable_local_dependency_failure(self, store, request_id, missing_dependency='paramiko'):
        """Reclassify only a proven pre-submit local-import failure from legacy rows.

        The old operation receipt and evidence remain immutable. A replacement still consumes a
        newly-minted operation id after the dependency has become importable.
        """
        loaded = store._repo.load(COLLECTION, request_id)
        if not loaded:
            return None
        row, revision = loaded
        if (row.get('blocker_code') == 'runtime_dependency_missing'
                and row.get('missing_dependency') == missing_dependency):
            return row if _proven_local_dependency_row(row) else None
        if (row.get('status') != 'blocked' or row.get('blocker_code') != 'operation_result_unknown'
                or row.get('target_submitted') is not None or not current(store, row)):
            return None
        if missing_dependency != 'paramiko' or not self._local_dependency_available(missing_dependency):
            return row
        loaded_operation = store._repo.load('lab_operations', row['shared_operation_id'])
        if not loaded_operation:
            return None
        operation = loaded_operation[0]
        if not _provable_legacy_local_dependency_failure(operation, row, missing_dependency):
            return None
        evidence_ref = operation.get('receipt_evidence_id')
        new = {**row,
               'status': 'blocked', 'blocker_code': 'runtime_dependency_missing',
               'cleanup_confirmed': True, 'target_submitted': False,
               'submission_stage': 'local_dependency_check', 'error_code': 'runtime_dependency_missing',
               'missing_dependency': missing_dependency,
               'result_refs': [evidence_ref], 'operation_error': operation.get('error'),
               'resume_condition': ('缺失本地可选依赖 paramiko；依赖已可用后保持原请求身份并显式替换请求。'
                                    '禁止猜原远程结果。'),
               'local_dependency_reconciliation': {
                   'version': 1, 'basis': 'recorded_lab_operation',
                   'operation_id': operation['operation_id'],
                   'receipt_evidence_id': evidence_ref,
                   'target_submitted': False,
                   'submission_stage': 'local_dependency_check',
                   'old_evidence_unchanged': True}}
        store._repo.save(COLLECTION, request_id, new, revision)
        self._event(store, new)
        return new

    def reconcile_proven_unstarted_operation(self, store, request_id):
        """Reclassify an unknown-looking preparation whose durable receipt proves no target start.

        This is a generic interruption case, not a transport verdict. If the persisted lab
        operation is terminal and cleanup-confirmed while ``target_started`` is explicitly false
        (and the protocol either marks the submit as absent or records ``submission_state ==
        not_submitted``), no remote product action can have materialized a result.
        The request remains blocked and requires an explicit equal-identity replacement; the old
        operation is never replayed and its receipt is never interpreted as success.
        """
        loaded = store._repo.load(COLLECTION, request_id)
        if not loaded:
            return None
        row, revision = loaded
        if (row.get('status') != 'blocked'
                or row.get('blocker_code') != 'operation_result_unknown'
                or not current(store, row)):
            return None
        loaded_operation = store._repo.load('lab_operations', row.get('shared_operation_id'))
        if not loaded_operation:
            return None
        operation = loaded_operation[0]
        if not _proven_unstarted_fixed_operation(operation, row):
            return None
        new = {**row,
               'status': 'blocked', 'blocker_code': 'operation_result_missing',
               'cleanup_confirmed': True, 'error_code': operation.get('error_code') or 'operation_result_missing',
               'target_submitted': operation.get('target_submitted', False),
               'target_started': operation.get('target_started'),
               'result_refs': [operation['receipt_evidence_id']],
               'operation_error': operation.get('error'),
               'resume_condition': ('原固定动作有终态清理回执，且 target_started=false、'
                                     'submission_state=not_submitted；不可读取或推断结果。保持原请求身份显式替换请求。'),
               'unstarted_reconciliation': {
                   'version': 1, 'basis': 'recorded_lab_operation',
                   'operation_id': operation['operation_id'],
                   'receipt_evidence_id': operation['receipt_evidence_id'],
                   'target_submitted': operation.get('target_submitted', False),
                   'target_started': operation.get('target_started'),
                   'old_evidence_unchanged': True}}
        store._repo.save(COLLECTION, request_id, new, revision)
        self._event(store, new)
        return new

    def reconcile_confirmed_cleaned_preparation_operation(self, store, request_id):
        """Finish a fixed-preparation interruption without guessing its output.

        A started operational receipt whose process group cleanup is terminal can have
        no publishable result. Preparation actions do not mutate target state; once the
        durable receipt proves cleanup and output is explicitly not complete, a current request
        may only be converted to missing-result state. The old operation is never replayed
        and must be replaced under the same request identity with a new operation id.
        """
        loaded = store._repo.load(COLLECTION, request_id)
        if not loaded:
            return None
        row, revision = loaded
        if (row.get('status') != 'blocked'
                or row.get('blocker_code') != 'operation_result_unknown'
                or not current(store, row)):
            return None
        loaded_operation = store._repo.load('lab_operations', row.get('shared_operation_id'))
        if not loaded_operation:
            return None
        operation = loaded_operation[0]
        if not _proven_cleaned_preparation_operation(operation, row):
            return None
        new = {**row,
               'status': 'blocked', 'blocker_code': 'operation_result_missing',
               'cleanup_confirmed': True,
               'error_code': operation.get('error_code') or 'operation_result_missing',
               'target_submitted': operation.get('target_submitted'),
               'target_started': operation.get('target_started'),
               'result_refs': [operation['receipt_evidence_id']],
               'operation_error': operation.get('error'),
               'resume_condition': ('原固定资源回执已清理且 output_complete=false，但结果文件缺失；保持原请求身份显式替换请求，'
                                     '禁止读取、推断或重放旧操作。'),
               'cleaned_preparation_reconciliation': {
                   'version': 1, 'basis': 'recorded_lab_operation',
                   'operation_id': operation['operation_id'],
                   'receipt_evidence_id': operation['receipt_evidence_id'],
                   'target_submitted': operation.get('target_submitted'),
                   'target_started': operation.get('target_started'),
                   'output_complete': False,
                   'old_evidence_unchanged': True}}
        store._repo.save(COLLECTION, request_id, new, revision)
        self._event(store, new)
        return new

    def _require_recovered_local_dependency(self, row):
        missing = row.get('missing_dependency')
        if not _proven_local_dependency_row(row):
            raise ValueError('Only a proven pre-submit local dependency failure may be replaced.')
        if not row.get('cleanup_confirmed'):
            raise ValueError('The failed operation cleanup is not confirmed; reconcile it first.')
        if not isinstance(missing, str) or not self._local_dependency_available(missing):
            raise ValueError('Recovery conditions are unchanged; install and import the local dependency first.')

    @staticmethod
    def _local_dependency_available(dependency):
        if not isinstance(dependency, str) or not dependency.replace('.', '').replace('_', '').isalnum():
            return False
        try:
            return importlib.util.find_spec(dependency) is not None
        except (ImportError, ValueError):
            return False

    @staticmethod
    def _missing_trusted_tool(kind, tools):
        required = {'cfr': ('cfr', '0.152'), 'cfr_batch': ('cfr', '0.152'), 'ilspy': ('ilspy', '9.1.0.7988')}.get(kind)
        if not required:
            return None
        name, version = required
        tool = tools.get(name)
        if (not isinstance(tool, dict) or not isinstance(tool.get('path'), str)
                or not tool.get('path').strip() or tool.get('version') != version):
            return (f'管理员在 preparation_tools.{name} 配置受信任且已安装的固定版本 {version} 后显式重建请求。')
        return None

    @staticmethod
    def _restored_tree_guidance(store, work, action_kind):
        if action_kind not in ('cfr', 'cfr_batch', 'ilspy'):
            return ''
        from plumb.contracts.io_registry import PortType
        from plumb.kernel.port_bus import PACKET_ACCEPTED, list_packets

        restored = [
            pkt for pkt in list_packets(store, work.task_id, allow_provisional=False)
            if pkt.port_type == PortType.RESTORED_SOURCE_TREE.value and pkt.status == PACKET_ACCEPTED
        ]
        prior_missing = sum(
            1 for _id, row, _rev in store._repo.list_collection(COLLECTION, task_id=work.task_id)
            if isinstance(row, dict)
            and row.get('consumer_work_order_id') == work.work_order_id
            and row.get('action_kind') == action_kind
            and row.get('blocker_code') == 'capability_missing'
        )
        parts = []
        if restored:
            meta = restored[-1].summary_meta or {}
            src_root = meta.get('source_root_abs') or ''
            hint = f'（source_root_abs={src_root}）' if src_root else ''
            parts.append(
                f'本任务已有 accepted RestoredSourceTree{hint}，请直接读取已挂载的 inputs/restored_source/location.json '
                f'或由 code_restorer 定向补齐，勿重复请求控制面 {action_kind}。'
            )
        if prior_missing >= 1:
            parts.append(
                f'已连续 {prior_missing + 1} 次命中 controller_config capability_missing（repairable_by_expert=false），'
                f'请立即停止重复发起 {action_kind} prerequisite 请求。'
            )
        return ' '.join(parts)

    def _new_request(self, store, work, spec, grant, logical_id, signature):
        identifier = self.ids.mint('prereq')
        current_observations = host_observations(store, work.task_id)
        return {'request_id': identifier, 'task_id': work.task_id,
                'consumer_work_order_id': work.work_order_id, 'consumer_criterion_ids': spec['criterion_ids'],
                'logical_delivery_id': logical_id, 'source_refs': spec['source_refs'],
                'source_snapshot': self._source_snapshot(store, work.task_id, spec['source_refs']),
                'tool_configuration': dict(self.trusted_tools(grant.node['node_id'])),
                'source_scope': source_scope(spec), 'source_root': source_root(
                    grant, spec, [current_observations[ref] for ref in spec['source_refs']
                                  if ref in current_observations],
                    task_source_authorized=spec.get('authorized_task_source') is True),
                'input_material_generation': source_revision(store, work.task_id),
                'input_scope_revision': source_revision(store, work.task_id),
                'source_identity': spec.get('source_identity'),
                'node_instance_id': None, 'node_authorization_id': grant.owner,
                'environment_mutation_epoch': environment_epoch(store, work.task_id),
                'action_kind': spec['action_kind'], 'validated_parameters': spec['parameters'],
                'purpose': 'predeployment_observation' if spec['action_kind'] in DIAGNOSTICS else 'material_preparation',
                'reason': spec['reason'], 'signature': signature, 'producer_work_order_id': '',
                'shared_operation_id': self.ids.mint('lab'), 'operation_ids': [], 'status': 'queued',
                'result_refs': [], 'capabilities': [], 'blocker_code': '', 'output_material_generation': None,
                'resume_condition': '固定动作成功且宿主确认所需输出后继续原工单；原专家准出仍必需。'}

    @staticmethod
    def _source_snapshot(store, task_id, refs):
        calls = host_observations(store, task_id)
        derived = derived_sources(store, task_id)
        return [({'name': calls[ref]['name'], 'arguments': calls[ref]['arguments'],
                  'observed': {key: calls[ref]['result'].get(key)
                               for key in ('document', 'inspection', 'material')}} if ref in calls
                 else {'derived': derived[ref]}) for ref in sorted(refs)]

    @staticmethod
    def _share(row, previous):
        for key in ('shared_operation_id', 'producer_work_order_id', 'operation_ids', 'status',
                    'result_refs', 'capabilities', 'blocker_code', 'resume_condition', 'output_material_generation'):
            row[key] = previous[key]
        if 'constraint_issue' in previous:
            row['constraint_issue'] = previous['constraint_issue']
        # Shared requests inherit only facts actually recorded by the original execution.
        for key in ('error_code', 'target_submitted', 'submission_stage',
                    'missing_dependency', 'cleanup_confirmed',
                    'blocker_scope', 'repairable_by_expert', 'optional_for_degraded_progress'):
            if key in previous:
                row[key] = previous[key]

    def _create_worker(self, store, row, consumer):
        identifier = self.ids.mint('wo')
        row['producer_work_order_id'] = identifier
        envelope = {key: row[key] for key in ('request_id', 'action_kind', 'validated_parameters', 'source_refs')}
        goal = ('执行宿主固定前置动作 plumb_prerequisite_execute；仅确认本请求实际观察或可读输出。'
                '不得安装产品、自由执行命令或改写原材料。阶段回执不替代本角色完整准出。\n'
                + json.dumps(envelope, ensure_ascii=False))
        store.create_work_order(WorkOrder(identifier, consumer.task_id, goal,
            ('记录本请求固定动作的实际结果、覆盖限制和病历，或提供有据的能力阻塞。',), 'env_doctor',
            targets=consumer.targets, operation='research', inputs=tuple(row['source_refs']), research_stage=PHASE))

    def execute(self, task_id, work, request_id, *, cancelled=None, on_output=None, context=None):
        owner = context or LabCallContext(task_id, work.work_order_id)
        guard = nullcontext(owner) if owner.resource_held else self.lab.resource(
            task_id, exclusive=True, context=owner, cancelled=cancelled)
        with guard as held:
            row = self._claim(task_id, work, request_id)
            if row['status'] != 'running':
                return self._reply(row)
            result = self._execute_owned(row, held, cancelled, on_output)
            return self._settle(row, result)

    def _claim(self, task_id, work, request_id, *, host_consumer=False):
        with self.store.transaction() as store:
            if reason := execution_block_reason(store, task_id):
                raise ValueError(reason)
            loaded = store._repo.load(COLLECTION, request_id)
            if not _owns_request(loaded, task_id, work, host_consumer):
                raise ValueError('Only the assigned preparation worker can execute this request.')
            row, revision = loaded
            if not current(store, row):
                uncertain = row['status'] in ('running', 'cleanup_pending', 'awaiting_resume')
                if uncertain and store._repo.load('lab_operations', row['shared_operation_id']):
                    return {**row, 'status': 'running', 'reconcile_only': True}
                row = {**row, 'status': 'stale', 'blocker_code': 'input_changed'}
                store._repo.save(COLLECTION, request_id, row, revision)
                self._event(store, row)
                return row
            if row['status'] in ('queued', 'awaiting_resume', 'cleanup_pending'):
                row = {**row, 'status': 'running', 'operation_ids': [row['shared_operation_id']]}
                store._repo.save(COLLECTION, request_id, row, revision)
                self._event(store, row)
            return row

    def _execute_owned(self, row, context, cancelled, on_output):
        grant, _node = self.lab._grant(row['task_id'])
        operation = row['shared_operation_id']
        root = str(PurePosixPath(grant.workdir) / 'prerequisites' / operation)
        request = {'action_kind': row['action_kind'], 'parameters': row['validated_parameters'],
                   'source_root': row['source_root'], 'workspace_root': grant.workdir, 'output_root': root,
                   'expected_source_identity': row.get('source_identity'),
                   'target_roots': list(grant.remote_paths),
                   'trusted_tools': self.trusted_tools(grant.node['node_id'])}
        if self.store._repo.load('lab_operations', operation):
            return self._recover_result(row, root, context, cancelled)
        return self.lab.preparation_action(row['task_id'], request, operation_id=operation,
                                          context=context, cancelled=cancelled, on_output=on_output)

    def _recover_result(self, row, root, context, cancelled):
        operation = self.store._repo.load('lab_operations', row['shared_operation_id'])[0]
        if not operation.get('cleanup_confirmed'):
            return {'status': 'blocked', 'cleanup_confirmed': False, 'blocker_code': 'cleanup_pending',
                    'error': 'Previous operation cleanup is unknown; recover it before inspecting its result.'}
        if _proven_unstarted_fixed_operation(operation, row):
            return {'status': 'blocked', 'cleanup_confirmed': True,
                    'blocker_code': 'operation_result_missing',
                    'error_code': operation.get('error_code') or 'operation_result_missing',
                    'error': operation.get('error') or 'The terminal operation receipt proves no target was started.',
                    'evidence_ids': [operation['receipt_evidence_id']]}
        result = self._read_result_pages(row['task_id'], root + '/result.json', context, cancelled)
        if result['status'] != 'succeeded':
            return result
        try:
            preparation = json.loads(result['document']['text'])
        except (ValueError, KeyError):
            return {**result, 'status': 'blocked', 'blocker_code': 'operation_result_unknown'}
        boot = self.lab.read(row['task_id'], '/proc/sys/kernel/random/boot_id',
                             context=context, cancelled=cancelled)
        if (not preparation.get('node_instance_id') or boot['status'] != 'succeeded'
                or boot.get('document', {}).get('text', '').strip() != preparation['node_instance_id']):
            return {**result, 'status': 'blocked', 'blocker_code': 'node_instance_changed',
                    'error': 'Node instance cannot be confirmed; observe it again before using prior results.'}
        return {**result, 'preparation': preparation}

    def _read_result_pages(self, task_id, path, context, cancelled):
        chunks, refs, offset = [], [], 0
        while offset < 64 * 1024 * 1024:
            result = self.lab.read_bytes(task_id, path, offset=offset, limit=1048576,
                                         context=context, cancelled=cancelled)
            refs.extend(result.get('evidence_ids', []))
            if result['status'] != 'succeeded':
                return {**result, 'status': 'blocked', 'blocker_code': 'operation_result_unknown',
                        'evidence_ids': refs}
            # Receipt pages are byte ranges; decoding each page would damage split UTF-8 characters.
            chunks.append(base64.b64decode(result['document']['data_base64']))
            offset = result['document'].get('next_offset')
            if offset is None:
                try:
                    text = b''.join(chunks).decode('utf-8')
                except UnicodeDecodeError:
                    return {**result, 'status': 'blocked', 'blocker_code': 'operation_result_unknown',
                            'error': 'Stored operation result is not valid UTF-8; no replay was attempted.',
                            'evidence_ids': refs}
                return {**result, 'document': {'text': text}, 'evidence_ids': refs}
        return {'status': 'blocked', 'cleanup_confirmed': True, 'blocker_code': 'operation_result_unknown',
                'error': 'Stored operation result exceeds the fixed receipt limit; no replay was attempted.',
                'evidence_ids': refs}

    def _settle(self, row, result):
        from plumb.service.prerequisite_results import capture_result

        changes = capture_result(self.evidence, row, result)
        preparation = result.get('preparation')
        if (isinstance(preparation, dict) and preparation.get('action_kind') == row['action_kind']
                and preparation.get('constraint_issue')):
            changes['constraint_issue'] = preparation['constraint_issue']
        with self.store.transaction() as store:
            for identifier, previous, revision in store._repo.list_collection(COLLECTION, task_id=row['task_id']):
                if previous['shared_operation_id'] != row['shared_operation_id']:
                    continue
                fresh = {**previous, **changes}
                if (not current(store, previous)
                        and changes.get('blocker_code') not in ('operation_result_unknown', 'cleanup_pending')):
                    fresh.update(status='stale', blocker_code='input_changed')
                elif execution_block_reason(store, row['task_id']) and changes['status'] == 'satisfied':
                    fresh = {**previous, 'status': 'awaiting_resume', 'pending_result': changes,
                             'resume_condition': '恢复任务后核实原操作结果、节点实例及清理，再装配阶段事实。'}
                store._repo.save(COLLECTION, identifier, fresh, revision)
                self._event(store, fresh)
                if identifier == row['request_id']:
                    row = fresh
        return self._reply(row)

    def _event(self, store, row):
        store.append_event(self.ids.mint('evt'), {'kind': 'prerequisite_progress', 'task_id': row['task_id'],
            'work_order_id': row['consumer_work_order_id'], 'request_id': row['request_id'],
            'producer_work_order_id': row['producer_work_order_id'], 'status': row['status'],
            'blocker_code': row['blocker_code'], 'resume_condition': row['resume_condition'], 'simulation': True})

    @staticmethod
    def _reply(row):
        is_optional_controller_config = (
            row.get('status') == 'blocked'
            and row.get('blocker_code') == 'capability_missing'
            and row.get('blocker_scope') == 'controller_config'
            and row.get('optional_for_degraded_progress') is True
        )
        if row['status'] == 'satisfied':
            next_action = 'continue_original_work'
        elif is_optional_controller_config:
            next_action = 'fallback_or_degraded_handoff'
        else:
            next_action = 'report_dependency'
        result = {'status': 'succeeded' if row['status'] == 'satisfied' else row['status'],
                'request_id': row['request_id'], 'prerequisite': row,
                'preparation_limits': preparation_limits(), 'constraint_issue': row.get('constraint_issue'),
                'cleanup_confirmed': row['status'] != 'cleanup_pending',
                'next_action': next_action}
        if is_optional_controller_config:
            result['blocker_responsibility'] = 'controller_config'
            result['guidance'] = (
                f"Local controller plumb.json lacks preparation_tools for action '{row.get('action_kind')}' "
                '(blocker_scope=controller_config, repairable_by_expert=false, '
                'optional_for_degraded_progress=true). This is a local control-plane configuration gap, '
                'NOT a remote lab execution failure. Do NOT download/install tools or emit '
                'external_input_requests solely for this optional controller-config gap; run '
                'docs/scripts/parallel_restore.py fallback (pre-installed host tools / javap / '
                'resources / readable sources) or deliver honest partial/blocked status with '
                'open_items describing the exact capability_missing gap so downstream EXTRACTED_TREE '
                'audit can proceed.'
            )
        if row.get('execution_mode') == 'host':
            result['fixed_action_completed'] = row['status'] == 'satisfied' and bool(row['operation_ids'])
        if row['status'] == 'satisfied' and row.get('execution_mode') == 'host' and not row['producer_work_order_id']:
            result['result_reads'] = [{'evidence_id': ref, 'read_action': {
                'tool': 'plumb_observations', 'arguments': {'evidence_id': ref}}} for ref in row['result_refs']]
        if row['action_kind'] in DIAGNOSTICS:
            result['diagnostic_semantics'] = {
                'effect_scope': 'private_receipt_only', 'readiness_verified': False,
                'guidance': 'Inactive/missing services, absent tools and negative user access checks are '
                            'point-in-time observations. Transport or diagnostic execution failures stay '
                            'blocked. Read the original result_refs; no deployment success is implied.'}
        return result


def _proven_unstarted_fixed_operation(operation, row):
    """A durable terminal receipt proving the product-side target never started."""
    return (operation.get('operation') == 'prerequisite'
            and operation.get('operation_id') == row.get('shared_operation_id')
            and operation.get('task_id') == row.get('task_id')
            and operation.get('request', {}).get('action_kind') == row.get('action_kind')
            and operation.get('status') in ('failed', 'recovered')
            and operation.get('cleanup_confirmed') is True
            and operation.get('target_started') is False
            and (operation.get('target_submitted') is False
                 or operation.get('submission_state') == 'not_submitted')
            and operation.get('output_complete') is False
            and isinstance(operation.get('receipt_evidence_id'), str))

def _proven_cleaned_preparation_operation(operation, row):
    """A durable terminal, cleanup-confirmed fixed preparation with no complete output."""
    return (operation.get('operation') == 'prerequisite'
            and operation.get('operation_id') == row.get('shared_operation_id')
            and operation.get('task_id') == row.get('task_id')
            and operation.get('request', {}).get('action_kind') == row.get('action_kind')
            and operation.get('status') in ('failed', 'recovered')
            and operation.get('cleanup_confirmed') is True
            and operation.get('target_submitted') is True
            and operation.get('target_started') is not False
            and operation.get('output_complete') is False
            and isinstance(operation.get('receipt_evidence_id'), str))
def _proven_local_dependency_row(row):
    return (row.get('error_code') == 'runtime_dependency_missing'
            and row.get('target_submitted') is False
            and row.get('submission_stage') == 'local_dependency_check')


def _provable_legacy_local_dependency_failure(operation, row, missing_dependency):
    """Recognize the exact historical pre-submit local-import receipt, not an error string."""
    return (operation.get('task_id') == row.get('task_id')
            and operation.get('operation_id') == row.get('shared_operation_id')
            and operation.get('operation') == 'prerequisite'
            and operation.get('request', {}).get('action_kind') == row.get('action_kind')
            and operation.get('status') == 'failed'
            and operation.get('cleanup_confirmed') is True
            and operation.get('exit_code') is None
            and operation.get('stdout') == ''
            and operation.get('stderr') == ''
            and operation.get('error') == LEGACY_OPTIONAL_LAB_DEPENDENCY_ERROR
            and 'target_submitted' not in operation
            and 'submission_stage' not in operation
            and isinstance(operation.get('receipt_evidence_id'), str)
            and missing_dependency == 'paramiko')


def _owns_request(loaded, task_id, work, host_consumer):
    if loaded is None or loaded[0]['task_id'] != task_id:
        return False
    row = loaded[0]
    if host_consumer:
        return (row.get('execution_mode') == 'host' and not row['producer_work_order_id']
                and row['consumer_work_order_id'] == work.work_order_id)
    return (work.research_stage == PHASE and work.expert_id == 'env_doctor'
            and row['producer_work_order_id'] == work.work_order_id)
