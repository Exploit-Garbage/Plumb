"""Task-bound lab operations with durable intents and actual SSH receipts."""

import inspect
import json
from contextlib import contextmanager, nullcontext
from dataclasses import replace
from pathlib import Path, PurePosixPath
import shlex
import time

from plumb.adapters.lab_ssh import (
    SSHLab,
    RUNNER_PROTOCOL,
    LabDependencyError,
    pooled_ssh_transport,
)
from plumb.contracts.lab import LabAuthorization, lab_authorization, remote_path, upload_source
from plumb.contracts.lab_processing import plan as processing_plan
from plumb.kernel.execution import execution_block_reason
from plumb.kernel.lab_blockers import node_cleanup_blockers, blocker_summary, cleanup_dependency_blockers
from plumb.executor.base import ExecutorError
from plumb.persistence.write_gate import RepositoryBusy
from plumb.service.lab_effects import effect_for_operation, fixed_read_plan, LabEffect
from plumb.service.lab_resources import LabCallContext, node_resource
from plumb.service.lab_path_errors import path_error_details

GRANTS = 'lab_authorizations'
OPERATIONS = 'lab_operations'
DEFAULT_LAB_EXECUTION_TIMEOUT_SECONDS = 1800.0
MAX_LAB_EXECUTION_TIMEOUT_SECONDS = 3600.0
_REPO_WRITE_BACKOFF_SECONDS = (0.1, 0.25, 0.5)
RUNNER_OPERATIONS = frozenset({'run', 'prepare', 'prerequisite', 'material_index', 'observe', 'process'})
# SFTP transfers are host-side bounded loops. They do not have (or need) a runner
# process-group receipt; a settled transfer failure leaves only the persisted operation row.
PROCESS_FREE_LAB_OPERATIONS = frozenset({
    'artifact_receive', 'artifact_receive_plan', 'artifact_receive_batch', 'capability_stage'})
SFTP_OPERATIONS = frozenset({'inspect', 'read', 'material', 'upload'}) | PROCESS_FREE_LAB_OPERATIONS


class LabService:
    def __init__(self, *, store, evidence, ids, node_resolver, transport_factory=SSHLab):
        self.store, self.evidence, self.ids = store, evidence, ids
        self.node_resolver, self.transport_factory = node_resolver, transport_factory

    def _resolve_transport_factory(self, node):
        if self.transport_factory is SSHLab and getattr(node, 'transport', 'ssh') == 'docker':
            from plumb.adapters.lab_docker import DockerLabTransport

            return DockerLabTransport
        return self.transport_factory

    def _open_transport(self, node):
        factory = self._resolve_transport_factory(node)
        if factory is SSHLab:
            return pooled_ssh_transport(node)
        return factory(node)

    def authorize(self, task_id, node_id=None, *, remote_paths=(), allow_setup=False):
        node = self.node_resolver(node_id)
        if node is None:
            raise ValueError('No experiment node is configured.')
        task = self.store.load_task(task_id)
        if task is None:
            raise ValueError('Lab authorization requires an existing authorized task.')
        grant = lab_authorization(task.record, node, remote_paths=remote_paths, allow_setup=allow_setup)
        with self.store.transaction() as store:
            existing = store._repo.load(GRANTS, task_id)
            if existing:
                prior = LabAuthorization.from_dict(existing[0])
                if prior.node != grant.node or prior.remote_paths != grant.remote_paths:
                    raise ValueError('This task is already bound to another lab scope.')
                if prior.allow_setup != grant.allow_setup:
                    raise ValueError('Existing task setup authority cannot be changed implicitly.')
                if prior.lab_observation != grant.lab_observation:
                    raise ValueError('Existing task observation authority cannot be changed implicitly.')
                return prior.as_dict()
            store._repo.save(GRANTS, task_id, grant.as_dict(), 0)
            store.append_event(self.ids.mint('evt'), {
                'task_id': task_id, 'kind': 'lab_authorized', **grant.as_dict()})
        return grant.as_dict()

    def observe(self, task_id, object_id, offset=0, limit=65536, *, cancelled=None,
                on_output=None, context=None):
        from plumb.contracts.observation_tools import observation_request

        grant, node = self._grant(task_id)
        if grant.lab_observation is None:
            raise ValueError('This task has no explicit lab observation contract.')
        descriptor = observation_request(grant.lab_observation, object_id, offset, limit)
        request = {'object_id': object_id, 'offset': offset, 'limit': limit}
        return self._perform(grant, node, 'observe', request,
            lambda transport, key: transport.observe(descriptor, offset=offset, limit=limit,
                receipt_path=self._receipt_path(grant, context, key),
                runtime=self._runtime(grant, context, key),
                cancelled=self._cancelled(task_id, cancelled), on_output=on_output),
            cancelled=cancelled, on_output=on_output, context=context)

    def inspect(self, task_id, path=None, *, cancelled=None, on_output=None, context=None):
        grant, node = self._grant(task_id, recovery=True)
        default = grant.remote_paths[0] if grant.remote_paths else grant.node.get('product_dir', '/')
        path = remote_path(path or default)
        return self._perform(grant, node, 'inspect', {'path': path},
                             lambda transport, _key: transport.inspect(path, cancelled=cancelled),
                             cancelled=cancelled, on_output=on_output, context=context)

    def upload(self, task_id, local_path, *, cancelled=None, on_output=None, context=None):
        grant, node = self._grant(task_id)
        _require_setup(grant)
        source = upload_source(local_path, grant.local_roots)
        key = self.ids.mint('lab')
        root = self._workspace(grant, context)
        target = str(PurePosixPath(root) / 'inputs' / key / source.name)
        request = {'source': str(source), 'destination': target}
        effect = effect_for_operation('upload', request, context=context)
        return self._perform(grant, node, 'upload', request,
                             lambda transport, _key: transport.upload(source, target, cancelled=cancelled),
                             operation_id=key, cancelled=cancelled, on_output=on_output, context=context,
                             effect=effect)

    def stage_capability(self, task_id, source, *, logical_path, cancelled=None,
                           on_output=None, context=None):
        """Copy one host-resolved knowledge file into this Session's remote work area.

        The caller never chooses a destination.  Keeping that derivation in LabService
        lets the audit trail prove that staged capabilities cannot target another task.
        """
        from plumb.contracts.capability_stage import capability_stage_plan

        plan = capability_stage_plan(logical_path)
        grant, node = self._grant(task_id)
        _require_setup(grant)
        if context is None or not context.session_id or context.task_id != task_id:
            raise ValueError('Capability staging requires the current expert session.')
        destination = str(PurePosixPath(self._workspace(grant, context)) / plan.destination_relative_path)
        request = {'logical_path': plan.logical_path, 'destination': destination}
        effect = effect_for_operation('capability_stage', request, context=context)
        result = self._perform(grant, node, 'capability_stage', request,
            lambda transport, _key: transport.upload(source, destination, cancelled=cancelled),
            cancelled=cancelled, on_output=on_output, context=context, effect=effect)
        if result.get('status') == 'succeeded':
            files = result.get('files')
            if (not isinstance(files, list) or len(files) != 1
                    or files[0].get('path') != destination
                    or files[0].get('bytes') != source.stat().st_size):
                raise ValueError('Capability transfer receipt does not match the staged file.')
            result['bytes'] = files[0]['bytes']
        return result

    def read(self, task_id, path, offset=0, limit=65536, *, cancelled=None, on_output=None, context=None):
        return self._read_page(task_id, path, offset, limit, False, cancelled, on_output, context)

    def read_bytes(self, task_id, path, offset=0, limit=65536, *, cancelled=None, on_output=None, context=None):
        return self._read_page(task_id, path, offset, limit, True, cancelled, on_output, context)

    def receive_artifact(self, task_id, source, *, cancelled=None, context=None):
        from plumb.contracts.artifact_source import validate_source

        validate_source(source)
        grant, node = self._grant(task_id)
        path = self._artifact_source_path(task_id, context, grant, source['source_ref'], source['path'])
        data = bytearray()
        result = self._perform(grant, node, 'artifact_receive', source,
            lambda transport, _key: transport.receive_artifact(
                path, source['expected_bytes'], data.extend,
                cancelled=self._cancelled(task_id, cancelled)),
            cancelled=cancelled, context=context)
        if result['status'] == 'cancelled':
            raise InterruptedError(result.get('error') or 'Artifact reception cancelled.')
        if result['status'] != 'succeeded':
            raise ValueError(result.get('error') or 'Artifact reception failed.')
        return bytes(data)

    def receive_batch_plan(self, task_id, source, *, cancelled=None, context=None):
        from plumb.contracts.artifact_source import (
            MAX_ARTIFACT_BATCH_PLAN_BYTES, validate_batch_source)

        validate_batch_source(source)
        grant, node = self._grant(task_id)
        path = self._artifact_source_path(task_id, context, grant, source['source_ref'], source['path'])
        data = bytearray()
        result = self._perform(grant, node, 'artifact_receive_plan', source,
            lambda transport, _key: transport.receive_artifact(
                path, None, data.extend, cancelled=self._cancelled(task_id, cancelled),
                max_bytes=MAX_ARTIFACT_BATCH_PLAN_BYTES),
            cancelled=cancelled, context=context)
        if result['status'] == 'cancelled':
            raise InterruptedError(result.get('error') or 'Artifact plan reception cancelled.')
        if result['status'] != 'succeeded':
            raise ValueError(result.get('error') or 'Artifact plan reception failed.')
        if not data or len(data) > MAX_ARTIFACT_BATCH_PLAN_BYTES:
            raise ValueError('Artifact plan must be between 1 byte and 8 MiB.')
        return bytes(data), result

    def receive_batch_files(self, task_id, source, items, *, receiver, cancelled=None, context=None):
        from plumb.contracts.artifact_source import (
            MAX_ARTIFACT_SOURCE_BYTES, validate_batch_source)

        validate_batch_source(source)
        if not isinstance(items, list):
            raise ValueError('Artifact batch items must be a list.')
        grant, node = self._grant(task_id)
        requests = []
        for item in items:
            remote_path = self._artifact_source_path(task_id, context, grant,
                                                     source['source_ref'], item['path'])
            requests.append({'index': len(requests), 'relative_path': item['relative_path'],
                             'media_type': item['media_type'], 'path': remote_path})
        public_request = {**source, 'count': len(requests),
                          'items': [{'relative_path': row['relative_path'],
                                     'media_type': row['media_type'],
                                     'path': item['path']} for item, row in zip(items, requests)]}
        return self._perform(grant, node, 'artifact_receive_batch', public_request,
            lambda transport, _key: transport.receive_artifact_batch(
                requests, receiver, cancelled=self._cancelled(task_id, cancelled),
                max_bytes=MAX_ARTIFACT_SOURCE_BYTES),
            cancelled=cancelled, context=context)

    def _artifact_source_path(self, task_id, context, grant, source_ref, path):
        if context is None or not context.session_id or context.task_id != task_id:
            raise ValueError('Artifact reception requires the current author session.')
        current = self.store.load_session(context.session_id).record
        is_substantive = False
        if current.repair_of_session_id:
            loaded_fmt = self.store._repo.load('delivery_formats', current.logical_delivery_id)
            is_substantive = bool(
                loaded_fmt and isinstance(loaded_fmt[0], dict)
                and loaded_fmt[0].get('mode') == 'substantive_finalization'
            )
        if (current.task_id != task_id or current.work_order_id != context.work_order_id
                or current.status != 'running' or current.role != 'expert'
                or (current.repair_of_session_id and not is_substantive)):
            raise ValueError('Artifact reception requires an active author session of this task.')
        source_row = self.store.load_session(source_ref)
        if source_row is None:
            raise ValueError('Source session does not exist.')
        origin = source_row.record
        # Only this author work and its explicit replacement ancestry can supply files.
        allowed, work_id = set(), current.work_order_id
        while work_id and work_id not in allowed:
            work = self.store.load_work_order(work_id).record
            if work.task_id != task_id:
                raise ValueError('Source work ancestry crosses task authorization.')
            if work.exit_review_for or work.expert_id == 'conductor' or work.research_stage.endswith(':challenge'):
                raise ValueError('Artifact source must belong to author work, not a review.')
            allowed.add(work_id)
            work_id = work.replacement_of
        if (origin.task_id != task_id or origin.work_order_id not in allowed
                or origin.role != 'expert' or origin.repair_of_session_id
                or (origin.session_id != current.session_id and origin.status not in ('finished', 'blocked'))):
            raise ValueError('Source must be this session or a settled author attempt of this work/replaced work.')
        return str(PurePosixPath(grant.session_directory(origin.session_id)) / path)

    def _read_page(self, task_id, path, offset, limit, binary, cancelled, on_output, context):
        if type(offset) is not int or offset < 0 or type(limit) is not int or not 1 <= limit <= 1048576:
            raise ValueError('File reads require offset >= 0 and a page size between 1 byte and 1 MiB.')
        grant, node = self._grant(task_id)
        path = remote_path(path)
        request = {'path': path, 'offset': offset, 'limit': limit}
        return self._perform(grant, node, 'read', request,
                             lambda transport, _key: (transport.read_bytes if binary else transport.read)(
                                 **request, cancelled=cancelled),
                             cancelled=cancelled, on_output=on_output, context=context)

    def material(self, task_id, path, member=None, offset=0, *, indexed=False, index_id=None,
                 query=None, scan_profile='full', cancelled=None, on_output=None, context=None):
        if type(offset) is not int or offset < 0:
            raise ValueError('Archive listing offset must be a nonnegative integer.')
        if member is not None and not isinstance(member, str):
            raise ValueError('Archive member must be text.')
        if query is not None and not isinstance(query, str):
            raise ValueError('Archive query must be text.')
        grant, node = self._grant(task_id)
        if type(indexed) is not bool or index_id is not None and not indexed:
            raise ValueError('Archive index_id requires indexed=true.')
        if scan_profile not in ('bounded', 'full'):
            raise ValueError('Archive scan profile must be bounded or full.')
        target_path = remote_path(path)
        if indexed:
            from plumb.service.material_index import inspect_indexed

            _require_setup(grant)
            return inspect_indexed(self, grant, node, target_path, member, offset, index_id,
                                   scan_profile=scan_profile, query=query,
                                   cancelled=cancelled, on_output=on_output, context=context)
        if grant.allow_setup and _supports_node_local_archive(self.transport_factory, node):
            from plumb.service.material_index import inspect_indexed

            fast = inspect_indexed(
                self, grant, node, target_path, member, offset, None,
                scan_profile=scan_profile, query=query, auto=True,
                read_member=(member is not None),
                cancelled=cancelled, on_output=on_output, context=context,
            )
            if fast is not None:
                return fast
        from plumb.adapters.lab_material import material_scan_profile

        request = {'path': target_path, 'member': member, 'offset': offset,
                   'scan_profile': scan_profile}
        if query is not None:
            request['query'] = query
        return self._perform(grant, node, 'material', request,
                             lambda transport, _key: _invoke_transport_material(
                                 transport, request, cancelled=cancelled, on_output=on_output,
                                 scan_profile_context=material_scan_profile),
                             cancelled=cancelled, on_output=on_output, context=context)

    def validate_run_args(self, task_id, args, *, context=None):
        """Pure pre-admission validation for ``plumb_lab_run`` before any hold or SSH call."""
        if not isinstance(args, dict):
            raise LabPreExecutionValidationError('plumb_lab_run arguments must be an object.')
        command = args.get('command')
        if not isinstance(command, str) or not command.strip() or '\x00' in command:
            raise LabPreExecutionValidationError('Lab command must be nonempty text without NUL bytes.')
        grant, _node = self._grant(task_id)
        workspace = self._workspace(grant, context)
        _validated_cleanup_paths(args.get('cleanup_paths'), workspace=workspace)
        cwd = args.get('cwd')
        if cwd is not None:
            try:
                remote_path(cwd)
            except ValueError as error:
                raise LabPreExecutionValidationError(str(error)) from error
        timeout = args.get('execution_timeout_s', DEFAULT_LAB_EXECUTION_TIMEOUT_SECONDS)
        if timeout is not None:
            _validated_execution_timeout_seconds(timeout)

    def run(self, task_id, command, cwd=None, *, cancelled=None, on_output=None, context=None,
            execution_timeout_s=DEFAULT_LAB_EXECUTION_TIMEOUT_SECONDS, effect=None,
            cleanup_paths=None):
        if not isinstance(command, str) or not command.strip() or '\x00' in command:
            raise LabPreExecutionValidationError('Lab command must be nonempty text without NUL bytes.')
        grant, node = self._grant(task_id)
        _require_setup(grant)
        target = grant.remote_paths[0] if grant.remote_paths else None
        workspace = self._workspace(grant, context)
        validated_cleanup_paths = _validated_cleanup_paths(cleanup_paths, workspace=workspace)
        default = str(PurePosixPath(workspace) / 'work') if context and context.session_id else target
        try:
            cwd = remote_path(cwd or default or grant.node.get('product_dir') or grant.workdir)
        except ValueError as error:
            raise LabPreExecutionValidationError(str(error)) from error
        execution_timeout_s = _validated_execution_timeout_seconds(execution_timeout_s)
        request = {'command': command, 'cwd': cwd, 'execution_timeout_s': execution_timeout_s}
        if validated_cleanup_paths is not None:
            request['cleanup_paths'] = validated_cleanup_paths
        source_read = None if validated_cleanup_paths else fixed_read_plan(command)
        if source_read is not None:
            request['source_read'] = source_read
        effect = effect or effect_for_operation('run', request)

        def invoke_run(transport, key):
            kwargs = {
                'receipt_path': self._receipt_path(grant, context, key),
                'cancelled': self._cancelled(task_id, cancelled),
                'on_output': on_output,
                'execution_timeout_s': execution_timeout_s,
            }
            if context and context.session_id:
                kwargs['runtime'] = self._runtime(grant, context, key)
            if source_read is not None:
                kwargs['source_read'] = source_read
            if validated_cleanup_paths is not None and _accepts_keyword(transport.run, 'cleanup_paths'):
                kwargs['cleanup_paths'] = validated_cleanup_paths
            return transport.run(command, cwd, **kwargs)

        return self._perform(grant, node, 'run', request, invoke_run,
                             cancelled=cancelled, on_output=on_output, context=context, effect=effect)

    def process(self, task_id, arguments, *, source_roots=(), source_paths=(), cancelled=None,
                on_output=None, context=None,
                execution_timeout_s=DEFAULT_LAB_EXECUTION_TIMEOUT_SECONDS):
        """Run a fixed source action that can write only this Session's output root."""
        grant, node = self._grant(task_id)
        _require_setup(grant)
        if context is None or not context.session_id:
            raise ValueError('Fixed material processing requires the current expert session.')
        if not source_roots:
            raise ValueError('Fixed material processing requires declared direct source roots.')
        workspace = self._workspace(grant, context)
        output_root = str(PurePosixPath(workspace) / 'out')
        from plumb.kernel.restoration_roots import process_source_roots
        if not source_paths:
            grant_document = grant.as_dict() if hasattr(grant, 'as_dict') else (
                grant if isinstance(grant, dict) else {})
            source_paths = process_source_roots(arguments.get('source_path'),
                                               grant=grant_document,
                                               allowed_roots=tuple(source_roots))
        fixed_request = processing_plan(arguments, source_roots=tuple(source_roots),
                                        output_root=output_root,
                                        source_paths=tuple(source_paths) or (arguments.get('source_path'),))
        runner = Path(__file__).parents[1] / 'adapters' / 'lab_process.py'
        command = shlex.join([node.python, '-c', runner.read_text(encoding='utf-8'),
                              json.dumps(fixed_request, ensure_ascii=False,
                                         separators=(',', ':'))])
        effective_timeout = _validated_execution_timeout_seconds(execution_timeout_s)
        result = self._perform(grant, node, 'process', fixed_request,
            lambda transport, key: transport.run(
                command, '/', receipt_path=self._receipt_path(grant, context, key),
                runtime=self._runtime(grant, context, key), cancelled=self._cancelled(task_id, cancelled),
                on_output=on_output, execution_timeout_s=effective_timeout),
            cancelled=cancelled, on_output=on_output, context=context)
        if result.get('status') == 'succeeded':
            try:
                summary = json.loads(result['stdout'])
            except (KeyError, ValueError) as error:
                raise ValueError('Fixed material processing returned invalid JSON.') from error
            result.update(summary)
        return result

    def prepare(self, task_id, *, cancelled=None, on_output=None, context=None):
        grant, node = self._grant(task_id)
        _require_setup(grant)
        bootstrap = self._perform(grant, node, 'bootstrap', {'python': node.python},
                                  lambda transport, key: transport.bootstrap(
                                      receipt_path=self._receipt_path(grant, context, key),
                                      cancelled=self._cancelled(task_id, cancelled), on_output=on_output),
                                  cancelled=cancelled, on_output=on_output, context=context)
        if bootstrap['status'] != 'succeeded':
            return bootstrap
        workspace = self._workspace(grant, context)
        command = _prepare_command(workspace)
        # Scratch creation may require the already-authorized setup capability. It cannot
        # depend on that scratch directory being writable before the command begins.
        result = self._perform(grant, node, 'prepare', {'workspace': workspace},
                               lambda transport, key: transport.run(
                                   command, '/', receipt_path=self._receipt_path(grant, context, key),
                                   cancelled=self._cancelled(task_id, cancelled), on_output=on_output,
                                   execution_timeout_s=DEFAULT_LAB_EXECUTION_TIMEOUT_SECONDS),
                               cancelled=cancelled, on_output=on_output, context=context)
        result['evidence_ids'] = [*bootstrap['evidence_ids'], *result['evidence_ids']]
        result['workdir'] = workspace
        return result

    def preparation_action(self, task_id, request, *, operation_id, cancelled=None,
                           on_output=None, context=None):
        from pathlib import Path

        grant, node = self._grant(task_id)
        _require_setup(grant)
        script = Path(__file__).parents[1] / 'adapters' / 'preparation_runner.py'
        command = shlex.join([node.python, '-c', script.read_text(), json.dumps(request)])
        result = self._perform(grant, node, 'prerequisite', request,
            lambda transport, key: transport.run(command, '/',
                receipt_path=self._receipt_path(grant, context, key),
                cancelled=self._cancelled(task_id, cancelled), on_output=on_output,
                execution_timeout_s=DEFAULT_LAB_EXECUTION_TIMEOUT_SECONDS),
            operation_id=operation_id, cancelled=cancelled, on_output=on_output, context=context)
        if result['status'] == 'succeeded':
            try:
                result['preparation'] = json.loads(result['stdout'])
            except (ValueError, KeyError):
                result.update(status='blocked', blocker_code='operation_result_unknown',
                              error='Fixed operation did not return a complete JSON receipt.')
        return result

    def pending(self, task_id, session_id=None):
        return [row for _key, row, _revision in self.store._repo.list_collection(
                    OPERATIONS, task_id=task_id, cleanup_confirmed=False)
                if row['task_id'] == task_id and not row['cleanup_confirmed']
                and (session_id is None or row.get('session_id') == session_id)]

    def recover(self, task_id, session_id=None):
        grant, node = self._grant(task_id, recovery=True)
        with node_resource(self.store, node, exclusive=True):
            return self._recover(grant, node, session_id)

    def _recover(self, grant, node, session_id):
        recovered = []
        for row in self.pending(grant.task_id, session_id):
            result = self._recover_operation(grant, node, row)
            suffix = self.ids.mint('recovery')
            result.update(stdout=row.get('stdout', ''), stderr=row.get('stderr', ''))
            recovered.append(self._settle(row, result, suffix=suffix))
        return {'cleanup_confirmed': all(item['cleanup_confirmed'] for item in recovered),
                'operations': recovered}

    def _recover_operation(self, grant, node, row):
        if row['operation'] in SFTP_OPERATIONS:
            # recover() owns the exclusive node lock, so the original host call has
            # exited. Fixed SFTP operations never launch a command or its receipt;
            # cleanup is known, while missing transfer results remain unknown.
            scope = ('process_free_artifact_transfer' if row['operation'] in PROCESS_FREE_LAB_OPERATIONS
                     else 'sftp_connection')
            return {**_failure(row.get('error') or 'Original file operation result is unavailable.', clean=True),
                    'status': row['status'] if row['status'] in ('failed', 'cancelled') else 'recovered',
                    'output_complete': False, 'cleanup_scope': scope, 'remote_process_started': False}
        try:
            # Crash recovery always uses a fresh non-pooled transport for clean isolation.
            factory = self._resolve_transport_factory(node)
            with factory(node) as transport:
                path = row.get('receipt_path') or grant.receipt_path(row['operation_id'])
                receipt = _read_recovery_receipt(transport, path, row)
            return _recovery_result(receipt)
        except Exception as error:
            return _failure(_redact(str(error), node))

    @contextmanager
    def resource(self, task_id, *, exclusive, context=None, cancelled=None, on_wait=None, recovery=False,
                 effect=None):
        _grant, node = self._grant(task_id, recovery=recovery)
        if effect is not None and not exclusive and not effect.parallel_read_side:
            raise ValueError('A shared laboratory window requires a host-proved read-side effect.')
        with node_resource(self.store, node, exclusive=exclusive,
                           cancelled=cancelled if recovery else self._cancelled(task_id, cancelled),
                           on_wait=on_wait):
            self._require_clean(node, context or LabCallContext(task_id), shared=not exclusive)
            yield (context or LabCallContext(task_id)).held(exclusive=exclusive)

    def _require_clean(self, node, owner, *, shared=False):
        # A shared caller can only acquire after all exclusive operations released their lock.
        # Other in-flight shared readers therefore do not make it unclean; an already lost
        # owner remains in the exclusive/cleanup path below.
        unsettled = cleanup_dependency_blockers(self.store, owner.task_id) if shared else node_cleanup_blockers(
            self.store, node.public())
        if unsettled:
            # A refused call owns no new remote process. Keep uncertainty on its original
            # owner instead of multiplying cleanup holds across every later task.
            own_pending = any(row['task_id'] == owner.task_id
                              and (owner.session_id is None or row.get('session_id') == owner.session_id)
                              for row in unsettled)
            raise ExecutorError(blocker_summary(unsettled, store=self.store), cleanup_confirmed=not own_pending,
                                diagnostics={'error_kind': 'lab_cleanup_dependency',
                                             'remote_call_started': False,
                                             'cleanup_dependencies': unsettled})

    @staticmethod
    def _workspace(grant, context):
        return grant.session_directory(context.session_id) if context and context.session_id else grant.workdir

    @staticmethod
    def _receipt_path(grant, context, operation_id):
        return grant.receipt_path(operation_id, context.session_id if context else None)

    def _runtime(self, grant, context, operation_id):
        if context is None or context.session_id is None:
            return None
        return {**context.ownership(), 'operation_id': operation_id,
                'workspace': self._workspace(grant, context)}

    def _grant(self, task_id, *, recovery=False):
        row = self.store._repo.load(GRANTS, task_id)
        if row is None:
            raise ValueError('Task has no experiment-node authorization.')
        grant = LabAuthorization.from_dict(row[0])
        node = self.node_resolver(grant.node['node_id'])
        if node is None:
            raise ValueError('The experiment node credentials are no longer configured.')
        if recovery:
            node = replace(node, **grant.node)
        elif node.public() != grant.node:
            raise ValueError('Experiment node configuration changed; a new task authorization is required.')
        if not recovery:
            if reason := execution_block_reason(self.store, task_id):
                raise ValueError(reason)
        return grant, node

    def _perform(self, grant, node, operation, request, invoke, *, operation_id=None,
                 cancelled=None, on_output=None, context=None, effect=None):
        if grant.lab_observation is not None and operation != 'observe':
            raise ValueError('Only fixed observations are authorized for this task.')
        owner = context or LabCallContext(grant.task_id)
        effect = effect or effect_for_operation(operation, request)
        exclusive = effect.requires_exclusive_node
        if owner.resource_held:
            # A shared outer window cannot upgrade in place; refuse before remote IO. A
            # source read stays within either lock strength. Legacy `.held()` callers did
            # not record a mode and remain treated as the conservative exclusive window.
            required_effect = effect.requires_exclusive_node
            held_effect = owner.resource_lock != 'shared'
            if required_effect and not held_effect:
                raise ValueError('A shared laboratory window cannot authorize an unknown or '
                                 'mutating operation; acquire the exclusive resource instead.')
            guard = nullcontext(owner)
        else:
            guard = self.resource(grant.task_id, exclusive=exclusive, context=owner,
                                  cancelled=cancelled, recovery=operation == 'inspect',
                                  effect=effect)
        with guard:
            return self._perform_owned(grant, node, operation, request, invoke,
                                       operation_id, cancelled, owner, effect)

    def _retry_repo_write(self, fn, *, attempts=3):
        last_error = None
        for attempt in range(attempts):
            try:
                with self.store.transaction() as store:
                    return fn(store)
            except RepositoryBusy as error:
                last_error = error
                if attempt + 1 < attempts:
                    delay = _REPO_WRITE_BACKOFF_SECONDS[min(attempt, len(_REPO_WRITE_BACKOFF_SECONDS) - 1)]
                    time.sleep(delay)
        raise last_error

    def _perform_owned(self, grant, node, operation, request, invoke, operation_id, cancelled, owner,
                       effect=None):
        key = operation_id or self.ids.mint('lab')
        row = {'operation_id': key, **owner.ownership(), 'node_id': node.node_id,
               'resource': [node.host, node.port], 'workspace': self._workspace(grant, owner),
               'operation_effect': (effect or effect_for_operation(operation, request)).as_dict(),
               'receipt_path': self._receipt_path(grant, owner, key),
               'operation': operation, 'request': request, 'status': 'running',
               'cleanup_confirmed': False, 'created_at': time.time(), 'simulation': True}
        if (operation in RUNNER_OPERATIONS
                and getattr(self.transport_factory, 'runner_protocol', None) == RUNNER_PROTOCOL):
            row['runner_protocol'] = RUNNER_PROTOCOL
        # Write intent evidence and mint event ID outside the DB write lock so disk fsync
        # never holds SQLite writer admission and retries stay strictly idempotent.
        row['intent_evidence_id'] = self._evidence(row, 'intent')
        started_event_id = self.ids.mint('evt')

        def commit_intent(store):
            if store._repo.load(OPERATIONS, key) is None:
                store._repo.save(OPERATIONS, key, row, 0)
            if store._repo.load('events', started_event_id) is None:
                self._event(row, 'started', store=store, event_id=started_event_id)

        self._retry_repo_write(commit_intent)
        if operation != 'inspect' and self._cancelled(grant.task_id, cancelled)():
            return self._settle(row, _failure('Cancelled before connecting.', cancelled=True, clean=True))
        issued, result = False, None
        try:
            with self._open_transport(node) as transport:
                row = self._record_runner_protocol(row, transport)
                issued = True
                result = _redact_result(invoke(transport, key), node)
        except Exception as error:
            if result is not None:
                return self._settle(row, _connection_close_failure(result, _redact(str(error), node)))
            # Only fixed SFTP calls own no command process. Command failures still
            # require their actual process receipt before cleanup can be confirmed.
            result = _failure(_redact(str(error), node),
                              clean=not issued or operation in SFTP_OPERATIONS)
            result.update(path_error_details(operation, request, error))
            if isinstance(error, InterruptedError):
                result['status'] = 'cancelled'
            if isinstance(error, LabDependencyError):
                # SSHLab.__enter__ raised before connecting or requesting any remote work.
                result.update(target_submitted=False,
                              submission_stage='local_dependency_check',
                              error_code='runtime_dependency_missing',
                              missing_dependency=error.missing_dependency,
                              cleanup_confirmed=True)
        if (operation in RUNNER_OPERATIONS
                and isinstance(result, dict)
                and result.get('cleanup_confirmed') is False
                and row.get('runner_protocol') == RUNNER_PROTOCOL
                and row.get('receipt_path')):
            result = self._reconcile_unconfirmed_cleanup(node, row, result)
        return self._settle(row, result)

    def _reconcile_unconfirmed_cleanup(self, node, row, result):
        """Perform at most one bounded read-only reconcile_receipt probe before escalating
        cleanup_confirmed=False. Never re-executes commands and never fabricates confirmation."""
        try:
            with self._open_transport(node) as transport:
                probe = getattr(transport, 'reconcile_receipt', None)
                if not callable(probe):
                    return result
                receipt = _redact_result(probe(row['receipt_path']), node)
        except Exception:
            return result
        if (isinstance(receipt, dict)
                and receipt.get('event') == 'finished'
                and receipt.get('cleanup_confirmed') is True
                and receipt.get('operation_id') == row['operation_id']
                and receipt.get('runner_protocol') == RUNNER_PROTOCOL):
            status = result.get('status', 'failed')
            if status == 'succeeded':
                status = 'failed'
            error = (
                result.get('error')
                or receipt.get('error')
                or 'Remote output stream remained open past process exit; cleanup confirmed via reconciliation, output may be incomplete.'
            )
            return {
                **result,
                'status': status,
                'error': error,
                'output_complete': False,
                'cleanup_confirmed': True,
                'runner_receipt': receipt,
                'cleanup_reconciled_inline': True,
            }
        return result

    def _record_runner_protocol(self, row, transport):
        if row['operation'] not in RUNNER_OPERATIONS or getattr(transport, 'runner_protocol', None) != RUNNER_PROTOCOL:
            return row
        if row.get('runner_protocol') == RUNNER_PROTOCOL:
            return row
        # Persist before the first SSH exec when a dynamic transport factory didn't expose
        # runner_protocol at class level. Recovery must never infer the new fence from errors.
        row = {**row, 'runner_protocol': RUNNER_PROTOCOL}

        def commit_protocol(store):
            current, revision = store._repo.load(OPERATIONS, row['operation_id'])
            if current.get('runner_protocol') != RUNNER_PROTOCOL:
                store._repo.save(OPERATIONS, row['operation_id'],
                                 {**current, 'runner_protocol': RUNNER_PROTOCOL}, revision)

        self._retry_repo_write(commit_protocol)
        return row

    def _settle(self, row, result, *, suffix='receipt'):
        finished_at = time.time()
        duration_s = max(0.0, finished_at - row.get('created_at', finished_at))
        payload = {**row, **result, 'finished_at': finished_at, 'duration_s': duration_s}
        # Freeze timestamps/payload and write receipt evidence outside the DB write lock
        # so os.fsync never contends on SQLite and retries never collide on append-only blobs.
        evidence_id = self._evidence(payload, suffix)
        finished_event_id = self.ids.mint('evt')

        def commit_settle(store):
            current, revision = store._repo.load(OPERATIONS, row['operation_id'])
            updated = {
                **current, **result, 'finished_at': finished_at,
                'duration_s': duration_s, 'receipt_evidence_id': evidence_id,
            }
            if current != updated:
                store._repo.save(OPERATIONS, row['operation_id'], updated, revision)
            if store._repo.load('events', finished_event_id) is None:
                self._event(payload, 'finished', evidence_id=evidence_id,
                            store=store, event_id=finished_event_id)

        self._retry_repo_write(commit_settle)
        hint = self._shell_argument_diagnostic_hint(result)
        return {**result, 'operation_id': row['operation_id'],
                'canonical_evidence_id': evidence_id,
                'evidence_ids': [row['intent_evidence_id'], evidence_id],
                **({'diagnostic_hint': hint} if hint else {})}

    @staticmethod
    def _shell_argument_diagnostic_hint(result: dict) -> str | None:
        if not isinstance(result, dict) or result.get('status') != 'failed':
            return None
        exit_code = result.get('exit_code')
        if exit_code in (None, 0):
            return None
        text = f"{result.get('stderr') or ''}\n{result.get('error') or ''}"
        for token in ("'$*'", '"$*"', "'$@'", '"$@"', "'$1'", '"$1"'):
            if token in text and ('no such file' in text.lower() or 'filenotfounderror' in text.lower()):
                return (
                    f'Shell command referenced literal positional parameter {token} as a filename. '
                    'Avoid unexpanded positional arguments ($*, $@, $1) inside single-quoted heredocs '
                    'or inline scripts; pass explicit file paths or shell variables instead.'
                )
        return None

    def _evidence(self, row, suffix):
        identifier = f"{row['operation_id']}-{suffix}"
        self.evidence.put(row['task_id'], identifier,
                          json.dumps(row, ensure_ascii=False, indent=2).encode(), kind='lab_operation')
        return identifier

    def _event(self, row, phase, *, evidence_id=None, store=None, event_id=None):
        (store or self.store).append_event(event_id or self.ids.mint('evt'), {
            **{name: row.get(name) for name in ('task_id', 'work_order_id', 'agent_id', 'session_id')},
            'kind': f'lab_{phase}', 'operation_id': row['operation_id'],
            'node_id': row['node_id'], 'operation': row['operation'],
            'status': row['status'], 'evidence_id': evidence_id,
            'cleanup_confirmed': row['cleanup_confirmed'], 'simulation': True})

    def _cancelled(self, task_id, external):
        return lambda: bool((external and external())
                            or execution_block_reason(self.store, task_id))


def _accepts_keyword(fn, name):
    try:
        parameters = inspect.signature(fn).parameters.values()
    except (TypeError, ValueError):
        return False
    return any(
        param.kind == inspect.Parameter.VAR_KEYWORD
        or (param.name == name and param.kind in (
            inspect.Parameter.POSITIONAL_OR_KEYWORD, inspect.Parameter.KEYWORD_ONLY))
        for param in parameters
    )


def _supports_node_local_archive(factory, node):
    if not getattr(node, 'python', None):
        return False
    if isinstance(factory, type):
        return callable(getattr(factory, 'run', None))
    try:
        probe = factory(node)
    except Exception:
        return False
    return callable(getattr(probe, 'run', None))


def _invoke_transport_material(transport, request, *, cancelled=None, on_output=None,
                               scan_profile_context=nullcontext):
    with scan_profile_context(request.get('scan_profile')):
        kwargs = dict(request)
        if not _accepts_keyword(transport.material, 'scan_profile'):
            kwargs.pop('scan_profile', None)
        if not _accepts_keyword(transport.material, 'query'):
            kwargs.pop('query', None)
        return transport.material(**kwargs, cancelled=cancelled, on_output=on_output)


class LabPreExecutionValidationError(ValueError):
    """Local argument/path validation failure raised before any remote SSH operation starts."""


def _expand_session_cleanup_path(item, workspace):
    if not workspace or not isinstance(item, str):
        return item
    base = PurePosixPath(workspace)
    prefixes = (
        ('${PLUMB_SESSION_WORK}', str(base / 'work')),
        ('$PLUMB_SESSION_WORK', str(base / 'work')),
        ('${PLUMB_SESSION_OUT}', str(base / 'out')),
        ('$PLUMB_SESSION_OUT', str(base / 'out')),
        ('${PLUMB_SESSION_ROOT}', str(base)),
        ('$PLUMB_SESSION_ROOT', str(base)),
        ('${TMPDIR}', str(base / 'tmp')),
        ('$TMPDIR', str(base / 'tmp')),
    )
    for token, replacement in prefixes:
        if item == token:
            return replacement
        if item.startswith(token + '/'):
            return replacement + item[len(token):]
    return item


def _validated_cleanup_paths(cleanup_paths, *, workspace=None):
    if cleanup_paths is None:
        return None
    if not isinstance(cleanup_paths, (list, tuple)) or not all(
            isinstance(item, str) and item.strip() and '\x00' not in item for item in cleanup_paths):
        raise LabPreExecutionValidationError(
            'cleanup_paths must be an array of nonempty path strings without NUL bytes.'
        )
    resolved = []
    for item in cleanup_paths:
        expanded = _expand_session_cleanup_path(item.strip(), workspace)
        try:
            resolved.append(remote_path(expanded))
        except ValueError as error:
            raise LabPreExecutionValidationError(str(error)) from error
    return resolved


def _validated_execution_timeout_seconds(timeout):
    if isinstance(timeout, bool) or not isinstance(timeout, (int, float)):
        raise LabPreExecutionValidationError('execution_timeout_s must be a number of seconds.')
    timeout = float(timeout)
    if not 0.01 <= timeout <= MAX_LAB_EXECUTION_TIMEOUT_SECONDS:
        raise LabPreExecutionValidationError(
            'execution_timeout_s must be between 0.01 and '
            f'{MAX_LAB_EXECUTION_TIMEOUT_SECONDS:g} seconds.'
        )
    return timeout


def _redact(text, node):
    passwords = [node.auth.password]
    proxy = getattr(node, 'proxy', None)
    if proxy is not None and getattr(proxy, 'auth', None) is not None:
        passwords.append(proxy.auth.password)
    for password in passwords:
        if password:
            text = text.replace(password, '[redacted]')
    return text


def _redact_result(result, node):
    for field in ('error', 'channel_close_error'):
        if result.get(field):
            result[field] = _redact(result[field], node)
    return result


def _connection_close_failure(result, error):
    # The invocation already returned its receipt before the connection context exited.
    # Closing that connection cannot retract known command-process cleanup.
    return {**result, 'status': 'failed' if result['status'] == 'succeeded' else result['status'],
            'error': result.get('error') or f'SSH connection close failed: {error}',
            'connection_close_error': error}


def _failure(error, *, cancelled=False, clean=False):
    return {'status': 'cancelled' if cancelled else 'failed', 'exit_code': None,
            'stdout': '', 'stderr': '', 'error': error, 'cleanup_confirmed': clean}


def _require_setup(grant):
    if not grant.allow_setup:
        raise ValueError('Remote commands and uploads require dedicated-node setup authorization.')


def _recovery_result(receipt):
    if not receipt or receipt.get('event') != 'finished':
        return _failure('No final remote process-group receipt is available.')
    return {**receipt, 'status': 'recovered', 'stdout': '', 'stderr': '',
            'output_complete': False, 'cleanup_scope': 'command_process_group'}


def _read_recovery_receipt(transport, path, row):
    if row.get('runner_protocol') != RUNNER_PROTOCOL:
        receipt = transport.read_receipt(path)
        if hasattr(transport, 'reconcile_receipt') and (
                receipt is None
                or (isinstance(receipt, dict)
                    and receipt.get('event') != 'finished'
                    and receipt.get('runner_protocol') == RUNNER_PROTOCOL)):
            return transport.reconcile_receipt(path)
        return receipt
    receipt = transport.reconcile_receipt(path)
    _require_runner_receipt(receipt, row['operation_id'])
    return receipt


def _require_runner_receipt(receipt, operation_id):
    if (not receipt or receipt.get('runner_protocol') != RUNNER_PROTOCOL
            or receipt.get('operation_id') != operation_id):
        raise ValueError('New runner recovery requires the matching protocol and operation receipt.')


def _prepare_command(workdir):
    directory = shlex.quote(workdir)
    return f'''set -eu
if [ "$(id -u)" -eq 0 ]; then SUDO=""; else SUDO="sudo -n"; fi
$SUDO mkdir -p -- {directory}
$SUDO chown "$(id -u):$(id -g)" -- {directory}
printf 'workspace=%s\\n' {directory}
uname -sm
for tool in python3 file tar unzip docker qemu-system-x86_64 qemu-system-mips; do
  command -v "$tool" || true
done'''
