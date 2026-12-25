"""Application deployment and probes under an explicit execution contract with cleanup."""

import json
import time

from plumb.contracts.executor import SessionResult, UsageRecord
from plumb.kernel import statuses
from plumb.kernel.execution import execution_block_reason, settle_session_usage, finish_stopped_task
from plumb.kernel.records import Session
from plumb.kernel.store import Stored
from plumb.persistence.source_runtime import SourceRuntime, RuntimeBusy
from plumb.persistence.session_runtime import SessionRuntime
from plumb.service.application_resources import ApplicationResources
from plumb.service.artifact_mount import materialize_import

_RETIRED_REMOTE = (
    'This task used the retired remote Plumb worker and cannot continue or confirm cleanup. '
    'Manually verify its original ECS resources through SSH; start a new task for ordinary SSH research.'
)


class DeploymentManager:
    def __init__(self, *, store, kernel, evidence, ids):
        self.store, self.kernel, self.evidence, self.ids = store, kernel, evidence, ids
        self.resources = ApplicationResources(store, evidence, ids)

    def register(self, task_id, contract):
        self.store.append_event(self.ids.mint('evt'), {
            'task_id': task_id, 'kind': 'application_authorized', 'contract': contract,
            'simulation': True,
        })

    def contract(self, task_id):
        return next((row['contract'] for row in self.store.list_events(task_id, kinds=('application_authorized',))
                     if row.get('kind') == 'application_authorized'), None)

    def _retired_remote(self, task_id):
        contract = self.contract(task_id)
        if contract and contract.get('node_id') is not None:
            return True
        return any(row['task_id'] == task_id and row.get('kind') == 'remote'
                   for _, row, _ in self.store._repo.list_collection('application_resources'))

    def require_supported(self, task_id):
        if not self._retired_remote(task_id):
            return
        with self.store.transaction() as store:
            task = store.load_task(task_id)
            if task.record.status in (statuses.RUNNING, statuses.PENDING):
                store.save_task(Stored(task.record.with_status(statuses.BLOCKED), task.revision))
                store.append_event(self.ids.mint('evt'), {
                    'task_id': task_id, 'kind': 'retired_remote_blocked', 'reason': _RETIRED_REMOTE,
                })
        raise ValueError(_RETIRED_REMOTE)

    def __call__(self, task_id, phase, candidates=()):
        if phase == 'cleanup':
            return self.cleanup(task_id)
        self.require_supported(task_id)
        contract = self.contract(task_id)
        if contract is None:
            return {'status': 'static_only', 'evidence_ids': [], 'open_items': [
                'Application execution was not authorized; static-only research.']}
        try:
            with SourceRuntime(self.evidence, task_id, 'application').lock() as lock_fd:
                return self._run(task_id, phase, contract, candidates, lock_fd)
        except RuntimeBusy as error:
            return {'status': 'blocked', 'evidence_ids': [], 'open_items': [str(error)]}

    def _run(self, task_id, phase, contract, candidates, lock_fd):
        session = self._admit(task_id)
        if session is None:
            return {'status': 'waiting', 'evidence_ids': [],
                    'open_items': ['Waiting for a free execution slot.']}
        started = time.monotonic()
        # This bounds one authorized deployment/probe protocol, not task spending or research time.
        deadline = started + contract['timeout_s']
        cancelled = lambda: self.kernel._session_cancelled(task_id, session.session_id)
        result, cleanup_confirmed = None, True
        try:
            result = self._perform(task_id, phase, contract, session.session_id,
                                   deadline, cancelled, lock_fd, candidates)
        except (OSError, RuntimeError, ValueError) as error:
            result = {'status': 'blocked', 'open_items': [str(error)], 'probes': []}
            cleanup = self._cleanup_locked(task_id, lock_fd)
            cleanup_confirmed = cleanup['cleanup_confirmed'] and getattr(error, 'cleanup_confirmed', True)
            result['cleanup'] = cleanup
        elapsed = time.monotonic() - started
        return self._settle(task_id, phase, session, result, elapsed, cleanup_confirmed)

    def _admit(self, task_id):
        with self.store.transaction() as transaction:
            if reason := execution_block_reason(transaction, task_id):
                raise ValueError(reason)
            if self.kernel.session_admission_reason(transaction, task_id):
                return None
            session = Session(self.ids.mint('sess'), '', task_id, 'deployment')
            transaction.create_session(session)
            self.kernel.lease_session(session.session_id, store=transaction)
        return session

    def _perform(self, task_id, phase, contract, session_id, deadline, cancelled, lock_fd, candidates):
        if phase == 'reprobe':
            cleaned = self.resources.cleanup(task_id, lock_fd)
            if not cleaned['cleanup_confirmed']:
                raise RuntimeError('Independent reprobe requires confirmed cleanup of the prior environment.')
        if not self.resources.active(task_id):
            self._deploy(task_id, contract, session_id, deadline, cancelled, lock_fd)
        observations = self.resources.observe(task_id, deadline, cancelled, lock_fd)
        if any(not row['state']['Running'] for row in observations):
            raise RuntimeError('An authorized application service is no longer running.')
        result = {'status': 'ready', 'open_items': [
            'Only frozen imported bytes are mounted at /plumb/artifacts/<selection>/<relative path>. '
            'Local runtime images are pinned at deployment; no package installation or image build is implied.'],
            'services': observations, 'probes': []}
        requests, missing = _select_probes(contract['probes'], candidates, phase)
        result['open_items'].extend(missing)
        if phase in ('probe', 'reprobe', 'coverage', 'extract') and requests:
            result['probes'] = self.resources.probe(task_id, contract, requests, session_id,
                                                     deadline, cancelled, lock_fd)
        if phase in ('probe', 'reprobe', 'coverage') and not requests:
            result['status'] = 'blocked'
            result['open_items'].append('No matching interface probes were explicitly authorized.')
        return result

    def _deploy(self, task_id, contract, session_id, deadline, cancelled, lock_fd):
        anchor = None
        artifact_root = materialize_import(self.store, self.evidence, task_id)
        for service in contract['services']:
            network = 'none' if anchor is None else f'container:{anchor}'
            _key, instance = self.resources.create(task_id, session_id,
                                                    {**service, 'artifact_root': artifact_root}, network,
                                                    deadline, cancelled, lock_fd)
            anchor = anchor or instance

    def _settle(self, task_id, phase, session, result, elapsed, cleanup_confirmed):
        ref = self.ids.mint('application')
        usage = UsageRecord(input_tokens=0, cached_input_tokens=0, output_tokens=0,
                            cost_usd=0.0, complete=True)
        SessionRuntime(self.evidence, task_id, session.session_id).append({
            'phase': 'result', 'usage': usage.as_dict(), 'elapsed_s': elapsed,
            'cleanup_confirmed': cleanup_confirmed,
        })
        with self.store.transaction() as transaction:
            blocked = execution_block_reason(transaction, task_id)
            _, reason = settle_session_usage(transaction, session.session_id, task_id,
                                             SessionResult(task_id, None, usage), elapsed)
            if blocked or reason:
                result = {**result, 'status': 'blocked',
                          'open_items': [*result['open_items'], blocked or reason]}
            payload = {**result, 'task_id': task_id, 'phase': phase, 'simulation': True,
                       'session_id': session.session_id, 'elapsed_s': elapsed}
            self.evidence.put(task_id, ref, json.dumps(payload, ensure_ascii=False, indent=2).encode(),
                              kind='application_observation')
            current = transaction.load_session(session.session_id)
            if cleanup_confirmed:
                done = current.record.with_status(statuses.SESSION_FINISHED).released()
                transaction.save_session(Stored(done, current.revision))
            else:
                task = transaction.load_task(task_id)
                state = statuses.PAUSING if task.record.status == statuses.PAUSING else statuses.CANCELLING
                transaction.save_task(Stored(task.record.with_status(state), task.revision))
            transaction.append_event(self.ids.mint('evt'), {
                'task_id': task_id, 'kind': 'application_phase', 'phase': phase,
                'evidence_id': ref, 'status': result['status'], 'simulation': True})
            finish_stopped_task(transaction, task_id, reason)
        return {**payload, 'evidence_ids': [ref]}

    def cleanup(self, task_id):
        # Old remote ownership must never fall through to the local-only resource ledger.
        if self._retired_remote(task_id):
            return {'status': 'blocked', 'cleanup_confirmed': False, 'attempts': [],
                    'open_items': [_RETIRED_REMOTE], 'evidence_ids': [], 'simulation': True}
        try:
            with SourceRuntime(self.evidence, task_id, 'application').lock() as lock_fd:
                result = self._cleanup_locked(task_id, lock_fd)
        except RuntimeBusy as error:
            result = {'cleanup_confirmed': False, 'open_items': [str(error)], 'attempts': []}
        return {**result, 'status': 'cleaned' if result['cleanup_confirmed'] else 'blocked',
                'evidence_ids': [], 'simulation': True}

    def _cleanup_locked(self, task_id, lock_fd):
        return self.resources.cleanup(task_id, lock_fd)


def _select_probes(probes, candidates, phase):
    if phase not in ('probe', 'reprobe') or not candidates:
        return probes, []
    questions = {row['question'] for row in candidates}
    selected = [probe for probe in probes if probe['question'] in questions]
    covered = {probe['question'] for probe in selected}
    missing = [f'No approved dynamic probe matches this candidate question: {question}'
               for question in sorted(questions - covered)]
    return selected, missing
