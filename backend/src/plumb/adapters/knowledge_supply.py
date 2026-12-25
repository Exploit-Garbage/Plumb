"""Bind tasks to persistent supply generations through knowledge's public mount only."""

from contextlib import contextmanager
from datetime import datetime, timezone
import fcntl
import json
import os
from pathlib import Path
import re
from shutil import copyfile
from uuid import uuid4

from plumb.modules.knowledge import mount, KnowledgeError


class KnowledgeSupply:
    """A service starts fresh lazily; a task keeps its source across service restarts.

    Existing runtime KBs are deliberately not updated in place: historical session
    document links still resolve there. A running service adopts an explicit refresh
    for new tasks, while all previously bound tasks retain their original generation.
    """

    def __init__(self, workspace, *, mount_fn=None):
        self.workspace = Path(workspace).resolve()
        self.root = self.workspace / 'knowledge-supply'
        self._mount = mount_fn or mount
        self._started_products = set()

    def __call__(self, *, product_id):
        return self.mount_report(product_id=product_id)

    def begin_task(self, *, product_id, task_id):
        product_id, task_id = _identifier(product_id), _identifier(task_id)
        with self._lock(product_id):
            if report := self._bound_report(product_id, task_id):
                return report
            report = self._current_report(product_id)
            _write_json(self._binding_path(product_id, task_id), {
                'task_id': task_id, 'product_id': product_id,
                'generation_id': report['supply']['generation_id'],
                'source': _summary(report),
            })
            return report

    def mount_report(self, *, product_id, task_id=None):
        product_id = _identifier(product_id)
        if task_id is not None:
            task_id = _identifier(task_id)
            report = self._bound_report(product_id, task_id) or self._legacy_report(product_id)
            if report is None:
                raise KnowledgeError('Task has no bound supply or legacy knowledge INDEX.json.')
            return report
        with self._lock(product_id):
            return self._current_report(product_id)

    def refresh(self, *, product_id):
        product_id = _identifier(product_id)
        with self._lock(product_id):
            report = self._create_generation(product_id)
            self._started_products.add(product_id)
            return report

    def adopt_active_for_task(self, *, product_id, task_id):
        product_id, task_id = _identifier(product_id), _identifier(task_id)
        with self._lock(product_id):
            report = self._active_report(product_id)
            if report is None:
                raise KnowledgeError('Product has no active supply generation to adopt.')
            _write_json(self._binding_path(product_id, task_id), {
                'task_id': task_id, 'product_id': product_id,
                'generation_id': report['supply']['generation_id'],
                'source': _summary(report),
            })
            return report

    def status(self, *, product_id, task_id=None):
        """Read provenance without mounting, creating directories or opening a service."""
        product_id = _identifier(product_id)
        bound = _read_json(self._binding_path(product_id, _identifier(task_id))) if task_id is not None else None
        active = _read_json(self._active_path(product_id))
        legacy = self._legacy_report(product_id) if task_id is not None and bound is None else None
        return {
            'product_id': product_id, 'task_id': task_id,
            'active': active['source'] if active else None,
            'task_binding': bound['source'] if bound else None,
            'legacy_fallback': _summary(legacy),
            'legacy_available': (self.workspace / 'products' / product_id / 'experts' / 'INDEX.json').exists(),
            'policy': 'A service materializes the installed bundle once per product; '
                      'refresh adopts bundle updates for future tasks. Existing tasks remain bound.',
        }

    def _current_report(self, product_id):
        if product_id not in self._started_products:
            # An active pointer from an older process is provenance, not proof that the
            # installed bundle is still the same. No content hashes or drift gate are used.
            report = self._create_generation(product_id)
            self._started_products.add(product_id)
            return report
        return self._active_report(product_id)

    def _create_generation(self, product_id):
        previous = self._active_report(product_id) or self._legacy_report(product_id)
        generation = f'supply-{uuid4().hex}'
        directory = self.root / 'generations' / generation
        directory.mkdir(parents=True)
        report = self._mount(directory, product_id=product_id)
        kb_content_root = Path(report['kb'])
        from plumb.verifier import validate_knowledge_supply_contracts

        contract_check = validate_knowledge_supply_contracts(kb_content_root)
        if not contract_check['passed']:
            raise KnowledgeError(
                'Mounted knowledge supply failed L0 contract validation: '
                + '; '.join(contract_check['problems'][:5])
            )
        _copy_notes(previous, report)
        report = {**report, 'supply': {
            'generation_id': generation, 'source_kind': 'installed_bundle',
            'created_at': datetime.now(timezone.utc).isoformat(),
            'workspace': str(directory), 'kb': report['kb'],
            'index_ref': report['index_ref'],
        }}
        # Activation happens only after mount and note preservation both succeed. Readers
        # only load these saved reports; mount never rewrites an activated generation.
        _write_json(directory / 'supply.json', report)
        _write_json(self._active_path(product_id), {'generation_id': generation, 'source': _summary(report)})
        return report

    def _active_report(self, product_id):
        pointer = _read_json(self._active_path(product_id))
        return self._generation_report(pointer['generation_id']) if pointer else None

    def _bound_report(self, product_id, task_id):
        binding = _read_json(self._binding_path(product_id, task_id))
        return self._generation_report(binding['generation_id']) if binding else None

    def _generation_report(self, generation):
        return json.loads((self.root / 'generations' / generation / 'supply.json').read_text())

    def _legacy_report(self, product_id):
        index = self.workspace / 'products' / product_id / 'experts' / 'INDEX.json'
        report = _read_json(index)
        if report is None:
            return None
        return {**report, 'status': 'mounted', 'workspace': str(self.workspace),
                'index_ref': str(index), 'supply': {
                    'generation_id': None, 'source_kind': 'legacy_workspace',
                    'created_at': report.get('mounted_at'), 'workspace': str(self.workspace),
                    'kb': report['kb'], 'index_ref': str(index),
                }}

    def _active_path(self, product_id):
        return self.root / 'active' / f'{product_id}.json'

    def _binding_path(self, product_id, task_id):
        return self.root / 'tasks' / product_id / f'{task_id}.json'

    @contextmanager
    def _lock(self, product_id):
        directory = self.root / 'locks'
        directory.mkdir(parents=True, exist_ok=True)
        with (directory / f'{product_id}.lock').open('a') as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            try:
                yield
            finally:
                fcntl.flock(lock, fcntl.LOCK_UN)


def _identifier(value):
    if not isinstance(value, str) or not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_-]{0,100}', value):
        raise ValueError('Supply product/task id must match [A-Za-z0-9][A-Za-z0-9_-]{0,100}.')
    return value


def _read_json(path):
    return json.loads(path.read_text()) if path.exists() else None


def _write_json(path, body):
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(f'.{path.name}.{uuid4().hex}.tmp')
    temporary.write_text(json.dumps(body, ensure_ascii=False, indent=2) + '\n', encoding='utf-8')
    os.replace(temporary, path)


def _copy_notes(previous, report):
    if previous is None:
        return
    for name, source in previous['product_notes'].items():
        copyfile(source, report['product_notes'][name])


def _summary(report):
    if report is None:
        return None
    return {**report['supply'], 'expert_count': report['expert_count'],
            'product_notes': report['product_notes']}
