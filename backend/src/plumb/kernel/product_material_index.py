"""Publish a task/product-scoped index of accepted high-frequency research materials.

The index is deliberately not a history file. Expert sessions keep their own ``out-*`` trees;
this module materializes one compact pointer document for future lead work. The JSON artifact is
canonical, and the Markdown view is generated, never hand-maintained.
"""

import json
import os
from pathlib import Path, PurePosixPath
from tempfile import NamedTemporaryFile

from plumb.kernel.artifact_validation import materials_index_problem


class ProductMaterialIndexMissing(ValueError):
    """A downstream expert started before the lead published the mandatory material index."""


INDEX_ARTIFACT = 'materials_index.json'
PUBLISHED_INDEX_NAME = 'index.json'

# Product security research is not an unconstrained whole-repository keyword search. Static audit
# work must map to an accepted interface inventory. An attack-surface archive remains useful
# semantic context, but it is optional: the interface baseline is the complete machine denominator.
# Keeping the supported-first order prevents products without a separate surface report from
# being blocked before the four-expert lean preparation flow reaches static analysis.
STATIC_ANALYSIS_BASELINE_TYPES = ('interface_inventory', 'attack_surface')
REQUIRED_STATIC_ANALYSIS_BASELINE_TYPES = ('interface_inventory',)
PRODUCT_BASELINE_PRODUCERS = frozenset({'surface_mapper', 'api_extractor'})

# Products may retain several historical deployments. Runtime consumers require one canonical
# current binding so they neither rediscover the target entry nor mutate a stable environment
# merely to make historical evidence fit.
RUNTIME_ENVIRONMENT_CONSUMERS = frozenset({
    'chain_analyst',
    'dynamic_prober',
})
RUNTIME_ENVIRONMENT_STAGES = frozenset({
    'dynamic_analysis',
    'challenge',
})

# Downstream research consumers that may not start without the lead-maintained pointer index.
# Keep this explicit and small: preparation experts cannot depend on an index which they themselves
# are producing. All vulnerability-family auditors are covered by the vuln_ prefix below.
PRODUCT_MATERIAL_INDEX_CONSUMERS = frozenset({
    'auth_auditor',
    'auth_rce_expert',
    'binary_exploit_architect',
    'binary_symbol_resolver',
    'bypass_tester',
    'chain_analyst',
    'dynamic_prober',
    'heap_layout_planner',
    'poc_author',
    'remote_oracle_planner',
    'review_attack_validator',
    'report_writer',
    'runtime_object_forger',
    'unauth_identity_harvester',
    'vul_collector',
})


# Research-stage phases that always consume the lead index, regardless of which expert the
# dispatcher selected. ID matching below remains a safety net for ad-hoc or legacy orders.
PRODUCT_MATERIAL_INDEX_STAGES = frozenset({
    'static_analysis',
    'dynamic_analysis',
    'chain_analysis',
    'poc_generation',
    'report',
    'challenge',
})


def requires_product_material_index(work):
    if (work.expert_id in PRODUCT_BASELINE_PRODUCERS or work.expert_id.startswith('review_')
            or work.research_stage.endswith(':challenge')):
        return False
    if work.expert_id.startswith('vuln_') or work.expert_id in PRODUCT_MATERIAL_INDEX_CONSUMERS:
        return True
    return (work.research_stage.startswith('product:')
            and work.research_stage.rsplit(':', 1)[-1] in PRODUCT_MATERIAL_INDEX_STAGES)


def requires_static_analysis_baselines(work):
    """Whether this work is authoring or reviewing product static-audit conclusions."""
    if not requires_product_material_index(work):
        return False
    static_stage = (work.research_stage.startswith('product:')
                    and work.research_stage.rsplit(':', 1)[-1] == 'static_analysis')
    return static_stage or work.expert_id.startswith('vuln_')


def static_analysis_baseline_problem(document):
    """Require the accepted interface denominator before static audit work can start."""
    if not isinstance(document, dict):
        return 'Materials index must be a JSON object with static baseline entries.'
    available = {row.get('type') for row in document.get('entries', ())
                 if isinstance(row, dict) and row.get('status') == 'available'}
    missing = [kind for kind in REQUIRED_STATIC_ANALYSIS_BASELINE_TYPES if kind not in available]
    if missing:
        return ('Static analysis requires available materials index entries of type: '
                + ', '.join(missing) + '.')
    return ''


def static_analysis_baseline_entries(document):
    """Return accepted baseline pointers grouped by their semantic material type."""
    rows = {kind: [] for kind in STATIC_ANALYSIS_BASELINE_TYPES}
    for row in document.get('entries', ()):
        if isinstance(row, dict) and row.get('type') in rows and row.get('status') == 'available':
            rows[row['type']].append(row)
    return rows


def requires_runtime_environment(work):
    """Whether this work must consume the product's one canonical runtime binding."""
    if work.expert_id in RUNTIME_ENVIRONMENT_CONSUMERS:
        return True
    return (work.research_stage.startswith('product:')
            and work.research_stage.rsplit(':', 1)[-1] in RUNTIME_ENVIRONMENT_STAGES)


def runtime_environment_entries(document):
    """Return accepted runtime-environment pointers in the canonical index."""
    return [row for row in document.get('entries', ())
            if isinstance(row, dict) and row.get('type') == 'runtime_environment'
            and row.get('status') == 'available']


def runtime_environment_problem(document):
    """Require exactly one current runtime binding for dynamic execution and chain work."""
    if not isinstance(document, dict):
        return 'Materials index must be a JSON object with a runtime_environment entry.'
    count = len(runtime_environment_entries(document))
    if count != 1:
        return (f'Runtime work requires exactly one available materials index entry of type: '
                f'runtime_environment; found {count}.')
    return ''


def product_material_index_problem(document, product_id):
    """Validate the canonical document shape and its product binding."""
    if problem := materials_index_problem(document):
        return problem
    if document['product_id'] != product_id:
        return (f"materials index product_id {document['product_id']!r} "
                f"does not match {product_id!r}.")
    return ''


def product_material_index_provenance_problem(document, store, product_id):
    """Require every Lead-index entry to cite an accepted, product-owned delivery.

    The Lead has no file tools, so a plan/v1 index is trusted only through kernel provenance. A
    syntactically perfect path cannot enter the product workspace merely because the model wrote it.
    """
    if problem := product_material_index_problem(document, product_id):
        return problem
    for row in document['entries']:
        if problem := _entry_provenance_problem(row, store, product_id):
            return f"Materials entry {row['key']!r} {problem}"
    return ''


def _entry_provenance_problem(row, store, product_id):
    source = row['source']
    if not all(source.get(field) for field in ('task_id', 'work_order_id', 'session_id', 'delivery_id')):
        return 'source requires task_id, work_order_id, session_id and delivery_id.'
    task = store.load_task(source['task_id'])
    if task is None or task.record.product_id != product_id:
        return 'cites a missing task or different product.'
    work = store.load_work_order(source['work_order_id'])
    if work is None or work.record.task_id != source['task_id']:
        return 'cites a work order outside its source task.'
    session = store.load_session(source['session_id'])
    if (session is None or session.record.task_id != source['task_id']
            or session.record.work_order_id != source['work_order_id']):
        return 'cites a session outside its source work order.'
    delivery = _source_delivery(store, source)
    if delivery is None or delivery.get('disposition') != 'accepted':
        return 'may only cite an accepted delivery.'
    if delivery.get('session_id') != source['session_id']:
        return 'delivery/session provenance does not match.'
    artifacts = {item['artifact_ref']: item for item in delivery.get('artifacts', ())}
    reference = source.get('artifact_ref', '')
    if reference and reference not in artifacts:
        return 'artifact_ref does not belong to its accepted delivery.'
    refs = {*work.record.inputs, *work.record.dependency_inputs, *artifacts}
    refs.update(ref for item in delivery.get('artifacts', ()) for ref in item.get('evidence_refs', ()))
    refs.update(ref for item in delivery.get('output', {}).get('goal_coverage', ())
                for ref in item.get('evidence_ref', ()))
    if not set(row['evidence_refs']).issubset(refs):
        return 'evidence_refs do not belong to its accepted source.'
    path = Path(row['absolute_path'])
    if path.is_relative_to(Path(store.sessions_root)):
        if not reference:
            return 'controller-local material requires an accepted artifact_ref.'
        expected = (Path(store.sessions_root) / product_id / source['task_id'] / source['session_id']
                    / ('out-' + source['session_id']) / artifacts[reference]['relative_path'])
        if path != expected:
            return 'controller-local path does not identify its accepted artifact.'
    return ''


def _source_delivery(store, source):
    return next((row for row in store.list_deliveries_for_work_order(source['work_order_id'])
                 if row.get('delivery_id') == source['delivery_id']), None)


def read_product_material_index(store, product_id):
    path = Path(store.sessions_root) / product_id / 'materials' / PUBLISHED_INDEX_NAME
    if not path.is_file():
        return None
    return json.loads(path.read_text(encoding='utf-8'))


def publish_product_material_index_document(
    document, *, sessions_root, product_id, task_id='', work_order_id='', session_id='',
    delivery_id='', source='lead_plan',
):
    """Validate and atomically publish a Lead-provided product material index."""
    if problem := product_material_index_problem(document, product_id):
        raise ValueError(problem)
    root = Path(sessions_root) / product_id / 'materials'
    data = json.dumps(document, ensure_ascii=False, indent=2, sort_keys=True).encode('utf-8')
    _write(root / 'index.json', data)
    _write(root / 'INDEX.md', render_material_index_markdown(document).encode('utf-8'))
    return {
        'kind': 'product_material_index_updated',
        'product_id': product_id,
        'task_id': task_id,
        'work_order_id': work_order_id,
        'lead_session_id': session_id,
        'source_delivery_id': delivery_id,
        'entry_count': len(document.get('entries', ())),
        'index_path': str((root / 'index.json').resolve()),
        'markdown_path': str((root / 'INDEX.md').resolve()),
        'source': source,
    }


def publish_product_material_index(evidence, *, store, sessions_root, product_id, delivery):
    """Backward-compatible conductor-artifact publishing path.

    Normal Lead planning no longer routes through this method: plan/v1 carries the index and the
    kernel materializes it. It remains available for legacy/debug conductor deliveries.
    """
    artifact = next((row for row in delivery.get('artifacts', ())
                     if row.get('relative_path') == INDEX_ARTIFACT), None)
    if artifact is None:
        return None
    task_id = store.load_work_order(delivery['work_order_id']).record.task_id
    content = evidence.read_bytes(task_id, artifact['artifact_ref']).decode('utf-8')
    document = json.loads(content)
    if problem := product_material_index_provenance_problem(document, store, product_id):
        raise ValueError(problem)
    return publish_product_material_index_document(
        document, sessions_root=sessions_root, product_id=product_id,
        task_id=task_id, work_order_id=delivery.get('work_order_id', ''),
        session_id=delivery.get('session_id', ''), delivery_id=delivery.get('delivery_id', ''),
        source='conductor_artifact',
    )


def render_material_index_markdown(document):
    """Render a short pointer table; all narrative remains in the cited material files."""
    lines = [
        f"# {document['product_id']} key materials index",
        '',
        '- Canonical JSON: `materials/index.json`',
        '- This generated view points to high-frequency, accepted materials only; process files remain in expert session outputs.',
        f"- Entry count: {len(document['entries'])}",
        '',
        '| Key | Material | State | Source | Absolute path |',
        '|---|---|---|---|---|',
    ]
    for row in document['entries']:
        source = row.get('source', {})
        origin = '/'.join(filter(None, (
            source.get('task_id'), source.get('work_order_id'), source.get('session_id'))))
        path = row['absolute_path']
        note = (' — ' + row['note']) if row.get('note') else ''
        lines.append(f"| `{row['key']}` | {_table_cell(row['name'])}{_table_cell(note)} | "
                     f"{row['status']} | `{origin}` | `{path}` |")
    lines.extend(['', '<!-- Generated from materials/index.json. Do not hand-edit this view. -->', ''])
    return '\n'.join(lines)


def _table_cell(value):
    """Escape Markdown table delimiters and newlines in generated index cells."""
    return str(value).replace('|', '\\|').replace('\n', ' ').replace('\r', ' ')


def _write(path, content):
    path.parent.mkdir(parents=True, exist_ok=True)
    with NamedTemporaryFile(dir=path.parent, prefix='.' + path.name, delete=False) as stream:
        stream.write(content)
        stream.flush()
        os.fsync(stream.fileno())
        name = stream.name
    try:
        os.replace(name, path)
    finally:
        try:
            os.unlink(name)
        except FileNotFoundError:
            pass


def product_material_catalog(store, task_id, evidence=None):
    """A compact, host-generated source catalog for Lead plan/v1.materials_index.

    The Lead still has no file tools and invents nothing. This projection proves which historical
    deliveries are accepted for this product, where accepted session files live, and which machine
    paths were explicitly recorded in accepted JSON outputs. The kernel later re-checks every source.
    """
    from plumb.kernel.port_publication import has_port_bus
    from plumb.kernel.port_material_catalog import port_material_catalog

    if has_port_bus(store, task_id):
        return port_material_catalog(store, task_id, evidence)
    task = store.load_task(task_id)
    if task is None:
        raise ValueError(f'Cannot read product materials for missing task {task_id!r}.')
    product_id = task.record.product_id
    rows = []
    for record in _catalog_records(store, product_id):
        rows.append({
            'source': {key: record[key] for key in
                       ('task_id', 'work_order_id', 'session_id', 'delivery_id')},
            'expert_id': record['expert_id'], 'stage': record.get('stage', ''),
            'goal': record.get('goal', '')[:500], 'summary': record.get('summary', '')[:1200],
            'evidence_refs': record.get('evidence_refs', []),
            'artifacts': _catalog_artifacts(store, product_id, record, evidence),
            'output_absolute_path_hints': _absolute_path_hints(record.get('output', {})),
        })
    rows.sort(key=lambda row: (row['expert_id'], row['source']['task_id'], row['source']['delivery_id']))
    return {'product_id': product_id,
            'published_index': read_product_material_index(store, product_id),
            'accepted_materials': rows}


def _catalog_records(store, product_id):
    from collections import defaultdict
    from plumb.context import accepted_records
    from plumb.kernel import collections

    by_expert = defaultdict(list)
    for record_id, body, _revision in store._repo.list_collection(collections.TASKS):
        if body.get('product_id') != product_id:
            continue
        for record in accepted_records(store, record_id):
            by_expert[record['expert_id']].append((
                (_number_suffix(record_id), _number_suffix(record['delivery_id'])), record))
    for expert_records in by_expert.values():
        # Keep an older accepted baseline when a recent delivery is only a narrow smoke test.
        for _sequence, record in sorted(expert_records, key=lambda row: row[0], reverse=True)[:3]:
            yield record


def _catalog_artifacts(store, product_id, record, evidence):
    rows = []
    for artifact in record.get('artifacts', ()):
        relative_path = artifact['relative_path']
        session_path = (Path(store.sessions_root) / product_id / record['task_id']
                        / record['session_id'] / ('out-' + record['session_id']) / relative_path)
        hint = {'relative_path': relative_path, 'artifact_ref': artifact['artifact_ref'],
                'session_output_path': str(session_path),
                'session_output_path_available': session_path.is_file()}
        if evidence is not None and relative_path.endswith('.json'):
            content = evidence.read_bytes(record['task_id'], artifact['artifact_ref']).decode('utf-8')
            hint['absolute_path_hints'] = _absolute_path_hints(json.loads(content))
        rows.append(hint)
    return rows


def accepted_material_scope_candidates(store, task_id, evidence=None, *, limit=64):
    """Return exact accepted material paths the Lead may copy for material_requirements.

    This is planning context, not an authorization grant. Paths come only from the published
    product material index or accepted artifacts' machine-readable path hints. The Lead still
    selects which candidate is semantically relevant to a proposal.
    """
    candidates = []
    seen = set()

    def add(key, name, kind, path, source, origin):
        if not isinstance(path, str) or not path:
            return
        pure = PurePosixPath(path)
        if (not pure.is_absolute() or '..' in pure.parts or '\\' in path or '\x00' in path):
            return
        compact_source = ({name: source.get(name) for name in (
            'task_id', 'work_order_id', 'session_id', 'delivery_id', 'artifact_ref')}
            if isinstance(source, dict) else {})
        identity = (path, json.dumps(compact_source, sort_keys=True), origin)
        if identity in seen:
            return
        seen.add(identity)
        candidates.append({
            'key': key, 'name': name, 'type': kind, 'absolute_path': path,
            'source': compact_source, 'origin': origin,
        })

    from plumb.kernel.port_publication import has_port_bus

    product_id = store.load_task(task_id).record.product_id
    index = None
    if not has_port_bus(store, task_id):
        try:
            index = read_product_material_index(store, product_id)
        except (OSError, ValueError):
            index = None
    if index:
        for entry in index.get('entries', ()):
            if isinstance(entry, dict) and entry.get('status') == 'available':
                add(entry.get('key', ''), entry.get('name', ''), entry.get('type', ''),
                    entry.get('absolute_path', ''), entry.get('source', {}), 'published_index')
    catalog = product_material_catalog(store, task_id, evidence=evidence)
    for record in catalog.get('accepted_materials', ()):
        source = record.get('source', {})
        record_key = f"{record.get('expert_id', 'expert')}.{source.get('delivery_id', '')}"
        for path in record.get('output_absolute_path_hints', ()):
            add(f'{record_key}.output', record.get('goal', ''), 'accepted_output_path',
                path, source, 'accepted_material')
        for artifact in record.get('artifacts', ()):
            for path in artifact.get('absolute_path_hints', ()):
                artifact_source = dict(source)
                if artifact.get('artifact_ref'):
                    artifact_source['artifact_ref'] = artifact['artifact_ref']
                add(f"{record_key}.{artifact.get('relative_path', '')}",
                    artifact.get('relative_path', ''), 'accepted_artifact_path',
                    path, artifact_source, 'accepted_material')
    candidates.sort(key=lambda row: (row['origin'], row['key'], row['absolute_path']))
    return {'count': len(candidates[:limit]), 'candidates': candidates[:limit]}


def _number_suffix(identifier):
    suffix = identifier.rsplit('-', 1)[-1]
    return int(suffix) if suffix.isdigit() else 0


def _absolute_path_hints(value, limit=32):
    paths, visited = set(), set()

    def walk(node):
        if len(paths) >= limit:
            return
        marker = id(node)
        if marker in visited:
            return
        visited.add(marker)
        if isinstance(node, str):
            path = PurePosixPath(node)
            if (path.is_absolute() and '..' not in path.parts and not node.endswith('/')
                    and len(node) < 4096):
                paths.add(node)
        elif isinstance(node, dict):
            for item in node.values():
                walk(item)
        elif isinstance(node, (list, tuple)):
            for item in node:
                walk(item)

    walk(value)
    return sorted(paths)[:limit]


def prepare_product_material_index_context(work, store, directory, *, evidence):
    """Copy the product-wide accepted-material index into a consumer's readable context.

    This is a kernel-enforced input, not a prompt suggestion. Missing or malformed indexes stop the
    consumer before a model starts, preventing historical session paths from silently becoming a
    second, uncurated source of truth.
    """
    from plumb.kernel.port_publication import has_port_bus
    from plumb.kernel.session_context import shares_history

    if not shares_history(work, store) or not requires_product_material_index(work):
        return ''
    product_id = store.load_task(work.task_id).record.product_id
    if work.research_stage.startswith('dag:'):
        destination_root = Path(directory) / 'context' / 'product_material_index'
        destination_root.mkdir(parents=True, exist_ok=True)
        return _write_validated_vulnerability_registry_context(
            work, product_id, store.sessions_root, destination_root,
        )
    index_file = Path(store.sessions_root) / product_id / 'materials' / PUBLISHED_INDEX_NAME
    if has_port_bus(store, work.task_id) and not index_file.is_file():
        destination_root = Path(directory) / 'context' / 'product_material_index'
        destination_root.mkdir(parents=True, exist_ok=True)
        return _write_validated_vulnerability_registry_context(
            work, product_id, store.sessions_root, destination_root,
        )
    document, content = _read_work_material_index(work, store, evidence)
    _validate_runtime_environment(work, document)
    static_baselines = (requires_static_analysis_baselines(work)
                        and static_analysis_baseline_entries(document))
    if requires_static_analysis_baselines(work):
        if problem := static_analysis_baseline_problem(document):
            raise ValueError(f'Product materials index is incomplete for static analysis: {problem}')

    destination_root = Path(directory) / 'context' / 'product_material_index'
    destination_root.mkdir(parents=True, exist_ok=True)
    (destination_root / PUBLISHED_INDEX_NAME).write_text(content, encoding='utf-8')
    (destination_root / 'INDEX.md').write_text(render_material_index_markdown(document),
                                               encoding='utf-8')
    runtime_context = (_write_runtime_environment_context(
        destination_root, runtime_environment_entries(document), store, evidence)
        if requires_runtime_environment(work) else '')
    baseline_context = ''
    if static_baselines:
        baseline_context = _write_static_baseline_context(
            destination_root, static_baselines, store, evidence)
    product_id = store.load_task(work.task_id).record.product_id
    validated_registry_context = _write_validated_vulnerability_registry_context(
        work, product_id, store.sessions_root, destination_root)
    return _material_index_directive() + baseline_context + runtime_context + validated_registry_context


def _material_index_directive():
    return (
        '\nProduct materials index is a kernel-enforced mandatory input. '
        '\nRead context/product_material_index/index.json before any research or planning. '
        '\nIt is a conductor-maintained map of accepted high-frequency materials, not standalone '
        'evidence. absolute_path values are navigation hints, not permission to read live files. '
        'Read the archived context_path when provided and record its source/evidence_refs. '
        '\nIf a required material is missing, unavailable, or superseded without a successor, do '
        'not substitute an unindexed historical path; report the exact missing input and remain '
        'partial or blocked as appropriate.\n'
    )


def _read_work_material_index(work, store, evidence):
    binding = work.artifact_contract.get('static_audit', {}).get('materials_binding')
    if binding == 'accepted-archive/v1':
        from plumb.kernel.static_audit_contract import read_static_material_index

        # This work keeps its assigned denominator when the Lead publishes a newer index.
        return read_static_material_index(work, evidence)
    return _read_consumer_index(work, store)


def _validate_runtime_environment(work, document):
    if requires_runtime_environment(work):
        if problem := runtime_environment_problem(document):
            raise ValueError(f'Product materials index is incomplete for runtime work: {problem}')


def _read_consumer_index(work, store):
    task = store.load_task(work.task_id)
    if task is None:
        raise ValueError(f'Cannot resolve product materials index for missing task {work.task_id!r}.')
    product_id = task.record.product_id
    index_path = Path(store.sessions_root) / product_id / 'materials' / PUBLISHED_INDEX_NAME
    if not index_path.is_file():
        raise ProductMaterialIndexMissing(
            f'Product materials index is missing for {product_id!r}; conductor must publish an '
            f'accepted plan/v1.materials_index before downstream analysis can start.')

    content = index_path.read_bytes().decode('utf-8')
    try:
        document = json.loads(content)
    except json.JSONDecodeError as error:
        raise ValueError(f'Product materials index is malformed JSON: {error}') from error
    if problem := product_material_index_provenance_problem(document, store, product_id):
        raise ValueError(f'Product materials index provenance is invalid: {problem}')
    return document, content


def _write_runtime_environment_context(destination_root, rows, store, evidence):
    """Expose the sole accepted runtime binding without turning path hints into read authority."""
    if len(rows) != 1:
        return ''
    manifest = {
        'version': 1,
        'selection_mode': 'single_canonical_environment',
        'entry_count': 1,
        'entry': None,
    }
    row = dict(rows[0])
    row['context_path'] = _copy_accepted_baseline(row, store, evidence, destination_root)
    manifest['entry'] = row
    _write(destination_root / 'runtime_environment.json',
           json.dumps(manifest, ensure_ascii=False, indent=2, sort_keys=True).encode('utf-8'))
    return (
        '\nDynamic runtime environment constraint: this work must use the one accepted '
        '`runtime_environment` entry as its target and entry binding. '
        '\nRead context/product_material_index/runtime_environment.json first. '
        '\nDo not search for alternative entrances or deploy/restart/configure the target merely '
        'to make historical evidence reproduce; record any runtime mismatch as a precise gap for '
        'the designated recovery/verification owner.\n'
    )


def _write_validated_vulnerability_registry_context(work, product_id, sessions_root, destination_root):
    """Copy and require the host-owned verified-vulnerability registry for chain consumers."""
    from plumb.kernel.validated_vulnerability_registry import (
        REGISTRY_NAME, read_validated_vulnerability_registry, registry_path,
        requires_validated_vulnerability_registry,
    )

    if not requires_validated_vulnerability_registry(work):
        return ''
    source = registry_path(sessions_root, product_id)
    if not source.is_file():
        raise ValueError(
            f'validated_vulnerability_registry is missing for {product_id!r}; the host must '
            'materialize accepted dynamic_prober exists verdicts before chain analysis can start.')
    read_validated_vulnerability_registry(source)
    destination = destination_root / REGISTRY_NAME
    destination.write_bytes(source.read_bytes())
    return (
        f'\nValidated vulnerability registry is a kernel-enforced mandatory input. '
        f'\nRead context/product_material_index/{REGISTRY_NAME} before any chain construction. '
        f'\nUse only row_state=active and chain_readiness=ready rows as verified nodes. '
        f'\nRows carrying superseded or withdrawn state must not be upgraded without a new accepted dynamic verdict. '
        f'\nDo not infer or extend a vulnerability from a non-active row; route the missing or re-verification need '
        'to kernel acceptance as a gap.\n'
    )


def _write_static_baseline_context(destination_root, baselines, store, evidence):
    """Materialize accepted baseline archives so static actors can actually read them."""
    manifest = {
        'version': 1,
        'required_types': list(REQUIRED_STATIC_ANALYSIS_BASELINE_TYPES),
        'entries_by_type': {},
    }
    for kind, rows in baselines.items():
        if not rows:
            # An optional semantic archive must not appear as an absent required denominator.
            continue
        rendered_rows = []
        for row in rows:
            rendered = dict(row)
            rendered['context_path'] = _copy_accepted_baseline(row, store, evidence, destination_root)
            rendered_rows.append(rendered)
        manifest['entries_by_type'][kind] = rendered_rows
    _write(destination_root / 'static_baselines.json',
           json.dumps(manifest, ensure_ascii=False, indent=2, sort_keys=True).encode('utf-8'))
    return (
        '\nStatic audit baseline constraint: every audited point and conclusion must map to the '
        'accepted interface_inventory baseline. An available attack_surface archive is optional '
        'semantic context, not a required second baseline. '
        '\nRead context/product_material_index/static_baselines.json first; it gives the canonical '
        'baseline hints and copies accepted archived artifacts into this session. '
        '\nDerive audit scope, entry/interface identifiers, trust boundaries and coverage '
        'denominators from the required interface baseline plus any optional surface archive. '
        'Source-tree search is only for tracing a mapped entry from source to sink; it is not a '
        'substitute for baseline coverage. '
        '\nDeclare reached and not-reached interface identities in every point/report. '
        'A point without a baseline identifier is incomplete unless the report explicitly '
        'explains the baseline gap and names the missing upstream material.\n'
    )


def _copy_accepted_baseline(row, store, evidence, destination_root):
    """The accepted archive is authoritative; model-supplied paths never select host bytes."""
    source = row['source']
    reference = source.get('artifact_ref')
    if not reference:
        return ''
    delivery = _source_delivery(store, source)
    artifact = next(item for item in delivery['artifacts'] if item['artifact_ref'] == reference)
    suffix = PurePosixPath(artifact['relative_path']).suffix or '.txt'
    destination = destination_root / 'files' / (row['key'] + suffix)
    destination.parent.mkdir(parents=True, exist_ok=True)
    destination.write_bytes(evidence.read_bytes(source['task_id'], reference))
    return str(destination.resolve())
