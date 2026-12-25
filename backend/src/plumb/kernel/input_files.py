"""Give assigned evidence an explicit local path and its actual content type."""

import json
import time

from plumb.contracts.session_resources import read_action
from plumb.contracts.taskpack import InputDescriptor


def write_inputs(work, evidence, directory, *, store=None) -> tuple[InputDescriptor, ...]:
    assigned = tuple(dict.fromkeys((*work.inputs, *work.dependency_inputs)))
    root = directory / 'inputs'
    root.mkdir(exist_ok=True)
    rows, manifests = [], {}
    prepared = _prepared_sources(store, work) if store else {}
    declared = dict(work.input_media)
    for reference in assigned:
        row = write_snapshot(root, evidence, work.task_id, reference, manifests=manifests,
                             media_type=declared.get(reference))
        if store and reference in work.inputs and row['content_role'] == 'evidence_reference':
            from plumb.kernel.research_timing import record_input_publication

            record_input_publication(store, work, reference, time.time())
        path = 'inputs/' + row['path']
        descriptor = _descriptor(work, reference, row['media_type'])
        rows.append({**row, **descriptor.as_dict(), **prepared.get(reference, {}),
                     'path': path, 'read_action': read_action(path),
                     'input_role': 'dependency' if reference in work.dependency_inputs else 'assigned'})
    (root / '_index.json').write_text(json.dumps(rows, ensure_ascii=False, indent=2), encoding='utf-8')
    return tuple(_descriptor(work, row['evidence_id'], row['media_type']) for row in rows)


def describe_inputs(work, evidence):
    """Return value-free type metadata for assigned and accepted dependency references."""
    assigned = tuple(dict.fromkeys((*work.inputs, *work.dependency_inputs)))
    descriptors = []
    manifests = {}
    declared = dict(work.input_media)
    for reference in assigned:
        content = evidence.read_bytes(work.task_id, reference)
        media = (_artifact_media(evidence, work.task_id, reference, manifests)
                 or declared.get(reference) or _content_media(content))
        descriptors.append(_descriptor(work, reference, media))
    return tuple(descriptors)


def _descriptor(work, reference, media):
    role = 'dependency' if reference in work.dependency_inputs else 'assigned'
    source = 'accepted_artifact' if '-artifact-' in reference else 'evidence'
    return InputDescriptor(reference, media, _input_type(media), role, source)


def turn_input_items(directory):
    """Build native app-server input items from the already staged Session files."""
    index = directory / 'inputs' / '_index.json'
    if not index.is_file():
        return ()
    items = []
    for row in json.loads(index.read_text(encoding='utf-8')):
        media = row['media_type'].split(';', 1)[0].strip().lower()
        if not media.startswith('image/'):
            continue
        path = (directory / row['path']).resolve()
        if not path.is_file() or not path.is_relative_to(directory.resolve()):
            raise ValueError('Typed image input is outside the current Session.')
        items.append({'type': 'localImage', 'path': str(path)})
    return tuple(items)


def _input_type(media):
    kind = media.split(';', 1)[0].strip().lower()
    if kind.startswith('image/'):
        return 'image'
    if kind == 'application/json' or kind.endswith('+json'):
        return 'json'
    if kind.startswith('text/'):
        return 'text'
    return 'file'


def _prepared_sources(store, work):
    from plumb.kernel.prerequisites import current, requests_for_work

    sources = {}
    for request in requests_for_work(store, work):
        if request['status'] != 'satisfied' or not current(store, request):
            continue
        provenance = {'preparation_request_id': request['request_id'],
                      'source_refs': request['source_refs'], 'source_scope': request['source_scope']}
        for reference in request['result_refs']:
            sources[reference] = {**provenance, 'content_role': 'host_preparation_receipt'}
        for capability in request.get('capabilities', []):
            if capability.get('evidence_id'):
                sources[capability['evidence_id']] = {**provenance,
                    'content_role': 'derived_prepared_material', 'remote_path': capability['path'],
                    'representation': capability['representation'],
                    'semantic_equivalence_verified': capability.get('semantic_equivalence_verified', False)}
    return sources


def write_snapshot(root, evidence, task_id, reference, *, manifests=None, media_type=None):
    content = evidence.read_bytes(task_id, reference)
    cache = {} if manifests is None else manifests
    artifact_media = _artifact_media(evidence, task_id, reference, cache)
    media = artifact_media or media_type or _content_media(content)
    path = root / (reference + _suffix(media))
    path.write_bytes(content)
    return {'evidence_id': reference, 'path': path.name, 'media_type': media, 'bytes': len(content),
            'content_role': 'derived_expert_submission' if artifact_media else 'evidence_reference'}


def _artifact_media(evidence, task_id, reference, manifests):
    session, separator, number = reference.rpartition('-artifact-')
    if not separator or not number.isdecimal():
        return None
    manifest_id = session + '-artifact-manifest'
    if session not in manifests:
        if not evidence.exists(task_id, manifest_id):
            return None
        manifests[session] = json.loads(evidence.read_bytes(task_id, manifest_id))['artifacts']
    return next((row['media_type'] for row in manifests[session]
                 if row['artifact_ref'] == reference), None)


def _content_media(content):
    try:
        text = content.decode('utf-8')
    except UnicodeDecodeError:
        return 'application/octet-stream'
    try:
        json.loads(text)
    except ValueError:
        return 'text/plain'
    return 'application/json'


def _suffix(media):
    kind = media.split(';', 1)[0].strip().lower()
    if kind == 'application/json' or kind.endswith('+json'):
        return '.json'
    return {'text/markdown': '.md', 'text/csv': '.csv', 'text/x-python': '.py',
            'application/octet-stream': '.bin'}.get(kind, '.txt')
