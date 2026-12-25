"""Read an expert's immutable submissions without granting publication or filesystem access."""

from plumb.service.expert_deliveries import expert_deliveries
from plumb.service.source_reports import ArtifactNotFound
from plumb.kernel.artifact_receipts import stored_digest


def read_member_artifact(store, evidence, task_id, agent_id, reference):
    sessions = {row['session_id'] for _, row, _ in
                store._repo.list_collection('sessions', task_id=task_id)
                if row.get('agent_id') == agent_id}
    for delivery in expert_deliveries(store, task_id):
        if delivery['session_id'] not in sessions or not delivery['accepted']:
            continue
        for artifact in delivery['artifacts']:
            if artifact['artifact_ref'] == reference:
                return _read(evidence, task_id, reference, artifact, 'accepted')
    for _delivery_id, delivery in store.list_deliveries_for_task(task_id):
        if delivery.get('session_id') not in sessions:
            continue
        for artifact in delivery.get('artifacts', []):
            if artifact['artifact_ref'] == reference:
                return _read(evidence, task_id, reference, artifact, 'submitted')
    for _, row, _ in store._repo.list_collection('artifact_staging', task_id=task_id):
        if (row['session_id'] in sessions and row['artifact_ref'] == reference
                and row['status'] == 'staged'):
            return _read(evidence, task_id, reference,
                         {**row['submission'], **stored_digest(row)}, 'staged')
    raise ArtifactNotFound('该专家尚无此项已保存产物。')


def _read(evidence, task_id, reference, artifact, status):
    # Only a task/author-bound reference opens bytes; displayed paths are never file authority.
    data = evidence.read_bytes(task_id, reference)
    if artifact.get('binary'):
        return {'reference': reference, 'name': artifact['relative_path'],
                'media_type': artifact['media_type'], 'status': status, 'binary': True,
                'bytes': len(data), **stored_digest(artifact), 'text': '',
                'error': 'Binary member artifacts are not decoded into model context.'}
    return {'reference': reference, 'name': artifact['relative_path'],
            'media_type': artifact['media_type'], 'status': status,
            'text': data.decode('utf-8')}
