"""Immutable report blob publication and retrieval over EvidenceStore and KernelStore."""

from __future__ import annotations

import json


def latest_source_report(store, evidence, task_id, *, kind='source_research_report') -> dict | None:
    if evidence is None:
        return None
    raw_events = store.list_events(task_id, kinds=(kind,))
    reports = [event for event in raw_events if event.get('kind') == kind]
    if not reports:
        return None
    # ``store.list_events`` preserves causal commit order (``created_seq ASC``),
    # which remains authoritative even across concurrent ``IdSequencer`` batch ranges.
    latest = reports[-1]
    return json.loads(evidence.read_bytes(task_id, latest['evidence_id']))


def publish_source_report(store, evidence, ids, task_id, report, artifacts, *, kind):
    with store.transaction() as transaction:
        ids.seed('evt', transaction.event_sequence())
        return _publish(transaction, evidence, ids, task_id, report, artifacts, kind)


def _publish(store, evidence, ids, task_id, report, artifacts, kind):
    report_id = ids.mint('evt')
    while (
        evidence.exists(task_id, f'{report_id}-artifact-1')
        or evidence.exists(task_id, f'{report_id}-report')
    ):
        report_id = ids.mint('evt')
    directory = store.sessions_root.with_suffix('.reports') / task_id / report_id
    references = {}
    for index, (name, content) in enumerate(artifacts.items(), 1):
        evidence_id = f'{report_id}-artifact-{index}'
        evidence.put(task_id, evidence_id, content.encode('utf-8'), kind='simulation_report')
        path = directory / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding='utf-8')
        references[name] = {'evidence_id': evidence_id, 'path': str(path)}
    report = {**report, 'artifact_refs': references}
    evidence_id = f'{report_id}-report'
    evidence.put(task_id, evidence_id, json.dumps(report, ensure_ascii=False).encode('utf-8'), kind=kind)
    store.append_event(report_id, {
        'task_id': task_id,
        'kind': kind,
        'simulation': True,
        'evidence_id': evidence_id,
    })
    return report
