"""Share task-local host observations without turning an expert's claims into evidence."""

import json

from plumb.context.observations import observation_records, observation_summary
from plumb.contracts.environment import environment_for, tool_names_for
from plumb.contracts.host_tools import grant_for
from plumb.contracts.session_resources import read_action, snapshot_files


def prepare_lab_context(work, store, evidence, root, *, events=None):
    from plumb.kernel.review_scope import assigned_evidence_review
    from plumb.kernel.work_dependencies import FORBIDDEN_ANALYSIS

    stage = work.research_stage or ''
    if (work.parent_delivery or work.exit_review_for
            or work.expert_id.startswith('review_')
            or FORBIDDEN_ANALYSIS.intersection(getattr(work, 'expert_forbidden', ()) or ())
            or stage.endswith(':challenge')
            or stage.startswith(('product:', 'source:'))
            or (callable(getattr(store, 'load_task', None))
                and store.load_task(work.task_id) is not None
                and assigned_evidence_review(store, work))):
        return ''
    if not stage.startswith('lab:'):
        grant = grant_for(store, work.task_id)
        if not (isinstance(grant, dict) and grant.get('node')):
            return ''
        if not (stage.startswith('dag:') or stage == ''):
            return ''
    if events is None:
        from plumb.kernel.store import list_task_events

        events = list_task_events(store, work.task_id, kinds=('host_tool',))
    observations = [event for event in events
                    if event.get('kind') == 'host_tool'
                    and (event['tool'].startswith('plumb_lab_') or event['tool'] == 'plumb_docs_read')]
    originals = root / 'originals'
    originals.mkdir(exist_ok=True)
    state = environment_for(store, work.task_id)
    summaries = {ref: observation_summary(ref, row, state)
                 for ref, row in observation_records(store, work.task_id)}
    index = []
    live_reader = _live_reader_available(store, work)
    files = {row['evidence_id']: row for row in snapshot_files(root.parent, 'context/originals')}
    for event in observations:
        reference = event['evidence_id']
        row = {'tool': event['tool'], 'status': event['status'], 'evidence_id': reference,
               **summaries.get(reference, {})}
        if reference not in files and (not live_reader or reference not in summaries):
            files[reference] = _snapshot_original(evidence, work.task_id, root, reference)
        if reference in files:
            file = files[reference]
            row.update(record=file['path'].removeprefix('context/'), local_snapshot_guaranteed=True,
                       read_action=read_action(file['path']))
        index.append(row)
    (originals / '_index.json').write_text(json.dumps(list(files.values()), ensure_ascii=False, indent=2),
                                          encoding='utf-8')
    (root / 'lab-observations.json').write_text(json.dumps(index, ensure_ascii=False, indent=2),
                                             encoding='utf-8')
    return ('\nPrevious host observations for this same authorized task are indexed in '
            'context/lab-observations.json. Read relevant originals before repeating package '
            'inspection, document reads or preparation. This file is an array of records, not an object. '
            'When available in this thread, use plumb_observations(query=path_or_member) for shared receipts, including '
            'observations obtained by other sessions after this snapshot was made. Execute that result\'s '
            'read_action: plumb_observations(evidence_id=ID) reads a live original. Do not construct a '
            'local snapshot path from a live ID. Every index entry carries its own authorized '
            'live-original or local-snapshot read_action. '
            'Reuse exact discovered names and version paths. '
            'Failed observations remain failed; '
            'their presence does not prove a successful action. These are historical receipts, '
            'not current service readiness or additional execution authority. Current material '
            'and environment checkpoints are supplied by the host.\n')


def _live_reader_available(store, work):
    grant = grant_for(store, work.task_id)
    if grant and grant.get('node'):
        names = tool_names_for(grant, work)
        return names is None or 'plumb_observations' in names
    return not grant


def _snapshot_original(evidence, task_id, root, reference):
    # Older events and prepare/upload receipts may have no live query route. Retain a
    # real authorized snapshot for those entries instead of advertising an unusable ID.
    content = evidence.read_bytes(task_id, reference)
    (root / 'originals' / f'{reference}.json').write_bytes(content)
    path = f'context/originals/{reference}.json'
    return {'evidence_id': reference, 'path': path, 'media_type': 'application/json',
            'content_role': 'historical_host_receipt', 'bytes': len(content),
            'read_action': read_action(path)}
