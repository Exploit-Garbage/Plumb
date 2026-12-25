"""Read accepted deliveries without promoting their conclusions to original evidence."""


def accepted_records(store, task_id, *, events=None, work_orders=None, latest_deliveries=None):
    """Return full traceable records, oldest receipt first, for exactly one task.

    ``output`` retains the complete accepted body for an on-demand archive. Consumers must
    use the context projection for prompts; that projection excludes raw evidence content.
    One assembly may supply its already-read rows for related history projections.
    Standalone callers still read fresh rows; this is not an atomic store snapshot.
    """
    records = []
    latest = store.latest_deliveries_for_task(task_id) if latest_deliveries is None else latest_deliveries
    if events is None:
        from plumb.kernel.store import list_task_events

        events = list_task_events(store, task_id, kinds=('host_tool',))
    host_refs = {event['evidence_id'] for event in events
                 if event.get('kind') == 'host_tool' and
                 (event['tool'].startswith('plumb_lab_') or event['tool'] == 'plumb_docs_read')}
    work_orders = store.list_work_orders(task_id) if work_orders is None else work_orders
    for stored in work_orders:
        work = stored.record
        if work.status != 'completed' or work.exit_review_for:
            continue
        delivery = latest.get(work.work_order_id)
        if (delivery is None or delivery['disposition'] != 'accepted'
                or delivery.get('attempt', work.attempts) != work.attempts):
            continue
        output = delivery['output']
        summary, assessments = _research_body(work, output)
        acceptance_kind = _classify_acceptance_kind(delivery, output)
        records.append({
            'task_id': task_id, 'work_order_id': work.work_order_id,
            'delivery_id': delivery['delivery_id'], 'expert_id': work.expert_id,
            'session_id': delivery['session_id'], 'attempt': delivery.get('attempt', 0),
            'stage': work.research_stage, 'goal': work.goal,
            'acceptance': list(work.acceptance), 'targets': list(work.targets),
            'acceptance_kind': acceptance_kind,
            'summary': summary, 'assessments': assessments,
            'goal_coverage': output.get('goal_coverage', []), 'open_items': output.get('open_items', []),
            'evidence_refs': _original_references(work, output, assessments, host_refs), 'output': output,
            'artifacts': [dict(artifact, context_path=f'context/artifacts/{artifact["artifact_ref"]}',
                               derived=True) for artifact in delivery.get('artifacts', ())],
        })
    # Work ids sort lexically in the repository; receipt numbers retain actual admission order.
    return sorted(records, key=lambda row: int(row['delivery_id'].removeprefix('del-')))


def _classify_acceptance_kind(delivery, output):
    """Distinguish independent review from machine-only, fast-pass, or partial-with-gaps acceptance."""
    if delivery.get('review_coverage'):
        return 'independently_reviewed'
    reason = str(delivery.get('reason') or '').lower()
    if (
        delivery.get('accepted_with_gaps')
        or 'accepted_with_gaps' in reason
        or 'partial-usable' in reason
        or 'with gaps' in reason
        or (isinstance(output, dict) and str(output.get('coverage_state') or '').lower() == 'partial')
    ):
        return 'accepted_with_gaps'
    if (
        delivery.get('fast_pass')
        or 'zero-positive' in reason
        or 'fast-pass' in reason
        or 'fast pass' in reason
    ):
        return 'zero_positive_fast_pass'
    return 'machine_only'


def _research_body(work, output):
    if work.research_stage.startswith('product:') and 'research_summary' in output:
        return output['research_summary'], list(output.get('research_assessments', ()))
    summary = output.get('research_summary') or '\n'.join(output.get('findings', ()))
    assessments = list(output.get('source_assessments') or output.get('research_assessments') or ())
    return summary, assessments


def _original_references(work, output, assessments, host_refs):
    originals = {*work.inputs, *(row['evidence_id'] for row in output.get('evidence_produced', ()))}
    if work.research_stage.startswith('lab:'):
        originals.update(host_refs)
    cited = {ref for row in output.get('goal_coverage', ()) for ref in row['evidence_ref']}
    cited.update(citation['evidence_id'] for row in assessments for citation in row.get('citations', ()))
    cited.update(ref for row in assessments for ref in row.get('evidence_refs', ()))
    return sorted(originals & cited)
