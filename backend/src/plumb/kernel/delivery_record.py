"""Persist delivery views and their immutable protocol provenance before settlement."""

from plumb.kernel.author_patch import submission_views


def archived_raw_events(session_id, raw_events):
    """Reference the immutable gzip archive instead of duplicating wire events in SQL rows."""
    events = tuple(raw_events)
    return {
        'raw_events': [],
        'raw_event_archive': f'{session_id}-events',
        'raw_event_count': len(events),
        'raw_event_bytes': sum(len(event.encode('utf-8')) for event in events),
    }


def append_delivery(store, evidence, delivery_id, work, session, outcome, result, *,
                    artifacts, raw_output, paused, interrupted):
    elide_duplicate_raw = raw_output is not None and raw_output == result.output
    raw_fields = {'raw_output_elided': True} if elide_duplicate_raw else {'raw_output': raw_output}
    store.append_delivery(delivery_id, {
        'delivery_id': delivery_id, 'task_id': work.task_id, 'session_id': session.session_id,
        'work_order_id': work.work_order_id, 'attempt': work.attempts,
        'disposition': outcome.disposition, 'reason': outcome.reason, 'output': result.output,
        **raw_fields, 'delivery_contract_version': session.delivery_contract_version,
        'acceptance_items': list(session.acceptance_items),
        'logical_delivery_id': session.logical_delivery_id,
        'delivery_round': session.delivery_round, 'format_revision': session.format_revision,
        **({'format_invalid': True, 'format_state': outcome.format_state} if outcome.format_state else {}),
        **({'protocol_rejected': True} if outcome.protocol_rejected else {}),
        **archived_raw_events(session.session_id, result.raw_events),
        'stop_reason': result.stop_reason,
        **({'finalization_diagnostics': result.finalization_diagnostics}
           if result.finalization_diagnostics is not None else {}),
        'artifacts': list(artifacts), 'checks': list(outcome.checks),
        **({'accepted_with_gaps': True} if outcome.accepted_with_gaps else {}),
        **({'audit_complete': True} if outcome.audit_complete else {}),
        **({'deferred': True} if outcome.deferred else {}),
        **({'prerequisite_terminal': True} if outcome.prerequisite_terminal else {}),
        **({'external_input_required': True} if outcome.external_input_requests else {}),
        **({'paused': True} if paused else {}), **({'interrupted': True} if interrupted else {}),
        **submission_views(evidence, session, result),
    })
