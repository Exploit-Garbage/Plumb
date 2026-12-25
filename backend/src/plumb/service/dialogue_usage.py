"""Read settled dialogue usage without joining the research session ledger."""

import json

from plumb.contracts.executor import UsageRecord
from plumb.metering import roll_up
from plumb.persistence.dialogue_runtime import RUNTIMES
from plumb.persistence.dialogue_state import TURNS
from plumb.service.usage_diagnostics import summarize_diagnostics


def dialogue_usage(store, evidence, conversation_id):
    turns = {
        identifier: body
        for identifier, body, _ in store._repo.list_collection(TURNS, conversation_id=conversation_id)
        if body.get('conversation_id') == conversation_id
    }
    accounting_by_id: dict[str, dict] = {
        identifier: body
        for identifier, body, _ in store._repo.list_collection(
            'dialogue_accounting', conversation_id=conversation_id,
        )
    }
    for turn_id in turns:
        if turn_id not in accounting_by_id:
            loaded = store._repo.load('dialogue_accounting', turn_id)
            if loaded is not None:
                accounting_by_id[turn_id] = loaded[0]
    usage_by_turn, tasks = {}, {}
    unattributed = 0
    for identifier, body in sorted(accounting_by_id.items()):
        if not _owned_accounting(store, conversation_id, identifier, body, turns.get(identifier)):
            unattributed += 1
            continue
        usage_by_turn[identifier] = UsageRecord.from_dict(body['usage'])
        tasks[identifier] = body['task_id']
    report = roll_up(list(usage_by_turn.values())).as_dict()
    report['diagnostics'] = summarize_diagnostics(usage_by_turn, lambda identifier:
        _read_diagnostic(evidence, conversation_id, identifier, tasks[identifier]))
    # A present but unowned receipt is different from a turn with no settlement at this snapshot.
    report['missing_receipt_sessions'] = len(set(turns) - set(accounting_by_id))
    report['unattributed_accounting_records'] = unattributed
    return report


def _owned_accounting(store, conversation_id, identifier, accounting, turn):
    if turn is None or 'task_id' not in accounting:
        return False
    expected = {'conversation_id': conversation_id, 'turn_id': identifier,
                'task_id': accounting['task_id']}
    if not all(_matches_owner(body, expected) for body in (accounting, turn)):
        return False
    runtime = store._repo.load(RUNTIMES, identifier)
    return runtime is not None and _matches_owner(runtime[0], expected)


def _matches_owner(body, expected):
    return all(field in body and body[field] == value for field, value in expected.items())


def _read_diagnostic(evidence, conversation_id, identifier, task_id):
    if evidence is None:
        return None
    try:
        receipt = json.loads(evidence.read_conversation(conversation_id, f'{identifier}-process-result'))
    except (FileNotFoundError, json.JSONDecodeError, UnicodeDecodeError):
        return None
    expected = {'conversation_id': conversation_id, 'dialogue_turn_id': identifier,
                'session_id': identifier, 'task_id': task_id, 'phase': 'result'}
    if not isinstance(receipt, dict) or not _matches_owner(receipt, expected):
        return None
    return receipt.get('usage_diagnostics')
