"""Judge only observations made by the production goal fixture; missing evidence stays unknown."""

from plumb.contracts.budget import Budget
from plumb.contracts.delivery import Delivery
from plumb.executor.native_goal_acceptance import summarize_rollout
from plumb.executor.native_goal_fixture import TASK_ID, EVIDENCE_ID
from plumb.executor.output_schema import provider_output_schema_mode, resolve_wire_output_schema
from plumb.executor.tool_profiles import inspect_catalog
from plumb.executor.tool_contracts import declared_shapes, observed_shapes, schema_shape
from plumb.kernel.delivery_identity import normalize_delivery_output
from plumb.kernel.gates import gate_delivery
from plumb.kernel.ledger import BudgetLedger
from plumb.service.tool_arguments import validate_arguments


def passed(receipt, name, condition, **facts):
    receipt['checks'][name] = {'status': 'passed' if condition else 'unobserved', **facts}


def collect_checks(fixture, observer, receipt):
    events = fixture.events
    automatic = [e for e in events if e['phase'] == 'native-goal-turn' and e['event'] == 'completed'
                 and e['automatic'] and e['stage'] == 'research' and e['status'] == 'completed']
    passed(receipt, 'automatic_turn', {e['run'] for e in automatic} == {1, 2},
           completed_turns=len(automatic))
    finalizing = [e for e in events if e['phase'] == 'native-goal-finalizing']
    final = [e for e in events if e['phase'] == 'native-goal-turn' and e['event'] == 'completed'
             and e['stage'] == 'delivery' and e['status'] == 'completed' and not e['automatic']]
    provider = fixture.options.get('provider')
    schema_mode = provider_output_schema_mode(provider)
    expected_wire = resolve_wire_output_schema(fixture.schema, mode=schema_mode)
    if schema_mode == 'prompt_only':
        schema_observed = False
        wire_schema_contract_met = not any(
            isinstance(fmt, dict) and (fmt.get('type') == 'json_schema' or 'schema' in fmt)
            for row in observer.request_shapes
            if (fmt := row.get('output_format'))
        )
    else:
        schema_observed = bool(
            expected_wire is not None
            and any(row['output_format'].get('schema') == schema_shape(expected_wire)
                    for row in observer.request_shapes if row.get('output_format'))
        )
        wire_schema_contract_met = schema_observed
    passed(receipt, 'host_finalization', bool(finalizing and final and wire_schema_contract_met),
           reasons=[e['reason'] for e in finalizing],
           output_schema_mode=schema_mode,
           delivery_schema_observed=schema_observed)
    _delivery_check(fixture, receipt)
    _contexts(fixture, receipt)
    _usage_resume(events, receipt)
    _catalog(observer, fixture, receipt)
    started = [e for e in events if e['phase'] == 'spawned']
    finished = [e for e in events if e['phase'] == 'finished']
    goals = [e for e in events if e['phase'] == 'native-goal']
    clean = (bool(started) and len(started) == len(finished)
             and all(e.get('cleanup_confirmed') for e in finished)
             and bool(goals) and goals[-1]['action'] == 'cleared' and goals[-1]['cleanup_confirmed']
             and observer.cleanup_confirmed and receipt.get('executor_cleanup_confirmed', True))
    receipt['cleanup_confirmed'] = bool(clean)
    passed(receipt, 'cleanup', clean)


def _delivery_check(fixture, receipt):
    if len(fixture.runs) < 2:
        passed(receipt, 'structured_delivery', False)
        return
    result = fixture.runs[-1]['result']
    valid = result.stop_reason is None and result.output is not None
    disposition = None
    if valid:
        try:
            validate_arguments(fixture.schema, result.output)
            normalized = normalize_delivery_output(result.output, fixture.work, fixture.session)
            delivery = Delivery.from_dict(normalized)
            outcome = gate_delivery(delivery, fixture.work.acceptance, fixture.evidence, TASK_ID,
                BudgetLedger.from_budget(Budget.unbounded()), expected_work_order_id=fixture.work.work_order_id)
            disposition = outcome.disposition
            valid = disposition == 'accepted' and fixture.evidence.exists(TASK_ID, EVIDENCE_ID)
        except (ValueError, KeyError, TypeError):
            valid = False
    passed(receipt, 'structured_delivery', valid, fixture_gate_disposition=disposition,
           product_acceptance=False)


def _contexts(fixture, receipt):
    summaries, valid = [], True
    for run in fixture.runs:
        events = [e for e in fixture.events if e['run'] == run['number']]
        thread = next((e for e in events if e['phase'] == 'native-goal-thread'), None)
        turns = [e['turn_id'] for e in events if e['phase'] == 'native-goal-turn' and e['event'] == 'started']
        if not thread or not thread.get('rollout_path') or not turns:
            valid = False
            continue
        try:
            summary = summarize_rollout(thread['rollout_path'], thread_id=thread['thread_id'],
                turn_ids=tuple(turns), expected_cwd=run['request'].session_dir)
        except (OSError, ValueError):
            valid = False
            continue
        summaries.append(summary)
        network = ('enabled',) if run['request'].network_access else ('restricted', 'disabled')
        valid = valid and all(row['cwd_matches'] and row['permissions_match_reference']
            and row['approval_policy'] == 'never' and row['active_profile_id'] == 'plumb'
            and row['network_policy'] in network
            and row['sandbox_type'] in ('read-only', 'workspace-write', 'write')
            for row in summary['turns'].values())
    passed(receipt, 'automatic_context', bool(summaries) and valid and len(fixture.runs) == 2,
           sessions=summaries)


def _usage_resume(events, receipt):
    paused = next((e for e in events if e['phase'] == 'native-goal' and e['action'] == 'paused'), None)
    restored = next((e for e in events if e['phase'] == 'native-goal-restored'), None)
    goal = paused.get('goal', {}) if paused else {}
    before = goal.get('tokensUsed')
    after = restored.get('tokens_used') if restored else None
    valid = (type(before) is int and before > 0 and type(after) is int and after >= before
             and restored['created_at'] == goal.get('createdAt')
             and restored['goal_status'] == 'paused')
    passed(receipt, 'pause_resume_nonzero_usage', valid, before_tokens=before, after_tokens=after,
           same_goal=bool(restored and restored.get('created_at') == goal.get('createdAt')))


def _catalog(observer, fixture, receipt):
    expected = {spec['name'] for spec in fixture.tools}
    allowed = expected | {'create_goal', 'get_goal', 'update_goal', 'request_user_input'}
    inspected = [inspect_catalog(c, 'structured', expected) for c in observer.catalogs if c]
    valid = (bool(inspected) and not observer.errors and all(not opaque and set(names) <= allowed
             and expected <= set(names) for names, opaque in inspected)
             and {'runtime_identity', 'external_mcp_absent'} <= {c['check'] for c in fixture.local_checks}
             and all(c['status'] == 'succeeded' for c in fixture.local_checks))
    if fixture.options.get('lab_observation_mode'):
        valid = valid and _observation_catalog(fixture, observer)
    passed(receipt, 'tool_catalog', valid, requests=len(observer.catalogs),
           observer_errors=list(observer.errors), local_checks=fixture.local_checks)


def _observation_catalog(fixture, observer):
    shapes = declared_shapes(fixture.tools)
    observed_runs = {check.get('run') for check in fixture.local_checks
                     if check['check'] == 'lab_observation_fields' and check['status'] == 'succeeded'}
    requests = [run['request'] for run in fixture.runs]
    return (observed_runs == {1, 2} and len(requests) == 2
            and all(request.lab_observation_mode and not request.network_access
                    and not request.documentation_search for request in requests)
            and all(all(observed_shapes(catalog).get(name) == shape for name, shape in shapes.items())
                    for catalog in observer.catalogs if catalog))


def safe_events(events):
    hidden = {'goal', 'tool_contract', 'rollout_path'}
    return [{key: value for key, value in event.items() if key not in hidden} for event in events]
