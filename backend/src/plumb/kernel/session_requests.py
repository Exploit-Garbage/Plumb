"""Assemble executor input and role-specific tools without changing expert contracts."""

import math
import os

from plumb.contracts.executor import CapabilityRequest, FeatureSet, SessionRequest
from plumb.contracts.scope import read_targets
from plumb.contracts.subagent import SUBAGENT_FEATURE
from plumb.executor.observation_policy import restrict_request
from plumb.executor.request_context import project_host_constraints
from plumb.kernel.expert_policy import expert_subagents_enabled
from plumb.kernel.format_recovery import repair_request
from plumb.kernel.input_files import turn_input_items
from plumb.kernel.native_goals import attach_native_goal
from plumb.kernel.session_input import SessionInput
from plumb.kernel.static_audit_shared import STATIC_AUDIT_LIGHT_REQUEST_TIMEOUT_S, is_catalog_static_review

DEFAULT_LEAD_TIMEOUT_S = 480.0
DEFAULT_LEAD_IDLE_TIMEOUT_S = 180.0
DEFAULT_EXPERT_TIMEOUT_S = None
DEFAULT_EXPERT_IDLE_TIMEOUT_S = 600.0
DEFAULT_FORMAT_REPAIR_TIMEOUT_S = 240.0
DEFAULT_FORMAT_REPAIR_IDLE_TIMEOUT_S = 120.0
DEFAULT_SUBSTANTIVE_FINALIZATION_TIMEOUT_S = 300.0
DEFAULT_SUBSTANTIVE_FINALIZATION_IDLE_TIMEOUT_S = 120.0
DEFAULT_SUBSTANTIVE_FINALIZATION_MAX_TOOL_CALLS = 12
MIN_LEAD_TOOL_CALL_BUDGET = 16

SUBSTANTIVE_FINALIZATION_ALLOWED_TOOLS = frozenset({
    'plumb_session_read',
    'plumb_observations',
    'plumb_artifact_submit',
    'plumb_artifact_submit_batch',
})

EXPERT_ROLE_BUDGET_DEFAULTS: dict[str, dict[str, float | int | None]] = {
    'dynamic_prober': {
        'soft_timeout_s': 900.0,
        'timeout_s': 1200.0,
        'max_tool_calls': 120,
        'max_lab_ops': 80,
        'max_stagnation_turns': 8,
    },
    'chain_analyst': {
        'soft_timeout_s': 1800.0,
        'timeout_s': 2400.0,
        'max_tool_calls': 240,
        'max_lab_ops': None,
        'max_stagnation_turns': 12,
        'auto_extend_lease': True,
        'lease_extension_s': 900.0,
        'lease_extension_tool_calls': 120,
        'max_total_timeout_s': 86400.0,
    },
    'poc_author': {
        'soft_timeout_s': 1800.0,
        'timeout_s': 2400.0,
        'max_tool_calls': 160,
        'max_lab_ops': 100,
        'max_stagnation_turns': 10,
    },
    'auth_rce_expert': {
        'soft_timeout_s': 1800.0,
        'timeout_s': 2400.0,
        'max_tool_calls': 160,
        'max_lab_ops': 100,
        'max_stagnation_turns': 10,
    },
    'bypass_tester': {
        'soft_timeout_s': 1800.0,
        'timeout_s': 2400.0,
        'max_tool_calls': 160,
        'max_lab_ops': 100,
        'max_stagnation_turns': 10,
    },
    'unauth_identity_harvester': {
        'soft_timeout_s': 1800.0,
        'timeout_s': 2400.0,
        'max_tool_calls': 160,
        'max_lab_ops': 100,
        'max_stagnation_turns': 10,
    },
    'deployment_engineer': {
        'soft_timeout_s': 1800.0,
        'timeout_s': 2400.0,
        'max_tool_calls': 260,
        'max_lab_ops': 180,
        'max_stagnation_turns': 12,
    },
    'api_extractor': {
        'soft_timeout_s': 2100.0,
        'timeout_s': 3000.0,
        'max_tool_calls': 200,
        'max_lab_ops': 120,
        'max_stagnation_turns': 10,
    },
    'code_restorer': {
        'soft_timeout_s': 2400.0,
        'timeout_s': 3000.0,
        'max_tool_calls': 180,
        'max_lab_ops': 100,
        'max_stagnation_turns': 10,
    },
    'vuln_route_bypass': {
        'soft_timeout_s': 2700.0,
        'timeout_s': 3600.0,
        'max_tool_calls': 200,
        'max_lab_ops': None,
        'max_stagnation_turns': 10,
    },
}
DEFAULT_OTHER_EXPERT_BUDGETS: dict[str, float | int | None] = {
    'soft_timeout_s': 1800.0,
    'timeout_s': 2400.0,
    'max_tool_calls': 200,
    'max_lab_ops': None,
    'max_stagnation_turns': 10,
}


def build_request(kernel, task_id, session_id, directory, taskpack_path, *, prompt,
                  output_schema, targets=(), role='expert', resource_lock_fd=None):
    task = kernel._store.load_task(task_id).record
    inputs = SessionInput(kernel._store, kernel._evidence, task_id, session_id,
                          ids=kernel._ids, clock=kernel._clock)
    input_items = turn_input_items(directory)
    grant = kernel._store._repo.load('task_capabilities', task_id)
    capability = (CapabilityRequest(transport='app-server', features=FeatureSet(required=('images',)))
                  if input_items else None)
    cfg = getattr(kernel._host_tools, 'config', None)
    req_timeout = _request_timeout(kernel._store, session_id, role=role, config=cfg)
    req_idle_timeout = _request_idle_timeout(kernel._store, session_id, role=role, config=cfg)
    expert_budgets = expert_execution_budgets(kernel._store, session_id, role=role, config=cfg)
    if 'timeout_s' in expert_budgets:
        req_timeout = expert_budgets['timeout_s']
    request = restrict_request(SessionRequest(
        task_id=task_id, session_dir=str(directory), taskpack_path=str(taskpack_path),
        prompt=inputs.prompt(prompt), output_schema=output_schema, scope=task.scope, role=role,
        allowed_read_roots=_read_roots(directory, role, targets, task.read_roots),
        timeout_s=req_timeout,
        soft_timeout_s=expert_budgets.get('soft_timeout_s'),
        idle_timeout_s=req_idle_timeout,
        max_tool_calls=expert_budgets.get('max_tool_calls'),
        max_lab_ops=expert_budgets.get('max_lab_ops'),
        max_stagnation_turns=expert_budgets.get('max_stagnation_turns'),
        auto_extend_lease=bool(expert_budgets.get('auto_extend_lease', False)),
        lease_extension_s=float(expert_budgets.get('lease_extension_s', 900.0)),
        lease_extension_tool_calls=int(expert_budgets.get('lease_extension_tool_calls', 120)),
        max_total_timeout_s=float(expert_budgets.get('max_total_timeout_s', 86400.0)),
        token_limit=None, cost_limit_usd=None,
        is_cancelled=lambda: kernel._session_cancelled(task_id, session_id),
        resource_lock_fd=resource_lock_fd, input_items=input_items, capability_request=capability,
        network_access=bool(grant and grant[0].get('network_access')),
        lab_observation_mode=bool(task.lab_observation or grant and grant[0].get('lab_observation')),
        **(inputs.fields() if role in ('expert', 'lead') else {}),
    ))
    request = project_host_constraints(request, getattr(kernel._host_tools, 'config', None))
    session = kernel._store.load_session(session_id).record
    request = _restrict_review_request(kernel._store, session, request)
    if session.repair_of_session_id:
        repaired = repair_request(kernel._store, kernel._evidence, session, request)
        return _attach_substantive_finalization_tools(kernel, session, repaired)
    return _attach_tools(kernel, session, request)


def _restrict_review_request(store, session, request):
    from dataclasses import replace
    from plumb.kernel.goal_review import is_goal_review, restrict_request as goal_request
    from plumb.kernel.limited_report import request_for_work

    if session.role != 'expert' or not session.work_order_id:
        return request
    work = store.load_work_order(session.work_order_id).record
    if is_goal_review(work):
        return goal_request(request)
    if request_for_work(store, work):
        return replace(request, network_access=False, documentation_search=False)
    return request


def _attach_substantive_finalization_tools(kernel, session, request):
    from dataclasses import replace as dc_replace

    if not getattr(request, 'finalization_only', False):
        return request
    bounded = dc_replace(
        request,
        timeout_s=DEFAULT_SUBSTANTIVE_FINALIZATION_TIMEOUT_S,
        soft_timeout_s=None,
        idle_timeout_s=DEFAULT_SUBSTANTIVE_FINALIZATION_IDLE_TIMEOUT_S,
        max_tool_calls=DEFAULT_SUBSTANTIVE_FINALIZATION_MAX_TOOL_CALLS,
        max_lab_ops=0,
        max_stagnation_turns=None,
    )
    if not bounded.dynamic_tools:
        return bounded

    def _call_finalization_tool(name, args, call_id):
        if bounded.role != 'expert' or name not in SUBSTANTIVE_FINALIZATION_ALLOWED_TOOLS:
            expected = 'plan/v1 JSON' if bounded.role == 'lead' else 'final Delivery JSON'
            return {
                'status': 'blocked',
                'error_kind': 'finalization_tool_restricted',
                'error': (
                    f'Tool {name!r} is disabled during substantive_finalization; '
                    'only read-only evidence verification and same-delivery artifact staging '
                    f'are permitted. Emit your {expected} directly from already recorded evidence.'
                ),
                'simulation': True,
            }
        if kernel._host_tools is None:
            return {
                'status': 'blocked',
                'error_kind': 'host_tools_unavailable',
                'error': 'Host tools are not attached for this session.',
                'simulation': True,
            }
        return kernel._host_tools.call(bounded, name, args, call_id)

    return dc_replace(bounded, call_tool=_call_finalization_tool)


def attach_subagents_capability(
    request: SessionRequest,
    *,
    enabled: bool,
    supports_host_tools: bool,
    repair_or_review: bool = False,
) -> SessionRequest:
    """Attach native ``subagents`` capability when declared by expert policy and safe for this mode.

    Excluded for non-experts, repairs, exit reviews, delivery repairs, lab observation mode,
    finalization-only turns, non-host-tool executors, and incompatible profiles (dialogue/lead/format_repair).
    """
    from dataclasses import replace as dc_replace

    if (
        not enabled
        or not supports_host_tools
        or repair_or_review
        or request.role != 'expert'
        or request.lab_observation_mode
        or getattr(request, 'finalization_only', False)
        or request.tool_profile in ('format_repair', 'lead', 'dialogue')
    ):
        return request
    capability = request.capability_request or CapabilityRequest()
    features = capability.features
    required = features.required
    if SUBAGENT_FEATURE not in required:
        required = (*required, SUBAGENT_FEATURE)
    updated_features = FeatureSet(
        required=required,
        optional=features.optional,
        parameters=features.parameters,
    )
    return dc_replace(
        request,
        capability_request=dc_replace(
            capability,
            transport=capability.transport or 'app-server',
            features=updated_features,
        ),
    )


def _session_subagents_enabled(kernel, session, request) -> bool:
    if expert_subagents_enabled(request.session_dir):
        return True
    agents_file = os.path.join(request.session_dir, 'AGENTS.md')
    if os.path.isfile(agents_file):
        return False
    stored_work = kernel._store.load_work_order(session.work_order_id) if session.work_order_id else None
    if stored_work is None:
        return False
    expert_id = stored_work.record.expert_id
    mount_report = getattr(kernel, 'mount_report', None)
    if not callable(mount_report):
        return False
    try:
        report = mount_report(task_id=session.task_id)
    except Exception:
        return False
    entries = report.get('experts', ()) if isinstance(report, dict) else ()
    for entry in entries:
        if isinstance(entry, dict) and entry.get('expert_id') == expert_id and entry.get('path'):
            return expert_subagents_enabled(entry['path'])
    return False


def _attach_tools(kernel, session, request):
    from dataclasses import replace as dc_replace
    from plumb.workflow.conductor.impact_tools import attach as attach_impact
    from plumb.workflow.conductor.wait_classification import attach as attach_wait_classification
    from plumb.service.research_timing_tools import attach as attach_timing

    cfg = getattr(kernel._host_tools, 'config', None)
    request = kernel._attach_tools(request)
    request = attach_impact(request, kernel, session.session_id)
    request = attach_wait_classification(request, kernel, session.session_id)
    if _lead_timing_qualification_enabled(config=cfg):
        request = attach_timing(request, kernel, session.session_id)
    elif request.role == 'lead' and request.max_tool_calls is None:
        wait_candidates = _pending_wait_candidate_count(kernel._store, request.task_id)
        request = dc_replace(
            request,
            max_tool_calls=max(MIN_LEAD_TOOL_CALL_BUDGET, 12 + 2 * wait_candidates),
        )
    stored_work = kernel._store.load_work_order(session.work_order_id) if session.work_order_id else None
    work = stored_work.record if stored_work is not None else None
    from plumb.kernel.limited_report import request_for_work

    from plumb.kernel.goal_review import is_goal_review

    if work is not None and (request_for_work(kernel._store, work) or is_goal_review(work)):
        return request  # Frozen reporting cannot open a native research goal or subagents.
    repair_or_review = bool(
        session.repair_of_session_id
        or (work is not None and (
            work.exit_review_for
            or getattr(work, 'acceptance_scope', 'research') == 'delivery_repair'
            or work.expert_id.startswith('review_')
            or work.research_stage.endswith(':challenge')
        ))
    )
    supports_host_tools = bool(getattr(getattr(kernel, '_executor', None), 'supports_host_tools', False))
    request = attach_subagents_capability(
        request,
        enabled=(not repair_or_review and _session_subagents_enabled(kernel, session, request)),
        supports_host_tools=supports_host_tools,
        repair_or_review=repair_or_review,
    )
    return attach_native_goal(kernel._store, session, request, work=work)


def _read_roots(directory, role, targets, authorized):
    roots = [str(directory)]
    if role == 'expert':
        roots.extend(str((directory / name).resolve()) for name in ('docs', 'common')
                     if (directory / name).exists())
        roots.extend(read_targets(targets, authorized))
    return tuple(roots)



def _parse_positive_timeout(value) -> float | None:
    if value is None or isinstance(value, bool):
        return None
    try:
        parsed = float(value)
    except (TypeError, ValueError):
        return None
    return parsed if math.isfinite(parsed) and parsed > 0 else None


def _parse_budget_override(value, *, as_int: bool = False) -> tuple[bool, float | int | None]:
    """Parse an optional budget override where ``0`` explicitly disables the limit."""
    if value is None or isinstance(value, bool):
        return False, None
    if isinstance(value, str) and not value.strip():
        return False, None
    try:
        parsed = float(value)
    except (TypeError, ValueError):
        return False, None
    if not math.isfinite(parsed) or parsed < 0:
        return False, None
    if parsed == 0:
        return True, None
    if as_int:
        ival = int(parsed)
        return (True, ival) if ival > 0 else (True, None)
    return True, parsed


def _resolve_budget_override(config, attr_name: str, env_name: str, *, as_int: bool = False) -> tuple[bool, float | int | None]:
    if config is not None:
        for candidate in (
            getattr(config, attr_name, None),
            (config.research.get(attr_name)
             if isinstance(getattr(config, 'research', None), dict) else None),
            (config.scheduling.get(attr_name)
             if isinstance(getattr(config, 'scheduling', None), dict) else None),
        ):
            found, val = _parse_budget_override(candidate, as_int=as_int)
            if found:
                return True, val
        cfg_env = getattr(config, 'environ', None)
        if isinstance(cfg_env, dict):
            found, val = _parse_budget_override(cfg_env.get(env_name), as_int=as_int)
            if found:
                return True, val
    return _parse_budget_override(os.environ.get(env_name), as_int=as_int)


def expert_execution_budgets(store, session_id, *, role=None, config=None) -> dict[str, float | int | None]:
    """Resolve per-role execution-slice, tool-call, lab-op, and stagnation guardrails for experts."""
    session = store.load_session(session_id).record
    effective_role = role or getattr(session, 'role', '')
    if getattr(session, 'repair_of_session_id', None) or effective_role != 'expert':
        return {}
    work = store.load_work_order(session.work_order_id)
    if work is None or is_catalog_static_review(work.record):
        return {}
    defaults = dict(EXPERT_ROLE_BUDGET_DEFAULTS.get(work.record.expert_id, DEFAULT_OTHER_EXPERT_BUDGETS))

    soft_overridden, soft_val = _resolve_budget_override(
        config, 'expert_soft_timeout_s', 'PLUMB_EXPERT_SOFT_TIMEOUT_S', as_int=False,
    )
    hard_overridden, hard_val = _resolve_budget_override(
        config, 'expert_timeout_s', 'PLUMB_EXPERT_TIMEOUT_S', as_int=False,
    )
    calls_overridden, calls_val = _resolve_budget_override(
        config, 'expert_max_tool_calls', 'PLUMB_EXPERT_MAX_TOOL_CALLS', as_int=True,
    )
    lab_overridden, lab_val = _resolve_budget_override(
        config, 'expert_max_lab_ops', 'PLUMB_EXPERT_MAX_LAB_OPS', as_int=True,
    )
    stag_overridden, stag_val = _resolve_budget_override(
        config, 'expert_max_stagnation_turns', 'PLUMB_EXPERT_MAX_STAGNATION_TURNS', as_int=True,
    )

    if soft_overridden:
        defaults['soft_timeout_s'] = soft_val
    if hard_overridden:
        defaults['timeout_s'] = hard_val
    if calls_overridden:
        defaults['max_tool_calls'] = calls_val
    if lab_overridden:
        defaults['max_lab_ops'] = lab_val
    if stag_overridden:
        defaults['max_stagnation_turns'] = stag_val

    if (
        not soft_overridden
        and defaults['timeout_s'] is not None
        and defaults['soft_timeout_s'] is not None
        and defaults['soft_timeout_s'] >= defaults['timeout_s']
    ):
        defaults['soft_timeout_s'] = max(1.0, round(defaults['timeout_s'] * 0.75, 3))
    return defaults


def _lead_timeout_s(config=None) -> float:
    if config is not None:
        for candidate in (
            getattr(config, 'lead_timeout_s', None),
            (config.research.get('lead_timeout_s')
             if isinstance(getattr(config, 'research', None), dict) else None),
            (config.scheduling.get('lead_timeout_s')
             if isinstance(getattr(config, 'scheduling', None), dict) else None),
        ):
            if (parsed := _parse_positive_timeout(candidate)) is not None:
                return parsed
        cfg_env = getattr(config, 'environ', None)
        if isinstance(cfg_env, dict):
            if (parsed := _parse_positive_timeout(cfg_env.get('PLUMB_LEAD_TIMEOUT_S'))) is not None:
                return parsed
    if (parsed := _parse_positive_timeout(os.environ.get('PLUMB_LEAD_TIMEOUT_S'))) is not None:
        return parsed
    return DEFAULT_LEAD_TIMEOUT_S


def _is_tool_free_repair_session(store, session) -> bool:
    if not getattr(session, 'repair_of_session_id', None):
        return False
    loaded = store._repo.load('delivery_formats', session.logical_delivery_id)
    if not loaded or not isinstance(loaded[0], dict):
        return False
    return loaded[0].get('mode') != 'substantive_finalization'


def _expert_timeout_s(config=None) -> float | None:
    if config is not None:
        for candidate in (
            getattr(config, 'expert_timeout_s', None),
            (config.research.get('expert_timeout_s')
             if isinstance(getattr(config, 'research', None), dict) else None),
            (config.scheduling.get('expert_timeout_s')
             if isinstance(getattr(config, 'scheduling', None), dict) else None),
        ):
            if (parsed := _parse_positive_timeout(candidate)) is not None:
                return parsed
        cfg_env = getattr(config, 'environ', None)
        if isinstance(cfg_env, dict):
            if (parsed := _parse_positive_timeout(cfg_env.get('PLUMB_EXPERT_TIMEOUT_S'))) is not None:
                return parsed
    if (parsed := _parse_positive_timeout(os.environ.get('PLUMB_EXPERT_TIMEOUT_S'))) is not None:
        return parsed
    return DEFAULT_EXPERT_TIMEOUT_S


def _expert_idle_timeout_s(config=None) -> float:
    if config is not None:
        for candidate in (
            getattr(config, 'expert_idle_timeout_s', None),
            (config.research.get('expert_idle_timeout_s')
             if isinstance(getattr(config, 'research', None), dict) else None),
            (config.scheduling.get('expert_idle_timeout_s')
             if isinstance(getattr(config, 'scheduling', None), dict) else None),
        ):
            if (parsed := _parse_positive_timeout(candidate)) is not None:
                return parsed
        cfg_env = getattr(config, 'environ', None)
        if isinstance(cfg_env, dict):
            if (parsed := _parse_positive_timeout(cfg_env.get('PLUMB_EXPERT_IDLE_TIMEOUT_S'))) is not None:
                return parsed
    if (parsed := _parse_positive_timeout(os.environ.get('PLUMB_EXPERT_IDLE_TIMEOUT_S'))) is not None:
        return parsed
    return DEFAULT_EXPERT_IDLE_TIMEOUT_S


def _request_timeout(store, session_id, *, role=None, config=None):
    session = store.load_session(session_id).record
    effective_role = role or getattr(session, 'role', '')
    if _is_tool_free_repair_session(store, session):
        return DEFAULT_FORMAT_REPAIR_TIMEOUT_S
    # Lead sessions use session_id as their logical work identity and intentionally have
    # no work_orders row. Bound them with a finite wall-clock timeout so stalled turns
    # interrupt cleanly instead of deadlocking the coordinator.
    work = store.load_work_order(session.work_order_id)
    if work is None:
        return _lead_timeout_s(config=config) if effective_role == 'lead' else None
    if is_catalog_static_review(work.record):
        return STATIC_AUDIT_LIGHT_REQUEST_TIMEOUT_S
    if effective_role == 'lead':
        return _lead_timeout_s(config=config)
    if effective_role == 'expert':
        return _expert_timeout_s(config=config)
    return None


def _lead_idle_timeout_s(config=None) -> float:
    if config is not None:
        for candidate in (
            getattr(config, 'lead_idle_timeout_s', None),
            (config.research.get('lead_idle_timeout_s')
             if isinstance(getattr(config, 'research', None), dict) else None),
            (config.scheduling.get('lead_idle_timeout_s')
             if isinstance(getattr(config, 'scheduling', None), dict) else None),
        ):
            if (parsed := _parse_positive_timeout(candidate)) is not None:
                return parsed
        cfg_env = getattr(config, 'environ', None)
        if isinstance(cfg_env, dict):
            if (parsed := _parse_positive_timeout(cfg_env.get('PLUMB_LEAD_IDLE_TIMEOUT_S'))) is not None:
                return parsed
    if (parsed := _parse_positive_timeout(os.environ.get('PLUMB_LEAD_IDLE_TIMEOUT_S'))) is not None:
        return parsed
    return DEFAULT_LEAD_IDLE_TIMEOUT_S


def _request_idle_timeout(store, session_id, *, role=None, config=None) -> float | None:
    session = store.load_session(session_id).record
    effective_role = role or getattr(session, 'role', '')
    if _is_tool_free_repair_session(store, session):
        return DEFAULT_FORMAT_REPAIR_IDLE_TIMEOUT_S
    work = store.load_work_order(session.work_order_id)
    if work is not None and is_catalog_static_review(work.record):
        return None
    if effective_role == 'lead':
        return _lead_idle_timeout_s(config=config)
    if effective_role == 'expert' and work is not None:
        return _expert_idle_timeout_s(config=config)
    return None


def _lead_timing_qualification_enabled(config=None) -> bool:
    raw = None
    if config is not None:
        cfg_env = getattr(config, 'environ', None)
        if isinstance(cfg_env, dict) and 'PLUMB_LEAD_TIMING_QUALIFICATION' in cfg_env:
            raw = cfg_env.get('PLUMB_LEAD_TIMING_QUALIFICATION')
        elif isinstance(getattr(config, 'research', None), dict) and 'lead_timing_qualification' in config.research:
            raw = config.research.get('lead_timing_qualification')
    if raw is None:
        raw = os.environ.get('PLUMB_LEAD_TIMING_QUALIFICATION')
    if isinstance(raw, bool):
        return raw
    return str(raw or '').strip().lower() in ('1', 'true', 'yes', 'on')


def _pending_wait_candidate_count(store, task_id: str | None) -> int:
    if not task_id or not hasattr(store, '_repo'):
        return 0
    try:
        from plumb.workflow.conductor.wait_classification import unclassified_requests

        return len(unclassified_requests(store, task_id))
    except Exception:
        return 0
