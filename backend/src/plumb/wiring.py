"""Top-level composition root wiring workflow/service adapters into Kernel K ports."""

from plumb.kernel.orchestration_ports import (
    KernelOrchestrationPorts,
    is_orchestration_wired,
    register_orchestration_ports,
)


def ensure_default_wiring() -> None:
    if is_orchestration_wired():
        return
    from plumb.service import environment_changes as _env_changes
    from plumb.service import environment_hold_settlement as _hold_settlement
    from plumb.service import research_timing_tools as _timing_tools
    from plumb.workflow import environment as _env_workflow
    from plumb.workflow.conductor import impact as _impact
    from plumb.workflow.conductor import impact_tools as _impact_tools
    from plumb.workflow.conductor import wait_classification as _wait_cls

    def _attach_lead_tools(request, kernel, session_id, *, attach_timing: bool = False):
        req = _impact_tools.attach(request, kernel, session_id)
        req = _wait_cls.attach(req, kernel, session_id)
        if attach_timing:
            req = _timing_tools.attach(req, kernel, session_id)
        return req

    def _bind(mod, attr):
        return lambda *args, **kwargs: getattr(mod, attr)(*args, **kwargs)

    register_orchestration_ports(KernelOrchestrationPorts(
        active_holds=_bind(_env_changes, 'active_holds'),
        hold_activity=_bind(_env_changes, 'hold_activity'),
        consumer_cleanup_reason=_bind(_env_changes, '_consumer_cleanup_reason'),
        release_finished_holds=_bind(_env_changes, 'release_finished_holds'),
        reconcile_holds=_bind(_hold_settlement, 'reconcile_holds'),
        repair_session_held=_bind(_env_changes, 'repair_session_held'),
        repair_hold_refusal=_bind(_env_changes, 'repair_hold_refusal'),
        checkpoint_wait=_bind(_env_workflow, 'checkpoint_wait'),
        ensure_preparation=_bind(_env_workflow, 'ensure_preparation'),
        delivery_problem=_bind(_env_workflow, 'delivery_problem'),
        dispatch_guard=_bind(_impact, 'dispatch_guard'),
        attach_lead_tools=_attach_lead_tools,
    ))
