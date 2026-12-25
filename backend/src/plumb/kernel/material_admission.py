"""Dispatch analysis from declared readable representations, not a global material-ready bit."""

from dataclasses import replace

from plumb.contracts.host_tools import grant_for
from plumb.contracts.environment import DYNAMIC_EXPERTS
from plumb.contracts.deployment_policy import lead_managed
from plumb.contracts.material_requirement import material_requirements
from plumb.contracts.prerequisite import PHASE
from plumb.kernel.review_scope import assigned_evidence_review

# These existing roles can develop a preparation plan; tools still execute only under host grants.
PREPARATION_AUTHORS = frozenset({'predeploy_planner', 'env_doctor', 'code_restorer', 'extractor'})


def dynamic_binding_problem(proposal):
    """Require dynamic orders to name their point/candidate inputs explicitly.

    Point ids written in narrative goal text are not dispatch inputs. A new dynamic verifier
    proposal must bind at least one accepted point/candidate package through targets, a material
    requirement, or a dependency; this is language-, framework- and product-neutral.
    """
    # Reuse and replacement inherit stored frozen contracts; only new dynamic work is admitted here.
    if (proposal.work_order_id or proposal.replacement_of or proposal.replacement_reason
            or proposal.rebind_dependents):
        return ''
    if proposal.profile_id not in DYNAMIC_EXPERTS:
        return ''
    if proposal.targets or proposal.material_requirements or proposal.depends_on:
        return ''
    return (f'{proposal.profile_id} proposals require explicit candidate/point inputs via targets, '
            'material_requirements, or depends_on; point IDs in goal text are not inputs.')


def proposal_material_problem(store, task_id, proposal, *, immutable_inputs=False):
    from plumb.contracts.io_registry import PortType
    from plumb.kernel.port_bus import list_packets
    from plumb.kernel.port_publication import has_port_bus
    from plumb.kernel.prerequisites import requirement_problem
    from plumb.kernel.research_contract import enabled

    kind = proposal.production_kind
    adaptive = lead_managed(grant_for(store, task_id))
    port_bus_active = has_port_bus(store, task_id)
    if kind not in ('', 'analysis', 'preparation_plan', 'material_conversion'):
        return 'Unknown production_kind.'
    if kind == 'material_conversion':
        return 'Experts cannot execute material_conversion; request a supported fixed host preparation action.'
    if not adaptive and kind == 'preparation_plan' and proposal.profile_id not in PREPARATION_AUTHORS:
        return 'This expert has no preparation-plan dispatch capability.'
    if immutable_inputs and proposal.material_requirements:
        return 'Fixed artifact research preserves its assigned original inputs; preparation cannot expand them.'
    has_port_candidates = port_bus_active and bool(
        list_packets(store, task_id, port_type=PortType.STATIC_CANDIDATE_BUNDLE)
    )
    if not has_port_candidates and (reason := dynamic_binding_problem(proposal)):
        return reason
    try:
        material_requirements(proposal.material_requirements, proposal.acceptance)
    except ValueError as error:
        return str(error)
    for requirement in proposal.material_requirements:
        if enabled(store, task_id) and 'access' not in requirement:
            return 'Choose material access explicitly: direct original files, observed content, or complete representation.'
        if problem := requirement_problem(store, task_id, requirement, check_available=True,
                                          targets=proposal.targets):
            return problem
        if requirement.get('replaces_dependency') and not proposal.replacement_of:
            return 'replaces_dependency requires an explicit replacement_of work order.'
    if (not adaptive and not port_bus_active and not proposal.work_order_id and _remote(store, task_id)
            and proposal.purpose == 'static' and kind != 'preparation_plan' and not proposal.material_requirements):
        return ('Static analysis requires source_scope/representation/coverage bound to verified source_refs '
                'or an executable prerequisite request; material_ready alone is insufficient.')
    return ''


def capability_problem(store, work):
    from plumb.kernel.port_publication import has_port_bus

    if work.exit_review_for or work.parent_delivery or work.operation == 'execute_fixture':
        return ''
    if work.production_kind == 'material_conversion':
        return 'capability_missing: machine material conversion requires a fixed host action.'
    if lead_managed(grant_for(store, work.task_id)) or has_port_bus(store, work.task_id):
        return ''
    if work.production_kind == 'preparation_plan':
        return '' if work.expert_id in PREPARATION_AUTHORS else 'capability_missing: role cannot prepare material plans.'
    if not _remote(store, work.task_id) or (work.research_stage and not work.research_stage.startswith('lab:')):
        return ''
    if work.research_stage == 'lab:static' and not work.material_requirements and not work.inputs:
        return ('capability_unconfirmed: this legacy static contract has no frozen readable material requirements; '
                'an explicit replacement must bind the required source scope and representation.')
    if work.expert_id == 'code_restorer' and not any(
            row['representation'] == 'source_text' for row in work.material_requirements):
        return ('capability_missing: code_restorer is not a converter executor. Use a preparation_plan '
                'with a supported host conversion, then bind its verified derived source_text.')
    return ''


def bind_prepared_inputs(store, work):
    if assigned_evidence_review(store, work) or work.research_stage == PHASE:
        return work
    from plumb.kernel.prerequisites import consumer_inputs

    # Supplemental receipts are readable dependencies, never additions to the frozen
    # source/product originals used by research citation and exit-gate checks.
    return replace(work, dependency_inputs=tuple(dict.fromkeys(
        (*work.dependency_inputs, *consumer_inputs(store, work)))))


def _remote(store, task_id):
    grant = grant_for(store, task_id) or {}
    return bool(grant.get('remote_target') or grant.get('environment_workflow'))
