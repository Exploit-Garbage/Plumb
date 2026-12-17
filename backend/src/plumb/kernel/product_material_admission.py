"""Reject unavailable product inputs before allocating a consumer's session."""

from plumb.kernel.product_material_index import (
    _read_consumer_index, requires_product_material_index,
    requires_static_analysis_baselines, static_analysis_baseline_problem,
)
from plumb.kernel.session_context import shares_history
from plumb.kernel.static_audit_admission import bind_claim_inputs
from plumb.kernel.material_input_contract import (
    PORT_INPUTS, PORT_STATIC_BRIDGE, material_input_mode, resolve_material_inputs,
)
from plumb.kernel.material_input_state import MaterialInputProblem, block_material_input
from plumb.persistence.write_gate import RepositoryBusy


def bind_product_material_inputs(store, evidence, ids, stored):
    from plumb.contracts.io_registry import EXPERT_IO_REGISTRY

    work = stored.record
    mode = material_input_mode(store, work)
    port_mode = mode in (PORT_INPUTS, PORT_STATIC_BRIDGE)
    if port_mode and work.expert_id in EXPERT_IO_REGISTRY and not work.exit_review_for:
        _bound, missing = resolve_material_inputs(store, work)
        if missing:
            _block_port_inputs(store, ids, stored, missing)
            return None
    if port_mode:
        return work
    work = bind_claim_inputs(store, evidence, ids, stored)
    if work is None or work.artifact_contract.get('static_audit', {}).get('materials_index_ref'):
        return work  # The static binder already checked and froze this consumer's inputs.
    if work.research_stage.startswith('dag:'):
        return work
    if not shares_history(work, store) or not requires_product_material_index(work):
        return work
    try:
        document, _ = _read_consumer_index(work, store)
        if requires_static_analysis_baselines(work):
            if problem := static_analysis_baseline_problem(document):
                raise ValueError(problem)
    except (RepositoryBusy, InterruptedError):
        raise
    except (OSError, ValueError) as error:
        reason = f'Product research inputs are unavailable: {error}'
        block_material_input(store, ids, stored, kind='product_material_inputs_blocked',
                             waiting_for='product_materials_unavailable', reason=reason, problem=error)
        return None
    return work


def _block_port_inputs(store, ids, stored, missing):
    from plumb.kernel.material_input_state import INFLIGHT_STATIC_WAIT

    if len(missing) == 1 and missing[0].startswith(INFLIGHT_STATIC_WAIT + ':'):
        reason = missing[0]
        problem = MaterialInputProblem(
            reason,
            code=INFLIGHT_STATIC_WAIT,
            condition_refs=[{'kind': 'inflight_static_audit', 'requirement': reason}],
            resume_condition='Automatically resumes once all in-flight static audit work orders settle.',
        )
        block_material_input(
            store, ids, stored, kind='port_inputs_blocked',
            waiting_for=INFLIGHT_STATIC_WAIT, reason=reason, problem=problem, status='waiting',
        )
        return
    reason = 'PortBus required inputs are unavailable: ' + '; '.join(missing)
    problem = MaterialInputProblem(reason, code='required_port_input_unavailable',
        condition_refs=[{'kind': 'port_input', 'requirement': item} for item in missing],
        resume_condition='Publish or select accepted inputs satisfying these exact requirements: ' + '; '.join(missing))
    block_material_input(store, ids, stored, kind='port_inputs_blocked',
                         waiting_for='port_inputs_unavailable', reason=reason, problem=problem)
