"""Task capabilities support Lead decisions without prescribing an environment workflow."""

from plumb.contracts.prerequisite import PHASE

READ_TOOLS = frozenset({
    'plumb_lab_inspect', 'plumb_lab_read', 'plumb_lab_material', 'plumb_observations',
    'plumb_session_read', 'plumb_docs_read', 'plumb_exposure_count',
    'plumb_captcha_create', 'plumb_captcha_result',
})
MUTATING_TOOLS = frozenset({'plumb_lab_run', 'plumb_lab_prepare', 'plumb_lab_upload',
                           'plumb_lab_stage_capability', 'plumb_lab_process'})


def tool_names(grant, work):
    if work.exit_review_for or work.parent_delivery:
        return {'plumb_session_read'}
    names = set(READ_TOOLS)
    if work.research_stage == PHASE:
        # A helper is authorized for its assigned fixed action, not an arbitrary command.
        names.add('plumb_prerequisite_execute')
    else:
        names |= MUTATING_TOOLS | {'plumb_lab_verify', 'plumb_environment_record',
                                  'plumb_prerequisite_request'}
        if getattr(work, 'expert_id', '').startswith('vuln_'):
            # Pure static vulnerability auditors must not invoke live target readiness probes.
            names.discard('plumb_lab_verify')
    return names


def documentation_allowed(work):
    return not (work.exit_review_for or work.parent_delivery)


INSTRUCTIONS = (
    'The user goal and authorization define this task. The Lead chooses necessary experts, '
    'work methods, explicit dependencies and execution order from observed facts. An authorized '
    'laboratory node is an available capability, not a requirement to deploy a product. '
    'Use an existing environment when it satisfies the goal; request preparation, installation '
    'or repair when needed. There is no host-mandated predeployment expert chain. '
    'Reuse this task\'s original receipts and applicable supplied installation configuration; '
    'confirm exact discovered paths and file types before using packages, drivers or configuration. '
    'Other-task material is usable only when explicitly supplied and authorized, never by '
    'automatically searching another task\'s private files. Historical success guides reuse '
    'but does not establish current readiness. '
    'The read/research label and profile method labels do not reduce task-authorized tools. '
    'The user goal and task authorization govern execution; preserve each expert artifact '
    'requirements and independent acceptance. A work order cannot expand authorized targets. '
    'Environment records are optional evidence-backed observations and plans, not permission '
    'checkpoints. Their stage labels do not require a preceding record or unlock other experts. '
    'Use the actual host observation IDs; record unknown facts and limitations honestly. '
    'A successful fixed diagnostic is a point-in-time observation, not current service readiness. '
    'Request another diagnostic explicitly when the work needs a fresh observation. '
    'Known material transformations still require valid authorized source evidence. '
    'When runtime verification is needed, pass the observed service/ports/health specification '
    'to plumb_lab_verify; an already registered deployment_spec must match. The fixed probe '
    'records only what it can actually verify and does not replace product functional acceptance. '
    'Installing a package, a running carrier, an empty database, HTTP 200 alone, a plan or '
    'a model checkpoint never proves the '
    'target product is ready or the research goal is accepted.'
)
