"""Read the supplied profiles' fixed frontmatter fields without rewriting their bytes."""

from copy import deepcopy
import json
import re
from dataclasses import replace
from pathlib import Path

from plumb.contracts.budget import Budget
from plumb.kernel.goal_review import is_goal_review
from plumb.kernel.static_audit_shared import COVERAGE_UNITS, SEMANTIC_COVERAGE_UNITS


def _resolve_expert_id(entry, frontmatter: str) -> str:
    if isinstance(entry.get('expert_id'), str) and entry['expert_id'].strip():
        return entry['expert_id'].strip()
    match = re.search(r'^expert_id:\s*"([^"]+)"', frontmatter, re.MULTILINE)
    if match:
        return match.group(1).strip()
    return Path(entry['path']).name


def subagents_enabled_in_frontmatter(frontmatter: str) -> bool:
    """Return True when AGENTS.md frontmatter explicitly declares ``subagents: true``."""
    match = re.search(r'^subagents:\s*(true|false)\s*(?:#.*)?$', frontmatter, re.MULTILINE | re.IGNORECASE)
    return bool(match and match.group(1).lower() == 'true')


def expert_subagents_enabled(profile_or_session_dir) -> bool:
    """Safely check whether an expert profile or prepared session directory declares ``subagents: true``."""
    if not profile_or_session_dir:
        return False
    agents_file = Path(profile_or_session_dir) / 'AGENTS.md'
    if not agents_file.is_file():
        return False
    try:
        text = agents_file.read_text(encoding='utf-8')
    except OSError:
        return False
    frontmatter = text.split('---', 2)[1] if text.startswith('---\n') else ''
    return subagents_enabled_in_frontmatter(frontmatter)


def expert_policy(entry):
    if entry.get('host_protocol'):
        from plumb.kernel.goal_review import policy

        return policy()
    text = (Path(entry['path']) / 'AGENTS.md').read_text(encoding='utf-8')
    frontmatter = text.split('---', 2)[1] if text.startswith('---\n') else ''
    gate = _exit_gate(frontmatter)
    static_audit_coverage = _static_audit_coverage(frontmatter)
    from plumb.contracts.io_registry import EXPERT_IO_REGISTRY
    from plumb.kernel.port_gate import declarative_output_contract

    expert_id = _resolve_expert_id(entry, frontmatter)
    artifacts = (
        declarative_output_contract(expert_id)
        if expert_id in EXPERT_IO_REGISTRY
        else {
            'required_paths': [],
            'conditional_paths': [],
            'csv_columns': {},
            'csv_headers': {},
            'json_keys': {},
            'markdown_sections': {},
            'ports': [],
        }
    )

    forbidden = re.search(r'^forbidden:\s*(\[.*\])', frontmatter, re.MULTILINE)
    # Read the Task's mounted profile, so future supply updates cannot change this contract.
    scripts = Path(entry['path']) / 'docs/scripts'
    source = _checker_source(scripts / 'static_audit_check.py')
    if source is None:
        source = _checker_source(Path(entry['path']) / 'scripts/static_audit_check.py')
    dynamic_source = _checker_source(scripts / 'dynamic_verification_check.py')
    if dynamic_source is None:
        dynamic_source = _checker_source(
            Path(entry['path']) / 'scripts/dynamic_verification_check.py')
    return {'acceptance': tuple(item['assert'] for item in gate.get('items', ())),
            'budget': {}, 'exit_gate': gate, 'artifacts': artifacts,
            'profile_path': str(Path(entry['path'])),
            'subagents': subagents_enabled_in_frontmatter(frontmatter),
            'static_audit_checker_source': source,
            'static_audit_coverage': static_audit_coverage,
            'dynamic_verification_checker_source': dynamic_source,
            'forbidden': tuple(json.loads(forbidden.group(1))) if forbidden else ()}


def _checker_source(path):
    return path.read_bytes().decode('utf-8') if path.is_file() else None


_MACHINE_ONLY_INFRA_EXPERTS = frozenset({
    'extractor',
    'code_restorer',
    'api_extractor',
})


def _deployment_business_contract(work):
    return (not work.exit_review_for
            and getattr(work, 'acceptance_scope', 'research') != 'delivery_repair'
            and work.expert_id == 'deployment_engineer')


def _machine_only_infra_contract(work):
    return (not work.exit_review_for
            and work.acceptance_scope != 'delivery_repair'
            and work.expert_id in _MACHINE_ONLY_INFRA_EXPERTS)


def _uses_legacy_static_audit(store, work) -> bool:
    from plumb.kernel.material_input_contract import PORT_INPUTS, material_input_mode

    return material_input_mode(store, work) != PORT_INPUTS


def _legacy_replacement_missing_static_contract(work, policy, *, store=None):
    if (not work.replacement_of or work.exit_review_for or work.parent_delivery
            or work.acceptance_scope == 'delivery_repair' or work.operation != 'research'
            or not work.expert_id.startswith('vuln_') or work.status != 'pending'
            or work.attempts != 0):
        return False
    if not _uses_legacy_static_audit(store, work):
        return False
    if work.artifact_contract.get('static_audit', {}).get('schema'):
        return False
    return bool(policy.get('static_audit_checker_source'))


def bind_exit_gate(work, policy, *, store=None, evidence=None):
    if is_goal_review(work) or work.operation not in ('read', 'research'):
        return work
    work = _rebase_replacement_static_audit(work, policy, store=store, evidence=evidence)
    if _deployment_business_contract(work) or _machine_only_infra_contract(work):
        # Infrastructure handoff experts (deployment_engineer, extractor, code_restorer,
        # api_extractor) are judged deterministically by L0 artifact/port gates rather than
        # by manually filled AGENTS.md exit-gate forms.
        return replace(work, expert_exit_gate={},
                       artifact_contract=_policy_artifacts(work, policy),
                       expert_forbidden=policy.get('forbidden', ()))
    if _legacy_replacement_missing_static_contract(work, policy, store=store):
        from plumb.kernel.static_audit_validation import bind_static_audit_contract

        work = bind_static_audit_contract(work, store,
            checker_source=policy.get('static_audit_checker_source'),
            coverage_policy=policy.get('static_audit_coverage'))
        return work
    if work.exit_review_for or work.expert_exit_gate or _frozen_machine_contract(work):
        # Historical author and review contracts never load a newer installed supply.
        return work
    if work.acceptance_scope == 'delivery_repair':
        from plumb.kernel.delivery_repair import DELIVERY_REPAIR_EXIT_GATE

        # A bounded repair republishes its assigned set, not a full static denominator.
        # The host-owned source snapshot is the only retained machine contract; it gives
        # the reviewer deterministic byte-comparison evidence without source re-research.
        source_snapshot = work.artifact_contract.get('delivery_repair_source')
        repair_contract = ({'delivery_repair_source': source_snapshot}
                           if isinstance(source_snapshot, dict) else {})
        return replace(work, artifact_contract=repair_contract,
                       expert_exit_gate=DELIVERY_REPAIR_EXIT_GATE,
                       expert_forbidden=policy.get('forbidden', ()))
    artifacts = _policy_artifacts(work, policy)
    work = replace(work, expert_exit_gate=policy.get('exit_gate', {}),
                   artifact_contract=artifacts,
                   expert_forbidden=policy.get('forbidden', ()))
    from plumb.kernel.dynamic_verification_validation import bind_dynamic_verification_contract
    from plumb.kernel.static_audit_validation import bind_static_audit_contract

    if _uses_legacy_static_audit(store, work):
        work = bind_static_audit_contract(work, store,
                                         checker_source=policy.get('static_audit_checker_source'),
                                         coverage_policy=policy.get('static_audit_coverage'))
    return bind_dynamic_verification_contract(
        work, checker_source=policy.get('dynamic_verification_checker_source'))


def _rebase_replacement_static_audit(work, policy, *, store=None, evidence=None):
    """Rebind only a first, unstarted replacement's changed static-audit coverage policy.

    Replacements intentionally inherit frozen author contracts.  Supply changes must not
    rewrite that history.  Coverage policy has one narrow exception: an inherited
    interface-identity denominator cannot express a later published semantic coverage contract
    (method family or expert-owned semantic unit), so a never-started successor may migrate once
    to that contract.  The migration is
    atomic: a valid checker and, when frozen materials are present, a unique provenance anchor
    must resolve before the new contract is returned.
    """
    if (not work.replacement_of or work.exit_review_for or work.parent_delivery
            or work.status != 'pending' or work.attempts != 0):
        return work
    if store is not None and store._repo.list_collection(
            'sessions', work_order_id=work.work_order_id):
        return work
    old_static = work.artifact_contract.get('static_audit', {})
    if not old_static.get('schema'):
        return work
    current_policy = policy.get('static_audit_coverage')
    inherited_policy = old_static.get('coverage_policy') or {
        'version': 1, 'unit': 'interface_identity', 'required_sub_item_ids': []}
    if inherited_policy == current_policy:
        return work
    if inherited_policy.get('unit') != 'interface_identity' \
            or current_policy.get('unit') not in SEMANTIC_COVERAGE_UNITS:
        return work

    checker_source = policy.get('static_audit_checker_source')
    profile_path = policy.get('profile_path', '')
    if not isinstance(checker_source, str) or not checker_source.strip():
        raise ValueError(
            'Semantic-coverage replacement rebase requires a nonempty static audit checker source.')
    if not isinstance(profile_path, str) or not profile_path.strip():
        raise ValueError(
            'Semantic-coverage replacement rebase requires a concrete expert profile path.')

    from plumb.kernel.static_audit_contract import _method_family_anchor
    from plumb.kernel.static_audit_shared import _checker_relative_path

    prepared = dict(old_static)
    assigned = prepared.get('assigned_baseline_identities', ())
    if prepared.get('materials_baselines'):
        if evidence is None:
            raise ValueError(
                'Semantic-coverage replacement rebase requires frozen materials evidence to select its provenance anchor.')
        assigned = _method_family_anchor(
            work.task_id, prepared['materials_baselines'], evidence, assigned)
        if not isinstance(assigned, list) or len(assigned) != 1:
            raise ValueError(
                'Semantic-coverage replacement rebase requires exactly one accepted interface_inventory provenance anchor.')
        prepared['provenance_anchor_role'] = 'provenance_only'
    prepared['coverage_policy'] = current_policy
    prepared['local_checker_path'] = _checker_relative_path(work.expert_id)
    prepared['local_checker_source'] = checker_source
    prepared['assigned_baseline_identities'] = list(assigned)
    prepared['contract_rebase'] = {
        'kind': 'static_audit_coverage_policy',
        'from': inherited_policy,
        'to': current_policy,
        'profile_path': profile_path,
        'scope': 'first unstarted replacement author work',
        'reason': 'Current expert profile changes the static audit coverage unit.',
    }
    return replace(work, artifact_contract={**work.artifact_contract, 'static_audit': prepared})

def _frozen_machine_contract(work):
    return any(work.artifact_contract.get(key, {}).get('schema')
               for key in ('static_audit', 'dynamic_verification'))


def _policy_artifacts(work, policy):
    artifacts = dict(policy.get('artifacts', {}))
    assigned = work.artifact_contract.get('static_audit', {}).get('assigned_baseline_identities', ())
    if assigned:
        # Copy the nested dictionary too: a per-order subset must not mutate the profile.
        artifacts['static_audit'] = {**artifacts.get('static_audit', {}),
                                     'assigned_baseline_identities': assigned}
    cov = policy.get('static_audit_coverage')
    if policy.get('static_audit_checker_source') and isinstance(cov, dict) and cov.get('unit'):
        # Freeze mandatory static coverage denominator for PortBus L0 validation without
        # triggering legacy materials_index checks under ``artifact_contract['static_audit']``.
        artifacts['port_static_coverage_policy'] = deepcopy(cov)
    return artifacts



def _static_audit_coverage(frontmatter):
    match = re.search(r'^static_audit_coverage:.*$', frontmatter, re.MULTILINE)
    if match is None:
        return {'version': 1, 'unit': 'interface_identity', 'required_sub_item_ids': []}
    payload = match.group(0).split(':', 1)[1].strip()
    if not re.fullmatch(r'\{.*\}', payload):
        raise ValueError('static_audit_coverage must be a single-line JSON object.')
    try:
        policy = json.loads(payload)
    except json.JSONDecodeError as error:
        raise ValueError(f'static_audit_coverage must be a valid JSON object: {error}') from error
    if not isinstance(policy, dict) or set(policy) != {'version', 'unit', 'required_sub_item_ids'}:
        raise ValueError('static_audit_coverage must contain exactly version, unit and required_sub_item_ids.')
    if type(policy.get('version')) is not int or policy['version'] != 1:
        raise ValueError('static_audit_coverage version must equal 1.')
    if policy.get('unit') not in COVERAGE_UNITS:
        raise ValueError(f'static_audit_coverage unit must be one of: {" | ".join(COVERAGE_UNITS)}.')
    ids = policy.get('required_sub_item_ids')
    if not isinstance(ids, list) or any(not isinstance(value, str) or not value.strip() for value in ids):
        raise ValueError('static_audit_coverage required_sub_item_ids must be a list of nonempty strings.')
    if len(ids) != len(set(ids)):
        raise ValueError('static_audit_coverage required_sub_item_ids must be unique.')
    if policy['unit'] in SEMANTIC_COVERAGE_UNITS and not ids:
        raise ValueError(f'{policy["unit"]} coverage requires at least one required_sub_item_id.')
    if policy['unit'] == 'interface_identity' and ids:
        raise ValueError('interface_identity coverage cannot declare semantic-unit ids.')
    return {'version': 1, 'unit': policy['unit'], 'required_sub_item_ids': list(ids)}

def _exit_gate(frontmatter):
    section = re.search(r'^exit_gate:\s*\n((?:[ \t]+.*\n|\n)*)', frontmatter, re.MULTILINE)
    if section is None:
        return {}
    text = section.group(1)
    identifier = re.search(r'^  id:\s*("(?:[^"\\]|\\.)*")', text, re.MULTILINE)
    items = []
    for line in text.splitlines():
        if not re.match(r'\s*-\s*\{', line):
            continue
        fields = dict((key, json.loads(value)) for key, value in re.findall(
            r'\b(id|assert|check_kind|source_doc|applicability):\s*("(?:[^"\\]|\\.)*")', line))
        for value in re.findall(r'\bsemantic_review_required:\s*(true|false|met_only)', line):
            if value == 'met_only':
                fields['semantic_review_required'] = 'met_only'
            else:
                fields['semantic_review_required'] = value == 'true'
        if not {'id', 'assert', 'check_kind'}.issubset(fields):
            raise ValueError('Expert exit gate item must declare id, assert and check_kind.')
        items.append(fields)
    if identifier is None or not items:
        raise ValueError('Expert exit gate must declare an id and its items.')
    return {'id': json.loads(identifier.group(1)), 'items': items}


def bounded_budget(budget, policy):
    # Keep the existing taskpack seam while ignoring both historical grant and profile caps.
    return Budget.unbounded()
