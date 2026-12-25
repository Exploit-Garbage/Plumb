"""Declarative Typed Port & Expert I/O Contract Registry for the 68-expert Dynamic DAG.

Replaces runtime Markdown prose/tree regex scraping and hardcoded expert whitelists with a
pure-stdlib, immutable, machine-validated port registry covering every expert in roster.json.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import StrEnum
import json
from pathlib import Path
from typing import Iterable


class PortType(StrEnum):
    """Canonical typed ports on the Plumb Blackboard / Artifact Bus."""

    PRODUCT_PACKAGE_SET = 'ProductPackageSet'
    PREDEPLOY_RECIPE = 'PredeployRecipe'
    RUNTIME_ENV_STATE = 'RuntimeEnvState'
    SMOKE_READY_STATE = 'SmokeReadyState'
    ENV_REPAIR_RECEIPT = 'EnvRepairReceipt'
    ENV_CLEANUP_RECEIPT = 'EnvCleanupReceipt'
    FLEET_WATER_LEVEL = 'FleetWaterLevel'
    INDUSTRY_MAP = 'IndustryMap'
    VALUE_ASSESSMENT = 'ValueAssessment'
    EXTRACTED_TREE = 'ExtractedTree'
    RESTORED_SOURCE_TREE = 'RestoredSourceTree'
    HISTORICAL_VULN_CATALOG = 'HistoricalVulnCatalog'
    ARCHITECTURE_MODEL = 'ArchitectureModel'
    SUPPLY_CHAIN_INVENTORY = 'SupplyChainInventory'
    CREDENTIAL_INVENTORY = 'CredentialInventory'
    ROUTE_REGISTRY = 'RouteRegistry'
    RUNTIME_SURFACE_MAP = 'RuntimeSurfaceMap'
    STATIC_CANDIDATE_BUNDLE = 'StaticCandidateBundle'
    HARDENING_BYPASS_PLAN_SET = 'HardeningBypassPlanSet'
    VERIFIED_BYPASS_SET = 'VerifiedBypassSet'
    BINARY_EXPLOIT_ARTIFACT_SET = 'BinaryExploitArtifactSet'
    DYNAMIC_VERIFICATION_SET = 'DynamicVerificationSet'
    VALIDATED_VULN_REGISTRY = 'ValidatedVulnRegistry'
    ATTACK_CHAIN_SET = 'AttackChainSet'
    AGGREGATED_CHAIN_SET = 'AggregatedChainSet'
    VERIFIED_EXPLOIT_SET = 'VerifiedExploitSet'
    HARVESTED_IDENTITY_SET = 'HarvestedIdentitySet'
    PRODUCT_REPORT_BUNDLE = 'ProductReportBundle'
    SHARED_PRODUCT_NOTES = 'SharedProductNotes'

    # Specialist B-class & D-class review/audit ports
    CLAIM_FALSIFICATION_SET = 'ClaimFalsificationSet'
    INDEPENDENT_REANALYSIS_SET = 'IndependentReanalysisSet'
    ATTACK_REPLAY_VERDICT_SET = 'AttackReplayVerdictSet'
    ORACLE_QUESTION_HANDOFF = 'OracleQuestionHandoff'
    ORACLE_VERDICT_SET = 'OracleVerdictSet'
    ROOT_CAUSE_GROUP_SET = 'RootCauseGroupSet'
    SEVERITY_RANKING_SET = 'SeverityRankingSet'
    REPORT_RECONCILIATION_SET = 'ReportReconciliationSet'
    REPORT_COMPLIANCE_SET = 'ReportComplianceSet'
    GOVERNANCE_RETRO_BUNDLE = 'GovernanceRetroBundle'


PLANE_ORCHESTRATOR = 'orchestrator'
PLANE_RESEARCH_DAG = 'research_dag'
PLANE_PLATFORM_OPS = 'platform_ops'
PLANE_GOVERNANCE_RETRO = 'governance_retro'
VALID_PLANES = frozenset({
    PLANE_ORCHESTRATOR, PLANE_RESEARCH_DAG, PLANE_PLATFORM_OPS, PLANE_GOVERNANCE_RETRO,
})


class ExpertPlane(StrEnum):
    """Canonical execution planes in the Plumb architecture."""

    ORCHESTRATOR = PLANE_ORCHESTRATOR
    RESEARCH_DAG = PLANE_RESEARCH_DAG
    PLATFORM_OPS = PLANE_PLATFORM_OPS
    GOVERNANCE_RETRO = PLANE_GOVERNANCE_RETRO


class ExpertClass(StrEnum):
    """Canonical epistemic classes across the 68-expert roster."""

    A = 'A'
    B = 'B'
    C = 'C'
    D = 'D'
    E = 'E'

TIER_T1_CORE = 'T1_CORE'
TIER_T2_WEB_AUTH = 'T2_WEB_AUTH'
TIER_T3_DEEP_BINARY = 'T3_DEEP_BINARY'
TIER_T4_OPS_GOV = 'T4_OPS_GOV'
VALID_TIERS = frozenset({TIER_T1_CORE, TIER_T2_WEB_AUTH, TIER_T3_DEEP_BINARY, TIER_T4_OPS_GOV})

DAG_ROLE_SPINE = 'spine'
DAG_ROLE_ENRICHMENT = 'enrichment'
DAG_ROLE_REVIEW = 'review'
DAG_ROLE_OPS = 'ops'
DAG_ROLE_SPECIALIST = 'specialist'
VALID_DAG_ROLES = frozenset({
    DAG_ROLE_SPINE,
    DAG_ROLE_ENRICHMENT,
    DAG_ROLE_REVIEW,
    DAG_ROLE_OPS,
    DAG_ROLE_SPECIALIST,
})

SPINE_EXPERTS: tuple[str, ...] = (
    'deployment_engineer',
    'extractor',
    'code_restorer',
    'api_extractor',
    'free_auditor',
    'dynamic_prober',
    'chain_analyst',
    'poc_author',
    'review_attack_validator',
    'report_writer',
)
NATIVE_BINARY_STACKS: tuple[str, ...] = ('elf', 'native', 'c', 'cpp', 'pe', 'binary')

REVIEW_MACHINE_ONLY = 'machine_only'
REVIEW_SPECIALIST_BLIND = 'specialist_blind_review'
REVIEW_SANDBOX_REPLAY = 'sandbox_replay_review'
REVIEW_COMPLIANCE = 'compliance_review'

STATIC_MATRIX_COLUMNS: tuple[str, ...] = (
    'coverage_id', 'baseline_key', 'baseline_identifier', 'sub_item_id', 'row_locator',
    'group_id', 'analysis_state', 'result', 'trace_ref', 'class_state', 'class_reason',
    'evidence_refs', 'point_ids', 'gap_ids', 'unresolved_reason', 'makeup_owner', 'next_step',
)
CHAIN_INDEX_COLUMNS: tuple[str, ...] = (
    'chain_id', 'family_id', 'secondary_families', 'auth_mode', 'chain_status',
    'entry_point', 'prerequisites', 'materials_collected', 'material_usages',
    'final_effect', 'owner_experts', 'step_scripts', 'evidence_refs',
    'runtime_binding_refs', 'missing_capability', 'missing_reason', 'notes',
)
NETWORK_INTERFACES_COLUMNS: tuple[str, ...] = (
    'interface_id', 'product_component', 'protocol', 'listen_or_entry_path',
    'bind_scope', 'ingress_or_gateway', 'auth_boundary', 'evidence_ref',
    'source_path', 'notes',
)
INTERFACE_LOCATION_KEYS: tuple[str, ...] = (
    'schema', 'inventory_dir_abs', 'shard_count', 'interface_count',
    'protocol_counts', 'sample_interface_id', 'coverage_state',
    'open_gaps', 'evidence_refs',
)
VALID_INTERFACE_PROTOCOLS: tuple[str, ...] = (
    'http', 'https', 'ws', 'wss', 'grpc', 'graphql', 'soap',
    'xmlrpc', 'jsonrpc', 'mqtt', 'amqp', 'binary', 'custom',
)
RESTORATION_LOCATION_KEYS: tuple[str, ...] = (
    'coverage_contract', 'artifact_id', 'source_root_abs', 'carrier_closure',
)
SURFACE_INVENTORY_COLUMNS: tuple[str, ...] = (
    'surface_id', 'functional_domain', 'capability', 'surface_class', 'protocol',
    'entry_method', 'entry_path_or_symbol', 'runtime_component', 'bind_or_ingress',
    'reachability', 'auth_boundary', 'evidence', 'notes',
)
HISTORICAL_VULNS_COLUMNS: tuple[str, ...] = (
    'entry_id', 'vulnerability_ref', 'identifier_type', 'source_refs', 'published_at',
    'title', 'affected_versions', 'fixed_versions', 'root_function', 'root_cause',
    'root_cause_basis', 'evidence_refs', 'state', 'notes',
)


@dataclass(frozen=True, slots=True)
class FileRule:
    """Declarative validation rule for one file or glob pattern inside an OutputSlot."""

    path: str
    format: str = 'text'  # 'json' | 'csv' | 'markdown' | 'python' | 'text' | 'binary'
    required: bool = True
    csv_columns: tuple[str, ...] = ()
    allow_empty_rows: bool = True
    json_required_keys: tuple[str, ...] = ()
    is_glob: bool = False


@dataclass(frozen=True, slots=True, init=False)
class InputSlot:
    """Typed input port dependency declared by a downstream expert."""

    name: str
    port_type: PortType
    requirement: str  # 'required' | 'optional' | 'conditional'
    cardinality: str  # 'one' | 'many'
    required_capabilities: tuple[str, ...]
    any_of_capabilities: tuple[str, ...]
    synthesize_fan_in_index: bool
    include_globs: tuple[str, ...]
    exclude_globs: tuple[str, ...]

    def __init__(
        self,
        name: str,
        port_type: PortType,
        requirement: str | None = None,
        cardinality: str | None = None,
        required_capabilities: tuple[str, ...] = (),
        any_of_capabilities: tuple[str, ...] = (),
        synthesize_fan_in_index: bool = False,
        include_globs: tuple[str, ...] = (),
        exclude_globs: tuple[str, ...] = (),
        *,
        required: bool | None = None,
        many: bool | None = None,
    ) -> None:
        if requirement is None:
            requirement = ('required' if required else 'optional') if required is not None else 'required'
        if cardinality is None:
            cardinality = ('many' if many else 'one') if many is not None else 'one'
        object.__setattr__(self, 'name', name)
        object.__setattr__(self, 'port_type', port_type)
        object.__setattr__(self, 'requirement', requirement)
        object.__setattr__(self, 'cardinality', cardinality)
        object.__setattr__(self, 'required_capabilities', tuple(required_capabilities))
        object.__setattr__(self, 'any_of_capabilities', tuple(any_of_capabilities))
        object.__setattr__(self, 'synthesize_fan_in_index', bool(synthesize_fan_in_index))
        object.__setattr__(self, 'include_globs', tuple(include_globs))
        object.__setattr__(self, 'exclude_globs', tuple(exclude_globs))

    @property
    def required(self) -> bool:
        return self.requirement == 'required'

    @property
    def many(self) -> bool:
        return self.cardinality == 'many'


@dataclass(frozen=True, slots=True)
class OutputSlot:
    """Typed output port published by an upstream expert upon passing the L0 Port Gate."""

    name: str
    port_type: PortType
    files: tuple[FileRule, ...] = ()
    allow_empty_denominator: bool = True
    checker_script: str = ''
    emits_capabilities: tuple[str, ...] = ()
    review_required: bool = True


@dataclass(frozen=True, slots=True)
class ReviewPolicy:
    """Declarative specialist review routing policy (zero self-review, zero recursive review)."""

    tier: str = REVIEW_MACHINE_ONLY
    reviewer_expert_id: str = ''
    blind_isolation: bool = False
    trigger_when: str = 'never'  # 'never' | 'always' | 'has_positive_findings'
    clean_env_via: str = ''


@dataclass(frozen=True, slots=True)
class ExpertContract:
    """Complete declarative I/O & review wiring manifest for one expert in roster.json."""

    expert_id: str
    plane: str
    tier: str
    summary: str
    inputs: tuple[InputSlot, ...] = ()
    outputs: tuple[OutputSlot, ...] = ()
    review: ReviewPolicy = field(default_factory=ReviewPolicy)
    blind_input_isolation: bool = False
    activation_stacks: tuple[str, ...] = ()
    expert_class: str = ''
    default_model_tier: str = ''
    dag_role: str = DAG_ROLE_SPECIALIST

    @property
    def review_policy(self) -> ReviewPolicy:
        return self.review


MACHINE_ONLY_REVIEW = ReviewPolicy(tier=REVIEW_MACHINE_ONLY)
FALSIFIER_REVIEW = ReviewPolicy(
    tier=REVIEW_SPECIALIST_BLIND,
    reviewer_expert_id='review_falsifier',
    blind_isolation=True,
    trigger_when='has_positive_findings',
)
REANALYST_REVIEW = ReviewPolicy(
    tier=REVIEW_SPECIALIST_BLIND,
    reviewer_expert_id='review_reanalyst',
    blind_isolation=True,
    trigger_when='has_positive_findings',
)
REPLAY_VALIDATOR_REVIEW = ReviewPolicy(
    tier=REVIEW_SANDBOX_REPLAY,
    reviewer_expert_id='review_attack_validator',
    blind_isolation=True,
    trigger_when='has_positive_findings',
    clean_env_via='env_restorer',
)
MERGE_AUDITOR_REVIEW = ReviewPolicy(
    tier=REVIEW_SPECIALIST_BLIND,
    reviewer_expert_id='review_merge_auditor',
    blind_isolation=True,
    trigger_when='has_positive_findings',
)
REPORT_COMPLIANCE_REVIEW = ReviewPolicy(
    tier=REVIEW_COMPLIANCE,
    reviewer_expert_id='report_compliance',
    blind_isolation=False,
    trigger_when='always',
)

ReviewPolicy.MACHINE_ONLY_REVIEW = MACHINE_ONLY_REVIEW  # type: ignore[attr-defined]
ReviewPolicy.FALSIFIER_REVIEW = FALSIFIER_REVIEW  # type: ignore[attr-defined]
ReviewPolicy.REANALYST_REVIEW = REANALYST_REVIEW  # type: ignore[attr-defined]
ReviewPolicy.REPLAY_VALIDATOR_REVIEW = REPLAY_VALIDATOR_REVIEW  # type: ignore[attr-defined]
ReviewPolicy.MERGE_AUDITOR_REVIEW = MERGE_AUDITOR_REVIEW  # type: ignore[attr-defined]
ReviewPolicy.REPORT_COMPLIANCE_REVIEW = REPORT_COMPLIANCE_REVIEW  # type: ignore[attr-defined]

_NOTES_OPT = InputSlot('shared_notes', PortType.SHARED_PRODUCT_NOTES, requirement='optional')


def _vuln_expert_contract(
    expert_id: str,
    tier: str,
    summary: str,
    *,
    stacks: tuple[str, ...] = (),
    extra_files: tuple[FileRule, ...] = (),
    require_binary: bool = False,
) -> ExpertContract:
    files = (
        FileRule('analysis_report.md', format='markdown', required=True),
        FileRule('coverage_matrix.csv', format='csv', required=True,
                 csv_columns=STATIC_MATRIX_COLUMNS, allow_empty_rows=True),
        FileRule('coverage_reconciliation.json', format='json', required=True,
                 json_required_keys=('schema', 'traces', 'groups', 'gaps', 'declared_summary')),
        FileRule('points/*/point.json', format='json', required=False, is_glob=True),
        *extra_files,
    )
    inputs = [
        InputSlot('extracted_tree', PortType.EXTRACTED_TREE, requirement='required'),
        InputSlot('restored_source', PortType.RESTORED_SOURCE_TREE, requirement='optional'),
        InputSlot('route_registry', PortType.ROUTE_REGISTRY, requirement='optional'),
        InputSlot('runtime_surface', PortType.RUNTIME_SURFACE_MAP, requirement='optional'),
        InputSlot('architecture', PortType.ARCHITECTURE_MODEL, requirement='optional'),
        InputSlot('credentials', PortType.CREDENTIAL_INVENTORY, requirement='optional', cardinality='many'),
        InputSlot('historical_vulns', PortType.HISTORICAL_VULN_CATALOG, requirement='optional'),
        _NOTES_OPT,
    ]
    if require_binary:
        inputs.append(InputSlot('binary_primitives', PortType.BINARY_EXPLOIT_ARTIFACT_SET,
                                requirement='optional', cardinality='many'))
    return ExpertContract(
        expert_id=expert_id,
        plane=PLANE_RESEARCH_DAG,
        tier=tier,
        summary=summary,
        inputs=tuple(inputs),
        outputs=(OutputSlot(
            name='static_candidates',
            port_type=PortType.STATIC_CANDIDATE_BUNDLE,
            files=files,
            allow_empty_denominator=True,
            checker_script=f'experts/{expert_id}/scripts/static_audit_check.py',
        ),),
        review=FALSIFIER_REVIEW,
        activation_stacks=stacks,
    )


def _build_registry() -> dict[str, ExpertContract]:
    contracts: list[ExpertContract] = [
        # ---- Orchestrator (1) -----------------------------------------------
        ExpertContract(
            expert_id='conductor',
            plane=PLANE_ORCHESTRATOR,
            tier=TIER_T1_CORE,
            summary='Dynamic DAG planner routing experts by typed port readiness and research gaps.',
            inputs=(),
            outputs=(),
            review=MACHINE_ONLY_REVIEW,
            dag_role=DAG_ROLE_OPS,
        ),

        # ---- S1 Acquisition & Value (2 in research_dag) ---------------------

        # ---- S2-S9 Preparation, Environment & Surface Modeling (11) ---------
        ExpertContract(
            expert_id='predeploy_planner',
            plane=PLANE_RESEARCH_DAG,
            tier=TIER_T1_CORE,
            summary='Select authorized lab host and verify/install Docker or QEMU carrier tools.',
            inputs=(
                InputSlot('product_packages', PortType.PRODUCT_PACKAGE_SET, requirement='optional'),
                _NOTES_OPT,
            ),
            outputs=(OutputSlot(
                name='predeploy_recipe',
                port_type=PortType.PREDEPLOY_RECIPE,
                files=(
                    FileRule('answer.md', format='markdown', required=True),
                    FileRule('recipe.json', format='json', required=True,
                             json_required_keys=('selected_machine_ref', 'carrier', 'runtime_tool')),
                ),
            ),),
            review=MACHINE_ONLY_REVIEW,
            dag_role=DAG_ROLE_ENRICHMENT,
        ),
        ExpertContract(
            expert_id='deployment_engineer',
            plane=PLANE_RESEARCH_DAG,
            tier=TIER_T1_CORE,
            summary='Deploy target in isolated carrier and publish layered runtime readiness capabilities.',
            inputs=(
                InputSlot('product_packages', PortType.PRODUCT_PACKAGE_SET, requirement='optional'),
                InputSlot('predeploy_recipe', PortType.PREDEPLOY_RECIPE, requirement='optional'),
                InputSlot('repair_receipt', PortType.ENV_REPAIR_RECEIPT, requirement='optional'),
                _NOTES_OPT,
            ),
            outputs=(OutputSlot(
                name='runtime_env',
                port_type=PortType.RUNTIME_ENV_STATE,
                files=(
                    FileRule('deployment_result.json', format='json', required=True),
                    FileRule('env_state.json', format='json', required=False),
                ),
                emits_capabilities=(
                    'container_up', 'http_reachable', 'tcp_service_reachable',
                    'local_harness_ready', 'app_initialized', 'auth_ready',
                    'full_business_ready',
                ),
            ),),
            review=MACHINE_ONLY_REVIEW,
            dag_role=DAG_ROLE_SPINE,
        ),
        ExpertContract(
            expert_id='extractor',
            plane=PLANE_RESEARCH_DAG,
            tier=TIER_T1_CORE,
            summary='Extract backend code, configs, and service-owned artifacts from packages or runtime.',
            inputs=(
                InputSlot('product_packages', PortType.PRODUCT_PACKAGE_SET, requirement='optional'),
                InputSlot('runtime_env', PortType.RUNTIME_ENV_STATE, requirement='optional'),
                _NOTES_OPT,
            ),
            outputs=(OutputSlot(
                name='extracted_tree',
                port_type=PortType.EXTRACTED_TREE,
                files=(
                    FileRule('extraction_location.json', format='json', required=True),
                    FileRule('analysis_report.md', format='markdown', required=False),
                ),
            ),),
            review=MACHINE_ONLY_REVIEW,
            dag_role=DAG_ROLE_SPINE,
        ),
        ExpertContract(
            expert_id='code_restorer',
            plane=PLANE_RESEARCH_DAG,
            tier=TIER_T1_CORE,
            summary='Decompile or restore bytecode/packed binaries into readable multi-file source trees.',
            inputs=(
                InputSlot('extracted_tree', PortType.EXTRACTED_TREE, requirement='required'),
                _NOTES_OPT,
            ),
            outputs=(OutputSlot(
                name='restored_source',
                port_type=PortType.RESTORED_SOURCE_TREE,
                files=(
                    FileRule('restored_code/*/location.json', format='json', required=True,
                             json_required_keys=RESTORATION_LOCATION_KEYS, is_glob=True),
                    FileRule('location.json', format='json', required=False,
                             json_required_keys=RESTORATION_LOCATION_KEYS),
                ),
                allow_empty_denominator=False,
            ),),
            review=MACHINE_ONLY_REVIEW,
            activation_stacks=('java', 'jar', 'war', 'class', 'dotnet', 'pyc', 'apk', 'elf', 'pe', 'wasm'),
            dag_role=DAG_ROLE_SPINE,
        ),
        ExpertContract(
            expert_id='sca_analyst',
            plane=PLANE_RESEARCH_DAG,
            tier=TIER_T2_WEB_AUTH,
            summary='Inventory 5-layer software supply chain versions and component vulnerability mappings.',
            inputs=(
                InputSlot('extracted_tree', PortType.EXTRACTED_TREE, requirement='required'),
                InputSlot('route_registry', PortType.ROUTE_REGISTRY, requirement='optional'),
                InputSlot('historical_vulns', PortType.HISTORICAL_VULN_CATALOG, requirement='optional'),
                _NOTES_OPT,
            ),
            outputs=(OutputSlot(
                name='supply_chain',
                port_type=PortType.SUPPLY_CHAIN_INVENTORY,
                files=(
                    FileRule('supply_chain.csv', format='csv', required=True),
                    FileRule('component_vulnerabilities.csv', format='csv', required=True),
                    FileRule('supply_chain_report.md', format='markdown', required=True),
                ),
            ),),
            review=MACHINE_ONLY_REVIEW,
            dag_role=DAG_ROLE_SPECIALIST,
        ),
        ExpertContract(
            expert_id='cred_config_hunter',
            plane=PLANE_RESEARCH_DAG,
            tier=TIER_T1_CORE,
            summary='Harvest hardcoded accounts, tokens, signing keys, certificates, and seed credentials.',
            inputs=(
                InputSlot('extracted_tree', PortType.EXTRACTED_TREE, requirement='required'),
                InputSlot('restored_source', PortType.RESTORED_SOURCE_TREE, requirement='optional'),
                InputSlot('route_registry', PortType.ROUTE_REGISTRY, requirement='optional'),
                InputSlot('runtime_env', PortType.RUNTIME_ENV_STATE, requirement='optional'),
                _NOTES_OPT,
            ),
            outputs=(OutputSlot(
                name='credentials',
                port_type=PortType.CREDENTIAL_INVENTORY,
                files=(
                    FileRule('hardcoded_credentials.csv', format='csv', required=True),
                    FileRule('analysis_report.md', format='markdown', required=True),
                ),
            ),),
            review=MACHINE_ONLY_REVIEW,
            dag_role=DAG_ROLE_SPECIALIST,
        ),
        ExpertContract(
            expert_id='api_extractor',
            plane=PLANE_RESEARCH_DAG,
            tier=TIER_T1_CORE,
            summary='Build language-agnostic route registry graph and control-plane interface inventory.',
            inputs=(
                InputSlot('extracted_tree', PortType.EXTRACTED_TREE, requirement='required'),
                InputSlot('restored_source', PortType.RESTORED_SOURCE_TREE, requirement='optional'),
                InputSlot('runtime_env', PortType.RUNTIME_ENV_STATE, requirement='optional'),
                InputSlot('architecture', PortType.ARCHITECTURE_MODEL, requirement='optional'),
                _NOTES_OPT,
            ),
            outputs=(OutputSlot(
                name='route_registry',
                port_type=PortType.ROUTE_REGISTRY,
                files=(
                    FileRule('interface_location.json', format='json', required=False,
                             json_required_keys=INTERFACE_LOCATION_KEYS),
                    FileRule('network_interfaces.csv', format='csv', required=False,
                             csv_columns=NETWORK_INTERFACES_COLUMNS, allow_empty_rows=True),
                    FileRule('route_source_candidates.json', format='json', required=False),
                    FileRule('route_registry.json', format='json', required=False,
                             json_required_keys=('schema', 'runtimes', 'route_sources',
                                                 'interfaces', 'unresolved_nodes', 'release', 'summary')),
                    FileRule('route_registry_check.json', format='json', required=False),
                    FileRule('analysis_report.md', format='markdown', required=False),
                ),
                checker_script='experts/api_extractor/scripts/route_registry_check.py',
            ),),
            review=MACHINE_ONLY_REVIEW,
            dag_role=DAG_ROLE_SPINE,
        ),
        ExpertContract(
            expert_id='surface_mapper',
            plane=PLANE_RESEARCH_DAG,
            tier=TIER_T1_CORE,
            summary='Map deployed functional domains to network-reachable runtime entrypoints.',
            inputs=(
                InputSlot('runtime_env', PortType.RUNTIME_ENV_STATE, requirement='required',
                          required_capabilities=('http_reachable',)),
                InputSlot('architecture', PortType.ARCHITECTURE_MODEL, requirement='optional'),
                InputSlot('route_registry', PortType.ROUTE_REGISTRY, requirement='optional'),
                _NOTES_OPT,
            ),
            outputs=(OutputSlot(
                name='runtime_surface',
                port_type=PortType.RUNTIME_SURFACE_MAP,
                files=(
                    FileRule('analysis_report.md', format='markdown', required=True),
                    FileRule('surface_inventory.csv', format='csv', required=True,
                             csv_columns=SURFACE_INVENTORY_COLUMNS, allow_empty_rows=True),
                ),
            ),),
            review=MACHINE_ONLY_REVIEW,
            dag_role=DAG_ROLE_ENRICHMENT,
        ),

        # ---- S10-S11 Static Vulnerability Discovery: free_auditor + All 20 vuln_*
        ExpertContract(
            expert_id='free_auditor',
            plane=ExpertPlane.RESEARCH_DAG,
            tier=TIER_T1_CORE,
            summary='Deep cross-family code audit for unauth RCE, auth bypass, and custom flaws.',
            expert_class=ExpertClass.E,
            default_model_tier='frontier',
            dag_role=DAG_ROLE_SPINE,
            inputs=(
                InputSlot('extracted_tree', PortType.EXTRACTED_TREE, required=True),
                InputSlot('runtime_env', PortType.RUNTIME_ENV_STATE, required=False),
                InputSlot('restored_source', PortType.RESTORED_SOURCE_TREE, required=False, many=True),
                InputSlot('route_registry', PortType.ROUTE_REGISTRY, required=False),
                InputSlot('surface_map', PortType.RUNTIME_SURFACE_MAP, required=False),
                InputSlot('arch_model', PortType.ARCHITECTURE_MODEL, required=False),
                InputSlot('credentials', PortType.CREDENTIAL_INVENTORY, required=False, many=True),
                _NOTES_OPT,
            ),
            outputs=(OutputSlot(
                name='static_candidates',
                port_type=PortType.STATIC_CANDIDATE_BUNDLE,
                files=(
                    FileRule('analysis_report.md', format='markdown', required=True),
                    FileRule('points/*/point.json', format='json', required=False, is_glob=True),
                    FileRule('points/*/request.burp', format='text', required=False, is_glob=True),
                    FileRule('points/*/trigger.md', format='markdown', required=False, is_glob=True),
                ),
                allow_empty_denominator=True,
            ),),
            review=FALSIFIER_REVIEW,
        ),
        _vuln_expert_contract(
            'vuln_route_bypass', TIER_T1_CORE,
            'Discover reusable access-vs-dispatch plane route bypass method families.',
            stacks=('web', 'java', 'python', 'go', 'php', 'nodejs', 'dotnet'),
        ),
        _vuln_expert_contract(
            'vuln_code_exec', TIER_T1_CORE,
            'Locate external inputs reaching command, script, template, or expression sinks.',
            stacks=('web', 'java', 'python', 'go', 'php', 'nodejs', 'dotnet'),
            extra_files=(FileRule('code_execution_inventory.csv', format='csv', required=False),),
        ),
        _vuln_expert_contract(
            'vuln_sqli', TIER_T2_WEB_AUTH,
            'Locate SQL/ORM query construction and parameter concatenation injection sinks.',
            stacks=('web', 'sql', 'java', 'python', 'go', 'php', 'nodejs', 'dotnet'),
        ),
        _vuln_expert_contract(
            'vuln_ssrf', TIER_T2_WEB_AUTH,
            'Locate server-side outbound URL construction and internal network reachability sinks.',
            stacks=('web', 'java', 'python', 'go', 'php', 'nodejs', 'dotnet'),
        ),
        _vuln_expert_contract(
            'vuln_xxe_xml', TIER_T2_WEB_AUTH,
            'Locate XML parser external entity resolution and XML injection sinks.',
            stacks=('xml', 'java', 'dotnet', 'php', 'python'),
        ),
        _vuln_expert_contract(
            'vuln_deserialization', TIER_T2_WEB_AUTH,
            'Locate untrusted object deserialization entrypoints and gadget chain candidates.',
            stacks=('java', 'dotnet', 'php', 'python', 'ruby', 'nodejs'),
        ),
        _vuln_expert_contract(
            'vuln_object_injection', TIER_T2_WEB_AUTH,
            'Locate mass-assignment, reflection, prototype pollution, and dynamic dispatch sinks.',
            stacks=('java', 'nodejs', 'python', 'php', 'ruby', 'dotnet'),
        ),
        _vuln_expert_contract(
            'vuln_file_access', TIER_T2_WEB_AUTH,
            'Locate path traversal, arbitrary file read/write, archive slip, and file inclusion sinks.',
            stacks=('web', 'java', 'python', 'go', 'php', 'nodejs', 'dotnet'),
        ),
        _vuln_expert_contract(
            'vuln_server_injection', TIER_T2_WEB_AUTH,
            'Locate LDAP, XPath, SMTP, CRLF, JNDI, and secondary server interpreter injections.',
            stacks=('web', 'java', 'python', 'go', 'php', 'nodejs', 'dotnet'),
        ),
        _vuln_expert_contract(
            'vuln_http_protocol', TIER_T2_WEB_AUTH,
            'Locate HTTP request smuggling, header framing, and proxy-backend parsing discrepancies.',
            stacks=('http', 'web', 'proxy', 'c', 'cpp', 'go', 'java'),
        ),
        _vuln_expert_contract(
            'vuln_protocol_auth', TIER_T2_WEB_AUTH,
            'Locate authentication bypasses in non-HTTP and custom binary/RPC handshakes.',
            stacks=('rpc', 'binary', 'tcp', 'java', 'go', 'c', 'cpp'),
        ),
        _vuln_expert_contract(
            'vuln_authz_horizontal', TIER_T2_WEB_AUTH,
            'Locate cross-tenant and cross-object ownership authorization bypasses (IDOR).',
            stacks=('web', 'java', 'python', 'go', 'php', 'nodejs', 'dotnet'),
        ),
        _vuln_expert_contract(
            'vuln_authz_vertical', TIER_T2_WEB_AUTH,
            'Locate role/privilege escalation bypasses across vertical authorization boundaries.',
            stacks=('web', 'java', 'python', 'go', 'php', 'nodejs', 'dotnet'),
        ),
        _vuln_expert_contract(
            'vuln_admin_surface', TIER_T2_WEB_AUTH,
            'Locate exposed administrative, actuator, diagnostic, and privileged maintenance actions.',
            stacks=('web', 'java', 'python', 'go', 'php', 'nodejs', 'dotnet'),
        ),
        _vuln_expert_contract(
            'vuln_business_logic', TIER_T2_WEB_AUTH,
            'Locate state-machine skips, race conditions, and multi-step workflow abuses.',
            stacks=('web', 'java', 'python', 'go', 'php', 'nodejs', 'dotnet'),
        ),
        _vuln_expert_contract(
            'vuln_crypto_misuse', TIER_T2_WEB_AUTH,
            'Locate broken cryptographic algorithms, weak nonces/keys, and signature verification flaws.',
            stacks=('web', 'crypto', 'java', 'python', 'go', 'c', 'cpp', 'dotnet'),
        ),
        _vuln_expert_contract(
            'vuln_sandbox_app', TIER_T3_DEEP_BINARY,
            'Locate application-level script/plugin/DSL sandbox escape primitives.',
            stacks=('java', 'nodejs', 'python', 'lua', 'wasm'),
        ),
        _vuln_expert_contract(
            'vuln_sandbox_runtime', TIER_T3_DEEP_BINARY,
            'Locate container, chroot, seccomp, mount, and OS runtime isolation escape primitives.',
            stacks=('container', 'linux', 'c', 'go', 'rust'),
        ),
        _vuln_expert_contract(
            'vuln_mem_primitive', TIER_T3_DEEP_BINARY,
            'Locate memory corruption, out-of-bounds read/write, and use-after-free primitives.',
            stacks=NATIVE_BINARY_STACKS,
        ),
        _vuln_expert_contract(
            'vuln_rop_chain', TIER_T3_DEEP_BINARY,
            'Locate control-flow hijack gadgets, register pivots, and ROP/JOP chain constraints.',
            stacks=NATIVE_BINARY_STACKS,
            require_binary=True,
        ),

        # ---- Hardening & Bypass Specialists (2) -----------------------------
        ExpertContract(
            expert_id='auth_auditor',
            plane=PLANE_RESEARCH_DAG,
            tier=TIER_T2_WEB_AUTH,
            summary='Formulate target-specific control-plane bypass plans for blocking security controls.',
            inputs=(
                InputSlot('static_candidates', PortType.STATIC_CANDIDATE_BUNDLE,
                          requirement='required', cardinality='many', synthesize_fan_in_index=True),
                InputSlot('extracted_tree', PortType.EXTRACTED_TREE, requirement='required'),
                InputSlot('restored_source', PortType.RESTORED_SOURCE_TREE, requirement='optional'),
                InputSlot('route_registry', PortType.ROUTE_REGISTRY, requirement='optional'),
                InputSlot('runtime_surface', PortType.RUNTIME_SURFACE_MAP, requirement='optional'),
                InputSlot('credentials', PortType.CREDENTIAL_INVENTORY, requirement='optional',
                          cardinality='many'),
                InputSlot('supply_chain', PortType.SUPPLY_CHAIN_INVENTORY, requirement='optional'),
                _NOTES_OPT,
            ),
            outputs=(OutputSlot(
                name='bypass_plans',
                port_type=PortType.HARDENING_BYPASS_PLAN_SET,
                files=(
                    FileRule('analysis_report.md', format='markdown', required=True),
                    FileRule('hardening_controls.csv', format='csv', required=True),
                    FileRule('bypass_plan_index.csv', format='csv', required=True),
                    FileRule('public_sources.csv', format='csv', required=True),
                    FileRule('bypass_plans/*/plan.json', format='json', required=False, is_glob=True),
                ),
            ),),
            review=REANALYST_REVIEW,
        ),
        ExpertContract(
            expert_id='bypass_tester',
            plane=PLANE_RESEARCH_DAG,
            tier=TIER_T2_WEB_AUTH,
            summary='Execute controlled lab tests of hardening bypass plans to prove bypassed/not_bypassed.',
            inputs=(
                InputSlot('bypass_plans', PortType.HARDENING_BYPASS_PLAN_SET,
                          requirement='required', cardinality='many'),
                InputSlot('runtime_env', PortType.RUNTIME_ENV_STATE, requirement='required',
                          any_of_capabilities=('http_reachable', 'tcp_service_reachable')),
                InputSlot('extracted_tree', PortType.EXTRACTED_TREE, requirement='optional'),
                InputSlot('restored_source', PortType.RESTORED_SOURCE_TREE, requirement='optional'),
                InputSlot('runtime_surface', PortType.RUNTIME_SURFACE_MAP, requirement='optional'),
                InputSlot('credentials', PortType.CREDENTIAL_INVENTORY, requirement='optional',
                          cardinality='many'),
                _NOTES_OPT,
            ),
            outputs=(OutputSlot(
                name='verified_bypasses',
                port_type=PortType.VERIFIED_BYPASS_SET,
                files=(
                    FileRule('hardening_bypasses.csv', format='csv', required=True),
                    FileRule('hardening_bypass_report.md', format='markdown', required=True),
                    FileRule('bypass_dossier/*/verification.json', format='json', required=False, is_glob=True),
                ),
            ),),
            review=REPLAY_VALIDATOR_REVIEW,
        ),

        # ---- Binary & Runtime Exploit Planning Specialists (5) --------------
        ExpertContract(
            expert_id='binary_symbol_resolver',
            plane=PLANE_RESEARCH_DAG,
            tier=TIER_T3_DEEP_BINARY,
            summary='Resolve ASLR base addresses, GOT/PLT tables, and runtime symbol offsets from anchors.',
            inputs=(
                InputSlot('extracted_tree', PortType.EXTRACTED_TREE, requirement='required'),
                InputSlot('static_candidates', PortType.STATIC_CANDIDATE_BUNDLE,
                          requirement='required', cardinality='many', synthesize_fan_in_index=True),
                InputSlot('runtime_env', PortType.RUNTIME_ENV_STATE, requirement='optional'),
                _NOTES_OPT,
            ),
            outputs=(OutputSlot(
                name='binary_symbols',
                port_type=PortType.BINARY_EXPLOIT_ARTIFACT_SET,
                files=(
                    FileRule('analysis_report.md', format='markdown', required=True),
                    FileRule('module_resolution_index.csv', format='csv', required=True),
                ),
            ),),
            review=FALSIFIER_REVIEW,
            activation_stacks=NATIVE_BINARY_STACKS,
        ),
        ExpertContract(
            expert_id='heap_layout_planner',
            plane=PLANE_RESEARCH_DAG,
            tier=TIER_T3_DEEP_BINARY,
            summary='Design deterministic heap grooming, object reclamation, and feng-shui sequences.',
            inputs=(
                InputSlot('extracted_tree', PortType.EXTRACTED_TREE, requirement='required'),
                InputSlot('static_candidates', PortType.STATIC_CANDIDATE_BUNDLE,
                          requirement='required', cardinality='many', synthesize_fan_in_index=True),
                InputSlot('runtime_env', PortType.RUNTIME_ENV_STATE, requirement='optional'),
                _NOTES_OPT,
            ),
            outputs=(OutputSlot(
                name='heap_plans',
                port_type=PortType.BINARY_EXPLOIT_ARTIFACT_SET,
                files=(
                    FileRule('analysis_report.md', format='markdown', required=True),
                    FileRule('reclaim_index.csv', format='csv', required=True),
                ),
            ),),
            review=FALSIFIER_REVIEW,
            activation_stacks=NATIVE_BINARY_STACKS,
        ),
        ExpertContract(
            expert_id='runtime_object_forger',
            plane=PLANE_RESEARCH_DAG,
            tier=TIER_T3_DEEP_BINARY,
            summary='Construct counterfeit vtables/runtime objects matching target memory invariants.',
            inputs=(
                InputSlot('extracted_tree', PortType.EXTRACTED_TREE, requirement='required'),
                InputSlot('static_candidates', PortType.STATIC_CANDIDATE_BUNDLE,
                          requirement='required', cardinality='many', synthesize_fan_in_index=True),
                InputSlot('binary_artifacts', PortType.BINARY_EXPLOIT_ARTIFACT_SET,
                          requirement='optional', cardinality='many'),
                _NOTES_OPT,
            ),
            outputs=(OutputSlot(
                name='forged_objects',
                port_type=PortType.BINARY_EXPLOIT_ARTIFACT_SET,
                files=(
                    FileRule('analysis_report.md', format='markdown', required=True),
                    FileRule('fake_object_index.csv', format='csv', required=True),
                ),
            ),),
            review=FALSIFIER_REVIEW,
            activation_stacks=NATIVE_BINARY_STACKS,
        ),
        ExpertContract(
            expert_id='remote_oracle_planner',
            plane=PLANE_RESEARCH_DAG,
            tier=TIER_T3_DEEP_BINARY,
            summary='Plan crash-safe remote side-channel and info-leak observation sequences.',
            inputs=(
                InputSlot('extracted_tree', PortType.EXTRACTED_TREE, requirement='required'),
                InputSlot('static_candidates', PortType.STATIC_CANDIDATE_BUNDLE,
                          requirement='required', cardinality='many', synthesize_fan_in_index=True),
                InputSlot('runtime_env', PortType.RUNTIME_ENV_STATE, requirement='optional'),
                _NOTES_OPT,
            ),
            outputs=(OutputSlot(
                name='oracle_plans',
                port_type=PortType.BINARY_EXPLOIT_ARTIFACT_SET,
                files=(
                    FileRule('analysis_report.md', format='markdown', required=True),
                    FileRule('oracle_index.csv', format='csv', required=True),
                ),
            ),),
            review=FALSIFIER_REVIEW,
            activation_stacks=NATIVE_BINARY_STACKS,
        ),
        ExpertContract(
            expert_id='binary_exploit_architect',
            plane=PLANE_RESEARCH_DAG,
            tier=TIER_T3_DEEP_BINARY,
            summary='Synthesize memory primitives, symbol plans, and forged objects into native exploit blueprints.',
            inputs=(
                InputSlot('extracted_tree', PortType.EXTRACTED_TREE, requirement='required'),
                InputSlot('static_candidates', PortType.STATIC_CANDIDATE_BUNDLE,
                          requirement='required', cardinality='many', synthesize_fan_in_index=True),
                InputSlot('binary_artifacts', PortType.BINARY_EXPLOIT_ARTIFACT_SET,
                          requirement='optional', cardinality='many'),
                _NOTES_OPT,
            ),
            outputs=(OutputSlot(
                name='binary_blueprints',
                port_type=PortType.BINARY_EXPLOIT_ARTIFACT_SET,
                files=(
                    FileRule('analysis_report.md', format='markdown', required=True),
                    FileRule('binary_exploit_index.csv', format='csv', required=True),
                ),
            ),),
            review=FALSIFIER_REVIEW,
            activation_stacks=NATIVE_BINARY_STACKS,
        ),

        # ---- S11-S16 Dynamic Probing, Chaining, PoC & Collection (6) --------
        ExpertContract(
            expert_id='dynamic_prober',
            plane=PLANE_RESEARCH_DAG,
            tier=TIER_T1_CORE,
            summary='Verify static candidates from any upstream expert against the live lab instance.',
            inputs=(
                InputSlot('runtime_env', PortType.RUNTIME_ENV_STATE, requirement='required',
                          any_of_capabilities=('http_reachable', 'tcp_service_reachable', 'local_harness_ready')),
                InputSlot('static_candidates', PortType.STATIC_CANDIDATE_BUNDLE,
                          requirement='required', cardinality='many', synthesize_fan_in_index=True),
                InputSlot('verified_bypasses', PortType.VERIFIED_BYPASS_SET,
                          requirement='optional', cardinality='many'),
                InputSlot('credentials', PortType.CREDENTIAL_INVENTORY,
                          requirement='optional', cardinality='many'),
                InputSlot('binary_artifacts', PortType.BINARY_EXPLOIT_ARTIFACT_SET,
                          requirement='optional', cardinality='many'),
                _NOTES_OPT,
            ),
            outputs=(OutputSlot(
                name='dynamic_verifications',
                port_type=PortType.DYNAMIC_VERIFICATION_SET,
                files=(
                    FileRule('dynamic_verification_result.json', format='json', required=True,
                             json_required_keys=('schema', 'target_ref', 'environment_fingerprint',
                                                 'verified_vulnerabilities', 'message')),
                    FileRule('dynamic_verification_report.md', format='markdown', required=False),
                ),
                allow_empty_denominator=True,
                checker_script='experts/dynamic_prober/scripts/dynamic_verification_check.py',
            ),),
            review=REPLAY_VALIDATOR_REVIEW,
            dag_role=DAG_ROLE_SPINE,
        ),
        ExpertContract(
            expert_id='chain_analyst',
            plane=PLANE_RESEARCH_DAG,
            tier=TIER_T1_CORE,
            summary='Compose verified vulnerabilities, bypasses, and credentials into multi-hop attack chains.',
            inputs=(
                InputSlot('validated_vulns', PortType.VALIDATED_VULN_REGISTRY, requirement='required'),
                InputSlot('dynamic_results', PortType.DYNAMIC_VERIFICATION_SET,
                          required=False, many=True),
                InputSlot('static_candidates', PortType.STATIC_CANDIDATE_BUNDLE,
                          requirement='optional', cardinality='many'),
                InputSlot('extracted_tree', PortType.EXTRACTED_TREE, requirement='optional'),
                InputSlot('restored_source', PortType.RESTORED_SOURCE_TREE, requirement='optional'),
                InputSlot('runtime_env', PortType.RUNTIME_ENV_STATE, requirement='optional'),
                InputSlot('verified_bypasses', PortType.VERIFIED_BYPASS_SET,
                          requirement='optional', cardinality='many'),
                InputSlot('credentials', PortType.CREDENTIAL_INVENTORY,
                          requirement='optional', cardinality='many'),
                InputSlot('route_registry', PortType.ROUTE_REGISTRY, requirement='optional'),
                InputSlot('architecture', PortType.ARCHITECTURE_MODEL, requirement='optional'),
                InputSlot('binary_artifacts', PortType.BINARY_EXPLOIT_ARTIFACT_SET,
                          requirement='optional', cardinality='many'),
                InputSlot('prior_chains', PortType.ATTACK_CHAIN_SET,
                          requirement='optional', cardinality='many'),
                _NOTES_OPT,
            ),
            outputs=(OutputSlot(
                name='attack_chains',
                port_type=PortType.ATTACK_CHAIN_SET,
                files=(
                    FileRule('chain_index.csv', format='csv', required=True,
                             csv_columns=CHAIN_INDEX_COLUMNS, allow_empty_rows=True),
                    FileRule('attack_chain_report.md', format='markdown', required=True),
                    FileRule('chains.json', format='json', required=False),
                    FileRule('unlocked_state.json', format='json', required=False),
                    FileRule('state_graph.json', format='json', required=False),
                    FileRule('chains/*/exploit.py', format='python', required=False, is_glob=True),
                    FileRule('chains/*/chain_summary.md', format='markdown', required=False, is_glob=True),
                ),
                allow_empty_denominator=True,
            ),),
            review=FALSIFIER_REVIEW,
            dag_role=DAG_ROLE_SPINE,
        ),
        ExpertContract(
            expert_id='unauth_identity_harvester',
            plane=PLANE_RESEARCH_DAG,
            tier=TIER_T2_WEB_AUTH,
            summary='Chain unauthenticated primitives to harvest valid sessions/tokens for downstream auth RCE.',
            inputs=(
                InputSlot('validated_vulns', PortType.VALIDATED_VULN_REGISTRY, requirement='required'),
                InputSlot('attack_chains', PortType.ATTACK_CHAIN_SET,
                          requirement='optional', cardinality='many'),
                InputSlot('runtime_env', PortType.RUNTIME_ENV_STATE, requirement='required',
                          any_of_capabilities=('http_reachable', 'tcp_service_reachable')),
                InputSlot('extracted_tree', PortType.EXTRACTED_TREE, requirement='optional'),
                InputSlot('restored_source', PortType.RESTORED_SOURCE_TREE, requirement='optional'),
                InputSlot('route_registry', PortType.ROUTE_REGISTRY, requirement='optional'),
            ),
            outputs=(
                OutputSlot(
                    name='harvested_identities',
                    port_type=PortType.HARVESTED_IDENTITY_SET,
                    files=(
                        FileRule('analysis_report.md', format='markdown', required=True),
                        FileRule('repro.md', format='markdown', required=True),
                        FileRule('poc.py', format='python', required=True),
                        FileRule('evidence.json', format='json', required=True),
                    ),
                    emits_capabilities=('auth_ready',),
                ),
                OutputSlot(
                    name='credentials_feedback',
                    port_type=PortType.CREDENTIAL_INVENTORY,
                    files=(FileRule('evidence.json', format='json', required=True),),
                    emits_capabilities=('auth_ready',),
                    review_required=False,
                ),
            ),
            review=REPLAY_VALIDATOR_REVIEW,
        ),
        ExpertContract(
            expert_id='auth_rce_expert',
            plane=PLANE_RESEARCH_DAG,
            tier=TIER_T2_WEB_AUTH,
            summary='Build reproducible authenticated-to-RCE exploit scripts once valid credentials exist.',
            inputs=(
                InputSlot('validated_vulns', PortType.VALIDATED_VULN_REGISTRY, requirement='required'),
                InputSlot('attack_chains', PortType.ATTACK_CHAIN_SET,
                          requirement='required', cardinality='many'),
                InputSlot('runtime_env', PortType.RUNTIME_ENV_STATE, requirement='required',
                          required_capabilities=('auth_ready',)),
                InputSlot('extracted_tree', PortType.EXTRACTED_TREE, requirement='optional'),
                InputSlot('restored_source', PortType.RESTORED_SOURCE_TREE, requirement='optional'),
                InputSlot('credentials', PortType.CREDENTIAL_INVENTORY,
                          requirement='optional', cardinality='many'),
            ),
            outputs=(OutputSlot(
                name='verified_exploits',
                port_type=PortType.VERIFIED_EXPLOIT_SET,
                files=(
                    FileRule('analysis_report.md', format='markdown', required=True),
                    FileRule('repro.md', format='markdown', required=True),
                    FileRule('poc.py', format='python', required=True),
                    FileRule('evidence.json', format='json', required=True),
                ),
            ),),
            review=REPLAY_VALIDATOR_REVIEW,
        ),
        ExpertContract(
            expert_id='poc_author',
            plane=PLANE_RESEARCH_DAG,
            tier=TIER_T1_CORE,
            summary='Solidify complete unauthenticated RCE chains into deterministic 3-of-3 single-file Python PoCs.',
            inputs=(
                InputSlot('attack_chains', PortType.ATTACK_CHAIN_SET,
                          requirement='required', cardinality='many'),
                InputSlot('runtime_env', PortType.RUNTIME_ENV_STATE, requirement='optional',
                          any_of_capabilities=('http_reachable', 'tcp_service_reachable', 'local_harness_ready')),
                InputSlot('binary_artifacts', PortType.BINARY_EXPLOIT_ARTIFACT_SET,
                          requirement='optional', cardinality='many'),
                _NOTES_OPT,
            ),
            outputs=(OutputSlot(
                name='verified_exploits',
                port_type=PortType.VERIFIED_EXPLOIT_SET,
                files=(
                    FileRule('analysis_report.md', format='markdown', required=True),
                    FileRule('poc_index.csv', format='csv', required=True, allow_empty_rows=True),
                    FileRule('poc/*/*/poc.py', format='python', required=False, is_glob=True),
                    FileRule('poc/*/*/repro.md', format='markdown', required=False, is_glob=True),
                    FileRule('poc/*/*/evidence.json', format='json', required=False, is_glob=True),
                ),
                allow_empty_denominator=True,
            ),),
            review=REPLAY_VALIDATOR_REVIEW,
            dag_role=DAG_ROLE_SPINE,
        ),

        # ---- S13-S14 Specialist B-Class Independent Reviewers (6) -----------
        ExpertContract(
            expert_id='review_falsifier',
            plane=PLANE_RESEARCH_DAG,
            tier=TIER_T1_CORE,
            summary='Blindly challenge structured vulnerability and attack-chain claims against raw source/evidence.',
            inputs=(
                InputSlot('static_candidates', PortType.STATIC_CANDIDATE_BUNDLE,
                          requirement='conditional', cardinality='many',
                          synthesize_fan_in_index=True, exclude_globs=('*.md', '**/*.md')),
                InputSlot('attack_chains', PortType.ATTACK_CHAIN_SET,
                          requirement='conditional', cardinality='many',
                          exclude_globs=('*.md', '**/*.md')),
                InputSlot('binary_exploit_artifacts', PortType.BINARY_EXPLOIT_ARTIFACT_SET,
                          requirement='conditional', cardinality='many',
                          exclude_globs=('*.md', '**/*.md')),
                InputSlot('extracted_tree', PortType.EXTRACTED_TREE, requirement='optional'),
                InputSlot('restored_source', PortType.RESTORED_SOURCE_TREE, requirement='optional'),
            ),
            outputs=(OutputSlot(
                name='falsification_verdicts',
                port_type=PortType.CLAIM_FALSIFICATION_SET,
                files=(
                    FileRule('analysis_report.md', format='markdown', required=True),
                    FileRule('verdicts.csv', format='csv', required=True),
                    FileRule('counter_evidence.csv', format='csv', required=True),
                ),
            ),),
            review=MACHINE_ONLY_REVIEW,
            blind_input_isolation=True,
            dag_role=DAG_ROLE_REVIEW,
        ),
        ExpertContract(
            expert_id='review_reanalyst',
            plane=PLANE_RESEARCH_DAG,
            tier=TIER_T2_WEB_AUTH,
            summary='Clean-room rebuild assigned security analyses strictly from raw code without prior conclusions.',
            inputs=(
                InputSlot('extracted_tree', PortType.EXTRACTED_TREE, requirement='required',
                          exclude_globs=('*.md', '**/*.md')),
                InputSlot('restored_source', PortType.RESTORED_SOURCE_TREE, requirement='optional',
                          exclude_globs=('*.md', '**/*.md')),
                InputSlot('bypass_plans', PortType.HARDENING_BYPASS_PLAN_SET,
                          requirement='conditional', cardinality='many',
                          exclude_globs=('*.md', '**/*.md')),
            ),
            outputs=(OutputSlot(
                name='independent_reanalysis',
                port_type=PortType.INDEPENDENT_REANALYSIS_SET,
                files=(
                    FileRule('independent_analysis.md', format='markdown', required=True),
                    FileRule('reanalysis_index.csv', format='csv', required=True),
                    FileRule('disagreement_log.csv', format='csv', required=True),
                ),
            ),),
            review=MACHINE_ONLY_REVIEW,
            blind_input_isolation=True,
            dag_role=DAG_ROLE_REVIEW,
        ),
        ExpertContract(
            expert_id='review_attack_validator',
            plane=PLANE_RESEARCH_DAG,
            tier=TIER_T1_CORE,
            summary='Independently replay dynamic proofs and PoCs on a clean/restored target instance.',
            inputs=(
                InputSlot('runtime_env', PortType.RUNTIME_ENV_STATE, requirement='required',
                          any_of_capabilities=('http_reachable', 'tcp_service_reachable', 'local_harness_ready')),
                InputSlot('dynamic_verifications', PortType.DYNAMIC_VERIFICATION_SET,
                          requirement='conditional', cardinality='many',
                          exclude_globs=('*.md', '**/*.md')),
                InputSlot('verified_exploits', PortType.VERIFIED_EXPLOIT_SET,
                          requirement='conditional', cardinality='many',
                          exclude_globs=('*.md', '**/*.md')),
                InputSlot('verified_bypasses', PortType.VERIFIED_BYPASS_SET,
                          requirement='conditional', cardinality='many',
                          exclude_globs=('*.md', '**/*.md')),
                InputSlot('harvested_identities', PortType.HARVESTED_IDENTITY_SET,
                          requirement='conditional', cardinality='many',
                          exclude_globs=('*.md', '**/*.md')),
                InputSlot('cleanup_receipt', PortType.ENV_CLEANUP_RECEIPT, requirement='optional'),
            ),
            outputs=(OutputSlot(
                name='attack_replay_verdicts',
                port_type=PortType.ATTACK_REPLAY_VERDICT_SET,
                files=(
                    FileRule('trigger_report.md', format='markdown', required=True),
                    FileRule('trigger_verdicts.csv', format='csv', required=True),
                ),
            ),),
            review=MACHINE_ONLY_REVIEW,
            blind_input_isolation=True,
            dag_role=DAG_ROLE_SPINE,
        ),
        ExpertContract(
            expert_id='review_oracle',
            plane=PLANE_RESEARCH_DAG,
            tier=TIER_T2_WEB_AUTH,
            summary='Provide heterogeneous-model second opinions on bounded technical questions.',
            inputs=(
                InputSlot('oracle_handoff', PortType.ORACLE_QUESTION_HANDOFF, requirement='required',
                          include_globs=('handoff.md', 'question_index.csv')),
                InputSlot('extracted_tree', PortType.EXTRACTED_TREE, requirement='optional',
                          exclude_globs=('*.md', '**/*.md')),
            ),
            outputs=(OutputSlot(
                name='oracle_verdicts',
                port_type=PortType.ORACLE_VERDICT_SET,
                files=(
                    FileRule('independent_review.md', format='markdown', required=True),
                    FileRule('question_verdicts.csv', format='csv', required=True),
                    FileRule('dissent_log.csv', format='csv', required=True),
                ),
            ),),
            review=MACHINE_ONLY_REVIEW,
            blind_input_isolation=True,
            dag_role=DAG_ROLE_REVIEW,
        ),
        ExpertContract(
            expert_id='review_merge_auditor',
            plane=PLANE_RESEARCH_DAG,
            tier=TIER_T2_WEB_AUTH,
            summary='Deduplicate multi-expert findings sharing identical root causes and fix scopes.',
            inputs=(
                InputSlot('static_candidates', PortType.STATIC_CANDIDATE_BUNDLE,
                          requirement='conditional', cardinality='many',
                          synthesize_fan_in_index=True, exclude_globs=('*.md', '**/*.md')),
                InputSlot('aggregated_chains', PortType.AGGREGATED_CHAIN_SET,
                          requirement='conditional', cardinality='many',
                          exclude_globs=('*.md', '**/*.md')),
                InputSlot('validated_vulns', PortType.VALIDATED_VULN_REGISTRY, requirement='optional'),
                InputSlot('route_registry', PortType.ROUTE_REGISTRY, requirement='optional',
                          exclude_globs=('*.md', '**/*.md')),
            ),
            outputs=(OutputSlot(
                name='root_cause_groups',
                port_type=PortType.ROOT_CAUSE_GROUP_SET,
                files=(
                    FileRule('merge_report.md', format='markdown', required=True),
                    FileRule('merge_decisions.csv', format='csv', required=True),
                    FileRule('root_cause_groups.csv', format='csv', required=True),
                ),
            ),),
            review=MACHINE_ONLY_REVIEW,
            blind_input_isolation=True,
            dag_role=DAG_ROLE_REVIEW,
        ),

        # ---- S16 Reporting, Reconciliation & Compliance (3) -----------------
        ExpertContract(
            expert_id='report_writer',
            plane=PLANE_RESEARCH_DAG,
            tier=TIER_T1_CORE,
            summary='Assemble verified evidence, PoCs, and coverage limits into reproducible technical reports.',
            inputs=(
                InputSlot('attack_chains', PortType.ATTACK_CHAIN_SET,
                          requirement='optional', cardinality='many'),
                InputSlot('verified_exploits', PortType.VERIFIED_EXPLOIT_SET,
                          requirement='optional', cardinality='many'),
                InputSlot('validated_vulns', PortType.VALIDATED_VULN_REGISTRY, requirement='optional'),
                InputSlot('dynamic_results', PortType.DYNAMIC_VERIFICATION_SET,
                          requirement='optional', cardinality='many'),
                InputSlot('severity_rankings', PortType.SEVERITY_RANKING_SET, requirement='optional'),
                InputSlot('route_registry', PortType.ROUTE_REGISTRY, requirement='optional'),
                InputSlot('runtime_env', PortType.RUNTIME_ENV_STATE, requirement='optional'),
                InputSlot('extracted_tree', PortType.EXTRACTED_TREE, required=False),
                InputSlot('restored_source', PortType.RESTORED_SOURCE_TREE, required=False, many=True),
                InputSlot('static_candidates', PortType.STATIC_CANDIDATE_BUNDLE, required=False, many=True),
                _NOTES_OPT,
            ),
            outputs=(OutputSlot(
                name='product_report',
                port_type=PortType.PRODUCT_REPORT_BUNDLE,
                files=(
                    FileRule('analysis_report.md', format='markdown', required=True),
                    FileRule('report.json', format='json', required=False),
                    FileRule('coverage_limits.csv', format='csv', required=False),
                    FileRule('reports/*/*/*/analysis_report.md', format='markdown', required=False, is_glob=True),
                ),
                allow_empty_denominator=True,
            ),),
            review=REPORT_COMPLIANCE_REVIEW,
            dag_role=DAG_ROLE_SPINE,
        ),
        ExpertContract(
            expert_id='report_compliance',
            plane=PLANE_RESEARCH_DAG,
            tier=TIER_T1_CORE,
            summary='Verify final report compliance on language, secret hygiene, citations, and structure.',
            inputs=(
                InputSlot('product_report', PortType.PRODUCT_REPORT_BUNDLE, requirement='required'),
            ),
            outputs=(OutputSlot(
                name='report_compliance',
                port_type=PortType.REPORT_COMPLIANCE_SET,
                files=(
                    FileRule('compliance_review.md', format='markdown', required=True),
                    FileRule('lint_results.csv', format='csv', required=True),
                ),
            ),),
            review=MACHINE_ONLY_REVIEW,
            dag_role=DAG_ROLE_REVIEW,
        ),

        # ---- Platform Ops Plane (3) -----------------------------------------
        ExpertContract(
            expert_id='env_doctor',
            plane=PLANE_PLATFORM_OPS,
            tier=TIER_T4_OPS_GOV,
            summary='Diagnose and repair lab host carrier, QEMU, Docker, or OS dependency blockers.',
            inputs=(
                InputSlot('predeploy_recipe', PortType.PREDEPLOY_RECIPE, requirement='optional'),
                InputSlot('runtime_env', PortType.RUNTIME_ENV_STATE, requirement='optional'),
            ),
            outputs=(OutputSlot(
                name='repair_receipt',
                port_type=PortType.ENV_REPAIR_RECEIPT,
                files=(
                    FileRule('environment_repair_report.md', format='markdown', required=True),
                    FileRule('repair_actions.csv', format='csv', required=True),
                    FileRule('repair_verification.csv', format='csv', required=True),
                    FileRule('machine_state.json', format='json', required=True),
                ),
            ),),
            review=MACHINE_ONLY_REVIEW,
            dag_role=DAG_ROLE_OPS,
        ),
        ExpertContract(
            expert_id='env_restorer',
            plane=PLANE_PLATFORM_OPS,
            tier=TIER_T4_OPS_GOV,
            summary='Clean up or reset lab environments to a known-clean baseline for replay or handoff.',
            inputs=(
                InputSlot('runtime_env', PortType.RUNTIME_ENV_STATE, requirement='optional'),
            ),
            outputs=(OutputSlot(
                name='cleanup_receipt',
                port_type=PortType.ENV_CLEANUP_RECEIPT,
                files=(
                    FileRule('cleanup_report.md', format='markdown', required=True),
                    FileRule('cleanup_checklist.csv', format='csv', required=True),
                    FileRule('cleanup_confirmation.json', format='json', required=True),
                    FileRule('startup_guide.md', format='markdown', required=True),
                ),
            ),),
            review=MACHINE_ONLY_REVIEW,
            dag_role=DAG_ROLE_OPS,
        ),

        # ---- Governance & Retrospective Plane (8) ---------------------------
    ]

    registry: dict[str, ExpertContract] = {}
    for contract in contracts:
        if contract.expert_id in registry:
            raise ValueError(f'Duplicate expert_id in EXPERT_IO_REGISTRY: {contract.expert_id!r}')
        if contract.plane not in VALID_PLANES:
            raise ValueError(f'Invalid plane {contract.plane!r} for {contract.expert_id!r}')
        if contract.tier not in VALID_TIERS:
            raise ValueError(f'Invalid tier {contract.tier!r} for {contract.expert_id!r}')
        if contract.dag_role not in VALID_DAG_ROLES:
            raise ValueError(f'Invalid dag_role {contract.dag_role!r} for {contract.expert_id!r}')
        registry[contract.expert_id] = contract
    return registry


EXPERT_IO_REGISTRY: dict[str, ExpertContract] = _build_registry()


def get_expert_contract(expert_id: str) -> ExpertContract:
    """Return the declarative ExpertContract for ``expert_id``, raising KeyError if unknown."""
    try:
        return EXPERT_IO_REGISTRY[expert_id]
    except KeyError as error:
        raise KeyError(f'Unknown expert_id {expert_id!r} in EXPERT_IO_REGISTRY.') from error


def experts_in_planes(planes: Iterable[str]) -> tuple[ExpertContract, ...]:
    allowed = set(planes)
    return tuple(
        EXPERT_IO_REGISTRY[eid]
        for eid in sorted(EXPERT_IO_REGISTRY)
        if EXPERT_IO_REGISTRY[eid].plane in allowed
    )


def validate_registry_against_roster(roster_expert_ids: Iterable[str]) -> None:
    """Assert exact 1-to-1 coverage between EXPERT_IO_REGISTRY and roster.json."""
    expected = set(roster_expert_ids)
    actual = set(EXPERT_IO_REGISTRY)
    missing = sorted(expected - actual)
    extra = sorted(actual - expected)
    if missing or extra:
        raise ValueError(
            f'EXPERT_IO_REGISTRY mismatch with roster: missing={missing!r}, extra={extra!r}'
        )
    for eid, contract in EXPERT_IO_REGISTRY.items():
        if contract.review.reviewer_expert_id:
            if contract.review.reviewer_expert_id not in EXPERT_IO_REGISTRY:
                raise ValueError(
                    f'{eid!r} references unknown reviewer {contract.review.reviewer_expert_id!r}'
                )
            reviewer = EXPERT_IO_REGISTRY[contract.review.reviewer_expert_id]
            if reviewer.review.tier != REVIEW_MACHINE_ONLY:
                raise ValueError(
                    f'Reviewer {reviewer.expert_id!r} must have machine_only review policy to prevent recursion.'
                )
        if contract.review.clean_env_via and contract.review.clean_env_via not in EXPERT_IO_REGISTRY:
            raise ValueError(
                f'{eid!r} references unknown clean_env_via expert {contract.review.clean_env_via!r}'
            )


def load_shipped_roster_ids(roster_path: Path | None = None) -> tuple[str, ...]:
    path = roster_path or (
        Path(__file__).resolve().parents[1]
        / 'modules/knowledge/content/experts/roster.json'
    )
    data = json.loads(Path(path).read_text(encoding='utf-8'))
    return tuple(sorted(data['experts'].keys()))
