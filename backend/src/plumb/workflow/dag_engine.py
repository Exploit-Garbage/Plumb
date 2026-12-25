"""Unified Dynamic DAG orchestration engine over PortBus, VulnLedger, and ConductorLoop.

Replaces the rigid fixed-stage product_research coordinator, Regime A StageEngine, and hardcoded
source recipes with one single execution architecture:
  1. T=0 Deterministic Fast-Start Bootstrap (seeding PortBus + immediate Wave-0 extraction/deploy).
  2. Typed Port Blackboard + Specialist ``review_*`` fan-in DAG waves driven by ConductorLoop.
  3. Epoch Exhaustion Loop (advancing Epoch when unvisited surfaces or newly harvested credentials
     remain on PortBus before concluding).
  4. Terminal Task.status settlement (COMPLETED / BLOCKED) and unified deliverable publication.
"""

from __future__ import annotations

import base64
import csv
import hashlib
import json
import re
from typing import Sequence

from plumb.contracts.environment import environment_for
from plumb.contracts.deployment_policy import isolated_planning, lead_managed, policy_for
from plumb.contracts.host_tools import grant_for
from plumb.contracts.io_registry import PortType
from plumb.contracts.provider_error import is_quota_exhausted, quota_exhausted_failure, rate_limit_failure
from plumb.kernel import statuses
from plumb.kernel.clock import SystemClock
from plumb.kernel.dialogue_admission import input_wait_reason
from plumb.kernel.environment_dispatch import dispatch_ready
from plumb.kernel.exit_review import settle_exit_reviews
from plumb.kernel.execution import execution_block_reason
from plumb.kernel.port_bus import (
    CAP_CONTAINER_UP,
    CAP_HTTP_REACHABLE,
    CAP_LOCAL_HARNESS_READY,
    CAP_SOURCE_READABLE,
    CAP_TCP_SERVICE_REACHABLE,
    PACKET_ACCEPTED,
    _effective_runtime_capabilities,
    list_packets,
    publish_packet,
)
from plumb.kernel.port_publication import current_dag_epoch, has_port_bus
from plumb.kernel.product_final_output import ProductFinalOutputError, publish_final_product_outputs
from plumb.kernel.product_findings import ProductFindingsError, publish_product_findings, read_product_findings
from plumb.kernel.records import WorkOrder
from plumb.kernel.runtime_failures import retry_state
from plumb.kernel.store import Stored, list_task_events
from plumb.kernel.vuln_ledger import (
    STATE_STATIC_CANDIDATE,
    VulnLedgerReducer,
    is_disruptive_candidate,
)
from plumb.persistence.provider_cooldown import COLLECTION as COOLDOWN_COLLECTION, quota_circuit_status
from plumb.contracts.workflow_profiles import (
    WORKFLOW_PROFILES,
    WORKFLOW_PROFILE_ALIASES,
    normalize_workflow_profile,
)
from plumb.persistence.published_reports import latest_source_report, publish_source_report

FINAL_OUTPUT_EVENT = 'product_final_output'
DAG_EPOCH_COLLECTION = 'dag_epochs'
MAX_AUTO_VERIFY_CLONES_PER_DIGEST = 2
DYNAMIC_PROBER_MAX_BATCH = 3
_NON_AUTO_EXTRACT_PROFILES = frozenset({
    'whitebox_source_audit',
    'native_binary_firmware',
    'live_target_fast_verify',
    'verifier_only_blind_triage',
})
_SAFE_POINT_ID_RE = re.compile(r'[A-Za-z0-9][A-Za-z0-9._-]{0,79}')
_READABLE_SOURCE_SUFFIXES: dict[str, str] = {
    '.py': 'python', '.js': 'nodejs', '.ts': 'nodejs', '.jsx': 'nodejs', '.tsx': 'nodejs',
    '.java': 'java', '.go': 'go', '.php': 'php', '.rb': 'ruby', '.cs': 'dotnet',
    '.c': 'c', '.cc': 'cpp', '.cpp': 'cpp', '.h': 'c', '.rs': 'rust',
}

LIMITS = [
    'simulation: research concerns only the exact authorized imported versions and scopes.',
    'Static candidates require falsification or runtime verification before being reported as confirmed.',
    'Dynamic claims require original approved probe receipts and replay validation.',
]


def registration(store, task_id: str) -> dict | None:
    """Return the product/DAG registration event for ``task_id``, or ``None``."""
    events = store.list_events(task_id, kinds=('dag_task_registered', 'product_research_registered'))
    return events[-1] if events else None


def accepted_delivery(store, order) -> dict | None:
    """Return the latest accepted delivery for a completed work order."""
    if order.status != statuses.COMPLETED:
        return None
    accepted = [
        row for row in store.list_deliveries_for_work_order(order.work_order_id)
        if row.get('disposition') == 'accepted' and row.get('attempt', 0) == order.attempts
    ]
    if not accepted:
        accepted = [
            row for row in store.list_deliveries_for_work_order(order.work_order_id)
            if row.get('disposition') == 'accepted'
        ]
    return max(accepted, key=lambda row: row.get('attempt', 0)) if accepted else None


def _environment_is_live_ready(store, task_id: str) -> bool:
    """Fail-closed durable host readiness check.

    Returns True ONLY when ``environment_for(store, task_id)`` is a non-``lead_managed`` dict with
    ``status == 'ready'``, ``service_ready is True``, and ``not needs_reverify``.
    """
    env_state = environment_for(store, task_id)
    if not isinstance(env_state, dict) or lead_managed(env_state):
        return False
    return (
        env_state.get('status') == 'ready'
        and env_state.get('service_ready') is True
        and not env_state.get('needs_reverify')
    )


def _environment_blocks_runtime_packets(store, task_id: str) -> bool:
    """Return True when durable host environment_state invalidates RuntimeEnvState packets."""
    env_state = environment_for(store, task_id)
    if isinstance(env_state, dict) and not lead_managed(env_state):
        if (
            env_state.get('status') != 'ready'
            or env_state.get('needs_reverify')
            or env_state.get('service_ready') is False
        ):
            return True
    return False


def _has_ready_runtime_env(store, task_id: str) -> bool:
    """Return True when PortBus holds an accepted RuntimeEnvState packet with live readiness."""
    if _environment_blocks_runtime_packets(store, task_id):
        return False
    env_pkts = list_packets(
        store, task_id, port_type=PortType.RUNTIME_ENV_STATE, allow_provisional=False,
    )
    if not env_pkts:
        return False
    all_active = list_packets(store, task_id, allow_provisional=False)
    caps = _effective_runtime_capabilities(all_active)
    if {CAP_HTTP_REACHABLE, CAP_TCP_SERVICE_REACHABLE, CAP_LOCAL_HARNESS_READY, CAP_CONTAINER_UP, 'env_ready'} & caps:
        return True
    return any(bool(pkt.capabilities) for pkt in env_pkts)


def _has_prober_runtime_env(store, task_id: str) -> bool:
    """Return True when RuntimeEnvState is ready or any non-stale RuntimeEnvState has protocol reachability."""
    if _environment_blocks_runtime_packets(store, task_id):
        return False
    if _has_ready_runtime_env(store, task_id):
        return True
    non_stale = list_packets(store, task_id, allow_provisional=True)
    has_env_pkt = any(p.port_type == PortType.RUNTIME_ENV_STATE.value for p in non_stale)
    reach_caps = {CAP_HTTP_REACHABLE, CAP_TCP_SERVICE_REACHABLE, CAP_LOCAL_HARNESS_READY}
    return has_env_pkt and bool(reach_caps & _effective_runtime_capabilities(non_stale))


def _publish_json_packet(
    store,
    evidence,
    ids,
    *,
    task_id: str,
    payload: dict,
    relative_path: str,
    evidence_kind: str,
    ref_prefix: str,
    port_type: PortType,
    producer_expert_id: str,
    work_order_id: str,
    slot_name: str,
    capabilities: Sequence[str] = (),
    summary_meta: dict | None = None,
    epoch: int = 1,
    ref_override: str = '',
) -> dict:
    """Serialize ``payload`` into EvidenceStore and publish an accepted ``PortPacket``."""
    blob = (json.dumps(payload, ensure_ascii=False, indent=2) + '\n').encode('utf-8')
    ref = ref_override or (
        ids.mint(ref_prefix) if ids is not None and hasattr(ids, 'mint') else f'{ref_prefix}-{task_id}'
    )
    evidence.put(task_id, ref, blob, kind=evidence_kind)
    return publish_packet(
        store,
        task_id=task_id,
        port_type=port_type,
        producer_expert_id=producer_expert_id,
        work_order_id=work_order_id,
        artifacts=[{
            'relative_path': relative_path,
            'artifact_ref': ref,
            'sha256': hashlib.sha256(blob).hexdigest(),
            'bytes': len(blob),
        }],
        capabilities=list(capabilities),
        summary_meta=dict(summary_meta or {}),
        slot_name=slot_name,
        status=PACKET_ACCEPTED,
        epoch=epoch,
    )


def _create_bootstrap_work_order(
    store,
    ids,
    *,
    task_id: str,
    expert_id: str,
    goal: str,
    acceptance: tuple[str, ...],
    targets: tuple[str, ...],
    research_stage: str,
    decision_reason: str,
    inputs: tuple[str, ...] = (),
    priority: int = 0,
) -> str:
    """Mint, persist, and record an accepted kernel bootstrap ``WorkOrder``."""
    wo_id = ids.mint('wo')
    work = WorkOrder(
        work_order_id=wo_id,
        task_id=task_id,
        goal=goal,
        acceptance=acceptance,
        expert_id=expert_id,
        status=statuses.PENDING,
        targets=targets,
        operation='research',
        priority=priority,
        inputs=inputs,
        research_stage=research_stage,
    )
    store.create_work_order(work)
    store.append_decision(ids.mint('dec'), {
        'by': 'kernel',
        'task_id': task_id,
        'disposition': 'accepted',
        'work_order_id': wo_id,
        'profile_id': expert_id,
        'goal': work.goal,
        'reason': decision_reason,
    })
    return wo_id


def _delivery_observed_in_plans(store, task_id: str, delivery_id: str) -> bool:
    """Return True once a non-review_only, non-rejected Lead plan event has observed ``delivery_id``."""
    if not delivery_id or not hasattr(store, 'list_events'):
        return False
    for ev in store.list_events(task_id, kinds=('plan',)):
        if not isinstance(ev, dict):
            continue
        if ev.get('review_only') is True or ev.get('rejected') is True:
            continue
        work_results = ev.get('work_results')
        if isinstance(work_results, dict):
            for info in work_results.values():
                if isinstance(info, dict) and info.get('delivery_id') == delivery_id:
                    return True
        planning_inputs = ev.get('planning_inputs')
        if isinstance(planning_inputs, (list, tuple)):
            for row in planning_inputs:
                if (isinstance(row, (list, tuple)) and len(row) >= 4
                        and row[0] == 'result' and row[3] == delivery_id):
                    return True
    return False


def should_yield_auto_verify_to_0day_closure(store, task_id: str, *, now: float | None = None) -> bool:
    """Bounded, starvation-free predicate for yielding Tier-2 ``:auto_verify`` to Tier-0 closure.

    Returns True iff either:
      P1: A Tier-0 0day-closure work order (poc_author / review_attack_validator /
          report_writer / report_compliance) is currently ``PENDING``, ``dispatch_ready``,
          and not in retry cooldown (even if awaiting Lead's next ``plan_round`` for
          ``dispatch_guard`` clearance). Once that order enters ``BLOCKED`` or ``WAITING``,
          P1 immediately becomes False so exploration is never starved.
      P2: An active accepted positive ``AttackChainSet`` / ``AggregatedChainSet`` packet has
          no created ``poc_author`` work order yet AND its producer delivery has not yet been
          observed by any Lead ``plan`` event (single-shot Lead planning window).
    """
    from plumb.kernel.environment_dispatch import dispatch_ready
    from plumb.kernel.runtime_failures import retry_wait_reason
    from plumb.kernel.scheduling import TIER_0DAY_CLOSURE, dispatch_priority_tier

    check_now = SystemClock().now() if now is None else float(now)
    orders = [row.record for row in store.list_work_orders(task_id)]

    # P1: Ready/PENDING Tier-0 closure work order waiting for lock or plan clearance.
    for w in orders:
        if w.status != statuses.PENDING:
            continue
        if dispatch_priority_tier(w) > TIER_0DAY_CLOSURE:
            continue
        if not dispatch_ready(store, w):
            continue
        if retry_wait_reason(store, task_id, w, check_now):
            continue
        return True

    # P2: Fresh positive AttackChainSet not yet seen by Lead and not yet assigned a poc_author.
    active_chain_pkts = [
        pkt for pkt in list_packets(store, task_id, allow_provisional=False)
        if pkt.port_type in (PortType.ATTACK_CHAIN_SET.value, PortType.AGGREGATED_CHAIN_SET.value)
        and int((pkt.summary_meta or {}).get('chain_count', 0) or 0) > 0
    ]
    if not active_chain_pkts:
        return False

    poc_orders = [w for w in orders if w.expert_id == 'poc_author' and not w.exit_review_for]
    for pkt in active_chain_pkts:
        if _delivery_observed_in_plans(store, task_id, pkt.delivery_id):
            continue
        pkt_artifact_refs = {
            str(a.get('artifact_ref') or '')
            for a in (pkt.artifacts or ())
            if isinstance(a, dict) and a.get('artifact_ref')
        }
        already_assigned = False
        for pw in poc_orders:
            bindings = pw.port_bindings if isinstance(pw.port_bindings, dict) else {}
            if (pkt.packet_id in str(bindings)
                    or (pkt.work_order_id and pkt.work_order_id in (pw.depends_on or ()))
                    or (pkt_artifact_refs and pkt_artifact_refs.intersection(pw.inputs or ()))):
                already_assigned = True
                break
        if not already_assigned and not poc_orders:
            return True
        if not already_assigned:
            # If older poc_author orders exist for earlier chains, still yield once for this new packet.
            return True
    return False


def _inspect_local_read_roots(read_roots: Sequence[str]) -> tuple[int, list[str], list[str]]:
    """Deterministically inspect authorized local ``read_roots`` for readable source or native binaries."""
    from pathlib import Path

    source_count = 0
    stacks: set[str] = set()
    binary_files: list[str] = []
    visited = 0
    for root_str in read_roots or ():
        root = Path(root_str)
        if not root.exists():
            continue
        candidates = [root] if root.is_file() else root.rglob('*')
        for item in candidates:
            if visited >= 2000:
                break
            if item.is_symlink() or not item.is_file():
                continue
            visited += 1
            suffix = item.suffix.lower()
            if suffix in _READABLE_SOURCE_SUFFIXES:
                source_count += 1
                stacks.add(_READABLE_SOURCE_SUFFIXES[suffix])
            elif suffix in ('.elf', '.so', '.bin'):
                stacks.add('elf')
                binary_files.append(str(item))
            elif suffix in ('.exe', '.dll'):
                stacks.add('pe')
                binary_files.append(str(item))
            else:
                try:
                    with item.open('rb') as fh:
                        magic = fh.read(4)
                    if magic == b'\x7fELF':
                        stacks.add('elf')
                        binary_files.append(str(item))
                    elif magic[:2] == b'MZ':
                        stacks.add('pe')
                        binary_files.append(str(item))
                except OSError:
                    pass
    return source_count, sorted(stacks), binary_files[:32]


def _seed_workflow_profile_ports(
    *,
    store,
    evidence,
    ids,
    task,
    workflow_profile: str,
    manifest_body: dict,
) -> dict:
    """Host-verified deterministic T=0 port seeding for specialized workflow profiles.

    Redlines enforced:
      - NEVER fabricates ``service_ready=True`` without a verified live readiness receipt and
        ``_environment_is_live_ready(store, task.task_id) == True``.
      - External blind-triage candidates enter strictly as ``STATE_STATIC_CANDIDATE`` (never
        ``DYNAMIC_EXISTS`` or ``achieved``).
    """
    seeded: dict = {'seeded_ports': []}
    task_id = task.task_id

    if workflow_profile == 'whitebox_source_audit' and task.read_roots and evidence is not None:
        src_count, stacks, _bins = _inspect_local_read_roots(task.read_roots)
        if src_count > 0:
            loc_doc = {
                'extracted_tree_path': task.read_roots[0],
                'read_roots': list(task.read_roots),
                'source_readable': True,
                'readable_source_files': src_count,
                'detected_stacks': stacks,
            }
            _publish_json_packet(
                store,
                evidence,
                ids,
                task_id=task_id,
                payload=loc_doc,
                relative_path='extraction_location.json',
                evidence_kind='whitebox_extracted_tree',
                ref_prefix='ext',
                port_type=PortType.EXTRACTED_TREE,
                producer_expert_id='host_import',
                work_order_id='host-whitebox-seed',
                slot_name='extracted_tree',
                capabilities=(CAP_SOURCE_READABLE,),
                summary_meta={
                    'source_readable': True,
                    'detected_stacks': stacks,
                    'file_count': src_count,
                },
            )
            seeded['seeded_ports'].append(PortType.EXTRACTED_TREE.value)

    if workflow_profile == 'native_binary_firmware' and task.read_roots and evidence is not None:
        _src_count, stacks, bin_files = _inspect_local_read_roots(task.read_roots)
        declared_stacks = [str(s).lower() for s in (manifest_body.get('detected_stacks') or ()) if str(s).strip()]
        merged_stacks = sorted(set(stacks) | set(declared_stacks) | ({'elf'} if bin_files and not stacks else set()))
        if bin_files:
            loc_doc = {
                'extracted_tree_path': task.read_roots[0],
                'binary_files': bin_files,
                'source_readable': False,
                'detected_stacks': merged_stacks,
            }
            _publish_json_packet(
                store,
                evidence,
                ids,
                task_id=task_id,
                payload=loc_doc,
                relative_path='extraction_location.json',
                evidence_kind='binary_extracted_tree',
                ref_prefix='ext',
                port_type=PortType.EXTRACTED_TREE,
                producer_expert_id='host_import',
                work_order_id='host-binary-seed',
                slot_name='extracted_tree',
                summary_meta={
                    'source_readable': False,
                    'detected_stacks': merged_stacks,
                    'binary_count': len(bin_files),
                },
            )
            seeded['seeded_ports'].append(PortType.EXTRACTED_TREE.value)

    if workflow_profile in ('live_target_fast_verify', 'verifier_only_blind_triage') and evidence is not None:
        # Fail-closed: NEVER trust unverified manifest_body['verified_runtime_receipt'] alone!
        # Require durable host-verified environment_state (_environment_is_live_ready == True).
        if _environment_is_live_ready(store, task_id):
            env_state = environment_for(store, task_id) or {}
            verif_spec = ((env_state.get('verification') or {}).get('spec') or env_state.get('deployment_spec') or {})
            receipt_hint = (
                manifest_body.get('verified_runtime_receipt')
                if isinstance(manifest_body.get('verified_runtime_receipt'), dict)
                else {}
            )
            proto = str(
                env_state.get('protocol')
                or verif_spec.get('protocol')
                or receipt_hint.get('protocol')
                or 'http'
            ).lower()
            address = str(
                env_state.get('server_address')
                or verif_spec.get('url')
                or verif_spec.get('endpoint')
                or receipt_hint.get('server_address')
                or receipt_hint.get('harness_path')
                or 'http://127.0.0.1'
            )
            cap = (
                CAP_TCP_SERVICE_REACHABLE if proto == 'tcp'
                else (CAP_LOCAL_HARNESS_READY if proto in ('local', 'harness') else CAP_HTTP_REACHABLE)
            )
            env_doc = {
                'server_address': address,
                'protocol': proto,
                'verified_by_host': True,
            }
            _publish_json_packet(
                store,
                evidence,
                ids,
                task_id=task_id,
                payload=env_doc,
                relative_path='deployment_result.json',
                evidence_kind='verified_runtime_seed',
                ref_prefix='env',
                port_type=PortType.RUNTIME_ENV_STATE,
                producer_expert_id='host_import',
                work_order_id='host-live-verify-seed',
                slot_name='runtime_env',
                capabilities=(cap,),
                summary_meta=env_doc,
            )
            seeded['seeded_ports'].append(PortType.RUNTIME_ENV_STATE.value)

    if workflow_profile == 'verifier_only_blind_triage' and evidence is not None:
        seed_candidates = (
            manifest_body.get('seed_candidates')
            if manifest_body.get('seed_candidates') is not None
            else manifest_body.get('external_candidates')
        )
        if isinstance(seed_candidates, list) and seed_candidates:
            artifacts: list[dict] = []
            valid_points: list[str] = []
            for idx, item in enumerate(seed_candidates):
                if not isinstance(item, dict):
                    continue
                pid = str(item.get('point_id') or f'ext-{idx + 1:03d}').strip()
                if not _SAFE_POINT_ID_RE.fullmatch(pid) or '..' in pid:
                    raise ValueError(
                        f'Invalid external candidate point_id {pid!r}: must match '
                        f'{_SAFE_POINT_ID_RE.pattern!r} with no path traversal.'
                    )
                entry_pt = str(item.get('entry_point') or '').strip()
                if not entry_pt:
                    continue
                pdoc = {
                    'point_id': pid,
                    'entry_point': entry_pt,
                    'vuln_class': str(item.get('vuln_class') or 'rce'),
                    'auth_mode': str(item.get('auth_mode') or 'anonymous'),
                    'summary': str(item.get('summary') or f'External triage candidate {pid}'),
                }
                pblob = json.dumps(pdoc, ensure_ascii=False, indent=2).encode('utf-8')
                pref = ids.mint('cand')
                evidence.put(task_id, pref, pblob, kind='external_triage_candidate')
                artifacts.append({
                    'relative_path': f'points/{pid}/point.json',
                    'artifact_ref': pref,
                    'sha256': hashlib.sha256(pblob).hexdigest(),
                })
                valid_points.append(pid)
            if artifacts:
                publish_packet(
                    store,
                    task_id=task_id,
                    port_type=PortType.STATIC_CANDIDATE_BUNDLE,
                    producer_expert_id='host_import',
                    work_order_id='host-blind-triage-seed',
                    artifacts=artifacts,
                    summary_meta={
                        'candidate_count': len(valid_points),
                        'candidate_point_count': len(valid_points),
                        'point_ids': valid_points,
                    },
                    slot_name='static_candidates',
                    status=PACKET_ACCEPTED,
                    epoch=1,
                )
                VulnLedgerReducer.ingest_delivery(
                    store,
                    evidence,
                    task_id=task_id,
                    expert_id='host_import',
                    delivery_id='host-blind-triage-seed',
                    artifacts=artifacts,
                    product_id=task.product_id,
                )
                seeded['seeded_ports'].append(PortType.STATIC_CANDIDATE_BUNDLE.value)
    return seeded


def register_dag_research(
    *,
    store,
    evidence=None,
    ids,
    task_id: str,
    manifest: dict | None = None,
    regime: str = 'DAG',
    max_cycles: int = 1,
    has_deployment: bool = False,
    bootstrap: bool = True,
    streaming_dynamic_verification: bool | None = None,
    workflow_profile: str | None = None,
) -> dict:
    """Register a Dynamic DAG research task, seed PortBus, and materialize Wave-0 bootstrap work."""
    if type(max_cycles) is not int or max_cycles < 1 or regime not in ('A', 'B', 'C', 'DAG'):
        raise ValueError('Research supports regime A/B/C/DAG and requires a positive integer max_cycles.')
    if registration(store, task_id) is not None:
        raise ValueError('This task already has registered research.')

    manifest_body = manifest or {'artifacts': [], 'inputs': [], 'simulation': True}
    raw_profile = workflow_profile if workflow_profile is not None else manifest_body.get('workflow_profile')
    resolved_profile = normalize_workflow_profile(raw_profile)
    pkg_artifacts = _prepare_package_blobs(evidence, task_id, manifest_body.get('artifacts', ()))

    task = store.load_task(task_id).record
    if not pkg_artifacts and task.read_roots and evidence is not None:
        roots_ref = ids.mint('pkg')
        roots_bytes = json.dumps({'read_roots': list(task.read_roots)}, ensure_ascii=False, indent=2).encode('utf-8')
        evidence.put(task_id, roots_ref, roots_bytes, kind='read_roots_manifest')
        pkg_artifacts = [{
            'relative_path': 'read_roots.json',
            'artifact_ref': roots_ref,
            'sha256': hashlib.sha256(roots_bytes).hexdigest(),
        }]

    reg_payload = {
        'task_id': task_id,
        'manifest': manifest_body,
        'regime': 'DAG',
        'requested_regime': regime,
        'workflow_profile': resolved_profile,
        'max_cycles': max_cycles,
        'has_deployment': bool(has_deployment),
        'bootstrap': bool(bootstrap),
        'simulation': True,
        **(
            {'streaming_dynamic_verification': bool(streaming_dynamic_verification)}
            if streaming_dynamic_verification is not None
            else {}
        ),
    }
    store.append_event(ids.mint('evt'), {'kind': 'product_research_registered', **reg_payload})
    store.append_event(ids.mint('evt'), {'kind': 'dag_task_registered', **reg_payload})

    existing_epoch = store._repo.load(DAG_EPOCH_COLLECTION, task_id)
    if existing_epoch is None:
        store._repo.save(DAG_EPOCH_COLLECTION, task_id, {
            'task_id': task_id,
            'epoch': 1,
            'max_epochs': max_cycles,
            'history': [],
        }, 0)
    if not store.list_events(task_id, kinds=('dag_port_bus_initialized',)):
        store.append_event(ids.mint('evt'), {
            'kind': 'dag_port_bus_initialized',
            'task_id': task_id,
            'auto_extract_after_deploy': resolved_profile not in _NON_AUTO_EXTRACT_PROFILES,
            'workflow_profile': resolved_profile,
            'simulation': True,
        })

    if pkg_artifacts:
        publish_packet(
            store,
            task_id=task_id,
            port_type=PortType.PRODUCT_PACKAGE_SET,
            producer_expert_id='host_import',
            work_order_id='host-import',
            artifacts=pkg_artifacts,
            capabilities=['packages_staged'],
            summary_meta={
                'file_count': len(pkg_artifacts),
                'artifact_count': len(manifest_body.get('artifacts', ())),
            },
            slot_name='product_packages',
            status=PACKET_ACCEPTED,
            epoch=1,
        )

    profile_seed = _seed_workflow_profile_ports(
        store=store,
        evidence=evidence,
        ids=ids,
        task=task,
        workflow_profile=resolved_profile,
        manifest_body=manifest_body,
    )
    has_seeded_extracted = PortType.EXTRACTED_TREE.value in profile_seed['seeded_ports']
    has_seeded_candidates = PortType.STATIC_CANDIDATE_BUNDLE.value in profile_seed['seeded_ports']

    bootstrapped: list[str] = []
    if bootstrap and not store.list_work_orders(task_id):
        if has_seeded_candidates and _has_prober_runtime_env(store, task_id):
            auto_wo = maybe_auto_dispatch_dynamic_prober(store, ids, task_id)
            if auto_wo:
                bootstrapped.append(auto_wo)
                return {**reg_payload, **profile_seed, 'bootstrapped_work_orders': bootstrapped}
        if has_seeded_extracted and resolved_profile == 'whitebox_source_audit':
            bootstrapped.append(_create_bootstrap_work_order(
                store,
                ids,
                task_id=task_id,
                expert_id='api_extractor',
                goal='Extract HTTP/RPC routes, auth middleware chains, and handlers into RouteRegistry from whitebox source.',
                acceptance=('Deliver valid route_registry.csv and analysis_report.md backed by host observation evidence.',),
                targets=task.read_roots,
                research_stage='dag:1:bootstrap',
                decision_reason='T=0 whitebox_source_audit bootstrap: ExtractedTree seeded directly from readable source.',
            ))
            return {**reg_payload, **profile_seed, 'bootstrapped_work_orders': bootstrapped}
        if has_seeded_extracted and resolved_profile == 'native_binary_firmware':
            bootstrapped.append(_create_bootstrap_work_order(
                store,
                ids,
                task_id=task_id,
                expert_id='vuln_mem_primitive',
                goal='Audit unpacked native binaries for memory corruption primitives and mitigations.',
                acceptance=('Deliver compliant static audit bundle for native binary memory primitives.',),
                targets=task.read_roots,
                research_stage='dag:1:bootstrap',
                decision_reason='T=0 native_binary_firmware bootstrap: unpacked binary tree ready for primitive audit.',
            ))
            return {**reg_payload, **profile_seed, 'bootstrapped_work_orders': bootstrapped}
        env_state = environment_for(store, task_id)
        grant = grant_for(store, task_id) or {}
        effective_policy = (env_state or {}).get('deployment_policy') or policy_for(store, task_id)
        is_isolated_deploy_first = bool(
            isolated_planning({'deployment_policy': effective_policy})
            and (effective_policy or {}).get('research_order') == 'deployment_first'
        )
        has_container_contract = any(
            ev.get('kind') == 'application_authorized'
            for ev in store.list_events(task_id, kinds=('application_authorized',))
        )
        runtime_ready = _has_ready_runtime_env(store, task_id) or bool(
            env_state is not None
            and env_state.get('status') == 'ready'
            and not env_state.get('needs_reverify')
        )
        host_owns_deploy_first = bool(
            is_isolated_deploy_first
            and not has_container_contract
            and not runtime_ready
            and grant.get('environment_workflow')
        )
        needs_deploy_first = (
            has_deployment
            and (effective_policy or {}).get('research_order') != 'parallel_static'
            and not has_container_contract
            and not runtime_ready
            and (
                (env_state is None and not host_owns_deploy_first)
                or lead_managed(env_state)
                or (is_isolated_deploy_first and not grant.get('environment_workflow'))
            )
        )

        if needs_deploy_first:
            # Strict Deploy-First Gate: ONLY materialize deployment_engineer at T=0;
            # extractor is held until RuntimeEnvState is verified alive!
            bootstrapped.append(_create_bootstrap_work_order(
                store,
                ids,
                task_id=task_id,
                expert_id='deployment_engineer',
                goal='全量部署目标全部随包模块与服务并完成同入口可达/登录验收，产出 RuntimeEnvState。',
                acceptance=('Deliver truthful deployment_result.json and readiness verification.',),
                targets=task.read_roots,
                research_stage='lab:environment:deployment',
                decision_reason='T=0 strict deploy-first bootstrap: verify live target before static extraction.',
            ))
        elif (
            resolved_profile == 'live_target_fast_verify'
            and PortType.RUNTIME_ENV_STATE.value in profile_seed['seeded_ports']
            and CAP_HTTP_REACHABLE in _effective_runtime_capabilities(list_packets(store, task_id, allow_provisional=False))
        ):
            bootstrapped.append(_create_bootstrap_work_order(
                store,
                ids,
                task_id=task_id,
                expert_id='surface_mapper',
                goal='Map live HTTP target functional domains and network-reachable entrypoints into RuntimeSurfaceMap.',
                acceptance=('Deliver surface_inventory.csv and analysis_report.md backed by host observation evidence.',),
                targets=task.read_roots,
                research_stage='dag:1:bootstrap',
                decision_reason='T=0 live_target_fast_verify bootstrap: verified live HTTP target ready for surface mapping.',
            ))
        elif (
            (pkg_artifacts or task.read_roots)
            and not host_owns_deploy_first
            and resolved_profile not in _NON_AUTO_EXTRACT_PROFILES
        ):
            bootstrapped.append(_create_bootstrap_work_order(
                store,
                ids,
                task_id=task_id,
                expert_id='extractor',
                goal=(
                    'Materialize read-only target backend code, configs, and dependencies '
                    'from imported packages or source trees into ExtractedTree.'
                ),
                acceptance=(
                    'Materialize a read-only extracted_tree directory and deliver valid '
                    'extraction_location.json backed by host observation evidence.',
                ),
                targets=task.read_roots,
                inputs=tuple(manifest_body.get('inputs', ())),
                research_stage='dag:1:bootstrap',
                decision_reason='T=0 fast-start bootstrap: deterministic package extraction.',
            ))

    return {**reg_payload, **profile_seed, 'bootstrapped_work_orders': bootstrapped}


def ensure_task_port_bus(
    store,
    evidence,
    ids,
    task_id: str,
    *,
    max_epochs: int = 1,
    workflow_profile: str | None = None,
) -> None:
    """Initialize ``dag_epochs``, mark PortBus active, and seed ``read_roots`` + profile ports."""
    import os

    if store is None or not hasattr(store, '_repo'):
        return
    raw_wp = (
        workflow_profile
        if workflow_profile is not None
        else ((os.environ.get('PLUMB_WORKFLOW_PROFILE') or '').strip() or None)
    )
    resolved_profile = normalize_workflow_profile(raw_wp) if raw_wp else ''
    try:
        bounded_epochs = max(1, int(max_epochs or 1))
    except (TypeError, ValueError):
        bounded_epochs = 1
    with store.transaction() as tx:
        if tx._repo.load(DAG_EPOCH_COLLECTION, task_id) is None:
            tx._repo.save(DAG_EPOCH_COLLECTION, task_id, {
                'task_id': task_id,
                'epoch': 1,
                'max_epochs': bounded_epochs,
                'history': [],
            }, 0)
        already = tx.list_events(task_id, kinds=('dag_port_bus_initialized',))
        auto_extract_flag = resolved_profile not in _NON_AUTO_EXTRACT_PROFILES
        if not already:
            evt_id = ids.mint('evt') if ids is not None and hasattr(ids, 'mint') else f'dag-bus-{task_id}'
            tx.append_event(evt_id, {
                'kind': 'dag_port_bus_initialized',
                'task_id': task_id,
                'auto_extract_after_deploy': auto_extract_flag,
                **({'workflow_profile': resolved_profile} if resolved_profile else {}),
                'simulation': True,
            })
        elif resolved_profile and not any(ev.get('workflow_profile') for ev in already):
            evt_id = ids.mint('evt') if ids is not None and hasattr(ids, 'mint') else f'dag-bus-wp-{task_id}'
            tx.append_event(evt_id, {
                'kind': 'dag_port_bus_initialized',
                'task_id': task_id,
                'auto_extract_after_deploy': auto_extract_flag,
                'workflow_profile': resolved_profile,
                'simulation': True,
            })
    task_stored = store.load_task(task_id)
    if task_stored is None:
        return
    existing_packets = list_packets(store, task_id, include_inactive=True)
    if not existing_packets:
        read_roots = tuple(task_stored.record.read_roots or ())
        remote_target = (grant_for(store, task_id) or {}).get('remote_target')
        if (read_roots or remote_target) and evidence is not None:
            roots_ref = ids.mint('pkg') if ids is not None and hasattr(ids, 'mint') else f'pkg-{task_id}-roots'
            roots_payload: dict = {'read_roots': list(read_roots)}
            if isinstance(remote_target, dict) and remote_target:
                roots_payload['remote_target'] = dict(remote_target)
            _publish_json_packet(
                store,
                evidence,
                ids,
                task_id=task_id,
                payload=roots_payload,
                relative_path='read_roots.json',
                evidence_kind='read_roots_manifest',
                ref_prefix='pkg',
                ref_override=roots_ref,
                port_type=PortType.PRODUCT_PACKAGE_SET,
                producer_expert_id='host_import',
                work_order_id='host-import',
                slot_name='product_packages',
                capabilities=('packages_staged',),
                summary_meta={'file_count': 1, 'artifact_count': 0},
            )
    already_profile_seeded = any(
        pkt.work_order_id in (
            'host-whitebox-seed',
            'host-binary-seed',
            'host-live-verify-seed',
            'host-blind-triage-seed',
        )
        for pkt in existing_packets
    )
    if resolved_profile and resolved_profile != 'full_closed_source_deploy' and not already_profile_seeded:
        profile_seed = _seed_workflow_profile_ports(
            store=store,
            evidence=evidence,
            ids=ids,
            task=task_stored.record,
            workflow_profile=resolved_profile,
            manifest_body={'workflow_profile': resolved_profile},
        )
        if ids is not None and hasattr(ids, 'mint') and not store.list_work_orders(task_id):
            seeded_ports = profile_seed['seeded_ports']
            if (
                resolved_profile == 'verifier_only_blind_triage'
                and (
                    PortType.STATIC_CANDIDATE_BUNDLE.value in seeded_ports
                    or bool(list_packets(store, task_id, port_type=PortType.STATIC_CANDIDATE_BUNDLE, allow_provisional=False))
                )
                and _has_prober_runtime_env(store, task_id)
            ):
                maybe_auto_dispatch_dynamic_prober(store, ids, task_id)
            elif (
                resolved_profile == 'whitebox_source_audit'
                and PortType.EXTRACTED_TREE.value in seeded_ports
            ):
                _create_bootstrap_work_order(
                    store,
                    ids,
                    task_id=task_id,
                    expert_id='api_extractor',
                    goal='Extract HTTP/RPC routes, auth middleware chains, and handlers into RouteRegistry from whitebox source.',
                    acceptance=('Deliver valid route_registry.csv and analysis_report.md backed by host observation evidence.',),
                    targets=task_stored.record.read_roots,
                    research_stage='dag:1:bootstrap',
                    decision_reason='T=0 whitebox_source_audit bootstrap: ExtractedTree seeded directly from readable source.',
                )
            elif (
                resolved_profile == 'native_binary_firmware'
                and PortType.EXTRACTED_TREE.value in seeded_ports
            ):
                _create_bootstrap_work_order(
                    store,
                    ids,
                    task_id=task_id,
                    expert_id='vuln_mem_primitive',
                    goal='Audit unpacked native binaries for memory corruption primitives and mitigations.',
                    acceptance=('Deliver compliant static audit bundle for native binary memory primitives.',),
                    targets=task_stored.record.read_roots,
                    research_stage='dag:1:bootstrap',
                    decision_reason='T=0 native_binary_firmware bootstrap: unpacked binary tree ready for primitive audit.',
                )
            elif (
                resolved_profile == 'live_target_fast_verify'
                and PortType.RUNTIME_ENV_STATE.value in seeded_ports
                and CAP_HTTP_REACHABLE in _effective_runtime_capabilities(
                    list_packets(store, task_id, allow_provisional=False)
                )
            ):
                _create_bootstrap_work_order(
                    store,
                    ids,
                    task_id=task_id,
                    expert_id='surface_mapper',
                    goal='Map live HTTP target functional domains and network-reachable entrypoints into RuntimeSurfaceMap.',
                    acceptance=('Deliver surface_inventory.csv and analysis_report.md backed by host observation evidence.',),
                    targets=task_stored.record.read_roots,
                    research_stage='dag:1:bootstrap',
                    decision_reason='T=0 live_target_fast_verify bootstrap: verified live HTTP target ready for surface mapping.',
                )


def maybe_auto_dispatch_extractor_after_deploy(store, ids, task_id: str) -> str | None:
    """Auto-materialize ``extractor`` once strict T=0 deployment publishes a ready ``RuntimeEnvState``."""
    if store is None or ids is None or not hasattr(store, '_repo'):
        return None
    reg = registration(store, task_id)
    if reg is not None and reg.get('bootstrap') is False:
        return None
    reg_profile = ''
    if isinstance(reg, dict):
        raw_reg_wp = reg.get('workflow_profile') or (
            reg.get('manifest', {}).get('workflow_profile')
            if isinstance(reg.get('manifest'), dict)
            else ''
        )
        if raw_reg_wp:
            reg_profile = normalize_workflow_profile(str(raw_reg_wp))
    if reg_profile in _NON_AUTO_EXTRACT_PROFILES:
        return None
    bus_init_events = store.list_events(task_id, kinds=('dag_port_bus_initialized',))
    if bus_init_events:
        latest_bus = bus_init_events[-1]
        if latest_bus.get('auto_extract_after_deploy') is False:
            return None
        bus_wp = latest_bus.get('workflow_profile')
        if bus_wp and normalize_workflow_profile(str(bus_wp)) in _NON_AUTO_EXTRACT_PROFILES:
            return None
    elif reg is None:
        return None
    task_stored = store.load_task(task_id)
    if task_stored is None or task_stored.record.status != statuses.RUNNING:
        return None
    if execution_block_reason(store, task_id):
        return None
    if not _has_ready_runtime_env(store, task_id):
        return None
    if list_packets(store, task_id, port_type=PortType.EXTRACTED_TREE, allow_provisional=False):
        return None

    manifest_body = reg.get('manifest') if isinstance(reg, dict) and isinstance(reg.get('manifest'), dict) else {}
    remote_grant = grant_for(store, task_id) or {}
    has_material = (
        bool(list_packets(store, task_id, port_type=PortType.PRODUCT_PACKAGE_SET))
        or bool(task_stored.record.read_roots)
        or bool(manifest_body.get('inputs'))
        or bool(remote_grant.get('remote_target'))
        or bool(remote_grant.get('node') and not remote_grant.get('lab_observation'))
    )
    if not has_material:
        return None

    with store.transaction() as tx:
        fresh_task = tx.load_task(task_id)
        if fresh_task is None or fresh_task.record.status != statuses.RUNNING:
            return None
        if execution_block_reason(tx, task_id) or not _has_ready_runtime_env(tx, task_id):
            return None
        if list_packets(tx, task_id, port_type=PortType.EXTRACTED_TREE, allow_provisional=False):
            return None
        orders = [row.record for row in tx.list_work_orders(task_id)]
        if any(w.expert_id == 'extractor' and not w.exit_review_for for w in orders):
            return None
        epoch = current_dag_epoch(tx, task_id)
        return _create_bootstrap_work_order(
            tx,
            ids,
            task_id=task_id,
            expert_id='extractor',
            goal=(
                'Materialize read-only target backend code, configs, and dependencies '
                'from the ready runtime environment or product packages into ExtractedTree.'
            ),
            acceptance=(
                'Materialize a read-only extracted_tree directory and deliver valid '
                'extraction_location.json backed by host observation evidence.',
            ),
            targets=fresh_task.record.read_roots,
            inputs=tuple(manifest_body.get('inputs', ())),
            research_stage=f'dag:{epoch}:auto_extract',
            decision_reason='Deploy-first gate satisfied: auto-dispatching extractor after RuntimeEnvState readiness.',
        )


def is_streaming_dynamic_verification_enabled(store, task_id: str) -> bool:
    """Return True when event-driven streaming ``dynamic_prober`` auto-dispatch is active."""
    if store is None:
        return False
    reg_events = list_task_events(store, task_id, kinds=('dag_task_registered', 'product_research_registered'))
    for ev in reversed(reg_events):
        if isinstance(ev.get('streaming_dynamic_verification'), bool):
            return ev['streaming_dynamic_verification']
        manifest = ev.get('manifest')
        if isinstance(manifest, dict) and isinstance(manifest.get('streaming_dynamic_verification'), bool):
            return manifest['streaming_dynamic_verification']

    reg = registration(store, task_id)
    if isinstance(reg, dict) and (
        reg.get('has_deployment') is True
        or reg.get('workflow_profile') == 'verifier_only_blind_triage'
    ):
        return True

    bus_events = list_task_events(store, task_id, kinds=('dag_port_bus_initialized',))
    if bus_events and bus_events[-1].get('workflow_profile') == 'verifier_only_blind_triage':
        return True

    task_stored = store.load_task(task_id)
    if task_stored is not None and task_stored.record.mode != 'simulation_only':
        return True

    grant = grant_for(store, task_id)
    if isinstance(grant, dict) and bool(grant.get('node') or grant.get('remote_target')):
        return True
    return False


def _sync_unsynced_bundle_candidates(store, task_id: str, product_id: str) -> None:
    """Fallback: seed ``STATIC_CANDIDATE`` entries from active ``StaticCandidateBundle`` packet metadata."""
    from pathlib import PurePosixPath

    cand_packets = list_packets(
        store, task_id, port_type=PortType.STATIC_CANDIDATE_BUNDLE, allow_provisional=False,
    )
    for pkt in cand_packets:
        producer = pkt.producer_expert_id
        summary_meta = pkt.summary_meta or {}
        meta_pids = list(summary_meta.get('point_ids') or ())
        if 'point_ids' not in summary_meta:
            for art in pkt.artifacts:
                parts = PurePosixPath(str(art.get('relative_path', '')).lstrip('/')).parts
                if len(parts) == 3 and parts[0] == 'points' and parts[2] == 'point.json':
                    if parts[1] not in meta_pids:
                        meta_pids.append(parts[1])
        missing_pids = [
            str(pid).strip()
            for pid in meta_pids
            if str(pid).strip()
            and VulnLedgerReducer.get_entry(store, task_id, producer, str(pid).strip()) is None
        ]
        if missing_pids:
            VulnLedgerReducer.record_static_candidates(
                store,
                task_id=task_id,
                product_id=product_id,
                source_expert_id=producer,
                point_ids=missing_pids,
                delivery_id=pkt.delivery_id,
            )


def _active_quota_circuit(
    store, task_id: str, now: float, *, provider_id: str | None = None,
) -> dict | None:
    """Return active provider quota circuit-breaker info for ``task_id``, or ``None``."""
    if store is None or not hasattr(store, '_repo'):
        return None
    if provider_id:
        return quota_circuit_status(store, str(provider_id), now)
    demand = store._repo.load('scheduling_demands', task_id)
    if demand is not None and isinstance(demand[0], dict) and demand[0].get('provider_id'):
        return quota_circuit_status(store, str(demand[0]['provider_id']), now)
    for pid, _body, _rev in store._repo.list_collection(COOLDOWN_COLLECTION):
        if circuit := quota_circuit_status(store, pid, now):
            return circuit
    return None


def _auto_verify_batch_digest(work) -> str:
    if not str(getattr(work, 'research_stage', '') or '').endswith(':auto_verify'):
        return ''
    bindings = getattr(work, 'port_bindings', None) or {}
    if not isinstance(bindings, dict):
        return ''
    if explicit := str(bindings.get('batch_keys_digest') or '').strip():
        return explicit
    raw_keys = bindings.get('unverified_vuln_keys')
    if isinstance(raw_keys, (list, tuple)) and raw_keys:
        keys = sorted(dict.fromkeys(str(k).strip() for k in raw_keys if str(k).strip()))
        if keys:
            return hashlib.sha256(','.join(keys).encode('utf-8')).hexdigest()[:12]
    indep = str(bindings.get('independent_reason') or '')
    if indep.startswith('auto_delta_batch:'):
        return indep.split(':', 1)[1].strip()
    return ''


def _is_non_cloneable_auto_verify_block(store, task_id: str, work) -> bool:
    """True when a BLOCKED ``:auto_verify`` WO failed due to backpressure/busy/unconfirmed cleanup."""
    if work.status != statuses.BLOCKED:
        return False
    state = retry_state(store, task_id, work) or {}
    if not state and hasattr(store, '_repo'):
        rows = [
            body for _sid, body, _rev in store._repo.list_collection('runtime_failures', task_id=task_id)
            if isinstance(body, dict) and body.get('work_order_id') == work.work_order_id
        ]
        if rows:
            state = max(rows, key=lambda r: (r.get('created_at', 0), str(r.get('session_id', ''))))
    wait_reason = str(getattr(work, 'wait_reason', '') or '')
    if state.get('cleanup_confirmed') is False and not state.get('recovery_cleanup_confirmed'):
        return True
    if quota_exhausted_failure(state) or is_quota_exhausted(wait_reason, state):
        return True
    if rate_limit_failure(state) or state.get('error_kind') == 'provider_rate_limit':
        return True
    combined_reason = (wait_reason + ' ' + str(state.get('reason') or '')).lower()
    if (state.get('error_kind') == 'repository_busy'
            or 'repository is busy' in combined_reason
            or 'database is locked' in combined_reason):
        return True
    return False


_is_disruptive_candidate_entry = is_disruptive_candidate


def maybe_auto_dispatch_dynamic_prober(
    store, ids, task_id: str, *, now: float | None = None, provider_id: str | None = None,
) -> str | None:
    """Auto-dispatch a high-priority delta ``dynamic_prober`` micro-batch with zero Lead latency."""
    if store is None or ids is None:
        return None
    task_stored = store.load_task(task_id)
    if task_stored is None or task_stored.record.status != statuses.RUNNING:
        return None
    if execution_block_reason(store, task_id):
        return None
    if not is_streaming_dynamic_verification_enabled(store, task_id):
        return None
    check_now = SystemClock().now() if now is None else float(now)
    if _active_quota_circuit(store, task_id, check_now, provider_id=provider_id) is not None:
        return None

    VulnLedgerReducer.rollback_orphaned_verifying(store, task_id)

    if not _has_prober_runtime_env(store, task_id):
        return None
    if should_yield_auto_verify_to_0day_closure(store, task_id, now=check_now):
        return None

    _sync_unsynced_bundle_candidates(store, task_id, task_stored.record.product_id)
    unverified = VulnLedgerReducer.list_entries(store, task_id, states=(STATE_STATIC_CANDIDATE,))
    if not unverified:
        return None

    with store.transaction() as tx:
        fresh_task = tx.load_task(task_id)
        if fresh_task is None or fresh_task.record.status != statuses.RUNNING:
            return None
        if execution_block_reason(tx, task_id):
            return None
        if _active_quota_circuit(tx, task_id, check_now, provider_id=provider_id) is not None:
            return None
        VulnLedgerReducer.rollback_orphaned_verifying(tx, task_id)
        orders = [row.record for row in tx.list_work_orders(task_id)]
        if any(
            w.expert_id == 'dynamic_prober'
            and not w.exit_review_for
            and (
                w.status == statuses.RUNNING
                or (
                    str(w.research_stage or '').endswith(':auto_verify')
                    and (
                        w.status == statuses.PENDING
                        or (w.status == statuses.WAITING and w.attempts == 0)
                    )
                )
            )
            for w in orders
        ):
            return None

        if not _has_prober_runtime_env(tx, task_id):
            return None
        if should_yield_auto_verify_to_0day_closure(tx, task_id, now=check_now):
            return None

        tx_packets = list_packets(tx, task_id, allow_provisional=False)
        unverified_tx = VulnLedgerReducer.list_entries(tx, task_id, states=(STATE_STATIC_CANDIDATE,))
        if not unverified_tx:
            return None

        auto_verify_orders = [
            w for w in orders
            if w.expert_id == 'dynamic_prober'
            and not w.exit_review_for
            and str(w.research_stage or '').endswith(':auto_verify')
        ]
        if any(_is_non_cloneable_auto_verify_block(tx, task_id, w) for w in auto_verify_orders):
            return None

        orders_by_digest: dict[str, list[WorkOrder]] = {}
        for w in auto_verify_orders:
            digest = _auto_verify_batch_digest(w)
            if digest:
                orders_by_digest.setdefault(digest, []).append(w)

        from plumb.kernel.vuln_ledger import _parse_qualified_point

        def _normalize_bound_key(raw_key: str) -> str:
            text = str(raw_key or '').strip()
            if not text:
                return ''
            src, pid = _parse_qualified_point(text)
            if src and pid:
                return f'{src}:{pid}'
            return text

        active_bound_keys: set[str] = set()
        for w in orders:
            if (w.expert_id == 'dynamic_prober'
                    and not w.exit_review_for
                    and w.status in (statuses.PENDING, statuses.RUNNING, statuses.WAITING)):
                raw_keys = (getattr(w, 'port_bindings', None) or {}).get('unverified_vuln_keys')
                if isinstance(raw_keys, (list, tuple)):
                    for k in raw_keys:
                        nk = _normalize_bound_key(k)
                        if nk:
                            active_bound_keys.add(nk)

        exhausted_keys: set[str] = set()
        for digest, group in orders_by_digest.items():
            if len(group) >= MAX_AUTO_VERIFY_CLONES_PER_DIGEST:
                for w in group:
                    raw_keys = (getattr(w, 'port_bindings', None) or {}).get('unverified_vuln_keys')
                    if isinstance(raw_keys, (list, tuple)):
                        for k in raw_keys:
                            nk = _normalize_bound_key(k)
                            if nk:
                                exhausted_keys.add(nk)

        from plumb.kernel.vuln_ledger import candidate_verification_priority_key

        entry_by_key = {e.vuln_key: e for e in unverified_tx}
        all_sorted_keys = sorted(
            dict.fromkeys(e.vuln_key for e in unverified_tx),
            key=lambda k: candidate_verification_priority_key(
                entry_by_key.get(k),
                k,
                is_disruptive=_is_disruptive_candidate_entry(entry_by_key.get(k)),
            ),
        )
        remaining_keys = [
            k for k in all_sorted_keys
            if k not in exhausted_keys and k not in active_bound_keys
        ]
        sorted_keys: list[str] = []
        batch_keys_digest = ''
        while remaining_keys:
            candidate_slice = remaining_keys[:DYNAMIC_PROBER_MAX_BATCH]
            candidate_digest = hashlib.sha256(','.join(candidate_slice).encode('utf-8')).hexdigest()[:12]
            if len(orders_by_digest.get(candidate_digest, ())) >= MAX_AUTO_VERIFY_CLONES_PER_DIGEST:
                remaining_keys = remaining_keys[len(candidate_slice):]
                continue
            sorted_keys = candidate_slice
            batch_keys_digest = candidate_digest
            break
        if not sorted_keys:
            return None

        epoch = current_dag_epoch(tx, task_id)

        cand_packets = [p for p in tx_packets if p.port_type == PortType.STATIC_CANDIDATE_BUNDLE.value]
        selected_set = set(sorted_keys)
        wanted_sources = {e.source_expert_id for e in unverified_tx if e.vuln_key in selected_set}
        matched_pkt_ids = [p.packet_id for p in cand_packets if p.producer_expert_id in wanted_sources]
        packet_selectors: list[str] | str = (
            matched_pkt_ids
            or [p.packet_id for p in cand_packets]
            or 'all'
        )

        indep_reason = f'auto_delta_batch:{batch_keys_digest}'
        from plumb.kernel.work_replacement import replacements as current_replacements

        existing_repl = current_replacements(tx, task_id)
        prior_blocked = next(
            (
                prior for prior in reversed(orders_by_digest.get(batch_keys_digest, ()))
                if prior.status == statuses.BLOCKED
                and prior.work_order_id not in existing_repl
                and not any(o.replacement_of == prior.work_order_id for o in orders)
            ),
            None,
        )
        wo_id = ids.mint('wo')
        prober_work = WorkOrder(
            work_order_id=wo_id,
            task_id=task_id,
            goal=(
                f'Dynamically verify incremental static candidate micro-batch '
                f'({len(sorted_keys)} point(s), {indep_reason}) against live runtime.'
            ),
            acceptance=(
                'Deliver truthful dynamic_verification_result.json for the assigned candidate micro-batch.',
            ),
            expert_id='dynamic_prober',
            status=statuses.PENDING,
            targets=fresh_task.record.read_roots,
            operation='research',
            priority=1,
            research_stage=f'dag:{epoch}:auto_verify',
            replacement_of=prior_blocked.work_order_id if prior_blocked is not None else '',
            replacement_reason=(
                f'Streaming auto-verify retry superseding blocked micro-batch {prior_blocked.work_order_id} ({indep_reason}).'
                if prior_blocked is not None else ''
            ),
            port_bindings={
                'unverified_vuln_keys': list(sorted_keys),
                'batch_keys_digest': batch_keys_digest,
                'static_candidates': packet_selectors,
                'independent_reason': indep_reason,
            },
        )
        tx.create_work_order(prober_work)
        VulnLedgerReducer.mark_verifying(tx, task_id, sorted_keys, work_order_id=wo_id)
        tx.append_decision(ids.mint('dec'), {
            'by': 'kernel',
            'task_id': task_id,
            'disposition': 'accepted',
            'work_order_id': wo_id,
            'profile_id': 'dynamic_prober',
            'goal': prober_work.goal,
            'independent_reason': indep_reason,
            'batch_keys_digest': batch_keys_digest,
            'unverified_vuln_keys': list(sorted_keys),
            'reason': 'Streaming auto-dispatch: delta dynamic verification micro-batch',
        })
        return wo_id


def _prepare_package_blobs(evidence, task_id: str, artifacts) -> list[dict]:
    """Decode imported artifact snapshots into raw file blobs in EvidenceStore for PortMounter."""
    if evidence is None or not artifacts:
        return []
    prepared: list[dict] = []
    for item in artifacts:
        if not isinstance(item, dict):
            continue
        ev_id = item.get('evidence_id') or item.get('artifact_id')
        rel_path = str(item.get('relative_path') or '').strip().lstrip('/')
        if not ev_id or not rel_path or not evidence.exists(task_id, ev_id):
            continue
        raw_bytes = evidence.read_bytes(task_id, ev_id)
        try:
            doc = json.loads(raw_bytes.decode('utf-8'))
            if isinstance(doc, dict) and 'content' in doc and 'encoding' in doc:
                if doc['encoding'] == 'base64':
                    file_bytes = base64.b64decode(doc['content'])
                else:
                    file_bytes = str(doc['content']).encode('utf-8')
            else:
                file_bytes = raw_bytes
        except Exception:
            file_bytes = raw_bytes
        blob_ref = f'pkg-{ev_id}'
        if not evidence.exists(task_id, blob_ref):
            evidence.put(task_id, blob_ref, file_bytes, kind='package_file')
        prepared.append({
            'relative_path': rel_path,
            'artifact_ref': blob_ref,
            'sha256': hashlib.sha256(file_bytes).hexdigest(),
        })
    return prepared


def seed_container_runtime_env(store, evidence, ids, task_id: str, deploy_result: dict) -> dict | None:
    """Publish a RuntimeEnvState packet on PortBus when host container deployment succeeds."""
    if evidence is None or deploy_result.get('status') != 'ready':
        return None
    existing = [
        p for p in list_packets(store, task_id, port_type=PortType.RUNTIME_ENV_STATE)
        if p.producer_expert_id == 'host_deployment'
    ]
    if existing:
        return existing[-1].as_dict()
    services = deploy_result.get('services') or []
    address = 'http://127.0.0.1'
    if services and isinstance(services[0], dict):
        address = str(services[0].get('endpoint') or services[0].get('address') or address)
    doc = {
        'installation_completed': True,
        'server_address': address,
        'login_verified': False,
        'username': '',
        'password': '',
        'pages_after_login_accessible': False,
        'status': 'ready',
        'capabilities': ['env_ready', 'http_reachable'],
    }
    with store.transaction() as tx:
        return _publish_json_packet(
            tx,
            evidence,
            ids,
            task_id=task_id,
            payload=doc,
            relative_path='deployment_result.json',
            evidence_kind='deployment_result',
            ref_prefix='envblob',
            port_type=PortType.RUNTIME_ENV_STATE,
            producer_expert_id='host_deployment',
            work_order_id='host-deployment',
            slot_name='runtime_env',
            capabilities=('env_ready', 'http_reachable'),
            summary_meta={'server_address': address, 'login_verified': False},
            epoch=current_dag_epoch(tx, task_id),
        )


def should_advance_epoch(store, task_id: str) -> str | None:
    """Return a non-empty reason to advance DAG Epoch if unvisited surfaces or new creds remain."""
    loaded = store._repo.load(DAG_EPOCH_COLLECTION, task_id)
    if loaded is None:
        return None
    state, _rev = loaded
    epoch = int(state.get('epoch', 1))
    max_epochs = int(state.get('max_epochs', 1))
    if epoch >= max_epochs:
        return None

    packets = list_packets(store, task_id)
    if not packets:
        return None

    def _seq(pkt_id: str) -> int:
        try:
            return int(pkt_id.rsplit('-', 1)[1])
        except (IndexError, ValueError):
            return 0

    cred_pkts = [
        p for p in packets
        if (
            (
                p.port_type in (PortType.CREDENTIAL_INVENTORY.value, PortType.HARVESTED_IDENTITY_SET.value)
                and ('auth_ready' in p.capabilities
                     or int(p.summary_meta.get('credential_count', 0)) > 0
                     or int(p.summary_meta.get('harvested_count', 0)) > 0)
            )
            or (
                p.port_type == PortType.ATTACK_CHAIN_SET.value
                and int(p.summary_meta.get('unlocked_state_count', 0)) > 0
            )
        )
        and int(p.epoch) == epoch
    ]
    if cred_pkts:
        latest_cred_seq = max(_seq(p.packet_id) for p in cred_pkts)
        followup_pkts = [
            p for p in packets
            if p.port_type in (
                PortType.STATIC_CANDIDATE_BUNDLE.value,
                PortType.DYNAMIC_VERIFICATION_SET.value,
                PortType.VERIFIED_BYPASS_SET.value,
                PortType.ATTACK_CHAIN_SET.value,
            )
            and _seq(p.packet_id) > latest_cred_seq
        ]
        if not followup_pkts:
            return 'Newly harvested credentials/identities or unlocked states are available on PortBus without a follow-up audit wave.'

    route_pkts = [p for p in packets if p.port_type == PortType.ROUTE_REGISTRY.value]
    total_routes = max(
        (int(p.summary_meta.get('interface_count', 0)) for p in route_pkts),
        default=0,
    )
    candidate_pkts = [p for p in packets if p.port_type == PortType.STATIC_CANDIDATE_BUNDLE.value]
    if total_routes > 0 and not candidate_pkts:
        return f'RouteRegistry exposed {total_routes} interfaces with zero vuln_* audit waves executed yet.'

    return None


def advance_dag_epoch(store, ids, task_id: str, reason: str) -> int:
    """Increment DAG Epoch and append a planning wake note for ConductorLoop."""
    with store.transaction() as tx:
        loaded = tx._repo.load(DAG_EPOCH_COLLECTION, task_id)
        if loaded is None:
            next_epoch = 2
            tx._repo.save(DAG_EPOCH_COLLECTION, task_id, {
                'task_id': task_id,
                'epoch': next_epoch,
                'max_epochs': next_epoch,
                'history': [{'epoch': next_epoch, 'reason': reason}],
            }, 0)
        else:
            state, rev = loaded
            next_epoch = int(state.get('epoch', 1)) + 1
            history = [*list(state.get('history', ())), {'epoch': next_epoch, 'reason': reason}]
            tx._repo.save(DAG_EPOCH_COLLECTION, task_id, {
                **state,
                'epoch': next_epoch,
                'history': history,
            }, rev)
        tx.append_event(ids.mint('evt'), {
            'kind': 'dag_epoch_advanced',
            'task_id': task_id,
            'epoch': next_epoch,
            'reason': reason,
            'simulation': True,
        })
        note_id = ids.mint('op')
        tx.append_decision(note_id, {
            'by': 'operator',
            'task_id': task_id,
            'disposition': 'note',
            'origin': 'dag_epoch_controller',
            'note': f'[DAG Epoch {next_epoch}] {reason} Dispatch follow-up specialists or recommend stop if exhausted.',
        })
        return next_epoch


def settle_terminal_task_status(store, ids, task_id: str, *, clean: bool = True) -> str:
    """Transition Task.status to COMPLETED or BLOCKED once execution reaches a terminal state."""
    from plumb.workflow.conductor.convergence import is_converged

    with store.transaction() as tx:
        task = tx.load_task(task_id)
        if task is None:
            return ''
        current = task.record.status
        if not clean and current not in statuses.TERMINAL:
            if current != statuses.CANCELLING:
                tx.save_task(Stored(task.record.with_status(statuses.CANCELLING), task.revision))
            return statuses.CANCELLING
        if current != statuses.RUNNING:
            return current
        final_event = next(
            (ev for ev in reversed(tx.list_events(task_id, kinds=(FINAL_OUTPUT_EVENT,)))),
            None,
        )
        if final_event is not None and final_event.get('status') == 'failed':
            tx.save_task(Stored(task.record.with_status(statuses.BLOCKED), task.revision))
            return statuses.BLOCKED
        if is_converged(tx, task_id):
            orders_now = [row.record for row in tx.list_work_orders(task_id)]
            opt_waiting_ids = [
                w.work_order_id for w in orders_now if w.status == statuses.WAITING
            ]
            tx.save_task(Stored(task.record.with_status(statuses.COMPLETED), task.revision))
            tx.append_event(ids.mint('evt'), {
                'kind': 'task_completed',
                'task_id': task_id,
                'degraded_closure': bool(opt_waiting_ids),
                **({'optional_waiting_work_order_ids': opt_waiting_ids} if opt_waiting_ids else {}),
                'simulation': True,
            })
            return statuses.COMPLETED
        if input_wait_reason(tx, task_id):
            return current
        if any(row.record.task_id == task_id for row in tx.list_inflight_sessions()):
            return current
        orders = [row.record for row in tx.list_work_orders(task_id)]
        if any(w.status in (statuses.PENDING, statuses.RUNNING) for w in orders):
            return current
        replaced = {w.replacement_of for w in orders if w.replacement_of}
        unreplaced_blocked = any(
            w.status == statuses.BLOCKED and w.work_order_id not in replaced
            for w in orders
        )
        # Never leave a RUNNING task with zero PENDING/RUNNING/inflight work and un-converged WAITING WOs
        # (would create a scheduler re-enqueue zombie loop).
        deadlocked_waiting = any(w.status == statuses.WAITING for w in orders)
        if unreplaced_blocked or deadlocked_waiting:
            tx.save_task(Stored(task.record.with_status(statuses.BLOCKED), task.revision))
            return statuses.BLOCKED
        return current


def run_dag_to_convergence(*, conductor, kernel, store, evidence, ids, task_id: str, deployment=None) -> bool:
    """Drive Wave-0 fast-start bootstrap + ConductorLoop Dynamic DAG + Epoch loop to convergence."""
    from plumb.workflow.conductor.convergence import is_converged, is_loop_halted
    from plumb.workflow.conductor.plan_results import latest_plan
    from plumb.workflow.environment import ensure_preparation

    ensure_preparation(store, ids, task_id)
    settle_exit_reviews(
        store, ids, task_id, max_attempts=kernel._max_attempts, evidence=evidence,
    )
    if deployment is not None and deployment.contract(task_id) is not None:
        dep_res = deployment(task_id, 'deploy')
        if dep_res.get('status') == 'ready':
            seed_container_runtime_env(store, evidence, ids, task_id, dep_res)
            maybe_auto_dispatch_extractor_after_deploy(store, ids, task_id)

    try:
        # Wave 0: Dispatch T=0 deterministic bootstrap orders immediately before invoking Lead!
        while (not execution_block_reason(store, task_id)
               and not is_loop_halted(store, task_id)
               and latest_plan(store, task_id) is None):
            if input_wait_reason(store, task_id):
                break
            maybe_auto_dispatch_extractor_after_deploy(store, ids, task_id)
            provider_id = getattr(getattr(kernel, 'scheduling', None), 'provider_id', None)
            maybe_auto_dispatch_dynamic_prober(
                store, ids, task_id, now=kernel._clock.now(), provider_id=provider_id,
            )
            pending_ready = any(
                dispatch_ready(store, row.record)
                and not kernel.session_admission_reason(store, task_id, work=row.record)
                for row in store.list_pending_work_orders(task_id)
            )
            if not pending_ready and not kernel.has_active(task_id) and not kernel.has_pending_completions(task_id):
                break
            outcome = kernel.run_round(task_id)
            if hasattr(conductor, '_check_and_pause_on_quota_exhaustion') and conductor._check_and_pause_on_quota_exhaustion(task_id):
                break
            maybe_auto_dispatch_extractor_after_deploy(store, ids, task_id)
            maybe_auto_dispatch_dynamic_prober(
                store, ids, task_id, now=kernel._clock.now(), provider_id=provider_id,
            )
            if not outcome.dispatched and not outcome.completed:
                if kernel.has_active(task_id):
                    kernel.wait_for_activity(task_id)
                else:
                    break

        # Wave 1..N + Epoch Exhaustion Loop
        while not execution_block_reason(store, task_id) and not is_loop_halted(store, task_id):
            conductor._drive_convergence(task_id)
            if execution_block_reason(store, task_id) or input_wait_reason(store, task_id):
                break
            if is_converged(store, task_id):
                reason = should_advance_epoch(store, task_id)
                if reason:
                    advance_dag_epoch(store, ids, task_id, reason)
                    continue
            break
    except BaseException as error:
        kernel.interrupt_task(
            task_id,
            source='coordinator_interrupted',
            error_type=type(error).__name__,
            reason=str(error),
        )
        raise
    finally:
        kernel.drain_active(task_id)

    publish_dag_final_outputs(store=store, evidence=evidence, ids=ids, task_id=task_id)
    terminal_status = settle_terminal_task_status(store, ids, task_id)
    if terminal_status == statuses.BLOCKED:
        publish_dag_final_outputs(store=store, evidence=evidence, ids=ids, task_id=task_id)
    return is_converged(store, task_id)


def publish_dag_final_outputs(*, store, evidence, ids, task_id: str, cleanup: dict | None = None) -> dict | None:
    """Publish product_findings, host final outputs, and product_research_report for DAG tasks."""
    if evidence is None:
        return None
    reg = registration(store, task_id)
    orders = [row.record for row in store.list_work_orders(task_id)]
    has_chain_or_poc = any(
        w.expert_id in ('chain_analyst', 'poc_author', 'report_writer') and w.status == statuses.COMPLETED
        for w in orders
    )
    if reg is None and not has_port_bus(store, task_id) and not has_chain_or_poc and not orders:
        return None
    findings_doc = _publish_task_findings(store, evidence, ids, task_id, registered=reg is not None)
    if findings_doc is not None:
        from plumb.kernel.port_publication import export_and_record_zero_days

        export_and_record_zero_days(store, evidence, ids, task_id)
    from plumb.kernel.publication_status import blocking_packaging_diagnostics

    blocking_unpublished = blocking_packaging_diagnostics(
        (findings_doc or {}).get('unpublished_rows') or ()
    )
    with store.transaction() as tx:
        should_project_final = (
            findings_doc is not None
            and (
                reg is not None
                or int(findings_doc.get('finding_count', 0)) > 0
                or bool(blocking_unpublished)
            )
        )
        if should_project_final:
            _publish_host_final_output(
                tx,
                ids,
                task_id,
                registered=reg is not None,
                finding_count=int(findings_doc.get('finding_count', 0)),
                blocking_unpublished=blocking_unpublished,
            )

        from plumb.workflow.report_cleanup import recorded_cleanup

        cleanup_info = recorded_cleanup(tx, evidence, task_id, cleanup)
        report = _build_dag_report(tx, task_id)
        report['cleanup'] = cleanup_info
        report['open_items'] = list(dict.fromkeys((*report['open_items'], *cleanup_info.get('open_items', ()))))
        report['cleanup_complete'] = cleanup_info['cleanup_confirmed'] is True
        constrained_info = _maybe_materialize_constrained_report(tx, ids, task_id, report)
        if constrained_info is not None:
            report['constrained_report'] = constrained_info
        if reg is None:
            return read_product_findings(tx, task_id) if findings_doc is not None else None
        prior = latest_source_report(tx, evidence, task_id, kind='product_research_report')
        if prior and {k: v for k, v in prior.items() if k != 'artifact_refs'} == report:
            return prior
        return publish_source_report(
            tx, evidence, ids, task_id, report, _report_artifacts(report), kind='product_research_report',
        )


def _publish_task_findings(store, evidence, ids, task_id, *, registered):
    from plumb.kernel.publication_status import publication_source_basis, record_publication_diagnostic

    basis = publication_source_basis(store, task_id)
    try:
        return publish_product_findings(store=store, evidence=evidence, task_id=task_id)
    except Exception as error:
        # Record this boundary before assembling the final report, which has its own failure modes.
        record_publication_diagnostic(store, ids, task_id, basis, status='failed', reason=str(error),
                                      diagnostics=[{'code': type(error).__name__, 'reason': str(error)}])
        expected = (OSError, UnicodeError, json.JSONDecodeError, csv.Error, ProductFindingsError)
        if registered or not isinstance(error, expected):
            raise
        prior_pub = next(
            iter(reversed(store.list_events(task_id, kinds=(
                'research_report_publication_failed', 'research_report_publication_succeeded',
            )))),
            None,
        )
        if (prior_pub is None or prior_pub.get('kind') != 'research_report_publication_failed'
                or prior_pub.get('reason') != str(error)):
            store.append_event(ids.mint('evt'), {
                'kind': 'research_report_publication_failed', 'task_id': task_id,
                'reason': str(error), 'error_type': type(error).__name__,
                'original_goal_settlement_unchanged': True, 'simulation': True,
            })
        return None


def _publish_host_final_output(
    store,
    ids,
    task_id,
    *,
    registered,
    finding_count: int = 0,
    blocking_unpublished: Sequence[dict] = (),
):
    unpub_issue = ''
    if blocking_unpublished:
        reasons = '; '.join(
            dict.fromkeys(str(row.get('reason') or '') for row in blocking_unpublished if row.get('reason'))
        )
        unpub_issue = (
            'Eligible unauth_rce findings were blocked from packaging: '
            + (reasons or 'packaging contract violation')
        )

    if finding_count == 0 and unpub_issue:
        final_output = None
        final_issue = unpub_issue
        status = 'failed'
    else:
        try:
            final_output = publish_final_product_outputs(store=store, task_id=task_id)
            final_issue = ''
        except (ProductFinalOutputError, OSError) as error:
            final_output = None
            final_issue = str(error)
        if unpub_issue:
            final_issue = f'{final_issue}; {unpub_issue}' if final_issue else unpub_issue
            status = 'failed'
        else:
            status = 'published' if not final_issue else ('failed' if registered else 'skipped')
    prior = next(iter(reversed(store.list_events(task_id, kinds=(FINAL_OUTPUT_EVENT,)))), None)
    payload = {'status': status, 'reason': final_issue, 'result': final_output}
    if prior is None or any(prior.get(key) != value for key, value in payload.items()):
        store.append_event(ids.mint('evt'), {
            'task_id': task_id, 'kind': FINAL_OUTPUT_EVENT, 'simulation': True, **payload,
        })


def read_dag_research(*, store, evidence, task_id: str) -> dict | None:
    """Read live + published Dynamic DAG research state for ``task_id``."""
    if registration(store, task_id) is None:
        return None
    from plumb.workflow.report_cleanup import recorded_cleanup

    live = _build_dag_report(store, task_id)
    cleanup = recorded_cleanup(store, evidence, task_id)
    live.update(cleanup=cleanup, cleanup_complete=cleanup['cleanup_confirmed'] is True)
    live['open_items'] = list(dict.fromkeys((*live['open_items'], *cleanup.get('open_items', ()))))
    report = latest_source_report(store, evidence, task_id, kind='product_research_report') if evidence else None
    if report is None:
        return live
    current = all(report.get(k) == v for k, v in live.items() if k != 'open_items')
    return {
        **report,
        **live,
        'artifacts_current': current,
    }


def _build_dag_report(store, task_id: str) -> dict:
    from plumb.workflow.conductor.convergence import is_converged
    from plumb.workflow.conductor.report import stop_reason

    reg = registration(store, task_id) or {}
    task = store.load_task(task_id).record
    manifest = reg.get('manifest') or {'artifacts': [], 'inputs': []}
    packets = list_packets(store, task_id)
    ledger_rows = [
        body for _rid, body, _rev in store._repo.list_collection('vuln_ledger', task_id=task_id)
    ]
    from plumb.kernel.external_input import work_external_input_scope
    from plumb.kernel.report_closure import report_state
    from plumb.kernel.research_contract import enabled as research_contract_enabled
    from plumb.workflow.conductor.goal_acceptance import goal_summary

    orders = [row.record for row in store.list_work_orders(task_id)]
    deliveries = []
    stages = []
    report_closure = report_state(store, task_id)
    formal_report_delivery_id = report_closure.get('delivery_id')
    formal_report_review_status = report_closure['status']
    for index, order in enumerate(orders):
        if order.exit_review_for:
            continue
        accepted = accepted_delivery(store, order)
        all_delivs = store.list_deliveries_for_work_order(order.work_order_id)
        latest_deliv = all_delivs[-1] if all_delivs else None
        latest_disp = str((latest_deliv or {}).get('disposition') or 'none')
        archived_count = len((latest_deliv or {}).get('artifacts') or ())
        accepted_count = len((accepted or {}).get('artifacts') or ()) if accepted else 0
        if accepted is not None:
            partial_usability = 'accepted'
        elif latest_disp == 'partial' and archived_count > 0:
            partial_usability = 'archived_unaccepted'
        else:
            partial_usability = 'none'
        dep_scope = ''
        if order.status == statuses.WAITING and order.waiting_for == 'external_input':
            dep_scope = work_external_input_scope(store, task_id, order.work_order_id).get('dependency_scope', '')
        deliveries.append({
            'work_order_id': order.work_order_id,
            'expert_id': order.expert_id,
            'stage': order.research_stage or 'dag',
            'status': order.status,
            'waiting_for': order.waiting_for,
            'dependency_scope': dep_scope,
            'delivery_id': accepted['delivery_id'] if accepted else None,
            'session_id': accepted['session_id'] if accepted else None,
            'latest_delivery_id': latest_deliv.get('delivery_id') if latest_deliv else None,
            'latest_delivery_status': latest_disp,
            'semantic_accepted': accepted is not None,
            'archived_artifact_count': archived_count,
            'accepted_artifact_count': accepted_count,
            'partial_artifact_usability': partial_usability,
            'output': accepted.get('output') if accepted else None,
            'reason': latest_deliv['reason'] if latest_deliv else 'No Delivery was submitted.',
        })
        stages.append({
            'index': index,
            'stage': order.expert_id,
            'module': order.work_order_id,
            'cycle': current_dag_epoch(store, task_id),
            'status': order.status,
        })

    final_event = next(
        (ev for ev in reversed(store.list_events(task_id, kinds=(FINAL_OUTPUT_EVENT,)))),
        None,
    )
    final_result = final_event.get('result', {}) if final_event else {}
    final_output = {
        'status': final_event.get('status', 'absent') if final_event else 'absent',
        'reason': final_event.get('reason', '') if final_event else '',
        'result': final_result if isinstance(final_result, dict) else {},
        'finding_count': final_result.get('finding_count', 0) if isinstance(final_result, dict) else 0,
    }
    complete = task.status == statuses.COMPLETED or is_converged(store, task_id)
    from plumb.workflow.constrained_state import blocking_state

    responsibilities = blocking_state(store, task_id)
    current_blockers = [
        f"{row['work_order_id'] or 'task'} [{row['category']}/{row['code']}] "
        f"({row['owner']}): {row['reason']}"
        for row in responsibilities['current_blockers']
    ]
    open_items = list(current_blockers)
    if final_output['status'] == 'failed':
        open_items.append(f"Final output publication failed: {final_output['reason'] or 'unknown reason'}")
    if not complete:
        if reason := stop_reason(store, task_id):
            open_items.append(reason)

    conclusions = [
        {
            'candidate_id': row.get('point_id') or row.get('vuln_key', ''),
            'verdict': row.get('state', 'STATIC_CANDIDATE'),
            'question': row.get('target_ref', ''),
            'independent': row.get('state') in ('INDEPENDENTLY_CONFIRMED', 'REFUTED'),
        }
        for row in ledger_rows
    ]
    latest_audit = None
    for dec in reversed(store.list_decisions(task_id)):
        if isinstance(dec.get('convergence_audit'), dict):
            latest_audit = dict(dec['convergence_audit'])
            break
    is_independently_reviewed_formal = report_closure['reviewed']
    is_author_accepted_formal = formal_report_review_status == 'author_accepted_unreviewed'
    goal_status = goal_summary(store, task_id)
    closure_contract = {
        'frozen_research_contract': 'research-start-v1' if research_contract_enabled(store, task_id) else 'legacy',
        'docs13_target_orchestration_policy': 'research-completion-v1',
        'report_kind': (
            'formal_reviewed_report'
            if is_independently_reviewed_formal
            else ('formal_report_unreviewed' if is_author_accepted_formal else 'host_constrained_snapshot')
        ),
        'acceptance_effect': (
            'accepted_formal_report'
            if is_independently_reviewed_formal
            else ('author_accepted_only' if is_author_accepted_formal else 'none')
        ),
        'formal_report_writer_delivery_id': formal_report_delivery_id,
        'formal_report_review_status': formal_report_review_status,
        'formal_report_binding': report_closure,
        'original_goal_achieved': bool(goal_status and goal_status['verified']),
        'convergence_audit': latest_audit,
    }
    return {
        'task_id': task_id,
        'simulation': True,
        'regime': 'DAG',
        'requested_regime': reg.get('requested_regime', 'DAG'),
        'max_cycles': reg.get('max_cycles', 1),
        'epoch': current_dag_epoch(store, task_id),
        'goal': task.goal,
        'task_status': task.status,
        'complete': complete,
        'resolved': bool(conclusions) and all(
            c['verdict'] not in ('STATIC_CANDIDATE', 'VERIFYING') for c in conclusions
        ),
        'artifacts': list(manifest.get('artifacts', ())),
        'stages': stages,
        'port_packets': [
            {
                'packet_id': p.packet_id,
                'port_type': p.port_type,
                'producer_expert_id': p.producer_expert_id,
                'work_order_id': p.work_order_id,
                'epoch': p.epoch,
                'capabilities': list(p.capabilities),
                'summary_meta': dict(p.summary_meta),
            }
            for p in packets
        ],
        'vuln_ledger': ledger_rows,
        'candidates': ledger_rows,
        'conclusions': conclusions,
        'published_findings': read_product_findings(store, task_id),
        'final_output': final_output,
        'zero_day_outputs': _active_zero_day_outputs(store, task_id),
        'expert_deliveries': deliveries,
        'closure_contract': closure_contract,
        'coverage_limits': LIMITS,
        'current_blockers': responsibilities['current_blockers'],
        'historical_work': responsibilities['historical_work'],
        'historical_reviews': responsibilities['historical_reviews'],
        'blockers': current_blockers,
        'open_items': list(dict.fromkeys(open_items)),
    }


def _active_zero_day_outputs(store, task_id: str, *, events=None) -> dict:
    events = (
        list(events)
        if events is not None
        else store.list_events(task_id, kinds=('zero_day_exported', 'zero_day_retracted'))
    )
    active: dict[str, dict] = {}
    retracted: dict[str, dict] = {}
    output_root = ''
    for ev in events:
        body = (
            ev['payload']
            if isinstance(ev.get('payload'), dict) and not ev.get('directory_path') and not ev.get('findings')
            else ev
        )
        if body.get('output_root') or ev.get('output_root'):
            output_root = str(body.get('output_root') or ev.get('output_root'))
        kind = ev.get('kind')
        if kind == 'zero_day_exported':
            for item in body.get('findings') or ([body] if body.get('directory_path') else ()):
                if isinstance(item, dict) and item.get('directory_path'):
                    norm_dir = str(item['directory_path']).rstrip('/')
                    active[norm_dir] = dict(item)
                    retracted.pop(norm_dir, None)
        elif kind == 'zero_day_retracted':
            raw_dir = str(body.get('directory_path', '')).rstrip('/')
            active.pop(raw_dir, None)
            if raw_dir:
                retracted[raw_dir] = {
                    'directory_path': raw_dir,
                    'vul_name': str(body.get('vul_name') or ''),
                    'retracted_path': str(body.get('retracted_path') or ''),
                    'reason': str(body.get('reason') or ''),
                }
    rows = list(active.values())
    return {
        'finding_count': len(rows),
        'output_root': output_root,
        'findings': rows,
        'retracted': list(retracted.values()),
    }


def _maybe_materialize_constrained_report(tx, ids, task_id: str, report: dict) -> dict | None:
    from plumb.workflow.constrained_report import materialize

    return materialize(tx, ids, task_id, report)


def _report_artifacts(report: dict) -> dict[str, str]:
    lines = [
        '# Dynamic DAG Research Report',
        '',
        f"Task: {report['task_id']} ({report['task_status']})",
        f"Goal: {report['goal']}",
        f"Epoch: {report.get('epoch', 1)} / {report.get('max_cycles', 1)}",
        f"Complete: {report['complete']}",
        f"Published findings: {report['published_findings'].get('finding_count', 0)}",
        '',
        '## Active Blackboard Packets',
        *[
            f"- {p['packet_id']} [{p['port_type']}] by {p['producer_expert_id']} ({p['work_order_id']})"
            for p in report.get('port_packets', ())
        ],
        '',
        '## Vulnerability Ledger',
        *[
            f"- {row.get('vuln_key') or row.get('qualified_point_id') or row.get('point_id', '')}: state={row.get('state')}"
            for row in report.get('vuln_ledger', ())
        ],
    ]
    payload = {
        k: report[k]
        for k in ('task_id', 'task_status', 'complete', 'epoch', 'conclusions', 'open_items')
    }
    poc_stub = (
        '"""simulation: offline evidence summary."""\n'
        'import json\n'
        f'REPORT = json.loads({json.dumps(payload, ensure_ascii=False)!r})\n'
    )
    return {
        'analysis_report.md': '\n'.join(lines) + '\n',
        'poc/poc.py': poc_stub,
    }
