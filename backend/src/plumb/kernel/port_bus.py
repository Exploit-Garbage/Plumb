"""Typed Port Blackboard / Artifact Bus persisted in SQLite Repository.

Stores immutable, generation-versioned PortPacket records in the ``port_packets`` collection,
resolves typed input slots and capability tags for downstream experts, propagates staleness,
and projects a compact (<12 KiB) readiness view for the Conductor DAG planner.
"""

from __future__ import annotations

from dataclasses import dataclass, field
import json
import re
from typing import Callable, Iterable, Sequence

from plumb.contracts.io_registry import (
    DAG_ROLE_ENRICHMENT,
    DAG_ROLE_SPINE,
    EXPERT_IO_REGISTRY,
    PLANE_PLATFORM_OPS,
    PLANE_RESEARCH_DAG,
    PortType,
    SPINE_EXPERTS,
    get_expert_contract,
)

PORT_PACKETS = 'port_packets'
VULN_LEDGER = 'vuln_ledger'

CAP_CONTAINER_UP = 'container_up'
CAP_HTTP_REACHABLE = 'http_reachable'
CAP_TCP_SERVICE_REACHABLE = 'tcp_service_reachable'
CAP_LOCAL_HARNESS_READY = 'local_harness_ready'
CAP_APP_INITIALIZED = 'app_initialized'
CAP_AUTH_READY = 'auth_ready'
CAP_FULL_BUSINESS_READY = 'full_business_ready'
CAP_SOURCE_READABLE = 'source_readable'

STACK_SOURCE_PORTS = frozenset({
    PortType.EXTRACTED_TREE.value,
    PortType.RESTORED_SOURCE_TREE.value,
    PortType.RUNTIME_ENV_STATE.value,
    PortType.ARCHITECTURE_MODEL.value,
})
DECOMPILE_REQUIRED_STACKS = frozenset({
    'jar', 'war', 'class', 'dotnet', 'apk', 'elf', 'pe', 'wasm',
})
_SOURCE_DEPENDENT_EXPERTS = frozenset({'api_extractor', 'free_auditor', 'cred_config_hunter'})
_REPORT_EVIDENCE_PORTS = (
    PortType.ATTACK_CHAIN_SET.value,
    PortType.VERIFIED_EXPLOIT_SET.value,
    PortType.VALIDATED_VULN_REGISTRY.value,
)
NATIVE_BINARY_STACKS: tuple[str, ...] = (
    'elf', 'native', 'c', 'cpp', 'pe', 'binary', 'firmware',
)
_NATIVE_BINARY_STACK_SET = frozenset(NATIVE_BINARY_STACKS)
_STACK_ALIASES: dict[str, tuple[str, ...]] = {
    'jar': ('java',),
    'war': ('java',),
    'class': ('java',),
    'jvm': ('java',),
    'jsp': ('java',),
    'spring': ('java',),
    'pyc': ('python',),
    'py': ('python',),
    'node': ('nodejs',),
    'js': ('nodejs',),
    'ts': ('nodejs',),
    'javascript': ('nodejs',),
    'typescript': ('nodejs',),
    'golang': ('go',),
    'csharp': ('dotnet',),
    'c++': ('cpp',),
    'firmware': ('elf', 'binary'),
}
_RCE_RECOMMENDATIONS_BY_STACK: tuple[tuple[frozenset[str], tuple[str, ...]], ...] = (
    (frozenset({'java', 'jar', 'war', 'class', 'jvm'}),
     ('vuln_code_exec', 'vuln_deserialization', 'vuln_route_bypass')),
    (frozenset({'python', 'pyc'}),
     ('vuln_code_exec', 'vuln_deserialization', 'vuln_route_bypass')),
    (frozenset({'php'}),
     ('vuln_code_exec', 'vuln_file_access', 'vuln_deserialization')),
    (frozenset({'nodejs', 'node', 'javascript', 'typescript'}),
     ('vuln_code_exec', 'vuln_object_injection', 'vuln_route_bypass')),
    (frozenset({'dotnet', 'csharp'}),
     ('vuln_code_exec', 'vuln_deserialization', 'vuln_route_bypass')),
    (frozenset({'go', 'golang'}),
     ('vuln_code_exec', 'vuln_route_bypass', 'vuln_file_access')),
    (_NATIVE_BINARY_STACK_SET,
     ('vuln_mem_primitive', 'vuln_code_exec', 'vuln_rop_chain')),
)
_DEFAULT_RCE_RECOMMENDATIONS: tuple[str, ...] = (
    'vuln_code_exec', 'vuln_route_bypass', 'vuln_sqli',
)
_BREADTH_STATIC_SWEEP_PRIORITY: tuple[str, ...] = (
    'cred_config_hunter',
    'vuln_crypto_misuse',
    'vuln_file_access',
    'sca_analyst',
    'vuln_admin_surface',
    'vuln_authz_vertical',
    'vuln_authz_horizontal',
    'vuln_xxe_xml',
    'vuln_ssrf',
    'vuln_sqli',
    'vuln_server_injection',
    'vuln_object_injection',
    'vuln_protocol_auth',
    'vuln_http_protocol',
    'vuln_business_logic',
    'vuln_sandbox_app',
    'vuln_sandbox_runtime',
    'vuln_mem_primitive',
    'vuln_rop_chain',
)
_HANDOFF_EXPOSURE_RE = re.compile(r'handoff_exposure\[([a-z0-9_]+)\]', re.IGNORECASE)

PACKET_PROVISIONAL = 'provisional'
PACKET_ACCEPTED = 'accepted'
PACKET_SUPERSEDED = 'superseded'
PACKET_STALE = 'stale'
ACTIVE_PACKET_STATUSES = frozenset({PACKET_PROVISIONAL, PACKET_ACCEPTED})
VALID_PACKET_STATUSES = frozenset({
    PACKET_PROVISIONAL, PACKET_ACCEPTED, PACKET_SUPERSEDED, PACKET_STALE,
})

SINGLETON_PORTS = frozenset({
    PortType.PRODUCT_PACKAGE_SET.value,
    PortType.PREDEPLOY_RECIPE.value,
    PortType.RUNTIME_ENV_STATE.value,
    PortType.SMOKE_READY_STATE.value,
    PortType.EXTRACTED_TREE.value,
    PortType.RESTORED_SOURCE_TREE.value,
    PortType.HISTORICAL_VULN_CATALOG.value,
    PortType.ARCHITECTURE_MODEL.value,
    PortType.SUPPLY_CHAIN_INVENTORY.value,
    PortType.ROUTE_REGISTRY.value,
    PortType.RUNTIME_SURFACE_MAP.value,
    PortType.VALIDATED_VULN_REGISTRY.value,
    PortType.PRODUCT_REPORT_BUNDLE.value,
    PortType.SHARED_PRODUCT_NOTES.value,
})

MAX_PLANNER_VIEW_BYTES = 12288


def _packet_seq(packet_id: str) -> tuple[int, str]:
    match = re.search(r'(\d+)$', str(packet_id))
    return (int(match.group(1)) if match else 0, str(packet_id))


@dataclass(frozen=True, slots=True)
class PortPacket:
    """Immutable snapshot of one typed port publication on the Task Blackboard."""

    packet_id: str
    task_id: str
    port_type: str
    producer_expert_id: str
    work_order_id: str
    session_id: str = ''
    delivery_id: str = ''
    slot_name: str = ''
    generation: int = 1
    epoch: int = 1
    capabilities: tuple[str, ...] = ()
    artifacts: tuple[dict, ...] = ()
    summary_meta: dict = field(default_factory=dict)
    status: str = PACKET_ACCEPTED
    stale_reason: str = ''
    superseded_by: str = ''

    def as_dict(self) -> dict:
        return {
            'packet_id': self.packet_id,
            'task_id': self.task_id,
            'port_type': str(self.port_type),
            'producer_expert_id': self.producer_expert_id,
            'work_order_id': self.work_order_id,
            'session_id': self.session_id,
            'delivery_id': self.delivery_id,
            'slot_name': self.slot_name,
            'generation': int(self.generation),
            'epoch': int(self.epoch),
            'capabilities': list(dict.fromkeys(self.capabilities)),
            'artifacts': [dict(item) for item in self.artifacts],
            'summary_meta': dict(self.summary_meta),
            'status': self.status,
            'stale_reason': self.stale_reason,
            'superseded_by': self.superseded_by,
        }

    @classmethod
    def from_dict(cls, body: dict) -> PortPacket:
        return cls(
            packet_id=str(body['packet_id']),
            task_id=str(body['task_id']),
            port_type=str(body['port_type']),
            producer_expert_id=str(body['producer_expert_id']),
            work_order_id=str(body.get('work_order_id', '')),
            session_id=str(body.get('session_id', '')),
            delivery_id=str(body.get('delivery_id', '')),
            slot_name=str(body.get('slot_name', '')),
            generation=int(body.get('generation', 1)),
            epoch=int(body.get('epoch', 1)),
            capabilities=tuple(body.get('capabilities') or ()),
            artifacts=tuple(dict(row) for row in (body.get('artifacts') or ())),
            summary_meta=dict(body.get('summary_meta') or {}),
            status=str(body.get('status', PACKET_ACCEPTED)),
            stale_reason=str(body.get('stale_reason', '')),
            superseded_by=str(body.get('superseded_by', '')),
        )


def _next_packet_id(repo) -> str:
    ids = repo.list_ids(PORT_PACKETS)
    highest = max((_packet_seq(pid)[0] for pid in ids if pid.startswith('pkt-')), default=0)
    return f'pkt-{highest + 1}'


def publish_packet(
    store,
    *,
    task_id: str,
    port_type: str | PortType,
    producer_expert_id: str,
    work_order_id: str,
    artifacts: Sequence[dict] = (),
    capabilities: Iterable[str] = (),
    summary_meta: dict | None = None,
    session_id: str = '',
    delivery_id: str = '',
    slot_name: str = '',
    status: str = PACKET_ACCEPTED,
    epoch: int = 1,
    packet_id: str = '',
    supersede_previous: bool = True,
) -> dict:
    """Persist a new PortPacket atomically and supersede matching prior lineage packets."""
    port_name = port_type.value if isinstance(port_type, PortType) else str(port_type)
    if status not in VALID_PACKET_STATUSES:
        raise ValueError(f'Invalid packet status: {status!r}')

    with store.transaction() as tx:
        repo = tx._repo
        minted_id = packet_id or _next_packet_id(repo)
        existing_rows = repo.list_collection(PORT_PACKETS, task_id=task_id)
        is_singleton = port_name in SINGLETON_PORTS

        prior_matching: list[tuple[str, dict, int]] = []
        max_gen = 0
        for rec_id, body, rev in existing_rows:
            if body.get('port_type') != port_name:
                continue
            same_lineage = is_singleton or (
                body.get('producer_expert_id') == producer_expert_id
                and body.get('work_order_id') == work_order_id
            )
            if same_lineage:
                max_gen = max(max_gen, int(body.get('generation', 0)))
                if body.get('status') in ACTIVE_PACKET_STATUSES:
                    prior_matching.append((rec_id, body, rev))

        if supersede_previous and status in ACTIVE_PACKET_STATUSES:
            for rec_id, body, rev in prior_matching:
                updated = {
                    **body,
                    'status': PACKET_SUPERSEDED,
                    'superseded_by': minted_id,
                }
                repo.save(PORT_PACKETS, rec_id, updated, rev)

        packet = PortPacket(
            packet_id=minted_id,
            task_id=task_id,
            port_type=port_name,
            producer_expert_id=producer_expert_id,
            work_order_id=work_order_id,
            session_id=session_id,
            delivery_id=delivery_id,
            slot_name=slot_name,
            generation=max_gen + 1,
            epoch=epoch,
            capabilities=tuple(dict.fromkeys(str(cap) for cap in capabilities if str(cap).strip())),
            artifacts=tuple(_normalize_artifact_row(row) for row in artifacts),
            summary_meta=dict(summary_meta or {}),
            status=status,
        )
        payload = packet.as_dict()
        repo.save(PORT_PACKETS, minted_id, payload, 0)

    if port_name == PortType.BINARY_EXPLOIT_ARTIFACT_SET.value and status == PACKET_ACCEPTED:
        from plumb.kernel.vuln_ledger import VulnLedgerReducer

        VulnLedgerReducer.link_binary_exploit_artifacts(
            store,
            task_id=task_id,
            producer_expert_id=producer_expert_id,
            artifacts=packet.artifacts,
            summary_meta=packet.summary_meta,
            packet_id=minted_id,
            delivery_id=delivery_id,
        )
    return payload


def _normalize_artifact_row(row: dict) -> dict:
    return {
        'relative_path': str(row['relative_path']),
        'artifact_ref': str(row['artifact_ref']),
        'sha256': str(row.get('sha256', '')),
        'bytes': int(row.get('bytes', 0)),
        'media_type': str(row.get('media_type', 'application/octet-stream')),
    }


def list_packets(
    store,
    task_id: str,
    *,
    port_type: str | PortType | None = None,
    include_inactive: bool = False,
    allow_provisional: bool = True,
) -> list[PortPacket]:
    """Return PortPackets for ``task_id`` in deterministic creation order."""
    port_name = (
        port_type.value if isinstance(port_type, PortType)
        else (str(port_type) if port_type is not None else None)
    )
    allowed_statuses = (
        VALID_PACKET_STATUSES if include_inactive
        else (ACTIVE_PACKET_STATUSES if allow_provisional else frozenset({PACKET_ACCEPTED}))
    )
    rows = store._repo.list_collection(PORT_PACKETS, task_id=task_id)
    packets = []
    for _id, body, _rev in rows:
        if port_name is not None and body.get('port_type') != port_name:
            continue
        if body.get('status') not in allowed_statuses:
            continue
        packets.append(PortPacket.from_dict(body))
    return sorted(packets, key=lambda item: _packet_seq(item.packet_id))


def mark_packets_stale(
    store,
    task_id: str,
    *,
    reason: str,
    packet_ids: Iterable[str] | None = None,
    predicate: Callable[[PortPacket], bool] | None = None,
) -> list[str]:
    """Mark matching active/provisional packets as ``stale`` and return affected packet IDs."""
    target_ids = set(packet_ids) if packet_ids is not None else None
    marked: list[str] = []
    with store.transaction() as tx:
        repo = tx._repo
        for rec_id, body, rev in repo.list_collection(PORT_PACKETS, task_id=task_id):
            if body.get('status') not in ACTIVE_PACKET_STATUSES:
                continue
            packet = PortPacket.from_dict(body)
            matched = (
                (target_ids is not None and rec_id in target_ids)
                or (predicate is not None and predicate(packet))
            )
            if not matched:
                continue
            updated = {**body, 'status': PACKET_STALE, 'stale_reason': reason}
            repo.save(PORT_PACKETS, rec_id, updated, rev)
            marked.append(rec_id)
    return sorted(marked, key=_packet_seq)


def _effective_runtime_capabilities(packets: Sequence[PortPacket]) -> set[str]:
    """Compute cumulative runtime capabilities (including smoke & harvested-auth upgrades)."""
    caps: set[str] = set()
    for pkt in packets:
        if pkt.port_type in {
            PortType.RUNTIME_ENV_STATE.value,
            PortType.SMOKE_READY_STATE.value,
            PortType.CREDENTIAL_INVENTORY.value,
            PortType.HARVESTED_IDENTITY_SET.value,
        }:
            caps.update(pkt.capabilities)
    return caps


def _collect_detected_stacks(packets: Sequence[PortPacket]) -> set[str]:
    """Aggregate normalized detected_stacks from active PortPackets."""
    detected: set[str] = set()
    for pkt in packets:
        meta = pkt.summary_meta or {}
        raw = meta.get('detected_stacks')
        if not raw:
            continue
        if pkt.port_type in STACK_SOURCE_PORTS or isinstance(raw, (list, tuple, set)):
            if isinstance(raw, str):
                items = (raw,)
            elif isinstance(raw, (list, tuple, set)):
                items = raw
            else:
                continue
            for item in items:
                norm = str(item).strip().lower()
                if norm:
                    detected.add(norm)
    return detected


def _effective_stacks(detected_stacks: Iterable[str]) -> set[str]:
    """Expand normalized detected stacks with canonical language aliases for matching."""
    eff: set[str] = set()
    for raw in detected_stacks:
        norm = str(raw).strip().lower()
        if not norm:
            continue
        eff.add(norm)
        eff.update(_STACK_ALIASES.get(norm, ()))
    return eff


def task_detected_stacks(store, task_id: str, *, allow_provisional: bool = True) -> tuple[str, ...]:
    """Return sorted normalized detected_stacks aggregated across active task packets."""
    active = list_packets(store, task_id, allow_provisional=allow_provisional)
    return tuple(sorted(_collect_detected_stacks(active)))


def expert_stack_mismatch(contract, detected_stacks: Iterable[str]) -> bool:
    """Return True when target detected_stacks and contract.activation_stacks are disjoint."""
    if not contract.activation_stacks:
        return False
    eff = _effective_stacks(detected_stacks)
    if not eff:
        return False
    allowed = {str(s).strip().lower() for s in contract.activation_stacks if str(s).strip()}
    if not allowed:
        return False
    return eff.isdisjoint(allowed)


def _needs_code_restoration(packets: Sequence[PortPacket], detected_stacks: Sequence[str] | set[str]) -> bool:
    """Return True when target has bytecode/binary stacks on ExtractedTree without readable source."""
    if not (set(detected_stacks) & DECOMPILE_REQUIRED_STACKS):
        return False
    extracted = [pkt for pkt in packets if pkt.port_type == PortType.EXTRACTED_TREE.value]
    if not extracted:
        return False
    if any(pkt.port_type == PortType.RESTORED_SOURCE_TREE.value for pkt in packets):
        return False
    for pkt in extracted:
        if CAP_SOURCE_READABLE in pkt.capabilities or (pkt.summary_meta or {}).get('source_readable') is True:
            return False
    return True


def _code_restoration_degradation_state(
    store,
    task_id: str,
    packets: Sequence[PortPacket],
    detected_stacks: Sequence[str] | set[str],
) -> tuple[bool, dict | None]:
    """Return ``(still_awaiting_restoration, degradation_meta)``.

    When ``code_restorer`` has been attempted and all non-replaced ``code_restorer`` work orders
    have settled in terminal failure/block status without publishing ``RestoredSourceTree``,
    gracefully degrade so ``api_extractor``, ``free_auditor``, and ``vuln_*`` can audit the
    already-available ``ExtractedTree`` + live ``RuntimeEnvState`` while surfacing the blind spot.
    """
    stack_set = set(detected_stacks)
    if not _needs_code_restoration(packets, stack_set):
        return False, None
    # Pure native ELF/PE binaries can be audited directly via objdump/readelf/nm/strings on ExtractedTree
    # when no native decompiler (e.g. ghidra) is configured on the node, avoiding a dead code_restorer round.
    compiled_subset = stack_set & DECOMPILE_REQUIRED_STACKS
    if compiled_subset and compiled_subset <= {'elf', 'pe'}:
        has_native_decompiler = False
        if store is not None and hasattr(store, '_repo'):
            loaded_cap = store._repo.load('task_capabilities', task_id)
            if loaded_cap and isinstance(loaded_cap[0], dict):
                tools = loaded_cap[0].get('configured_preparation_tools') or ()
                has_native_decompiler = 'ghidra' in tools
        if not has_native_decompiler:
            return False, None
    if store is None or not hasattr(store, 'list_work_orders'):
        return True, None
    try:
        all_orders = [row.record for row in store.list_work_orders(task_id)]
    except Exception:
        return True, None
    superseded = {wo.replacement_of for wo in all_orders if wo.replacement_of}
    restorers = [
        wo for wo in all_orders
        if wo.expert_id == 'code_restorer'
        and not wo.exit_review_for
        and wo.work_order_id not in superseded
    ]
    from plumb.kernel.external_input import (
        SCOPE_CONTROLLER_CONFIG_OPTIONAL,
        work_external_input_scope,
    )

    if not restorers:
        return True, None
    degradable_waiting_ids: list[str] = []
    linked_prereq_ids: list[str] = []
    terminal_ids: list[str] = []
    for wo in restorers:
        if wo.status in ('blocked', 'cancelled', 'failed'):
            terminal_ids.append(wo.work_order_id)
            continue
        if wo.status == 'waiting' and wo.waiting_for == 'external_input':
            scope_info = work_external_input_scope(store, task_id, wo.work_order_id)
            if scope_info.get('dependency_scope') == SCOPE_CONTROLLER_CONFIG_OPTIONAL:
                degradable_waiting_ids.append(wo.work_order_id)
                for pid in scope_info.get('linked_prerequisite_ids') or ():
                    if pid not in linked_prereq_ids:
                        linked_prereq_ids.append(pid)
                continue
        return True, None

    if degradable_waiting_ids or terminal_ids:
        reason = (
            'code_restorer_waiting_optional_controller_config'
            if degradable_waiting_ids and not terminal_ids
            else 'code_restorer_terminal_blocked_without_packet'
        )
        return False, {
            'degraded': True,
            'missing_optional_port': PortType.RESTORED_SOURCE_TREE.value,
            'fallback_port': PortType.EXTRACTED_TREE.value,
            'reason': reason,
            'blocked_work_order_ids': list(terminal_ids),
            'waiting_work_order_ids': list(degradable_waiting_ids),
            'linked_prerequisite_ids': list(linked_prereq_ids),
            'blocker_scope': 'controller_config' if degradable_waiting_ids else 'code_restorer_terminal',
            'unrestored_compiled_stacks': sorted(stack_set & DECOMPILE_REQUIRED_STACKS),
        }
    return True, None


def _is_source_dependent(expert_id: str) -> bool:
    return expert_id in _SOURCE_DEPENDENT_EXPERTS or expert_id.startswith('vuln_')


def _completed_singleton_ports(active_packets: Sequence[PortPacket]) -> dict[str, str]:
    """Return singleton ports that already have an active non-stale PACKET_ACCEPTED packet."""
    latest_gen: dict[str, int] = {}
    completed: dict[str, str] = {}
    for pkt in active_packets:
        if pkt.status != PACKET_ACCEPTED or pkt.port_type not in SINGLETON_PORTS:
            continue
        prev_gen = latest_gen.get(pkt.port_type, -1)
        if pkt.generation >= prev_gen:
            latest_gen[pkt.port_type] = pkt.generation
            completed[pkt.port_type] = pkt.producer_expert_id
    return completed


def _is_retired_singleton_producer(contract, completed_singletons: dict[str, str]) -> bool:
    if not contract.outputs:
        return False
    return all(
        slot.port_type.value in SINGLETON_PORTS and slot.port_type.value in completed_singletons
        for slot in contract.outputs
    )


def resolve_inputs_for_expert(
    store,
    task_id: str,
    expert_id: str,
    port_bindings: dict | None = None,
    *,
    allow_provisional: bool = True,
    work_order_id: str | None = None,
    provisional_claims_only: bool = False,
) -> tuple[dict[str, list[dict]], list[str]]:
    """Resolve all declared InputSlots for ``expert_id`` against the Task Blackboard.

    Returns ``(bound_slots, missing_reasons)``. An empty ``missing_reasons`` list proves
    that every required slot, required capability tag, and stack/restoration gate is satisfied.
    """
    from plumb.kernel.port_selection import select_input_packets
    from plumb.kernel.material_input_contract import consumable_packets

    contract = get_expert_contract(expert_id)
    active = list_packets(store, task_id, allow_provisional=allow_provisional)
    active = consumable_packets(contract, active, provisional_claims_only)
    by_port: dict[str, list[PortPacket]] = {}
    for pkt in active:
        by_port.setdefault(pkt.port_type, []).append(pkt)
    runtime_caps = _effective_runtime_capabilities(active)
    detected_stacks = _collect_detected_stacks(active)
    bindings = port_bindings or {}
    limited_report = expert_id == 'report_writer' and _limited_report_input(store, task_id, work_order_id)

    selected_slots, missing_reasons = select_input_packets(
        contract, [packet.as_dict() for packet in active], bindings, allow_empty=limited_report)
    bound_slots: dict[str, list[dict]] = {}

    if expert_stack_mismatch(contract, detected_stacks):
        missing_reasons.append(
            f'stack_mismatch: target stack {sorted(detected_stacks)!r} does not match '
            f'{expert_id!r} activation_stacks {list(contract.activation_stacks)!r}'
        )

    needs_restore, _restore_degradation = _code_restoration_degradation_state(
        store, task_id, active, detected_stacks,
    )
    if _is_source_dependent(expert_id) and needs_restore:
        missing_reasons.append(
            f'restored_source_required: bytecode/binary stacks '
            f'{sorted(detected_stacks & DECOMPILE_REQUIRED_STACKS)!r} require code_restorer first'
        )

    for slot in contract.inputs:
        candidates = selected_slots[slot.name]

        if not candidates:
            if slot.requirement == 'required':
                missing_reasons.append(
                    f'required input slot {slot.name!r} ({slot.port_type.value}) has no active packet'
                )
            continue

        if slot.required_capabilities or slot.any_of_capabilities:
            req_caps = set(slot.required_capabilities)
            any_caps = set(slot.any_of_capabilities)
            filtered = []
            union_available: set[str] = set()
            for pkt in candidates:
                avail = set(pkt['capabilities'])
                if pkt['port_type'] == PortType.RUNTIME_ENV_STATE.value:
                    avail |= runtime_caps
                union_available |= avail
                all_ok = req_caps.issubset(avail)
                any_ok = (not any_caps) or bool(any_caps & avail)
                if all_ok and any_ok:
                    filtered.append({**pkt, 'capabilities': sorted(avail)})
            if not filtered:
                if slot.requirement == 'required':
                    missing_caps = sorted(req_caps - union_available)
                    if not missing_caps and any_caps:
                        primary = [ slot.any_of_capabilities[0] ]
                        missing_reasons.append(
                            f'slot {slot.name!r} ({slot.port_type.value}) missing required capabilities '
                            f'{primary!r} (or any of {list(slot.any_of_capabilities)!r}; '
                            f'available: {sorted(union_available)!r})'
                        )
                    else:
                        missing_reasons.append(
                            f'slot {slot.name!r} ({slot.port_type.value}) missing required capabilities '
                            f'{missing_caps!r} (available: {sorted(union_available)!r})'
                        )
                continue
            selected = [filtered[-1]] if slot.cardinality == 'one' else filtered
        else:
            selected = [candidates[-1]] if slot.cardinality == 'one' else candidates

        bound_slots[slot.name] = selected

    # For B-class specialists with only conditional inputs (e.g. review_falsifier), require at
    # least one conditional claim port to be present when no required slots exist.
    conditional_slots = [s for s in contract.inputs if s.requirement == 'conditional']
    if conditional_slots and not any(s.name in bound_slots for s in conditional_slots):
        names = [s.name for s in conditional_slots]
        missing_reasons.append(
            f'expert {expert_id!r} requires at least one conditional claim slot among {names!r}'
        )

    # Prevent report_writer T=0 false green-light until real verified/chain evidence exists,
    # while allowing truthful closure after dynamic verification or zero-candidate static audit completion.
    if (expert_id == 'report_writer' and not limited_report
            and not any(by_port.get(pt) for pt in _REPORT_EVIDENCE_PORTS)):
        has_dyn_set = bool(by_port.get(PortType.DYNAMIC_VERIFICATION_SET))
        closed_zero_static = (
            bool(by_port.get(PortType.STATIC_CANDIDATE_BUNDLE))
            and _closed_static_candidates(store, task_id, bound_slots.get('static_candidates', ()))
        )
        inflight_static = inflight_static_audit_work_orders(store, task_id) if closed_zero_static else []
        if not has_dyn_set and not (closed_zero_static and not inflight_static):
            if closed_zero_static and inflight_static:
                missing_reasons.append(
                    'inflight_static_audit: report_writer is waiting for in-flight static audit work orders '
                    f'to settle before zero-candidate closure: {", ".join(inflight_static)}'
                )
            else:
                missing_reasons.append(
                    'report_writer requires AttackChainSet, VerifiedExploitSet, ValidatedVulnRegistry, '
                    'DynamicVerificationSet, or completed zero-candidate StaticCandidateBundle'
                )

    if expert_id == 'dynamic_prober' and 'static_candidates' in bound_slots:
        missing_reasons.extend(_candidate_problems(
            store, task_id, bound_slots['static_candidates'], bindings))

    return bound_slots, missing_reasons


def _limited_report_input(store, task_id, work_order_id):
    if work_order_id is None:
        return False
    from plumb.kernel.limited_report import limited_report_eligible

    return limited_report_eligible(store, task_id, work_order_id=work_order_id)


def _ledger_candidates(store, task_id):
    return [body for _identifier, body, _revision in
            store._repo.list_collection(VULN_LEDGER, task_id=task_id)]


def _candidate_problems(store, task_id, packets, bindings):
    from plumb.kernel.port_selection import candidate_selection

    selected, problems = candidate_selection(
        packets, _ledger_candidates(store, task_id), bindings.get('unverified_vuln_keys'))
    if not selected and not problems:
        problems.append('static_candidates has 0 verifiable candidate points (no unverified static candidates)')
    return problems


def _has_verifiable_static_candidates(store, task_id, bound_static_packets):
    from plumb.kernel.port_selection import candidate_selection

    selected, problems = candidate_selection(bound_static_packets, _ledger_candidates(store, task_id))
    return bool(selected) and not problems


def _closed_static_candidates(store, task_id, bound_static_packets):
    from plumb.kernel.port_selection import candidate_selection

    selected, problems = candidate_selection(bound_static_packets, _ledger_candidates(store, task_id))
    return bool(bound_static_packets) and not selected and not problems


def proposal_port_problems(store, task_id, expert_id, bindings, *, existing_work=False):
    """Check explicit selection now; absent future dependencies remain claim-time checks."""
    from plumb.kernel.port_selection import select_input_packets

    if expert_id not in EXPERT_IO_REGISTRY:
        return [f'Expert {expert_id!r} has no declared PortBus input slots.'] if bindings else []
    contract = get_expert_contract(expert_id)
    active = [packet.as_dict() for packet in list_packets(store, task_id)]
    selected, problems = select_input_packets(
        contract, active, bindings, allow_host_fields=existing_work)
    packets = selected.get('static_candidates', ())
    if expert_id == 'dynamic_prober' and (packets or 'unverified_vuln_keys' in bindings):
        problems.extend(_candidate_problems(store, task_id, packets, bindings))
    return problems


def is_static_candidate_producer(expert_id: str) -> bool:
    contract = EXPERT_IO_REGISTRY.get(expert_id)
    return bool(contract and any(s.port_type == PortType.STATIC_CANDIDATE_BUNDLE for s in contract.outputs))


def inflight_static_audit_work_orders(store, task_id: str) -> list[str]:
    """Return sorted work_order_ids of static candidate producers currently pending or running."""
    from plumb.kernel import statuses

    if not hasattr(store, 'list_work_orders'):
        return []
    active_statuses = {statuses.PENDING, statuses.RUNNING}
    ids = []
    for row in store.list_work_orders(task_id):
        work = row.record
        if work.exit_review_for or work.status not in active_statuses:
            continue
        if is_static_candidate_producer(work.expert_id):
            ids.append(work.work_order_id)
    return sorted(ids)


def _has_inflight_static_audit(store, task_id: str) -> bool:
    """Return True when any static candidate producer is currently pending or running."""
    return bool(inflight_static_audit_work_orders(store, task_id))


def _compact_related(raw_related) -> list[dict]:
    items: list[dict] = []
    for entry in list(raw_related or ())[:6]:
        if isinstance(entry, dict):
            compact = {}
            for k in ('vuln_key', 'relation', 'chain_id', 'group_id', 'note'):
                if entry.get(k):
                    compact[k] = str(entry[k])[:64]
            if not compact:
                compact = {str(k)[:24]: str(v)[:64] for k, v in list(entry.items())[:3] if v not in (None, '')}
            if compact:
                items.append(compact)
        elif isinstance(entry, str) and entry.strip():
            items.append({'vuln_key': entry.strip()[:64], 'relation': 'related'})
    return items


def build_vuln_blackboard_boards(
    store,
    task_id: str,
    *,
    max_queue: int = 16,
) -> tuple[list[dict], list[dict]]:
    """Project compact ``verified_vuln_board`` and ``verification_queue`` from ``vuln_ledger``."""
    positive_states = {'DYNAMIC_EXISTS', 'INDEPENDENTLY_CONFIRMED', 'EXPORTED_0DAY'}
    queue_states = {'STATIC_CANDIDATE', 'VERIFYING'}

    from plumb.kernel.vuln_ledger import (
        candidate_verification_priority_key,
        is_disruptive_candidate,
    )

    raw_rows = [
        body for _id, body, _rev in store._repo.list_collection(VULN_LEDGER, task_id=task_id)
        if isinstance(body, dict)
    ]
    raw_rows.sort(
        key=lambda r: candidate_verification_priority_key(
            r,
            str(r.get('vuln_key') or f"{r.get('source_expert_id', '')}:{r.get('point_id', '')}"),
            is_disruptive=is_disruptive_candidate(r),
        )
    )

    verified_board: list[dict] = []
    verif_queue: list[dict] = []

    for row in raw_rows:
        state = str(row.get('state', 'UNKNOWN'))
        vk = str(
            row.get('vuln_key')
            or f"{row.get('source_expert_id', '')}:{row.get('point_id', '')}"
        )
        if state in positive_states:
            exported_val = str(row.get('exported_0day_path', '') or '')
            if not exported_val and state == 'EXPORTED_0DAY':
                exported_val = 'exported'
            board_row: dict = {
                'key': vk,
                'state': state,
                'v_lvl': str(row.get('verification_level', 'dynamic_prober') or 'dynamic_prober'),
                'auth': str(row.get('auth_mode', '') or '')[:48],
                'conds': [str(c)[:80] for c in list(row.get('exploitation_conditions') or ())[:6]],
                'repro': str(row.get('repro_script_path', '') or '')[:120],
                'related': _compact_related(row.get('related_vulns')),
                'chains': [str(c) for c in list(row.get('chain_ids') or ())[:6]],
                'poc_id': str(row.get('poc_id', '') or ''),
                'report_ready': bool(row.get('report_ready', False)),
                'exported_0day': exported_val[:140],
            }
            if row.get('summary'):
                board_row['summary'] = str(row['summary'])[:100]
            verified_board.append(board_row)
        elif state in queue_states and len(verif_queue) < max_queue:
            q_row: dict = {
                'key': vk,
                'state': state,
            }
            if row.get('vuln_class'):
                q_row['cls'] = str(row['vuln_class'])[:40]
            if row.get('auth_mode'):
                q_row['auth'] = str(row['auth_mode'])[:32]
            if row.get('entry_point'):
                q_row['entry'] = str(row['entry_point'])[:64]
            if row.get('verifier_work_order_id') and state == 'VERIFYING':
                q_row['wo'] = str(row['verifier_work_order_id'])
            verif_queue.append(q_row)

    return verified_board, verif_queue


def build_condition_blocked_board(
    store,
    task_id: str,
    *,
    max_items: int = 12,
) -> list[dict]:
    """Project compact ``condition_blocked_board`` for candidates blocked by env/conditions."""
    items: list[dict] = []
    rows = [
        body for _id, body, _rev in store._repo.list_collection(VULN_LEDGER, task_id=task_id)
        if isinstance(body, dict) and str(body.get('state', '')) == 'CONDITION_BLOCKED'
    ]
    rows.sort(key=lambda r: (str(r.get('source_expert_id', '')), str(r.get('point_id', ''))))
    for row in rows[:max_items]:
        vk = str(
            row.get('vuln_key')
            or f"{row.get('source_expert_id', '')}:{row.get('point_id', '')}"
        )
        entry: dict = {'key': vk, 'state': 'CONDITION_BLOCKED'}
        why = str(row.get('blocking_condition') or '').strip()
        if why:
            entry['why'] = why[:110]
        need_env = str(row.get('required_environment') or '').strip()
        if need_env and need_env != why:
            entry['need_env'] = need_env[:110]
        items.append(entry)
    return items


def _build_coverage_gaps(
    active_packets: Sequence[PortPacket],
    stale_packets: Sequence[PortPacket],
    condition_blocked_board: Sequence[dict],
    *,
    restore_degradation: dict | None = None,
    publication: dict | None = None,
) -> list[dict]:
    """Build a persistent, owner-attributed coverage gap tracker for Lead decision-making."""
    gaps: list[dict] = []
    latest_by_port: dict[str, PortPacket] = {}
    for pkt in active_packets:
        prev = latest_by_port.get(pkt.port_type)
        if prev is None or pkt.generation >= prev.generation:
            latest_by_port[pkt.port_type] = pkt

    # 1. Interface enumeration gaps vs auth-boundary attribute gaps (kept strictly separate!)
    route_pkt = latest_by_port.get(PortType.ROUTE_REGISTRY.value)
    if route_pkt is not None:
        meta = route_pkt.summary_meta or {}
        cov_state = str(meta.get('coverage_state') or '').strip().lower()
        open_gaps = meta.get('open_gaps') or ()
        open_gap_count = int(meta.get('open_gap_count', len(open_gaps)) or 0)
        iface_count = int(meta.get('interface_count', 0) or 0)
        if cov_state == 'partial' or open_gap_count > 0:
            sample = '; '.join(str(g)[:60] for g in list(open_gaps)[:2])
            summary = f'partial ({iface_count} interfaces, {open_gap_count} open gap(s))'
            if sample:
                summary += f': {sample}'
            gaps.append({
                'type': 'interface_coverage',
                'summary': summary[:160],
                'owner': 'api_extractor',
                'close_evidence': 'per-component component_progress.json + exclusion_summary.json',
            })
        unknown_auth = int(meta.get('unknown_auth_boundary_count', 0) or 0)
        if unknown_auth > 0:
            gaps.append({
                'type': 'auth_boundary_attribute',
                'summary': f'{unknown_auth} existing interfaces have auth_boundary=unknown (attribute gap, not missing interfaces)',
                'owner': 'surface_mapper|auth_auditor',
                'close_evidence': 'verified auth boundary mapping for priority endpoints',
            })

    # 2. Compiled-carrier restoration gaps (explicitly distinguished from interface count!)
    restore_pkt = latest_by_port.get(PortType.RESTORED_SOURCE_TREE.value)
    if restore_pkt is not None:
        closure = (restore_pkt.summary_meta or {}).get('carrier_closure')
        if isinstance(closure, dict):
            unresolved = int(closure.get('unresolved_primary_carrier_count', 0) or 0)
            primary = int(closure.get('primary_code_carrier_count', 0) or 0)
            restored = int(closure.get('restored_primary_carrier_count', 0) or 0)
            if primary > 0 and restored == 0:
                gaps.append({
                    'type': 'code_restoration_incomplete',
                    'summary': (
                        f'0/{primary} compiled carriers decompiled to source '
                        '(disassembly/resources only; NOT source_readable)'
                    )[:160],
                    'owner': 'code_restorer|controller_config',
                    'close_evidence': 'configure trusted decompiler or supply restored source tree',
                })
            elif unresolved > 0:
                gaps.append({
                    'type': 'restoration_carriers',
                    'summary': f'{unresolved}/{primary} compiled carriers unresolved (not equal to missing interface count)',
                    'owner': 'code_restorer',
                    'close_evidence': 'restored source or out-of-scope classification per unresolved carrier',
                })
    elif restore_degradation:
        unrestored = restore_degradation.get('unrestored_compiled_stacks') or []
        blocked_ids = restore_degradation.get('blocked_work_order_ids') or []
        waiting_ids = restore_degradation.get('waiting_work_order_ids') or []
        linked_prereqs = restore_degradation.get('linked_prerequisite_ids') or []
        state_label = (
            f'waiting(controller_config:{",".join(linked_prereqs)})'
            if waiting_ids else 'blocked'
        )
        gaps.append({
            'type': 'code_restoration_degraded',
            'summary': (
                f'code_restorer {state_label} ({",".join(waiting_ids or blocked_ids)}); '
                f'auditing readable EXTRACTED_TREE while compiled stacks {unrestored} lack source decompilation'
            )[:160],
            'owner': 'code_restorer|controller_config',
            'close_evidence': 'configure trusted decompiler or supply restored source tree',
        })

    # 3. Condition-blocked dynamic verification candidates (NOT falsified!)
    if condition_blocked_board:
        keys = [item['key'] for item in condition_blocked_board[:3]]
        sample_why = condition_blocked_board[0].get('why') or 'missing matching runtime condition'
        gaps.append({
            'type': 'verification_condition',
            'summary': f'{len(condition_blocked_board)} candidate(s) condition_blocked (NOT falsified) {keys}: {sample_why}'[:160],
            'owner': 'deployment_engineer|dynamic_prober',
            'close_evidence': 'matching runtime instance/component/condition + dynamic re-probe',
        })

    # 4. Stale / missing runtime environment correspondence
    env_pkt = latest_by_port.get(PortType.RUNTIME_ENV_STATE.value)
    if env_pkt is None and any(p.port_type == PortType.RUNTIME_ENV_STATE.value for p in stale_packets):
        gaps.append({
            'type': 'runtime_environment',
            'summary': 'RuntimeEnvState is stale/unavailable; dynamic verification requires healthy matching instance',
            'owner': 'deployment_engineer',
            'close_evidence': 'fresh accepted deployment_result.json with instance/component identity',
        })

    # 5. Zero-day publication blockers (packaging contract defect vs pending blind replay)
    if isinstance(publication, dict) and publication.get('status') in ('blocked', 'failed', 'partial'):
        from plumb.kernel.publication_status import (
            blind_replay_pending_diagnostics,
            blocking_packaging_diagnostics,
            is_report_layer_packaging_diagnostic,
        )

        diags = publication.get('diagnostics') or ()
        packaging_defects = blocking_packaging_diagnostics(diags)
        blind_pending = blind_replay_pending_diagnostics(diags)
        if publication.get('status') == 'failed' or packaging_defects:
            reasons = '; '.join(
                dict.fromkeys(str(d.get('reason') or '') for d in packaging_defects if d.get('reason'))
            ) or str(publication.get('reason') or '0day publication blocked')
            report_layer = any(is_report_layer_packaging_diagnostic(d) for d in packaging_defects)
            gaps.append({
                'type': 'zero_day_publication_blocked',
                'summary': f'0day export {publication.get("status")}: {reasons}'[:160],
                'owner': 'report_writer' if report_layer else 'report_writer|poc_author|chain_analyst',
                'close_evidence': (
                    'canonical reports/unauth_rce/<chain_id>/<poc_id>/analysis_report.md + report.json'
                    if report_layer else 'repair upstream packaging contract mismatch and re-export'
                ),
            })
        elif blind_pending:
            pocs = [str(d.get('poc_id') or d.get('chain_id') or '') for d in blind_pending[:3]]
            gaps.append({
                'type': 'zero_day_blind_replay_pending',
                'summary': f'{len(blind_pending)} finding(s) awaiting independent blind replay: {pocs}'[:160],
                'owner': 'review_attack_validator',
                'close_evidence': 'accepted review_attack_validator trigger_verdicts.csv with yes_on_target',
            })

    return gaps[:8]


def _completed_audits_summary(active_packets: Sequence[PortPacket]) -> dict[str, int]:
    """Summarize already-completed static audit experts and their emitted candidate/finding counts."""
    audits: dict[str, int] = {}
    for pkt in active_packets:
        if pkt.port_type == PortType.STATIC_CANDIDATE_BUNDLE.value:
            meta = pkt.summary_meta or {}
            count = int(meta.get('candidate_point_count', meta.get('candidate_count', 0)) or 0)
            if not count and isinstance(meta.get('point_ids'), list):
                count = len(meta['point_ids'])
            audits[pkt.producer_expert_id] = audits.get(pkt.producer_expert_id, 0) + count
        elif pkt.port_type == PortType.CREDENTIAL_INVENTORY.value and pkt.producer_expert_id == 'cred_config_hunter':
            meta = pkt.summary_meta or {}
            count = int(meta.get('credential_count', meta.get('row_count', meta.get('candidate_count', 0))) or 0)
            audits[pkt.producer_expert_id] = audits.get(pkt.producer_expert_id, 0) + count
    return dict(sorted(audits.items()))


_TRANSIENT_CB_CONDITION_KINDS = frozenset({'missing_lifecycle_input', 'missing_listener'})


def _seq_num(identifier: str) -> int:
    tail = str(identifier or '').rsplit('-', 1)[-1]
    return int(tail) if tail.isdigit() else 0


def _recoverable_condition_blocked_keys(
    store,
    task_id: str,
    active_packets: Sequence[PortPacket],
) -> list[str]:
    """Identify STATE_CONDITION_BLOCKED entries eligible for a bounded 1-shot post-recovery re-probe.

    Strictly requires:
    1. Entry is in ``CONDITION_BLOCKED`` with a recorded ``last_delivery_id`` whose source
       delivery/work order carried a transient service-health disruption (``missing_lifecycle_input``
       or ``missing_listener`` via ``runtime_prerequisite_advisory`` / ``runtime_prerequisite_gap_recorded``).
    2. A strictly newer accepted ``RuntimeEnvState`` packet or completed ``deployment_engineer``
       accepted delivery landed AFTER ``last_delivery_id``.
    3. Strict 1-shot bound: ``last_delivery_id`` is strictly older than that recovery delivery, so
       as soon as ``dynamic_prober`` re-tests the candidate once after recovery it drops out.
    """
    from plumb.kernel import statuses

    repo = getattr(store, '_repo', None)
    if repo is None:
        return []
    latest_recovery_seq = 0
    for pkt in active_packets:
        if pkt.status == PACKET_ACCEPTED and pkt.port_type == PortType.RUNTIME_ENV_STATE.value:
            latest_recovery_seq = max(latest_recovery_seq, _seq_num(pkt.delivery_id))
    for stored in store.list_work_orders(task_id):
        work = stored.record
        if work.expert_id == 'deployment_engineer' and work.status == statuses.COMPLETED:
            for drow in store.list_deliveries_for_work_order(work.work_order_id):
                if drow.get('disposition') == 'accepted':
                    latest_recovery_seq = max(latest_recovery_seq, _seq_num(drow.get('delivery_id', '')))
    if latest_recovery_seq <= 0:
        return []

    transient_dels: set[str] = set()
    transient_wos: set[str] = set()
    for ev in store.list_events(
        task_id,
        kinds=('runtime_prerequisite_advisory', 'runtime_prerequisite_gap_recorded'),
    ):
        gaps = ev.get('gaps') if isinstance(ev.get('gaps'), list) else ()
        if any(
            isinstance(g, dict) and str(g.get('condition_kind') or '') in _TRANSIENT_CB_CONDITION_KINDS
            for g in gaps
        ):
            if ev.get('delivery_id'):
                transient_dels.add(str(ev['delivery_id']))
            if ev.get('work_order_id'):
                transient_wos.add(str(ev['work_order_id']))

    recoverable: list[str] = []
    for _rec_id, row, _rev in repo.list_collection(VULN_LEDGER, task_id=task_id):
        if not isinstance(row, dict) or row.get('state') != 'CONDITION_BLOCKED':
            continue
        del_id = str(row.get('last_delivery_id') or '').strip()
        if not del_id:
            continue
        cb_seq = _seq_num(del_id)
        if cb_seq <= 0 or cb_seq >= latest_recovery_seq:
            continue
        is_transient = del_id in transient_dels
        if not is_transient:
            loaded_del = repo.load('deliveries', del_id)
            if loaded_del and isinstance(loaded_del[0], dict):
                del_body = loaded_del[0]
                is_transient = str(del_body.get('work_order_id') or '') in transient_wos
                if not is_transient:
                    checks = del_body.get('checks')
                    if isinstance(checks, list):
                        is_transient = any(
                            isinstance(chk, dict)
                            and chk.get('gate_id') == 'runtime_prerequisite_advisory'
                            and isinstance(chk.get('gap'), dict)
                            and str(chk['gap'].get('condition_kind') or '') in _TRANSIENT_CB_CONDITION_KINDS
                            for chk in checks
                        )
        if not is_transient:
            continue
        vk = str(row.get('vuln_key') or f"{row.get('source_expert_id', '')}:{row.get('point_id', '')}").strip()
        if vk and vk not in recoverable:
            recoverable.append(vk)
    return sorted(recoverable)


def _compute_spine_next(
    *,
    ready_spine: set[str],
    ports_summary: dict[str, dict],
    completed_singletons: dict[str, str],
    needs_restore: bool,
    active_packets: Sequence[PortPacket],
    verification_queue: Sequence[dict],
    total_candidates: int = 0,
    total_exists: int = 0,
    total_chains: int = 0,
    condition_blocked_count: int = 0,
    recoverable_condition_blocked_keys: Sequence[str] = (),
    is_native: bool = False,
) -> list[str]:
    """Select the 1-2 highest-priority frontier spine experts for Spine-First scheduling."""
    has_env = PortType.RUNTIME_ENV_STATE.value in ports_summary
    has_extracted = PortType.EXTRACTED_TREE.value in ports_summary
    has_routes = PortType.ROUTE_REGISTRY.value in ports_summary
    has_candidates = PortType.STATIC_CANDIDATE_BUNDLE.value in ports_summary
    has_dyn = PortType.DYNAMIC_VERIFICATION_SET.value in ports_summary
    has_validated = PortType.VALIDATED_VULN_REGISTRY.value in ports_summary
    has_chains = PortType.ATTACK_CHAIN_SET.value in ports_summary
    has_exploits = PortType.VERIFIED_EXPLOIT_SET.value in ports_summary
    has_replay = PortType.ATTACK_REPLAY_VERDICT_SET.value in ports_summary
    has_report = PortType.PRODUCT_REPORT_BUNDLE.value in completed_singletons
    stage5_audit_ran = any(
        pkt.port_type == PortType.STATIC_CANDIDATE_BUNDLE.value
        for pkt in active_packets
    )

    # Stages 1-4: strict serial spine progression.
    if not has_env and not has_extracted:
        if 'deployment_engineer' in ready_spine:
            return ['deployment_engineer']
        if 'extractor' in ready_spine:
            return ['extractor']
    if has_env and not has_extracted:
        if 'extractor' in ready_spine:
            return ['extractor']
    if has_extracted and needs_restore:
        if 'code_restorer' in ready_spine:
            return ['code_restorer']
    if has_extracted and not needs_restore and not has_routes and not (is_native and has_candidates):
        if 'deployment_engineer' in ready_spine and not has_env:
            return ['deployment_engineer', 'api_extractor'] if 'api_extractor' in ready_spine else ['deployment_engineer']
        if 'api_extractor' in ready_spine:
            return ['api_extractor']

    # Stages 5-10: advance furthest verified frontier first without zero-input dispatches.
    frontier: list[str] = []
    if has_exploits:
        if not has_replay and 'review_attack_validator' in ready_spine:
            frontier.append('review_attack_validator')
        if (has_replay or not frontier) and not has_report and 'report_writer' in ready_spine:
            frontier.append('report_writer')
    elif has_chains and total_chains > 0:
        if 'poc_author' in ready_spine:
            frontier.append('poc_author')
        elif not has_replay and has_dyn and 'review_attack_validator' in ready_spine:
            frontier.append('review_attack_validator')
    elif has_chains and total_chains == 0:
        if recoverable_condition_blocked_keys and 'dynamic_prober' in ready_spine:
            frontier.append('dynamic_prober')
        if not has_report and 'report_writer' in ready_spine:
            frontier.append('report_writer')
    elif has_validated and total_exists > 0:
        if 'chain_analyst' in ready_spine:
            frontier.append('chain_analyst')
        if (verification_queue or recoverable_condition_blocked_keys) and 'dynamic_prober' in ready_spine:
            frontier.append('dynamic_prober')
    elif (has_dyn or has_validated) and total_exists == 0:
        if (verification_queue or recoverable_condition_blocked_keys) and 'dynamic_prober' in ready_spine:
            frontier.append('dynamic_prober')
        if not stage5_audit_ran and 'free_auditor' in ready_spine:
            frontier.append('free_auditor')
        if not frontier and not has_report and 'report_writer' in ready_spine:
            frontier.append('report_writer')
    elif has_candidates:
        if (verification_queue or (not has_dyn and total_candidates > 0)) and 'dynamic_prober' in ready_spine:
            frontier.append('dynamic_prober')
        if not stage5_audit_ran and 'free_auditor' in ready_spine:
            frontier.append('free_auditor')
        if not frontier and not has_report and total_candidates == 0 and 'report_writer' in ready_spine:
            frontier.append('report_writer')
    elif has_routes:
        if 'free_auditor' in ready_spine:
            frontier.append('free_auditor')
        if not has_env and 'deployment_engineer' in ready_spine:
            frontier.append('deployment_engineer')

    if not frontier:
        for eid in SPINE_EXPERTS:
            if eid == 'api_extractor' and (is_native and has_candidates):
                continue
            if eid == 'chain_analyst' and total_exists == 0:
                continue
            if eid == 'poc_author' and total_chains == 0:
                continue
            if eid in ready_spine:
                frontier.append(eid)
                if len(frontier) >= 2:
                    break
    _ = condition_blocked_count
    return frontier[:2]


def _is_stage5_static_specialist(expert_id: str) -> bool:
    return expert_id.startswith('vuln_') or expert_id in ('cred_config_hunter', 'sca_analyst')


def _inflight_stage5_static_experts(store, task_id: str) -> set[str]:
    from plumb.kernel import statuses

    if not hasattr(store, 'list_work_orders'):
        return set()
    active_statuses = {statuses.PENDING, statuses.RUNNING}
    experts: set[str] = set()
    for row in store.list_work_orders(task_id):
        work = row.record
        if work.exit_review_for or work.status not in active_statuses:
            continue
        if _is_stage5_static_specialist(work.expert_id):
            experts.add(work.expert_id)
    return experts


def _extract_exposure_signals(
    store,
    task_id: str,
    *,
    ready_non_retired: set[str],
    completed_experts: set[str],
    inflight_experts: set[str],
) -> tuple[list[str], list[str]]:
    """Surface unrun handoff_exposure[<expert_id>] and observed_surface_signals from accepted deliveries."""
    if not hasattr(store, 'list_work_orders') or not hasattr(store, 'list_deliveries_for_work_order'):
        return [], []
    handoff_unrun: list[str] = []
    surface_signals: list[str] = []
    seen_signals: set[str] = set()
    blocked_or_done = completed_experts | inflight_experts
    for row in store.list_work_orders(task_id):
        work = row.record
        if work.exit_review_for:
            continue
        for drow in store.list_deliveries_for_work_order(work.work_order_id):
            if drow.get('disposition') != 'accepted':
                continue
            out = drow.get('output') or {}
            items = out.get('open_items') or ()
            if not isinstance(items, (list, tuple)):
                continue
            for item in items:
                if not isinstance(item, str) or not item.strip():
                    continue
                for match in _HANDOFF_EXPOSURE_RE.finditer(item):
                    target = match.group(1).strip().lower()
                    if (target in ready_non_retired
                            and target not in blocked_or_done
                            and target not in handoff_unrun):
                        handoff_unrun.append(target)
                low = item.lower()
                marker = 'observed_surface_signals:'
                pos = low.find(marker)
                if pos >= 0:
                    snippet = item[pos + len(marker):].strip()[:140]
                    if snippet and snippet not in seen_signals:
                        seen_signals.add(snippet)
                        surface_signals.append(snippet)
    # Preserve the initial full-surface signal plus the latest incremental signal(s), up to 3.
    if len(surface_signals) > 3:
        surface_signals = [surface_signals[0], *surface_signals[-2:]]
    return handoff_unrun[:8], surface_signals[:3]


def _wo_sequence_num(work_order_id: str) -> int:
    m = re.search(r'(\d+)$', str(work_order_id or ''))
    return int(m.group(1)) if m else 0


def _normalize_handoff_surface_key(detail: str) -> str:
    head = re.split(r'\s+[—–-]{1,2}\s+', detail.strip(), maxsplit=1)[0]
    cleaned = re.sub(r'[^a-z0-9_./:>-]+', ' ', head.lower()).strip()
    return cleaned[:72] or 'generic'


def _extract_handoff_details(
    store,
    task_id: str,
    *,
    ready_non_retired: set[str],
    completed_experts: set[str],
    inflight_experts: set[str],
) -> tuple[list[dict], list[dict]]:
    """Preserve structured handoff_exposure context for Lead and surface one-shot followups.

    - ``handoff_targets``: unrun targets with concrete source/surface/preliminary-risk summary.
    - ``handoff_followup``: cross-expert new surfaces targeting an already-completed specialist,
      strictly bounded to at most 1 follow-up per ``(target, surface)`` (cleared once a later
      work order for ``target`` exists or is inflight).
    """
    if not hasattr(store, 'list_work_orders') or not hasattr(store, 'list_deliveries_for_work_order'):
        return [], []
    work_orders = [row.record for row in store.list_work_orders(task_id) if not row.record.exit_review_for]
    latest_wo_num_by_expert: dict[str, int] = {}
    for w in work_orders:
        num = _wo_sequence_num(w.work_order_id)
        if num > latest_wo_num_by_expert.get(w.expert_id, 0):
            latest_wo_num_by_expert[w.expert_id] = num

    handoff_targets: list[dict] = []
    handoff_followup: list[dict] = []
    seen_targets: set[tuple[str, str]] = set()
    seen_followups: set[tuple[str, str]] = set()

    for work in work_orders:
        src_num = _wo_sequence_num(work.work_order_id)
        for drow in store.list_deliveries_for_work_order(work.work_order_id):
            if drow.get('disposition') != 'accepted':
                continue
            out = drow.get('output') or {}
            items = out.get('open_items') or ()
            if not isinstance(items, (list, tuple)):
                continue
            for item in items:
                if not isinstance(item, str) or not item.strip():
                    continue
                for match in _HANDOFF_EXPOSURE_RE.finditer(item):
                    target = match.group(1).strip().lower()
                    if target not in ready_non_retired or target == work.expert_id:
                        continue
                    tail = item[match.end():].lstrip(':：—–- \t').strip()
                    if not tail:
                        continue
                    surface = _normalize_handoff_surface_key(tail)
                    entry = {
                        'target': target,
                        'from': work.expert_id,
                        'surface': surface,
                        'summary': tail[:160],
                    }
                    key = (target, surface)
                    if target not in completed_experts and target not in inflight_experts:
                        if key not in seen_targets:
                            seen_targets.add(key)
                            handoff_targets.append(entry)
                    elif target in completed_experts and target not in inflight_experts:
                        # Require a concrete coordinate signal (path/line/arrow/binary/symbol) before
                        # surfacing a one-shot follow-up so vague boilerplate never causes churn.
                        has_coord = bool(re.search(r'(->|:\d+|\.(?:java|py|js|ts|go|rb|php|cs|c|cc|cpp|so|dll|exe|jar|war|xml|jsp)\b|/[a-z0-9_.-]+)', tail, re.IGNORECASE))
                        if has_coord and latest_wo_num_by_expert.get(target, 0) <= src_num and key not in seen_followups:
                            seen_followups.add(key)
                            handoff_followup.append(entry)
    return handoff_targets[:6], handoff_followup[:6]


def _compute_static_sweep_summary(
    *,
    ready_non_retired: set[str],
    ports_summary: dict[str, dict],
    detected_stacks: set[str],
    needs_restore: bool,
    completed_static: set[str],
    inflight_static: set[str],
    handoff_unrun: Sequence[str],
    surface_signals: Sequence[str],
    handoff_targets: Sequence[dict] = (),
    handoff_followup: Sequence[dict] = (),
) -> dict | None:
    """Compact breadth-first Stage-5 static sweep radar for Lead."""
    if PortType.ROUTE_REGISTRY.value not in ports_summary or needs_restore:
        return None
    eff = _effective_stacks(detected_stacks)
    ordered_candidates: list[str] = []
    for eid in handoff_unrun:
        if _is_stage5_static_specialist(eid) and eid not in ordered_candidates:
            ordered_candidates.append(eid)
    if eff:
        for stack_keys, experts in _RCE_RECOMMENDATIONS_BY_STACK:
            if eff & stack_keys:
                for eid in experts:
                    if eid not in ordered_candidates:
                        ordered_candidates.append(eid)
    for eid in _BREADTH_STATIC_SWEEP_PRIORITY:
        if eid not in ordered_candidates:
            ordered_candidates.append(eid)
    for eid in sorted(ready_non_retired):
        if _is_stage5_static_specialist(eid) and eid not in ordered_candidates:
            ordered_candidates.append(eid)

    done_or_running = completed_static | inflight_static
    unrun = [
        eid for eid in ordered_candidates
        if _is_stage5_static_specialist(eid)
        and eid in ready_non_retired
        and eid not in done_or_running
    ]
    summary: dict = {
        'completed': len(completed_static),
        'remaining': len(unrun),
        'unrun': unrun[:24],
    }
    if handoff_unrun:
        summary['handoff_unrun'] = list(handoff_unrun[:6])
    if handoff_targets:
        summary['handoff_targets'] = list(handoff_targets[:6])
    if handoff_followup:
        summary['handoff_followup'] = list(handoff_followup[:6])
    if surface_signals:
        summary['signals'] = list(surface_signals[:3])
    return summary


_BINARY_PLANNING_EXPERTS: tuple[str, ...] = (
    'binary_symbol_resolver',
    'heap_layout_planner',
    'runtime_object_forger',
    'remote_oracle_planner',
    'binary_exploit_architect',
)


def compute_observed_surface_signals(active_packets: Sequence[PortPacket]) -> dict:
    """Deterministically summarize structural attack-surface signals from active PortBus packets."""
    detected_stacks = sorted(_collect_detected_stacks(active_packets))
    unauth_routes = 0
    total_routes = 0
    has_serialization = False
    has_file_upload = False
    has_template_or_script = False
    has_native_binary = bool(set(detected_stacks) & _NATIVE_BINARY_STACK_SET)
    non_http_protocols: set[str] = set()

    for pkt in active_packets:
        meta = pkt.summary_meta or {}
        if pkt.port_type == PortType.ROUTE_REGISTRY.value:
            total_routes += int(meta.get('interface_count', 0) or 0)
            unauth_routes += int(meta.get('unauthenticated_count', 0) or meta.get('anonymous_count', 0) or 0)
        if meta.get('has_serialization') or meta.get('serialization_sinks'):
            has_serialization = True
        if meta.get('has_file_upload') or meta.get('upload_endpoints'):
            has_file_upload = True
        if meta.get('has_template_or_script') or meta.get('code_exec_sinks'):
            has_template_or_script = True
        for cap in pkt.capabilities:
            if cap in (CAP_TCP_SERVICE_REACHABLE, CAP_LOCAL_HARNESS_READY):
                non_http_protocols.add(cap)
        for art in pkt.artifacts:
            rel = str(art.get('relative_path') or '').lower()
            if rel.endswith(('.elf', '.bin', '.so', '.exe')):
                has_native_binary = True
            if 'upload' in rel or 'multipart' in rel:
                has_file_upload = True
            if 'serial' in rel or 'hessian' in rel or 'kryo' in rel or 'xstream' in rel:
                has_serialization = True

    signals: dict = {'detected_stacks': detected_stacks}
    if total_routes:
        signals['total_routes'] = total_routes
    if unauth_routes:
        signals['unauth_routes'] = unauth_routes
    if has_serialization:
        signals['has_serialization_surface'] = True
    if has_file_upload:
        signals['has_file_upload_surface'] = True
    if has_template_or_script:
        signals['has_template_or_script_sink'] = True
    if has_native_binary:
        signals['has_native_binary_surface'] = True
    if non_http_protocols:
        signals['non_http_capabilities'] = sorted(non_http_protocols)
    return signals


def build_shared_recon_index(
    routes: Sequence[dict],
    *,
    auth_filters: Sequence[dict] = (),
    sink_hits: Sequence[dict] = (),
) -> dict:
    """Build a compact read-only semantic recon index reusable across all 20 ``vuln_*`` experts."""
    by_auth: dict[str, int] = {}
    handler_map: list[dict] = []
    for row in list(routes or ())[:256]:
        if not isinstance(row, dict):
            continue
        auth = str(row.get('auth_boundary') or row.get('auth_mode') or 'unknown').strip().lower()
        by_auth[auth] = by_auth.get(auth, 0) + 1
        path = str(row.get('path') or row.get('entry_path_or_symbol') or '').strip()
        handler = str(row.get('handler') or row.get('runtime_component') or '').strip()
        if path or handler:
            handler_map.append({'path': path[:120], 'handler': handler[:120], 'auth': auth[:32]})
    sink_buckets: dict[str, list[str]] = {}
    for hit in list(sink_hits or ())[:512]:
        if not isinstance(hit, dict):
            continue
        cat = str(hit.get('vuln_expert') or hit.get('category') or 'general').strip()
        loc = str(hit.get('locator') or hit.get('path') or '').strip()
        if loc:
            bucket = sink_buckets.setdefault(cat, [])
            if len(bucket) < 32 and loc not in bucket:
                bucket.append(loc[:160])
    return {
        'schema': 'shared-recon-index/v1',
        'route_count': len(routes or ()),
        'routes_by_auth': by_auth,
        'auth_filters': [dict(f) for f in list(auth_filters or ())[:32] if isinstance(f, dict)],
        'route_handlers': handler_map[:128],
        'sink_slices': sink_buckets,
    }


def _compute_recommended_rce_specialists(
    *,
    ready_non_retired: set[str],
    ports_summary: dict[str, dict],
    detected_stacks: set[str],
    needs_restore: bool,
    completed_static: set[str] | frozenset[str] = frozenset(),
    inflight_static: set[str] | frozenset[str] = frozenset(),
    handoff_unrun: Sequence[str] = (),
    active_packets: Sequence[PortPacket] = (),
) -> list[str]:
    """Recommend 3 rolling unrun stack-matched static (or native binary exploit planning) specialists."""
    eff = _effective_stacks(detected_stacks)
    is_native = bool(eff & _NATIVE_BINARY_STACK_SET)
    done_or_running = set(completed_static) | set(inflight_static)
    picks: list[str] = []

    # When memory primitives exist on a native binary target, recommend the 5 binary exploit planners!
    if is_native and any(
        pkt.port_type == PortType.STATIC_CANDIDATE_BUNDLE.value
        and pkt.producer_expert_id in ('vuln_mem_primitive', 'vuln_rop_chain')
        and (int((pkt.summary_meta or {}).get('candidate_point_count', 0) or 0) > 0
             or int((pkt.summary_meta or {}).get('candidate_count', 0) or 0) > 0
             or bool((pkt.summary_meta or {}).get('point_ids')))
        for pkt in active_packets
    ):
        for bex in _BINARY_PLANNING_EXPERTS:
            if bex in ready_non_retired and bex not in done_or_running and bex not in picks:
                picks.append(bex)
        if picks:
            return picks[:3]

    if PortType.ROUTE_REGISTRY.value not in ports_summary and not (
        is_native and PortType.EXTRACTED_TREE.value in ports_summary
    ):
        return []
    if needs_restore:
        return []
    if eff:
        for stack_keys, experts in _RCE_RECOMMENDATIONS_BY_STACK:
            if eff & stack_keys:
                for eid in experts:
                    if eid in ready_non_retired and eid not in done_or_running and eid not in picks:
                        picks.append(eid)
                break
    # Next: evidence-backed handoffs and breadth-first static sweep specialists
    # (cred_config_hunter, vuln_crypto_misuse, vuln_file_access, sca_analyst, and remaining vuln_*).
    if len(picks) < 3:
        for eid in handoff_unrun:
            if (_is_stage5_static_specialist(eid)
                    and eid in ready_non_retired
                    and eid not in done_or_running
                    and eid not in picks):
                picks.append(eid)
        for eid in _BREADTH_STATIC_SWEEP_PRIORITY:
            if eid in ready_non_retired and eid not in done_or_running and eid not in picks:
                picks.append(eid)
        if eff:
            for stack_keys, experts in _RCE_RECOMMENDATIONS_BY_STACK:
                if eff & stack_keys:
                    for eid in experts:
                        if eid in ready_non_retired and eid not in done_or_running and eid not in picks:
                            picks.append(eid)
    if len(picks) < 3:
        for eid in _DEFAULT_RCE_RECOMMENDATIONS:
            if eid in ready_non_retired and eid not in done_or_running and eid not in picks:
                picks.append(eid)
    return picks[:3]


def _encoded_view_bytes(view: dict) -> int:
    return len(json.dumps(view, ensure_ascii=False).encode('utf-8'))


def build_planner_view(
    store,
    task_id: str,
    mount_report: dict | None = None,
    planes: Sequence[str] = (PLANE_RESEARCH_DAG, PLANE_PLATFORM_OPS),
) -> dict:
    """Build a compact (<12 KiB) Spine-First Blackboard readiness & gap summary for Conductor."""
    all_packets = list_packets(store, task_id, include_inactive=True)
    active_packets = [pkt for pkt in all_packets if pkt.status in ACTIVE_PACKET_STATUSES]
    stale_packets = [pkt for pkt in all_packets if pkt.status == PACKET_STALE]

    ports_summary: dict[str, dict] = {}
    detected_stacks: set[str] = _collect_detected_stacks(active_packets)
    completed_singletons = _completed_singleton_ports(active_packets)
    needs_restore, restore_degradation = _code_restoration_degradation_state(
        store, task_id, active_packets, detected_stacks,
    )
    total_interfaces = 0
    total_candidates = 0
    total_exists = 0
    total_chains = 0

    ledger_counts: dict[str, int] = {}
    neg_vuln_keys: set[str] = set()
    for _id, row, _rev in store._repo.list_collection(VULN_LEDGER, task_id=task_id):
        state = str(row.get('state', 'UNKNOWN'))
        ledger_counts[state] = ledger_counts.get(state, 0) + 1
        if state in ('WITHDRAWN', 'REFUTED', 'NOT_REPRODUCED'):
            vk = str(row.get('vuln_key') or f"{row.get('source_expert_id', '')}:{row.get('point_id', '')}")
            if vk:
                neg_vuln_keys.add(vk)

    verified_vuln_board, verification_queue = build_vuln_blackboard_boards(store, task_id, max_queue=16)
    condition_blocked_board = build_condition_blocked_board(store, task_id, max_items=12)
    pub_state: dict | None = None
    has_report_publication_defect = False
    if hasattr(store, 'list_events') and hasattr(store, 'list_work_orders'):
        from plumb.kernel.publication_status import (
            is_report_layer_packaging_diagnostic,
            publication_status,
        )

        try:
            pub_state = publication_status(store, task_id, include_basis=False)
            if pub_state.get('status') in ('blocked', 'partial', 'failed'):
                has_report_publication_defect = any(
                    is_report_layer_packaging_diagnostic(row)
                    for row in (pub_state.get('diagnostics') or ())
                )
        except Exception:
            pub_state = None
            has_report_publication_defect = False

    if has_report_publication_defect:
        completed_singletons.pop(PortType.PRODUCT_REPORT_BUNDLE.value, None)

    coverage_gaps = _build_coverage_gaps(
        active_packets,
        stale_packets,
        condition_blocked_board,
        restore_degradation=restore_degradation,
        publication=pub_state,
    )
    completed_audits = _completed_audits_summary(active_packets)

    has_dyn_verif_pkt = any(
        pkt.port_type == PortType.DYNAMIC_VERIFICATION_SET.value for pkt in active_packets
    )
    seen_verified_keys: set[str] = set()
    unnamed_exists_count = 0

    runtime_caps = _effective_runtime_capabilities(active_packets)
    for pkt in active_packets:
        entry = ports_summary.setdefault(pkt.port_type, {
            'count': 0,
            'latest_gen': 0,
            'caps': set(),
            'producers': set(),
        })
        entry['count'] += 1
        entry['latest_gen'] = max(entry['latest_gen'], pkt.generation)
        entry['caps'].update(pkt.capabilities)
        if pkt.port_type == PortType.RUNTIME_ENV_STATE.value:
            entry['caps'].update(runtime_caps)
        entry['producers'].add(pkt.producer_expert_id)

        meta = pkt.summary_meta or {}
        total_interfaces += int(meta.get('interface_count', 0))
        total_candidates += int(meta.get('candidate_point_count', 0))
        if not (pkt.port_type == PortType.VALIDATED_VULN_REGISTRY.value and has_dyn_verif_pkt):
            vkeys = meta.get('verified_keys')
            if isinstance(vkeys, (list, tuple)) and vkeys:
                for vk in vkeys:
                    vk_str = str(vk).strip()
                    if vk_str and vk_str not in neg_vuln_keys:
                        seen_verified_keys.add(vk_str)
            elif 'exists_count' in meta:
                unnamed_exists_count += int(meta.get('exists_count', 0))
        total_chains += int(meta.get('chain_count', 0))

    total_exists = len(seen_verified_keys) + unnamed_exists_count
    # Also reflect positive ledger entries if packets omitted verified_keys/exists_count
    if total_exists == 0 and verified_vuln_board:
        total_exists = len(verified_vuln_board)

    runtime_instance = ''
    for pkt in active_packets:
        if pkt.port_type == PortType.RUNTIME_ENV_STATE.value:
            meta = pkt.summary_meta or {}
            inst = str(meta.get('instance_id') or meta.get('container') or '').strip()
            addr = str(meta.get('server_address') or '').strip()
            runtime_instance = f'{inst}@{addr}' if (inst and addr) else (addr or inst)

    ready_ports = {
        ptype: {
            'n': info['count'],
            'gen': info['latest_gen'],
            **({'caps': sorted(info['caps'])} if info['caps'] else {}),
            'by': sorted(info['producers'])[:6],
        }
        for ptype, info in sorted(ports_summary.items())
    }

    mounted_ids = None
    if isinstance(mount_report, dict) and isinstance(mount_report.get('experts'), list):
        mounted_ids = {
            row['expert_id'] for row in mount_report['experts']
            if isinstance(row, dict) and 'expert_id' in row
        }

    plane_set = set(planes)
    eff_stacks = _effective_stacks(detected_stacks)
    waiting_by_expert: dict[str, list[dict]] = {}
    if hasattr(store, 'list_work_orders'):
        from plumb.kernel.external_input import work_external_input_scope

        try:
            all_wos = [row.record for row in store.list_work_orders(task_id)]
        except Exception:
            all_wos = []
        superseded_wos = {wo.replacement_of for wo in all_wos if wo.replacement_of}
        for wo in all_wos:
            if wo.exit_review_for or wo.work_order_id in superseded_wos:
                continue
            if wo.status == 'waiting':
                w_item: dict = {
                    'wo': wo.work_order_id,
                    'for': wo.waiting_for or 'waiting',
                }
                if wo.waiting_for == 'external_input':
                    scope_info = work_external_input_scope(store, task_id, wo.work_order_id)
                    w_item['scope'] = scope_info['dependency_scope']
                waiting_by_expert.setdefault(wo.expert_id, []).append(w_item)

    experts_brief: list[dict] = []
    ready_non_retired: set[str] = set()
    ready_spine: set[str] = set()
    ready_enrichment: list[str] = []
    ready_experts_list: list[str] = []
    degraded_experts_list: list[dict] = []
    waiting_experts_list: list[dict] = []

    has_active_runtime_gaps = False
    if hasattr(store, 'list_events'):
        from plumb.kernel.runtime_prerequisites import pending_gap_requests

        try:
            has_active_runtime_gaps = bool(pending_gap_requests(store, task_id))
        except Exception:
            has_active_runtime_gaps = False
    env_needs_reverify = False
    if hasattr(store, '_repo'):
        from plumb.contracts.deployment_policy import lead_managed
        from plumb.contracts.environment import RUNTIME_SENSITIVE_EXPERTS, environment_for

        try:
            _env_state = environment_for(store, task_id)
            env_needs_reverify = bool(
                isinstance(_env_state, dict)
                and not lead_managed(_env_state)
                and _env_state.get('needs_reverify')
            )
        except Exception:
            env_needs_reverify = False
    else:
        from plumb.contracts.environment import RUNTIME_SENSITIVE_EXPERTS
    exclude_fleet_ops = PLANE_RESEARCH_DAG in plane_set

    for eid in sorted(EXPERT_IO_REGISTRY):
        contract = EXPERT_IO_REGISTRY[eid]
        if contract.plane not in plane_set:
            continue
        if exclude_fleet_ops and eid == 'ops_fleet_engineer':
            continue
        if mounted_ids is not None and eid not in mounted_ids:
            continue
        retired = _is_retired_singleton_producer(contract, completed_singletons)
        if retired and eid == 'deployment_engineer' and (has_active_runtime_gaps or env_needs_reverify):
            # Align with conductor gate: active runtime prerequisite gaps or invalidated
            # runtime environment reopen deployment_engineer for readiness recovery.
            retired = False
        if retired and eid == 'report_writer' and has_report_publication_defect:
            # A report-layer 0day packaging block (e.g. non-canonical report_path or missing
            # report mapping) must keep report_writer reopenable for replacement instead of
            # silently retiring the singleton slot.
            retired = False
        degraded_restorer = bool(eid == 'code_restorer' and restore_degradation)
        expert_waits = waiting_by_expert.get(eid) or ()
        # Port readiness does not equal work-order claimability: an expert with an unresolved
        # WAITING work order must not be recommended as ready/spine_next (preventing Lead no-op
        # reuse loops), except dynamic_prober when distinct verification_queue targets remain
        # and none of its active waits are external_input.
        allow_distinct_prober = (
            eid == 'dynamic_prober'
            and bool(verification_queue)
            and all(item.get('for') != 'external_input' for item in expert_waits)
        )
        waiting_blocked = bool(
            expert_waits and not retired and not degraded_restorer and not allow_distinct_prober
        )
        _bound, missing = resolve_inputs_for_expert(store, task_id, eid)
        compact_missing = [_short_missing(contract, idx, reason)
                           for idx, reason in enumerate(missing)]
        if env_needs_reverify and eid in RUNTIME_SENSITIVE_EXPERTS and eid != 'deployment_engineer':
            compact_missing = [*compact_missing, 'runtime_env_reverify']
        is_ok = (not compact_missing) and (not retired) and (not degraded_restorer) and (not waiting_blocked)
        outs = [o.port_type.value for o in contract.outputs]
        row_brief: dict = {
            'id': eid,
            't': contract.tier[:2],
            'ok': is_ok,
            'out': outs,
        }
        if retired:
            row_brief['done'] = True
        elif degraded_restorer:
            row_brief['degraded'] = True
            row_brief['reason'] = restore_degradation.get('reason', 'code_restoration_degraded')
            degraded_experts_list.append({
                'id': eid,
                'reason': row_brief['reason'],
            })
        elif waiting_blocked:
            row_brief['waiting'] = True
            row_brief['waits'] = list(expert_waits[:2])
            waiting_experts_list.append({
                'id': eid,
                'waits': list(expert_waits[:2]),
            })
        elif compact_missing:
            row_brief['need'] = compact_missing
        if eff_stacks and contract.activation_stacks:
            allowed = {s.lower() for s in contract.activation_stacks}
            if eff_stacks.intersection(allowed):
                row_brief['match'] = True
        experts_brief.append(row_brief)

        if is_ok:
            ready_non_retired.add(eid)
            if contract.dag_role == DAG_ROLE_SPINE:
                ready_spine.add(eid)
            if contract.dag_role == DAG_ROLE_ENRICHMENT:
                ready_enrichment.append(eid)
            else:
                ready_experts_list.append(eid)

    recoverable_cb_keys = _recoverable_condition_blocked_keys(store, task_id, active_packets)
    spine_next = _compute_spine_next(
        ready_spine=ready_spine,
        ports_summary=ports_summary,
        completed_singletons=completed_singletons,
        needs_restore=needs_restore,
        active_packets=active_packets,
        verification_queue=verification_queue,
        total_candidates=total_candidates,
        total_exists=total_exists,
        total_chains=total_chains,
        condition_blocked_count=len(condition_blocked_board),
        recoverable_condition_blocked_keys=recoverable_cb_keys,
        is_native=bool(eff_stacks & _NATIVE_BINARY_STACK_SET),
    )
    completed_static = {
        eid for eid in completed_audits if _is_stage5_static_specialist(eid)
    }
    if PortType.SUPPLY_CHAIN_INVENTORY.value in completed_singletons:
        completed_static.add('sca_analyst')
    completed_any = set(completed_static) | {
        pkt.producer_expert_id for pkt in active_packets if pkt.status == PACKET_ACCEPTED
    }
    inflight_static = _inflight_stage5_static_experts(store, task_id)
    inflight_any = set(inflight_static)
    if hasattr(store, 'list_work_orders'):
        from plumb.kernel import statuses as _statuses

        for _row in store.list_work_orders(task_id):
            _work = _row.record
            if not _work.exit_review_for and _work.status in (_statuses.PENDING, _statuses.RUNNING):
                inflight_any.add(_work.expert_id)
    handoff_unrun, surface_signals = _extract_exposure_signals(
        store, task_id,
        ready_non_retired=ready_non_retired,
        completed_experts=completed_any,
        inflight_experts=inflight_any,
    )
    handoff_targets, handoff_followup = _extract_handoff_details(
        store, task_id,
        ready_non_retired=ready_non_retired,
        completed_experts=completed_any,
        inflight_experts=inflight_any,
    )
    recommended_rce = _compute_recommended_rce_specialists(
        ready_non_retired=ready_non_retired,
        ports_summary=ports_summary,
        detected_stacks=detected_stacks,
        needs_restore=needs_restore,
        completed_static=completed_static,
        inflight_static=inflight_static,
        handoff_unrun=handoff_unrun,
        active_packets=active_packets,
    )
    static_sweep = _compute_static_sweep_summary(
        ready_non_retired=ready_non_retired,
        ports_summary=ports_summary,
        detected_stacks=detected_stacks,
        needs_restore=needs_restore,
        completed_static=completed_static,
        inflight_static=inflight_static,
        handoff_unrun=handoff_unrun,
        surface_signals=surface_signals,
        handoff_targets=handoff_targets,
        handoff_followup=handoff_followup,
    )
    observed_signals = compute_observed_surface_signals(active_packets)

    surface_cursor: dict = {
        'detected_stacks': sorted(detected_stacks),
        'interfaces': total_interfaces,
        'static_candidates': total_candidates,
        'dynamic_exists': total_exists,
        'chains': total_chains,
    }
    if runtime_instance:
        surface_cursor['runtime_instance'] = runtime_instance[:96]
    if condition_blocked_board:
        surface_cursor['condition_blocked'] = len(condition_blocked_board)
    from plumb.contracts.environment import environment_for

    env_state = environment_for(store, task_id) or {}
    if env_state.get('needs_reverify') and env_state.get('status') != 'ready':
        surface_cursor['env_needs_reverify'] = True
        if env_state.get('invalidated_reason'):
            surface_cursor['env_invalidated_reason'] = str(env_state['invalidated_reason'])[:96]

    active_chains: list[dict] = []
    active_pocs: list[dict] = []
    active_reports: list[dict] = []
    zero_static_counts: dict[str, int] = {}
    zero_candidate_static_total = 0
    for pkt in active_packets:
        if pkt.status != PACKET_ACCEPTED:
            continue
        meta = pkt.summary_meta or {}
        if pkt.port_type == PortType.STATIC_CANDIDATE_BUNDLE.value:
            if int(meta.get('candidate_count', 0) or 0) == 0 and not meta.get('point_ids'):
                zero_candidate_static_total += 1
                zero_static_counts[pkt.producer_expert_id] = zero_static_counts.get(pkt.producer_expert_id, 0) + 1
        elif pkt.port_type == PortType.ATTACK_CHAIN_SET.value:
            active_chains.append({
                'wo': pkt.work_order_id, 'pkt': pkt.packet_id,
                **({'chain_ids': list(meta.get('chain_ids') or ())[:6]} if meta.get('chain_ids') else {}),
                **({'open_frontiers': list(meta.get('open_frontiers') or ())[:5]} if meta.get('open_frontiers') else {}),
            })
        elif pkt.port_type == PortType.VERIFIED_EXPLOIT_SET.value:
            active_pocs.append({
                'wo': pkt.work_order_id, 'pkt': pkt.packet_id,
                **({'poc_ids': list(meta.get('poc_ids') or ())[:6]} if meta.get('poc_ids') else {}),
                **({'chain_ids': list(meta.get('chain_ids') or ())[:6]} if meta.get('chain_ids') else {}),
            })
        elif pkt.port_type == PortType.PRODUCT_REPORT_BUNDLE.value:
            active_reports.append({'wo': pkt.work_order_id, 'pkt': pkt.packet_id, 'del': pkt.delivery_id})
    inflight_static_wos = inflight_static_audit_work_orders(store, task_id)
    zero_candidate_streak = {eid: cnt for eid, cnt in sorted(zero_static_counts.items()) if cnt >= 2}

    view = {
        'schema': 'port_planner_view/v1',
        'task_id': task_id,
        'surface_cursor': surface_cursor,
        'observed_surface_signals': observed_signals,
        'spine_next': spine_next,
        'recommended_rce_specialists': recommended_rce,
        **({'static_sweep': static_sweep} if static_sweep is not None else {}),
        'on_demand_enrichment': {
            'policy': 'gap_only',
            'experts': ready_enrichment,
        },
        'completed_singleton_ports': completed_singletons,
        'completed_audits': completed_audits,
        **({'zero_candidate_static_count': zero_candidate_static_total} if zero_candidate_static_total else {}),
        **({'inflight_static_wos': inflight_static_wos[:8]} if inflight_static_wos else {}),
        **({'zero_candidate_streak': zero_candidate_streak} if zero_candidate_streak else {}),
        **({'active_chains': active_chains[:8]} if active_chains else {}),
        **({'active_pocs': active_pocs[:8]} if active_pocs else {}),
        **({'active_reports': active_reports[:4]} if active_reports else {}),
        **({
            'publication': {
                'status': pub_state.get('status', ''),
                'reason': str(pub_state.get('reason') or '')[:160],
                'diagnostics_count': len(pub_state.get('diagnostics') or ()),
            },
        } if isinstance(pub_state, dict) and pub_state.get('status') not in (None, '', 'not_evaluated') else {}),
        'coverage_gaps': coverage_gaps,
        'ready_experts': ready_experts_list,
        **({'degraded_experts': degraded_experts_list} if degraded_experts_list else {}),
        **({'waiting_experts': waiting_experts_list} if waiting_experts_list else {}),
        'vuln_ledger': ledger_counts,
        'verified_vuln_board': verified_vuln_board,
        'verification_queue': verification_queue,
        'condition_blocked_board': condition_blocked_board,
        **({'recoverable_condition_blocked_keys': recoverable_cb_keys[:12]} if recoverable_cb_keys else {}),
        'ready_ports': ready_ports,
        'stale_packets': [
            {
                'pkt': pkt.packet_id,
                'port': pkt.port_type,
                'by': pkt.producer_expert_id,
                'why': pkt.stale_reason[:80],
            }
            for pkt in stale_packets[:16]
        ],
        'experts': experts_brief,
    }

    if _encoded_view_bytes(view) >= 4096:
        for entry in view['experts']:
            if entry['id'].startswith('vuln_'):
                entry.pop('out', None)
    if _encoded_view_bytes(view) >= MAX_PLANNER_VIEW_BYTES:
        view['stale_packets'] = view['stale_packets'][:6]
        view['verification_queue'] = view['verification_queue'][:8]
        view['condition_blocked_board'] = view['condition_blocked_board'][:6]
        view['coverage_gaps'] = view['coverage_gaps'][:5]
        for entry in view['experts']:
            entry.pop('out', None)
            if 'need' in entry:
                entry['need'] = entry['need'][:2]
    if _encoded_view_bytes(view) >= MAX_PLANNER_VIEW_BYTES:
        view['verification_queue'] = view['verification_queue'][:4]
        view['condition_blocked_board'] = view['condition_blocked_board'][:4]
        view['coverage_gaps'] = view['coverage_gaps'][:4]
        for vrow in view['verified_vuln_board']:
            vrow.pop('summary', None)
            vrow['conds'] = vrow['conds'][:2]
            vrow['related'] = vrow['related'][:2]
        view['verified_vuln_board'] = view['verified_vuln_board'][:16]
    if _encoded_view_bytes(view) >= MAX_PLANNER_VIEW_BYTES:
        view['verification_queue'] = []
        view['stale_packets'] = view['stale_packets'][:2]
        view['verified_vuln_board'] = view['verified_vuln_board'][:8]
        view['condition_blocked_board'] = view['condition_blocked_board'][:2]
        view['coverage_gaps'] = view['coverage_gaps'][:3]
        for key in ('active_chains', 'active_pocs', 'active_reports', 'inflight_static_wos'):
            if key in view:
                view[key] = view[key][:3]
        view.pop('zero_candidate_streak', None)
        if 'waiting_experts' in view:
            view['waiting_experts'] = view['waiting_experts'][:6]
        if isinstance(view.get('static_sweep'), dict):
            view['static_sweep']['unrun'] = list(view['static_sweep'].get('unrun') or ())[:8]
            view['static_sweep'].pop('signals', None)
        for entry in view['experts']:
            entry.pop('t', None)
            entry.pop('match', None)
            if 'need' in entry:
                entry['need'] = entry['need'][:1]
    return view


def _short_missing(contract, _idx: int, reason: str) -> str:
    if reason.startswith('stack_mismatch'):
        return 'stack_mismatch'
    if reason.startswith('restored_source_required'):
        return 'restored_source:code_restorer'
    if reason.startswith('report_writer requires'):
        return 'AttackChainSet|VerifiedExploitSet|ValidatedVulnRegistry'
    match_caps = re.search(r"slot '([^']+)'.*missing required capabilities (\[[^\]]+\])", reason)
    if match_caps:
        return f'{match_caps.group(1)}:caps{match_caps.group(2)}'
    match_slot = re.search(r"slot '([^']+)' \(([^)]+)\)", reason)
    if match_slot:
        return f'{match_slot.group(1)}:{match_slot.group(2)}'
    return reason[:48]
