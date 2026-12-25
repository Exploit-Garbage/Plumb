"""Task-scoped Vulnerability Truth Ledger & Downstream Staleness Reducer.

Maintains monotonic/auditable vulnerability lifecycle states in the ``vuln_ledger`` SQLite
collection:
    STATIC_CANDIDATE -> VERIFYING -> DYNAMIC_EXISTS -> INDEPENDENTLY_CONFIRMED -> EXPORTED_0DAY
                                  -> NOT_REPRODUCED | REFUTED | WITHDRAWN

Whenever a previously positive or candidate vulnerability transitions to ``WITHDRAWN`` or
``REFUTED``, ``VulnLedgerReducer`` automatically marks downstream ``AttackChainSet``,
``AggregatedChainSet``, ``VerifiedExploitSet``, and ``ProductReportBundle`` packets ``stale``
on the Task Blackboard (including transitive chain -> PoC -> report cascade).
"""

from __future__ import annotations

import csv
from dataclasses import dataclass, field
import io
import json
from pathlib import PurePosixPath
import re
import time
from typing import Iterable, Sequence

from plumb.contracts.io_registry import PortType
from plumb.kernel.port_bus import (
    PortPacket,
    VULN_LEDGER,
    list_packets,
    mark_packets_stale,
)

STATE_STATIC_CANDIDATE = 'STATIC_CANDIDATE'
STATE_VERIFYING = 'VERIFYING'
STATE_DYNAMIC_EXISTS = 'DYNAMIC_EXISTS'
STATE_INDEPENDENTLY_CONFIRMED = 'INDEPENDENTLY_CONFIRMED'
STATE_EXPORTED_0DAY = 'EXPORTED_0DAY'
STATE_CONDITION_BLOCKED = 'CONDITION_BLOCKED'
STATE_NOT_REPRODUCED = 'NOT_REPRODUCED'
STATE_REFUTED = 'REFUTED'
STATE_WITHDRAWN = 'WITHDRAWN'

VALID_LEDGER_STATES = frozenset({
    STATE_STATIC_CANDIDATE,
    STATE_VERIFYING,
    STATE_DYNAMIC_EXISTS,
    STATE_INDEPENDENTLY_CONFIRMED,
    STATE_EXPORTED_0DAY,
    STATE_CONDITION_BLOCKED,
    STATE_NOT_REPRODUCED,
    STATE_REFUTED,
    STATE_WITHDRAWN,
})
POSITIVE_LEDGER_STATES = frozenset({
    STATE_DYNAMIC_EXISTS,
    STATE_INDEPENDENTLY_CONFIRMED,
    STATE_EXPORTED_0DAY,
})
ACTIVE_LEDGER_STATES = frozenset({
    STATE_STATIC_CANDIDATE,
    STATE_VERIFYING,
    STATE_CONDITION_BLOCKED,
    STATE_DYNAMIC_EXISTS,
    STATE_INDEPENDENTLY_CONFIRMED,
    STATE_EXPORTED_0DAY,
})
FALSIFIED_LEDGER_STATES = frozenset({
    STATE_REFUTED,
    STATE_WITHDRAWN,
})
INCONCLUSIVE_LEDGER_STATES = frozenset({
    STATE_CONDITION_BLOCKED,
    STATE_NOT_REPRODUCED,
})
NEGATIVE_LEDGER_STATES = frozenset({
    STATE_REFUTED,
    STATE_WITHDRAWN,
    STATE_NOT_REPRODUCED,
})
SETTLED_VERIFICATION_STATES = frozenset({
    STATE_DYNAMIC_EXISTS,
    STATE_INDEPENDENTLY_CONFIRMED,
    STATE_EXPORTED_0DAY,
    STATE_NOT_REPRODUCED,
    STATE_REFUTED,
    STATE_WITHDRAWN,
})
_CONDITION_BLOCKED_HINT_TOKENS = (
    'condition',
    'prerequisite',
    'environment',
    'instance',
    'mismatch',
    'unmatched',
    'missing_component',
    'not_installed',
    'not_deployed',
    'service_down',
    'unreachable',
    '条件',
    '缺少',
    '匹配环境',
    '环境',
    '实例',
    '未部署',
    '未启用',
    '不可达',
    '组件',
)
DOWNSTREAM_VULN_PORTS = frozenset({
    PortType.ATTACK_CHAIN_SET.value,
    PortType.AGGREGATED_CHAIN_SET.value,
    PortType.VERIFIED_EXPLOIT_SET.value,
    PortType.PRODUCT_REPORT_BUNDLE.value,
})


def vuln_record_id(task_id: str, source_expert_id: str, point_id: str) -> str:
    return f'{task_id}::{source_expert_id}::{point_id}'


def _parse_qualified_point(raw_point: str, default_source: str = '', runlog_ref: str = '') -> tuple[str, str]:
    source = str(default_source or '').strip()
    point = str(raw_point or '').strip()
    if ':' in point:
        parts = [p for p in point.split(':') if p]
        if len(parts) == 3 and parts[1].startswith('pkt-'):
            return (source or parts[0], parts[2])
        if len(parts) == 2:
            return (source or parts[0], parts[1])
    if not source and runlog_ref:
        segs = [s for s in str(runlog_ref).strip().lstrip('/').split('/') if s]
        if len(segs) >= 3 and segs[0] in ('replays', 'verdicts'):
            source = segs[1]
    return (source, point)


def _normalize_conditions(value) -> tuple[str, ...]:
    if isinstance(value, (list, tuple)):
        return tuple(dict.fromkeys(str(c).strip() for c in value if str(c).strip()))
    if isinstance(value, str) and value.strip():
        return (value.strip(),)
    return ()


def _normalize_str_tuple(value) -> tuple[str, ...]:
    if isinstance(value, (list, tuple, set)):
        return tuple(dict.fromkeys(str(item).strip() for item in value if str(item).strip()))
    if isinstance(value, str) and value.strip():
        return (value.strip(),)
    return ()


def _normalize_related_vulns(value) -> tuple[dict, ...]:
    if not value:
        return ()
    raw_items = value if isinstance(value, (list, tuple)) else [value]
    seen: set[str] = set()
    normalized: list[dict] = []
    for item in raw_items:
        if isinstance(item, dict):
            cleaned = {str(k): v for k, v in item.items() if v not in (None, '')}
            if not cleaned:
                continue
        elif isinstance(item, str) and item.strip():
            cleaned = {'vuln_key': item.strip(), 'relation': 'related'}
        else:
            continue
        canon = json.dumps(cleaned, ensure_ascii=False, sort_keys=True, separators=(',', ':'))
        if canon not in seen:
            seen.add(canon)
            normalized.append(cleaned)
    return tuple(normalized)


def _extract_entry_point(payload: dict) -> str:
    raw = (
        payload.get('entry_point')
        or payload.get('entry_or_symbol')
        or payload.get('entry_or_sink')
        or payload.get('location')
        or ''
    )
    if isinstance(raw, dict):
        return str(raw.get('path') or raw.get('location') or json.dumps(raw, ensure_ascii=False))
    return str(raw or '').strip()


@dataclass(frozen=True, slots=True)
class VulnLedgerEntry:
    """Immutable snapshot of one vulnerability point's truth state in ``vuln_ledger``."""

    vuln_key: str
    task_id: str
    product_id: str
    source_expert_id: str
    point_id: str
    state: str
    revision: int = 1
    environment_instance_id: str = ''
    target_ref: str = ''
    marker: str = ''
    evidence_refs: tuple[str, ...] = ()
    last_delivery_id: str = ''
    withdrawn_by: str = ''
    history: tuple[dict, ...] = field(default_factory=tuple)
    repro_script_path: str = ''
    exploitation_conditions: tuple[str, ...] = ()
    verification_level: str = 'static'
    vuln_class: str = ''
    auth_mode: str = ''
    entry_point: str = ''
    summary: str = ''
    related_vulns: tuple[dict, ...] = ()
    chain_ids: tuple[str, ...] = ()
    poc_id: str = ''
    report_ready: bool = False
    exported_0day_path: str = ''
    verifier_work_order_id: str = ''
    blocking_condition: str = ''
    required_environment: str = ''

    def as_dict(self) -> dict:
        return {
            'vuln_key': self.vuln_key,
            'task_id': self.task_id,
            'product_id': self.product_id,
            'source_expert_id': self.source_expert_id,
            'point_id': self.point_id,
            'state': self.state,
            'revision': int(self.revision),
            'environment_instance_id': self.environment_instance_id,
            'target_ref': self.target_ref,
            'marker': self.marker,
            'evidence_refs': list(dict.fromkeys(self.evidence_refs)),
            'last_delivery_id': self.last_delivery_id,
            'withdrawn_by': self.withdrawn_by,
            'history': [dict(ev) for ev in self.history],
            'repro_script_path': self.repro_script_path,
            'exploitation_conditions': list(dict.fromkeys(self.exploitation_conditions)),
            'verification_level': self.verification_level,
            'vuln_class': self.vuln_class,
            'auth_mode': self.auth_mode,
            'entry_point': self.entry_point,
            'summary': self.summary,
            'related_vulns': [dict(rv) for rv in self.related_vulns],
            'chain_ids': list(dict.fromkeys(self.chain_ids)),
            'poc_id': self.poc_id,
            'report_ready': bool(self.report_ready),
            'exported_0day_path': self.exported_0day_path,
            'verifier_work_order_id': self.verifier_work_order_id,
            'blocking_condition': self.blocking_condition,
            'required_environment': self.required_environment,
        }

    @classmethod
    def from_dict(cls, body: dict) -> VulnLedgerEntry:
        return cls(
            vuln_key=str(body['vuln_key']),
            task_id=str(body['task_id']),
            product_id=str(body.get('product_id', '')),
            source_expert_id=str(body['source_expert_id']),
            point_id=str(body['point_id']),
            state=str(body['state']),
            revision=int(body.get('revision', 1)),
            environment_instance_id=str(body.get('environment_instance_id', '')),
            target_ref=str(body.get('target_ref', '')),
            marker=str(body.get('marker', '')),
            evidence_refs=tuple(body.get('evidence_refs') or ()),
            last_delivery_id=str(body.get('last_delivery_id', '')),
            withdrawn_by=str(body.get('withdrawn_by', '')),
            history=tuple(dict(ev) for ev in (body.get('history') or ())),
            repro_script_path=str(body.get('repro_script_path', '') or ''),
            exploitation_conditions=_normalize_conditions(body.get('exploitation_conditions')),
            verification_level=str(body.get('verification_level', 'static') or 'static'),
            vuln_class=str(body.get('vuln_class', '') or ''),
            auth_mode=str(body.get('auth_mode', '') or ''),
            entry_point=str(body.get('entry_point', '') or ''),
            summary=str(body.get('summary', '') or ''),
            related_vulns=_normalize_related_vulns(body.get('related_vulns')),
            chain_ids=_normalize_str_tuple(body.get('chain_ids')),
            poc_id=str(body.get('poc_id', '') or ''),
            report_ready=bool(body.get('report_ready', False)),
            exported_0day_path=str(body.get('exported_0day_path', '') or ''),
            verifier_work_order_id=str(body.get('verifier_work_order_id', '') or ''),
            blocking_condition=str(body.get('blocking_condition', '') or ''),
            required_environment=str(body.get('required_environment', '') or ''),
        )


class VulnLedgerReducer:
    """Deterministic state reducer for ``vuln_ledger`` with Blackboard staleness propagation."""

    @staticmethod
    def get_entry(
        store,
        task_id: str,
        source_expert_id: str,
        point_id: str,
    ) -> VulnLedgerEntry | None:
        rec_id = vuln_record_id(task_id, source_expert_id, point_id)
        loaded = store._repo.load(VULN_LEDGER, rec_id)
        return VulnLedgerEntry.from_dict(loaded[0]) if loaded is not None else None

    @staticmethod
    def list_entries(
        store,
        task_id: str,
        *,
        states: Iterable[str] | None = None,
    ) -> list[VulnLedgerEntry]:
        allowed = set(states) if states is not None else None
        rows = store._repo.list_collection(VULN_LEDGER, task_id=task_id)
        entries = []
        for _rec_id, body, _rev in rows:
            if allowed is not None and body.get('state') not in allowed:
                continue
            entries.append(VulnLedgerEntry.from_dict(body))
        return sorted(entries, key=lambda item: (item.source_expert_id, item.point_id))

    @classmethod
    def record_static_candidates(
        cls,
        store,
        *,
        task_id: str,
        source_expert_id: str,
        point_ids: Iterable[str],
        product_id: str = '',
        delivery_id: str = '',
        evidence_refs: Iterable[str] = (),
        point_metadata: dict[str, dict] | None = None,
    ) -> list[VulnLedgerEntry]:
        saved: list[VulnLedgerEntry] = []
        refs = tuple(dict.fromkeys(str(r) for r in evidence_refs if str(r).strip()))
        meta_by_pid = point_metadata or {}
        with store.transaction() as tx:
            repo = tx._repo
            for raw_pid in point_ids:
                pid = str(raw_pid or '').strip()
                if not pid:
                    continue
                rec_id = vuln_record_id(task_id, source_expert_id, pid)
                loaded = repo.load(VULN_LEDGER, rec_id)
                existing, rev = loaded if loaded is not None else (None, 0)
                if existing is not None and existing.get('state') in (
                    *POSITIVE_LEDGER_STATES,
                    STATE_VERIFYING,
                ):
                    saved.append(VulnLedgerEntry.from_dict(existing))
                    continue
                pmeta = meta_by_pid.get(pid) or {}
                p_refs = tuple(dict.fromkeys([
                    *refs,
                    *(str(r) for r in (pmeta.get('evidence_refs') or ()) if str(r).strip()),
                ]))
                entry = cls._build_updated_entry(
                    existing=existing,
                    task_id=task_id,
                    product_id=product_id,
                    source_expert_id=source_expert_id,
                    point_id=pid,
                    new_state=STATE_STATIC_CANDIDATE,
                    actor=source_expert_id,
                    delivery_id=delivery_id,
                    evidence_refs=p_refs,
                    vuln_class=str(pmeta.get('vuln_class', '') or ''),
                    auth_mode=str(pmeta.get('auth_mode', '') or ''),
                    entry_point=str(pmeta.get('entry_point', '') or ''),
                    summary=str(pmeta.get('summary', '') or ''),
                )
                repo.save(VULN_LEDGER, rec_id, entry.as_dict(), rev)
                saved.append(entry)
        return saved

    @classmethod
    def mark_verifying(
        cls,
        store,
        task_id: str,
        vuln_keys: Iterable[str],
        work_order_id: str = '',
    ) -> list[VulnLedgerEntry]:
        """Advance unverified static candidate entries to ``VERIFYING`` for an auto-dispatched micro-batch."""
        updated: list[VulnLedgerEntry] = []
        with store.transaction() as tx:
            repo = tx._repo
            for raw_key in vuln_keys:
                src, pid = _parse_qualified_point(str(raw_key or ''))
                src = cls._resolve_source_if_blank(tx, task_id, src, pid)
                if not src or not pid:
                    continue
                rec_id = vuln_record_id(task_id, src, pid)
                loaded = repo.load(VULN_LEDGER, rec_id)
                existing, rev = loaded if loaded is not None else (None, 0)
                if existing is not None and existing.get('state') in SETTLED_VERIFICATION_STATES:
                    updated.append(VulnLedgerEntry.from_dict(existing))
                    continue
                entry = cls._build_updated_entry(
                    existing=existing,
                    task_id=task_id,
                    product_id=str(existing.get('product_id', '')) if existing else '',
                    source_expert_id=src,
                    point_id=pid,
                    new_state=STATE_VERIFYING,
                    actor='kernel',
                    verifier_work_order_id=work_order_id,
                )
                repo.save(VULN_LEDGER, rec_id, entry.as_dict(), rev)
                updated.append(entry)
        return updated

    @classmethod
    def rollback_verifying(
        cls,
        store,
        task_id: str,
        work_order_id: str,
        *,
        reason: str = '',
    ) -> list[VulnLedgerEntry]:
        """Roll back ``VERIFYING`` entries bound to ``work_order_id`` back to ``STATIC_CANDIDATE``."""
        target_wo = str(work_order_id or '').strip()
        if store is None or not task_id or not target_wo:
            return []
        note = str(reason or '').strip() or f'verifier work order {target_wo} did not settle dynamic verdict'
        rolled_back: list[VulnLedgerEntry] = []
        with store.transaction() as tx:
            repo = tx._repo
            rows = repo.list_collection(VULN_LEDGER, task_id=task_id)
            for rec_id, existing, rev in sorted(rows, key=lambda item: item[0]):
                if not isinstance(existing, dict):
                    continue
                if existing.get('state') != STATE_VERIFYING:
                    continue
                if str(existing.get('verifier_work_order_id', '') or '').strip() != target_wo:
                    continue
                entry = cls._build_updated_entry(
                    existing=existing,
                    task_id=task_id,
                    product_id=str(existing.get('product_id', '')),
                    source_expert_id=str(existing.get('source_expert_id', '')),
                    point_id=str(existing.get('point_id', '')),
                    new_state=STATE_STATIC_CANDIDATE,
                    actor='kernel:rollback_verifying',
                    clear_verifier_work_order_id=True,
                    reason=note,
                )
                repo.save(VULN_LEDGER, rec_id, entry.as_dict(), rev)
                rolled_back.append(entry)
        return rolled_back

    @classmethod
    def rollback_orphaned_verifying(
        cls,
        store,
        task_id: str,
    ) -> list[VulnLedgerEntry]:
        """Roll back any ``VERIFYING`` entry whose verifier work order is missing or terminal."""
        from plumb.kernel import statuses

        if store is None or not task_id:
            return []
        rolled_back: list[VulnLedgerEntry] = []
        with store.transaction() as tx:
            repo = tx._repo
            rows = repo.list_collection(VULN_LEDGER, task_id=task_id)
            for rec_id, existing, rev in sorted(rows, key=lambda item: item[0]):
                if not isinstance(existing, dict):
                    continue
                if existing.get('state') != STATE_VERIFYING:
                    continue
                wo_id = str(existing.get('verifier_work_order_id', '') or '').strip()
                reason = ''
                if not wo_id:
                    reason = 'orphaned VERIFYING entry has no verifier_work_order_id'
                else:
                    loaded_wo = tx.load_work_order(wo_id)
                    if loaded_wo is None:
                        reason = f'orphaned VERIFYING entry: verifier work order {wo_id} not found'
                    elif loaded_wo.record.status in statuses.TERMINAL:
                        reason = (
                            f'orphaned VERIFYING entry: verifier work order {wo_id} '
                            f'is terminal ({loaded_wo.record.status})'
                        )
                if not reason:
                    continue
                entry = cls._build_updated_entry(
                    existing=existing,
                    task_id=task_id,
                    product_id=str(existing.get('product_id', '')),
                    source_expert_id=str(existing.get('source_expert_id', '')),
                    point_id=str(existing.get('point_id', '')),
                    new_state=STATE_STATIC_CANDIDATE,
                    actor='kernel:rollback_orphaned_verifying',
                    clear_verifier_work_order_id=True,
                    reason=reason,
                )
                repo.save(VULN_LEDGER, rec_id, entry.as_dict(), rev)
                rolled_back.append(entry)
        return rolled_back

    @classmethod
    def mark_exported_0day(
        cls,
        store,
        task_id: str,
        vuln_keys: Iterable[str],
        exported_path: str = '',
        *,
        exported_0day_path: str = '',
        delivery_id: str = '',
    ) -> list[VulnLedgerEntry]:
        """Mark verified vulnerabilities as exported 0-day deliverables."""
        resolved_path = str(exported_0day_path or exported_path or '').strip()
        updated: list[VulnLedgerEntry] = []
        with store.transaction() as tx:
            repo = tx._repo
            for raw_key in vuln_keys:
                src, pid = _parse_qualified_point(str(raw_key or ''))
                src = cls._resolve_source_if_blank(tx, task_id, src, pid)
                if not src or not pid:
                    continue
                rec_id = vuln_record_id(task_id, src, pid)
                loaded = repo.load(VULN_LEDGER, rec_id)
                existing, rev = loaded if loaded is not None else (None, 0)
                entry = cls._build_updated_entry(
                    existing=existing,
                    task_id=task_id,
                    product_id=str(existing.get('product_id', '')) if existing else '',
                    source_expert_id=src,
                    point_id=pid,
                    new_state=STATE_EXPORTED_0DAY,
                    actor='zero_day_exporter',
                    delivery_id=delivery_id,
                    exported_0day_path=resolved_path,
                )
                repo.save(VULN_LEDGER, rec_id, entry.as_dict(), rev)
                updated.append(entry)
        return updated

    @classmethod
    def record_dynamic_verdict(
        cls,
        store,
        *,
        task_id: str,
        source_expert_id: str,
        point_id: str,
        verdict: str,
        product_id: str = '',
        delivery_id: str = '',
        marker: str = '',
        target_ref: str = '',
        environment_instance_id: str = '',
        evidence_refs: Iterable[str] = (),
        repro_script_path: str = '',
        exploitation_conditions: Iterable[str] = (),
        summary: str = '',
        related_vulns: Iterable[dict | str] = (),
        auth_mode: str = '',
        vuln_class: str = '',
        verification_level: str = '',
        blocking_condition: str = '',
        required_environment: str = '',
        reason: str = '',
    ) -> tuple[VulnLedgerEntry, list[str]]:
        norm_verdict = str(verdict or '').strip().lower()
        existing_entry = cls.get_entry(store, task_id, source_expert_id, point_id)
        was_positive = existing_entry is not None and existing_entry.state in POSITIVE_LEDGER_STATES

        resolved_v_lvl = verification_level
        clear_verifier = False
        if norm_verdict == 'exists':
            new_state = STATE_DYNAMIC_EXISTS
            resolved_v_lvl = resolved_v_lvl or 'dynamic_prober'
        elif norm_verdict in (
            'condition_blocked',
            'env_mismatch',
            'insufficient_conditions',
            'missing_condition',
            'blocked_by_env',
            'requires_matching_env',
        ):
            new_state = STATE_CONDITION_BLOCKED
            resolved_v_lvl = resolved_v_lvl or 'dynamic_prober'
            clear_verifier = True
        elif norm_verdict in ('untested', 'not_executed', 'skipped', 'deferred'):
            new_state = STATE_STATIC_CANDIDATE
            resolved_v_lvl = resolved_v_lvl or 'static'
            clear_verifier = True
        elif norm_verdict in ('refuted', 'refuted_dynamically', 'false_positive', 'falsified'):
            new_state = STATE_REFUTED
            resolved_v_lvl = resolved_v_lvl or 'dynamic_prober'
            clear_verifier = True
        elif norm_verdict == 'withdrawn':
            new_state = STATE_WITHDRAWN
            resolved_v_lvl = resolved_v_lvl or 'dynamic_prober'
            clear_verifier = True
        elif norm_verdict in ('not_reproduced', 'not_exists', 'unreproduced', 'tested_non_reproduced'):
            new_state = STATE_WITHDRAWN if was_positive else STATE_NOT_REPRODUCED
            resolved_v_lvl = resolved_v_lvl or 'dynamic_prober'
            clear_verifier = True
        else:
            new_state = STATE_WITHDRAWN
            clear_verifier = True

        entry = cls._persist_transition(
            store,
            task_id=task_id,
            product_id=product_id,
            source_expert_id=source_expert_id,
            point_id=point_id,
            new_state=new_state,
            actor='dynamic_prober',
            delivery_id=delivery_id,
            marker=marker,
            target_ref=target_ref,
            environment_instance_id=environment_instance_id,
            evidence_refs=evidence_refs,
            repro_script_path=repro_script_path,
            exploitation_conditions=exploitation_conditions,
            verification_level=resolved_v_lvl,
            summary=summary,
            related_vulns=related_vulns,
            auth_mode=auth_mode,
            vuln_class=vuln_class,
            blocking_condition=blocking_condition or (reason if new_state == STATE_CONDITION_BLOCKED else ''),
            required_environment=required_environment,
            clear_verifier_work_order_id=clear_verifier,
            reason=reason or blocking_condition,
        )
        stale_ids: list[str] = []
        if new_state in NEGATIVE_LEDGER_STATES:
            stale_ids = cls._propagate_staleness(
                store,
                task_id=task_id,
                source_expert_id=entry.source_expert_id,
                point_id=entry.point_id,
                new_state=new_state,
                delivery_id=delivery_id,
            )
        return entry, stale_ids

    @classmethod
    def reopen_unblocked(
        cls,
        store,
        *,
        task_id: str,
        unlocked_by_packet_id: str,
        reason: str = '',
        max_reopens: int = 1,
    ) -> list[VulnLedgerEntry]:
        """Reopen CONDITION_BLOCKED entries once when new runtime facts/credentials unlock them.

        Strictly bounded by ``max_reopens`` per point (default 1) via transition history so
        reopening can never oscillate or cause infinite verification loops.
        """
        reopened: list[VulnLedgerEntry] = []
        cap = max(1, int(max_reopens))
        for entry in cls.list_entries(store, task_id):
            if entry.state != STATE_CONDITION_BLOCKED:
                continue
            prior_reopens = sum(
                1 for h in (entry.history or ())
                if isinstance(h, dict) and str(h.get('actor') or '') == 'unlocked_state_reopen'
            )
            if prior_reopens >= cap:
                continue
            updated = cls._persist_transition(
                store,
                task_id=task_id,
                product_id=entry.product_id,
                source_expert_id=entry.source_expert_id,
                point_id=entry.point_id,
                new_state=STATE_STATIC_CANDIDATE,
                actor='unlocked_state_reopen',
                delivery_id=unlocked_by_packet_id,
                clear_verifier_work_order_id=True,
                reason=reason or f'Reopened by newly unlocked state packet {unlocked_by_packet_id}',
            )
            reopened.append(updated)
        return reopened

    @classmethod
    def record_specialist_review(
        cls,
        store,
        *,
        task_id: str,
        reviewer_expert_id: str,
        source_expert_id: str,
        point_id: str,
        verdict: str,
        product_id: str = '',
        delivery_id: str = '',
        evidence_refs: Iterable[str] = (),
    ) -> tuple[VulnLedgerEntry | None, list[str]]:
        norm = str(verdict or '').strip().lower()
        resolved_source = cls._resolve_source_if_blank(store, task_id, source_expert_id, point_id)
        if not resolved_source or not point_id:
            return None, []

        v_lvl = ''
        if norm in ('yes_on_target', 'independently_confirmed', 'confirmed'):
            new_state = STATE_INDEPENDENTLY_CONFIRMED
            if reviewer_expert_id == 'review_attack_validator' or norm == 'yes_on_target':
                v_lvl = 'independent_replay'
        elif norm in ('no_on_target', 'withdrawn'):
            new_state = STATE_WITHDRAWN
        elif norm in ('refuted', 'falsified', 'no', 'rejected'):
            new_state = STATE_REFUTED
        else:
            return cls.get_entry(store, task_id, resolved_source, point_id), []

        entry = cls._persist_transition(
            store,
            task_id=task_id,
            product_id=product_id,
            source_expert_id=resolved_source,
            point_id=point_id,
            new_state=new_state,
            actor=reviewer_expert_id,
            delivery_id=delivery_id,
            evidence_refs=evidence_refs,
            verification_level=v_lvl,
        )
        stale_ids: list[str] = []
        if new_state in NEGATIVE_LEDGER_STATES:
            stale_ids = cls._propagate_staleness(
                store,
                task_id=task_id,
                source_expert_id=resolved_source,
                point_id=point_id,
                new_state=new_state,
                delivery_id=delivery_id,
            )
        return entry, stale_ids

    @classmethod
    def ingest_delivery(
        cls,
        store,
        evidence,
        *,
        task_id: str,
        expert_id: str,
        delivery_id: str,
        artifacts: Sequence[dict],
        product_id: str = '',
    ) -> dict:
        """Reduce an accepted delivery's artifacts into ``vuln_ledger`` and propagate staleness."""
        by_path = {
            str(item.get('relative_path', '')).lstrip('/'): item
            for item in artifacts
            if isinstance(item, dict) and item.get('relative_path')
        }
        updated_keys: list[str] = []
        stale_packets: set[str] = set()

        # 1. Static candidate producers (points/*/point.json + optional coverage_matrix.csv enrichment)
        point_meta: dict[str, dict] = {}
        point_ids: list[str] = []
        for rel in sorted(by_path):
            parts = PurePosixPath(rel).parts
            if len(parts) == 3 and parts[0] == 'points' and parts[2] == 'point.json':
                pid = parts[1]
                payload = _safe_read_json(by_path[rel], evidence, task_id)
                if str(payload.get('coverage_status') or '').strip().lower() in ('refuted', 'not_applicable'):
                    continue
                resolved_pid = str(payload.get('point_id') or pid).strip() or pid
                point_ids.append(resolved_pid)
                point_meta[resolved_pid] = {
                    'vuln_class': str(
                        payload.get('vuln_class') or payload.get('expert_class_state') or ''
                    ).strip(),
                    'auth_mode': str(
                        payload.get('auth_mode') or payload.get('auth_precondition') or ''
                    ).strip(),
                    'entry_point': _extract_entry_point(payload),
                    'summary': str(
                        payload.get('summary') or payload.get('title') or payload.get('description') or ''
                    ).strip(),
                    'evidence_refs': payload.get('evidence_refs') or (),
                }

        if 'coverage_matrix.csv' in by_path:
            for row in _safe_read_csv(by_path['coverage_matrix.csv'], evidence, task_id):
                if row.get('result') != 'candidate':
                    continue
                raw_pids = str(row.get('point_ids', '[]') or '').strip()
                try:
                    pids = json.loads(raw_pids) if raw_pids.startswith('[') else [raw_pids]
                except json.JSONDecodeError:
                    pids = [raw_pids]
                for raw_pid in pids:
                    pid_str = str(raw_pid or '').strip()
                    if not pid_str:
                        continue
                    if pid_str not in point_meta:
                        if not point_ids or pid_str not in point_ids:
                            point_ids.append(pid_str)
                        point_meta[pid_str] = {
                            'vuln_class': str(row.get('class_state', '') or '').strip(),
                            'auth_mode': '',
                            'entry_point': str(
                                row.get('row_locator') or row.get('baseline_identifier') or ''
                            ).strip(),
                            'summary': str(row.get('class_reason', '') or '').strip(),
                        }
                    else:
                        meta_row = point_meta[pid_str]
                        if not meta_row.get('vuln_class') and row.get('class_state'):
                            meta_row['vuln_class'] = str(row['class_state']).strip()
                        if not meta_row.get('entry_point'):
                            meta_row['entry_point'] = str(
                                row.get('row_locator') or row.get('baseline_identifier') or ''
                            ).strip()

        if point_ids:
            entries = cls.record_static_candidates(
                store,
                task_id=task_id,
                product_id=product_id,
                source_expert_id=expert_id,
                point_ids=dict.fromkeys(point_ids),
                delivery_id=delivery_id,
                point_metadata=point_meta,
            )
            updated_keys.extend(e.vuln_key for e in entries)

        # 2. Dynamic verifier v2/v3 JSON
        if 'dynamic_verification_result.json' in by_path:
            raw = _read_bytes(by_path['dynamic_verification_result.json'], evidence, task_id)
            doc = json.loads(raw.decode('utf-8'))
            target_ref = str(doc.get('target_ref', '') or '')
            fp = doc.get('environment_fingerprint') or {}
            env_id = str(
                (fp.get('container') or fp.get('instance_id') or '')
                if isinstance(fp, dict)
                else fp
            )
            positive_in_doc: set[tuple[str, str]] = set()
            for item in doc.get('verified_vulnerabilities') or ():
                if not isinstance(item, dict):
                    continue
                src, pid = _parse_qualified_point(
                    item.get('point_id', ''), item.get('source_expert_id', '')
                )
                src = cls._resolve_source_if_blank(store, task_id, src, pid)
                if not src or not pid:
                    continue
                v = str(item.get('verdict', 'exists') or 'exists')
                if v.strip().lower() == 'exists':
                    positive_in_doc.add((src, pid))
                repro_path = str(
                    item.get('repro_script_path') or item.get('exploit_path') or ''
                ).strip()
                conds = _normalize_conditions(item.get('exploitation_conditions'))
                summary = str(item.get('summary') or item.get('notes') or '').strip()
                related = item.get('related_vulns') or item.get('related_vulnerabilities') or ()
                auth_mode = str(item.get('auth_mode') or item.get('auth_precondition') or '').strip()
                vuln_cls = str(item.get('vuln_class') or item.get('class_state') or '').strip()
                entry, stales = cls.record_dynamic_verdict(
                    store,
                    task_id=task_id,
                    product_id=product_id,
                    source_expert_id=src,
                    point_id=pid,
                    verdict=v,
                    delivery_id=delivery_id,
                    marker=str(item.get('marker', '') or ''),
                    target_ref=target_ref,
                    environment_instance_id=env_id,
                    evidence_refs=item.get('evidence_refs') or (),
                    repro_script_path=repro_path,
                    exploitation_conditions=conds,
                    summary=summary,
                    related_vulns=related,
                    auth_mode=auth_mode,
                    vuln_class=vuln_cls,
                    verification_level='dynamic_prober',
                )
                updated_keys.append(entry.vuln_key)
                stale_packets.update(stales)

            for list_key, default_v in (
                ('refuted_vulnerabilities', 'refuted'),
                ('withdrawn_vulnerabilities', 'withdrawn'),
                ('condition_blocked_vulnerabilities', 'condition_blocked'),
                ('untested_vulnerabilities', 'untested'),
                ('refuted_vulnerabilities', 'refuted'),
                ('not_reproduced_vulnerabilities', 'not_reproduced'),
                ('tested_non_reproduced', 'not_reproduced'),
                ('tested_points', 'not_reproduced'),
            ):
                for neg_item in doc.get(list_key) or ():
                    item_reason = ''
                    item_blocking = ''
                    item_req_env = ''
                    item_refs: list[str] = []
                    if isinstance(neg_item, str):
                        src, pid = _parse_qualified_point(neg_item)
                        v = default_v
                    elif isinstance(neg_item, dict):
                        src, pid = _parse_qualified_point(
                            neg_item.get('point_id', ''),
                            neg_item.get('source_expert_id', ''),
                        )
                        v = str(neg_item.get('verdict', default_v) or default_v)
                        item_blocking = str(
                            neg_item.get('blocking_condition')
                            or neg_item.get('missing_condition')
                            or ''
                        ).strip()
                        item_req_env = str(
                            neg_item.get('required_environment')
                            or neg_item.get('required_condition')
                            or ''
                        ).strip()
                        item_reason = str(
                            neg_item.get('reason')
                            or neg_item.get('summary')
                            or item_blocking
                            or ''
                        ).strip()
                        raw_refs = neg_item.get('evidence_refs')
                        if isinstance(raw_refs, list):
                            item_refs = [str(r).strip() for r in raw_refs if str(r).strip()]
                    else:
                        continue
                    src = cls._resolve_source_if_blank(store, task_id, src, pid)
                    if not src or not pid or v.lower() == 'exists' or (src, pid) in positive_in_doc:
                        continue
                    entry, stales = cls.record_dynamic_verdict(
                        store,
                        task_id=task_id,
                        product_id=product_id,
                        source_expert_id=src,
                        point_id=pid,
                        verdict=v,
                        delivery_id=delivery_id,
                        target_ref=target_ref,
                        environment_instance_id=env_id,
                        evidence_refs=item_refs,
                        verification_level='dynamic_prober',
                        blocking_condition=item_blocking,
                        required_environment=item_req_env,
                        reason=item_reason,
                    )
                    updated_keys.append(entry.vuln_key)
                    stale_packets.update(stales)

            # Settle any remaining VERIFYING entries owned by this dynamic_prober work order
            # without collapsing condition-blocked or partial-unexecuted runs into falsified/not_reproduced.
            deliv_loaded = store._repo.load('deliveries', delivery_id) if delivery_id else None
            deliv_body = deliv_loaded[0] if deliv_loaded and isinstance(deliv_loaded[0], dict) else {}
            prober_wo_id = str(deliv_body.get('work_order_id', '') or '')
            if prober_wo_id:
                fallback_verdict, fallback_blocking, fallback_req_env = _infer_unlisted_prober_outcome(
                    deliv_body, doc,
                )
                already_updated = set(updated_keys)
                for verifying_entry in cls.list_entries(store, task_id, states=(STATE_VERIFYING,)):
                    if (
                        verifying_entry.verifier_work_order_id == prober_wo_id
                        and verifying_entry.vuln_key not in already_updated
                    ):
                        settled, stales = cls.record_dynamic_verdict(
                            store,
                            task_id=task_id,
                            product_id=product_id,
                            source_expert_id=verifying_entry.source_expert_id,
                            point_id=verifying_entry.point_id,
                            verdict=fallback_verdict,
                            delivery_id=delivery_id,
                            target_ref=target_ref,
                            environment_instance_id=env_id,
                            verification_level='dynamic_prober' if fallback_verdict != 'untested' else 'static',
                            blocking_condition=fallback_blocking,
                            required_environment=fallback_req_env,
                            reason=fallback_blocking,
                        )
                        updated_keys.append(settled.vuln_key)
                        stale_packets.update(stales)

        # 3. Specialist sandbox replay validator (review_attack_validator)
        if expert_id == 'review_attack_validator' and 'trigger_verdicts.csv' in by_path:
            raw = _read_bytes(by_path['trigger_verdicts.csv'], evidence, task_id)
            for row in csv.DictReader(io.StringIO(raw.decode('utf-8'), newline='')):
                src, pid = _parse_qualified_point(
                    row.get('point_id', ''),
                    row.get('source_expert_id', ''),
                    row.get('runlog_ref', ''),
                )
                entry, stales = cls.record_specialist_review(
                    store,
                    task_id=task_id,
                    product_id=product_id,
                    reviewer_expert_id=expert_id,
                    source_expert_id=src,
                    point_id=pid,
                    verdict=row.get('trigger_result', '') or row.get('verdict', ''),
                    delivery_id=delivery_id,
                    evidence_refs=[row['evidence_ref']] if row.get('evidence_ref') else (),
                )
                if entry is not None:
                    updated_keys.append(entry.vuln_key)
                stale_packets.update(stales)

        # 4. Specialist blind falsifier (review_falsifier)
        if expert_id == 'review_falsifier' and 'verdicts.csv' in by_path:
            raw = _read_bytes(by_path['verdicts.csv'], evidence, task_id)
            for row in csv.DictReader(io.StringIO(raw.decode('utf-8'), newline='')):
                holds = str(row.get('claim_holds', '') or '').strip().lower()
                verdict = 'refuted' if holds == 'no' else str(row.get('verdict', '') or '')
                src, pid = _parse_qualified_point(
                    row.get('claim_id', '') or row.get('point_id', ''),
                    row.get('claim_owner_expert', '') or row.get('source_expert_id', ''),
                )
                entry, stales = cls.record_specialist_review(
                    store,
                    task_id=task_id,
                    product_id=product_id,
                    reviewer_expert_id=expert_id,
                    source_expert_id=src,
                    point_id=pid,
                    verdict=verdict,
                    delivery_id=delivery_id,
                )
                if entry is not None:
                    updated_keys.append(entry.vuln_key)
                stale_packets.update(stales)

        # 5. Specialist root-cause merge auditor (review_merge_auditor)
        if expert_id == 'review_merge_auditor':
            updated_keys.extend(cls._ingest_merge_auditor(store, evidence, task_id, by_path))

        # 6. Attack chain synthesis (chain_analyst)
        if expert_id == 'chain_analyst':
            updated_keys.extend(cls._ingest_chain_analyst(store, evidence, task_id, by_path))

        # 7. PoC solidification (poc_author / auth_rce_expert)
        if expert_id in ('poc_author', 'auth_rce_expert'):
            updated_keys.extend(cls._ingest_poc_delivery(store, evidence, task_id, by_path))

        # 8. Report compilation (report_writer)
        if expert_id == 'report_writer':
            updated_keys.extend(cls._ingest_report_delivery(store, evidence, task_id, by_path))

        # 9. Binary exploit planning artifacts (link/promote matching binary candidate point_ids)
        if expert_id in _BINARY_EXPLOIT_EXPERTS:
            updated_keys.extend(
                cls.link_binary_exploit_artifacts(
                    store,
                    evidence=evidence,
                    task_id=task_id,
                    producer_expert_id=expert_id,
                    artifacts=artifacts,
                    delivery_id=delivery_id,
                    product_id=product_id,
                )
            )

        return {
            'updated_keys': list(dict.fromkeys(updated_keys)),
            'stale_packet_ids': sorted(stale_packets),
        }

    @classmethod
    def link_binary_exploit_artifacts(
        cls,
        store,
        *,
        task_id: str,
        producer_expert_id: str,
        artifacts: Sequence[dict] = (),
        summary_meta: dict | None = None,
        packet_id: str = '',
        delivery_id: str = '',
        product_id: str = '',
        evidence=None,
    ) -> list[str]:
        """Link accepted ``BINARY_EXPLOIT_ARTIFACT_SET`` artifacts to matching binary candidates in ``vuln_ledger``.

        Re-opens ``CONDITION_BLOCKED`` binary primitives to ``STATIC_CANDIDATE`` for dynamic verification
        and attaches blueprint lineage/references without self-certifying dynamic reproduction.
        """
        if store is None or not task_id or not hasattr(store, '_repo'):
            return []
        meta = summary_meta or {}
        explicit_tokens: list[str] = []
        for k in ('point_ids', 'vuln_keys', 'referenced_points', 'target_points'):
            explicit_tokens.extend(_parse_token_list(meta.get(k)))

        artifact_refs: list[str] = []
        for item in artifacts or ():
            if not isinstance(item, dict):
                continue
            ref = str(item.get('artifact_ref') or '').strip()
            if ref:
                artifact_refs.append(ref)
            rel = str(item.get('relative_path') or '').strip().lower()
            if evidence is not None and (item.get('artifact_ref') or 'bytes_data' in item or 'content' in item):
                if rel.endswith('.csv'):
                    for row in _safe_read_csv(item, evidence, task_id):
                        for col in ('point_id', 'point_ids', 'vuln_key', 'vuln_keys', 'primitive_id'):
                            if row.get(col):
                                explicit_tokens.extend(_parse_token_list(row[col]))
                elif rel.endswith('.json') or not rel.endswith('.md'):
                    doc = _safe_read_json(item, evidence, task_id)
                    for col in ('point_id', 'point_ids', 'vuln_key', 'vuln_keys', 'primitive_id'):
                        if doc.get(col):
                            explicit_tokens.extend(_parse_token_list(doc[col]))

        if packet_id:
            artifact_refs.append(packet_id)
        unique_tokens = list(dict.fromkeys(t for t in explicit_tokens if t))

        all_entries = cls.list_entries(store, task_id)
        by_vkey = {e.vuln_key: e for e in all_entries}
        by_pid: dict[str, list[VulnLedgerEntry]] = {}
        for entry in all_entries:
            by_pid.setdefault(entry.point_id, []).append(entry)

        matched_keys: list[str] = []
        for tok in unique_tokens:
            src, pid = _parse_qualified_point(tok)
            if src and f'{src}:{pid}' in by_vkey:
                matched_keys.append(f'{src}:{pid}')
            elif pid and pid in by_pid:
                for cand in by_pid[pid]:
                    matched_keys.append(cand.vuln_key)
            # Fail-closed lineage (Redline #1): never fabricate a brand-new static candidate
            # under ``vuln_mem_primitive`` from an unmatched binary exploit blueprint token,
            # and never blanket-reopen unrelated CONDITION_BLOCKED entries on empty tokens.

        touched: list[str] = []
        rel_tag = {
            'relation': 'binary_exploit_artifact',
            'producer': producer_expert_id,
            **({'packet_id': packet_id} if packet_id else {}),
        }
        with store.transaction() as tx:
            repo = tx._repo
            for vkey in dict.fromkeys(matched_keys):
                src, pid = vkey.split(':', 1)
                rec_id = vuln_record_id(task_id, src, pid)
                loaded = repo.load(VULN_LEDGER, rec_id)
                if loaded is None:
                    continue
                existing, rev = loaded
                cur_state = str(existing.get('state') or STATE_STATIC_CANDIDATE)
                next_state = (
                    STATE_STATIC_CANDIDATE
                    if cur_state == STATE_CONDITION_BLOCKED
                    else cur_state
                )
                entry = cls._build_updated_entry(
                    existing=existing,
                    task_id=task_id,
                    product_id=product_id or str(existing.get('product_id', '')),
                    source_expert_id=src,
                    point_id=pid,
                    new_state=next_state,
                    actor=producer_expert_id,
                    delivery_id=delivery_id,
                    evidence_refs=tuple(dict.fromkeys(artifact_refs)),
                    related_vulns=(dict(rel_tag, vuln_key=vkey),),
                    reason=f'linked binary exploit artifact from {producer_expert_id}',
                )
                repo.save(VULN_LEDGER, rec_id, entry.as_dict(), rev)
                touched.append(vkey)
        return list(dict.fromkeys(touched))

    @classmethod
    def _ingest_merge_auditor(cls, store, evidence, task_id: str, by_path: dict) -> list[str]:
        all_entries = cls.list_entries(store, task_id)
        if not all_entries:
            return []
        by_vkey = {e.vuln_key: e for e in all_entries}
        by_pid = {e.point_id: e for e in all_entries}
        groups: dict[str, list[str]] = {}

        for csv_name in ('root_cause_groups.csv', 'merge_decisions.csv'):
            if csv_name not in by_path:
                continue
            for row in _safe_read_csv(by_path[csv_name], evidence, task_id):
                gid = str(row.get('group_id') or row.get('canonical_id') or '').strip()
                if not gid:
                    continue
                for col in ('member_ids', 'point_ids', 'vuln_keys', 'point_id', 'vuln_key'):
                    raw_val = row.get(col)
                    if not raw_val:
                        continue
                    tokens = _parse_token_list(raw_val)
                    for tok in tokens:
                        src, pid = _parse_qualified_point(tok)
                        vkey = f'{src}:{pid}' if src and pid else ''
                        matched = by_vkey.get(vkey) or by_pid.get(pid)
                        if matched is not None:
                            groups.setdefault(gid, []).append(matched.vuln_key)

        touched: list[str] = []
        with store.transaction() as tx:
            repo = tx._repo
            for gid, member_keys in groups.items():
                unique_keys = list(dict.fromkeys(member_keys))
                if len(unique_keys) < 2:
                    continue
                for vkey in unique_keys:
                    peers = [
                        {'vuln_key': other, 'relation': 'same_root_cause', 'group_id': gid}
                        for other in unique_keys if other != vkey
                    ]
                    src, pid = vkey.split(':', 1)
                    rec_id = vuln_record_id(task_id, src, pid)
                    loaded = repo.load(VULN_LEDGER, rec_id)
                    if loaded is None:
                        continue
                    existing, rev = loaded
                    merged_rel = _normalize_related_vulns([*(existing.get('related_vulns') or ()), *peers])
                    updated = {**existing, 'related_vulns': [dict(r) for r in merged_rel]}
                    repo.save(VULN_LEDGER, rec_id, updated, rev)
                    touched.append(vkey)
        return touched

    @classmethod
    def _ingest_chain_analyst(cls, store, evidence, task_id: str, by_path: dict) -> list[str]:
        all_entries = cls.list_entries(store, task_id)
        if not all_entries:
            return []
        by_vkey = {e.vuln_key: e for e in all_entries}
        by_pid: dict[str, list[VulnLedgerEntry]] = {}
        by_expert_pos: dict[str, list[VulnLedgerEntry]] = {}
        for entry in all_entries:
            by_pid.setdefault(entry.point_id, []).append(entry)
            if entry.state in POSITIVE_LEDGER_STATES:
                by_expert_pos.setdefault(entry.source_expert_id, []).append(entry)

        chain_refs: dict[str, set[str]] = {}
        chain_auth: dict[str, str] = {}

        # Extract explicit referenced points from chains.json or families/*/*/chain.json
        for rel, item in by_path.items():
            if rel == 'chains.json' or rel.endswith('/chain.json'):
                doc = _safe_read_json(item, evidence, task_id)
                chain_docs = doc.get('chains', ()) if 'chains' in doc else [doc]
                for cdoc in chain_docs:
                    if not isinstance(cdoc, dict):
                        continue
                    cid = str(cdoc.get('chain_id', '') or '').strip()
                    if not cid:
                        continue
                    for field_name in ('referenced_points', 'vuln_keys', 'point_ids'):
                        for tok in _parse_token_list(cdoc.get(field_name)):
                            src, pid = _parse_qualified_point(tok)
                            if src and f'{src}:{pid}' in by_vkey:
                                chain_refs.setdefault(cid, set()).add(f'{src}:{pid}')
                            elif pid in by_pid and len(by_pid[pid]) == 1:
                                chain_refs.setdefault(cid, set()).add(by_pid[pid][0].vuln_key)

        if 'chain_index.csv' in by_path:
            for row in _safe_read_csv(by_path['chain_index.csv'], evidence, task_id):
                cid = str(row.get('chain_id', '') or '').strip()
                if not cid:
                    continue
                status = str(row.get('chain_status', '') or '').strip().lower()
                if status and status not in ('complete', 'verified', 'achieved', 'ready'):
                    continue
                auth = str(row.get('auth_mode', '') or '').strip()
                if auth:
                    chain_auth[cid] = auth
                matched_keys = chain_refs.setdefault(cid, set())
                for col in ('evidence_refs', 'notes'):
                    raw_col = str(row.get(col, '') or '')
                    for e in all_entries:
                        if e.vuln_key in raw_col or (
                            e.point_id and len(e.point_id) >= 3 and e.point_id in raw_col
                            and len(by_pid.get(e.point_id, ())) == 1
                        ):
                            matched_keys.add(e.vuln_key)
                if not matched_keys and row.get('owner_experts'):
                    for owner in _parse_token_list(row.get('owner_experts')):
                        for pos_entry in by_expert_pos.get(owner, ()):
                            matched_keys.add(pos_entry.vuln_key)

        touched: list[str] = []
        with store.transaction() as tx:
            repo = tx._repo
            for cid, vkeys in chain_refs.items():
                if not vkeys:
                    continue
                ordered_keys = sorted(vkeys)
                auth_val = chain_auth.get(cid, '')
                for vkey in ordered_keys:
                    src, pid = vkey.split(':', 1)
                    rec_id = vuln_record_id(task_id, src, pid)
                    loaded = repo.load(VULN_LEDGER, rec_id)
                    if loaded is None:
                        continue
                    existing, rev = loaded
                    merged_chains = list(dict.fromkeys([*(existing.get('chain_ids') or ()), cid]))
                    peer_rels = [
                        {'vuln_key': peer, 'relation': 'chained_with', 'chain_id': cid}
                        for peer in ordered_keys if peer != vkey
                    ]
                    merged_rel = _normalize_related_vulns([*(existing.get('related_vulns') or ()), *peer_rels])
                    updated = {
                        **existing,
                        'chain_ids': merged_chains,
                        'related_vulns': [dict(r) for r in merged_rel],
                    }
                    if auth_val and (auth_val == 'unauth_rce' or not existing.get('auth_mode')):
                        updated['auth_mode'] = auth_val
                    repo.save(VULN_LEDGER, rec_id, updated, rev)
                    touched.append(vkey)
        return touched

    @classmethod
    def _ingest_poc_delivery(cls, store, evidence, task_id: str, by_path: dict) -> list[str]:
        poc_mappings: list[tuple[str, str, str]] = []  # (poc_id, chain_id, auth_mode)
        if 'poc_index.csv' in by_path:
            for row in _safe_read_csv(by_path['poc_index.csv'], evidence, task_id):
                poc_id = str(row.get('poc_id', '') or '').strip()
                chain_id = str(row.get('chain_id', '') or '').strip()
                auth = str(row.get('auth_mode', '') or '').strip()
                if poc_id:
                    poc_mappings.append((poc_id, chain_id, auth))
        for rel, item in by_path.items():
            if rel == 'evidence.json' or rel.endswith('/evidence.json'):
                doc = _safe_read_json(item, evidence, task_id)
                poc_id = str(doc.get('poc_id', '') or '').strip()
                chain_id = str(doc.get('chain_id', '') or '').strip()
                auth = str(doc.get('auth_mode', '') or '').strip()
                if poc_id and (poc_id, chain_id, auth) not in poc_mappings:
                    poc_mappings.append((poc_id, chain_id, auth))

        if not poc_mappings:
            return []

        touched: list[str] = []
        with store.transaction() as tx:
            repo = tx._repo
            rows = repo.list_collection(VULN_LEDGER, task_id=task_id)
            for poc_id, chain_id, auth in poc_mappings:
                matched_any = False
                for rec_id, body, rev in rows:
                    cids = body.get('chain_ids') or ()
                    if chain_id and chain_id in cids:
                        updated = {**body, 'poc_id': poc_id}
                        if auth and not body.get('auth_mode'):
                            updated['auth_mode'] = auth
                        repo.save(VULN_LEDGER, rec_id, updated, rev)
                        touched.append(str(body['vuln_key']))
                        matched_any = True
                if not matched_any and not chain_id:
                    for rec_id, body, rev in rows:
                        if body.get('state') in POSITIVE_LEDGER_STATES and not body.get('poc_id'):
                            updated = {**body, 'poc_id': poc_id}
                            repo.save(VULN_LEDGER, rec_id, updated, rev)
                            touched.append(str(body['vuln_key']))
        return touched

    @classmethod
    def _ingest_report_delivery(cls, store, evidence, task_id: str, by_path: dict) -> list[str]:
        reported_chains: set[str] = set()
        reported_pocs: set[str] = set()
        for rel in by_path:
            parts = PurePosixPath(rel).parts
            # e.g. reports/<auth_mode>/<chain_id>/<poc_id>/analysis_report.md
            if len(parts) >= 5 and parts[0] == 'reports':
                reported_chains.add(parts[2])
                reported_pocs.add(parts[3])
        if 'report.json' in by_path:
            doc = _safe_read_json(by_path['report.json'], evidence, task_id)
            for finding in doc.get('findings') or ():
                if isinstance(finding, dict):
                    if finding.get('chain_id'):
                        reported_chains.add(str(finding['chain_id']))
                    if finding.get('poc_id'):
                        reported_pocs.add(str(finding['poc_id']))

        has_general_report = 'analysis_report.md' in by_path or 'report.json' in by_path
        if not reported_chains and not reported_pocs and not has_general_report:
            return []

        touched: list[str] = []
        with store.transaction() as tx:
            repo = tx._repo
            for rec_id, body, rev in repo.list_collection(VULN_LEDGER, task_id=task_id):
                if body.get('state') not in POSITIVE_LEDGER_STATES:
                    continue
                cids = set(body.get('chain_ids') or ())
                pid_poc = str(body.get('poc_id', '') or '')
                matched = (
                    bool(reported_chains & cids)
                    or (bool(pid_poc) and pid_poc in reported_pocs)
                    or (not reported_chains and not reported_pocs and has_general_report)
                )
                if matched and not body.get('report_ready'):
                    repo.save(VULN_LEDGER, rec_id, {**body, 'report_ready': True}, rev)
                    touched.append(str(body['vuln_key']))
        return touched

    @staticmethod
    def _resolve_source_if_blank(
        store,
        task_id: str,
        source_expert_id: str,
        point_id: str,
    ) -> str:
        if source_expert_id:
            return source_expert_id
        matches = [
            body.get('source_expert_id', '')
            for _id, body, _rev in store._repo.list_collection(VULN_LEDGER, task_id=task_id)
            if body.get('point_id') == point_id and body.get('source_expert_id')
        ]
        unique = list(dict.fromkeys(matches))
        return unique[0] if len(unique) == 1 else ''

    @classmethod
    def _persist_transition(
        cls,
        store,
        *,
        task_id: str,
        product_id: str,
        source_expert_id: str,
        point_id: str,
        new_state: str,
        actor: str,
        delivery_id: str = '',
        marker: str = '',
        target_ref: str = '',
        environment_instance_id: str = '',
        evidence_refs: Iterable[str] = (),
        repro_script_path: str = '',
        exploitation_conditions: Iterable[str] = (),
        verification_level: str = '',
        summary: str = '',
        related_vulns: Iterable[dict | str] = (),
        auth_mode: str = '',
        vuln_class: str = '',
        blocking_condition: str = '',
        required_environment: str = '',
        clear_verifier_work_order_id: bool = False,
        reason: str = '',
    ) -> VulnLedgerEntry:
        if new_state not in VALID_LEDGER_STATES:
            raise ValueError(f'Invalid vuln_ledger state: {new_state!r}')
        rec_id = vuln_record_id(task_id, source_expert_id, point_id)
        refs = tuple(dict.fromkeys(str(r) for r in evidence_refs if str(r).strip()))
        conds = _normalize_conditions(list(exploitation_conditions))
        rel_vulns = _normalize_related_vulns(list(related_vulns))
        with store.transaction() as tx:
            repo = tx._repo
            loaded = repo.load(VULN_LEDGER, rec_id)
            existing, rev = loaded if loaded is not None else (None, 0)
            entry = cls._build_updated_entry(
                existing=existing,
                task_id=task_id,
                product_id=product_id,
                source_expert_id=source_expert_id,
                point_id=point_id,
                new_state=new_state,
                actor=actor,
                delivery_id=delivery_id,
                marker=marker,
                target_ref=target_ref,
                environment_instance_id=environment_instance_id,
                evidence_refs=refs,
                repro_script_path=repro_script_path,
                exploitation_conditions=conds,
                verification_level=verification_level,
                summary=summary,
                related_vulns=rel_vulns,
                auth_mode=auth_mode,
                vuln_class=vuln_class,
                blocking_condition=blocking_condition,
                required_environment=required_environment,
                clear_verifier_work_order_id=clear_verifier_work_order_id,
                reason=reason,
            )
            repo.save(VULN_LEDGER, rec_id, entry.as_dict(), rev)
            return entry

    @staticmethod
    def _build_updated_entry(
        *,
        existing: dict | None,
        task_id: str,
        product_id: str,
        source_expert_id: str,
        point_id: str,
        new_state: str,
        actor: str,
        delivery_id: str = '',
        marker: str = '',
        target_ref: str = '',
        environment_instance_id: str = '',
        evidence_refs: tuple[str, ...] = (),
        repro_script_path: str = '',
        exploitation_conditions: tuple[str, ...] = (),
        verification_level: str = '',
        vuln_class: str = '',
        auth_mode: str = '',
        entry_point: str = '',
        summary: str = '',
        related_vulns: tuple[dict, ...] = (),
        chain_ids: tuple[str, ...] = (),
        poc_id: str = '',
        report_ready: bool | None = None,
        exported_0day_path: str = '',
        verifier_work_order_id: str = '',
        clear_verifier_work_order_id: bool = False,
        blocking_condition: str = '',
        required_environment: str = '',
        reason: str = '',
    ) -> VulnLedgerEntry:
        prev_rev = int(existing.get('revision', 0)) if existing else 0
        prev_history = list(existing.get('history') or ()) if existing else []
        prev_refs = list(existing.get('evidence_refs') or ()) if existing else []
        merged_refs = tuple(dict.fromkeys([*prev_refs, *evidence_refs]))
        prev_conds = _normalize_conditions(existing.get('exploitation_conditions')) if existing else ()
        merged_conds = (
            tuple(dict.fromkeys([*prev_conds, *exploitation_conditions]))
            if exploitation_conditions
            else prev_conds
        )
        resolved_repro = str(repro_script_path or '').strip() or (
            str(existing.get('repro_script_path', '') or '') if existing else ''
        )
        prev_v_lvl = str(existing.get('verification_level', 'static') or 'static') if existing else 'static'
        if verification_level:
            # Preserve independent_replay if already achieved unless explicitly upgraded
            if prev_v_lvl == 'independent_replay' and verification_level == 'dynamic_prober' and new_state in POSITIVE_LEDGER_STATES:
                resolved_v_lvl = 'independent_replay'
            else:
                resolved_v_lvl = verification_level
        else:
            resolved_v_lvl = prev_v_lvl

        prev_related = _normalize_related_vulns(existing.get('related_vulns')) if existing else ()
        merged_related = _normalize_related_vulns([*prev_related, *related_vulns]) if related_vulns else prev_related
        prev_chains = _normalize_str_tuple(existing.get('chain_ids')) if existing else ()
        merged_chains = tuple(dict.fromkeys([*prev_chains, *chain_ids])) if chain_ids else prev_chains

        event = {
            'revision': prev_rev + 1,
            'from_state': existing.get('state', '') if existing else '',
            'to_state': new_state,
            'actor': actor,
            'delivery_id': delivery_id,
            'at': time.time(),
        }
        if reason:
            event['reason'] = str(reason)
        prev_history.append(event)
        withdrawn_by = delivery_id if new_state in (STATE_REFUTED, STATE_WITHDRAWN) else ''
        return VulnLedgerEntry(
            vuln_key=f'{source_expert_id}:{point_id}',
            task_id=task_id,
            product_id=product_id or (str(existing.get('product_id', '')) if existing else ''),
            source_expert_id=source_expert_id,
            point_id=point_id,
            state=new_state,
            revision=prev_rev + 1,
            environment_instance_id=environment_instance_id or (
                str(existing.get('environment_instance_id', '')) if existing else ''
            ),
            target_ref=target_ref or (str(existing.get('target_ref', '')) if existing else ''),
            marker=marker or (str(existing.get('marker', '')) if existing else ''),
            evidence_refs=merged_refs,
            last_delivery_id=delivery_id or (
                str(existing.get('last_delivery_id', '')) if existing else ''
            ),
            withdrawn_by=withdrawn_by,
            history=tuple(prev_history),
            repro_script_path=resolved_repro,
            exploitation_conditions=merged_conds,
            verification_level=resolved_v_lvl,
            vuln_class=str(vuln_class or '').strip() or (
                str(existing.get('vuln_class', '') or '') if existing else ''
            ),
            auth_mode=str(auth_mode or '').strip() or (
                str(existing.get('auth_mode', '') or '') if existing else ''
            ),
            entry_point=str(entry_point or '').strip() or (
                str(existing.get('entry_point', '') or '') if existing else ''
            ),
            summary=str(summary or '').strip() or (
                str(existing.get('summary', '') or '') if existing else ''
            ),
            related_vulns=merged_related,
            chain_ids=merged_chains,
            poc_id=str(poc_id or '').strip() or (
                str(existing.get('poc_id', '') or '') if existing else ''
            ),
            report_ready=bool(report_ready) if report_ready is not None else (
                bool(existing.get('report_ready', False)) if existing else False
            ),
            exported_0day_path=str(exported_0day_path or '').strip() or (
                str(existing.get('exported_0day_path', '') or '') if existing else ''
            ),
            verifier_work_order_id=(
                ''
                if clear_verifier_work_order_id
                else (
                    str(verifier_work_order_id or '').strip() or (
                        str(existing.get('verifier_work_order_id', '') or '') if existing else ''
                    )
                )
            ),
            blocking_condition=(
                ''
                if new_state in POSITIVE_LEDGER_STATES
                else (
                    str(blocking_condition or '').strip()
                    or (str(existing.get('blocking_condition', '') or '') if existing and new_state == STATE_CONDITION_BLOCKED else '')
                )
            ),
            required_environment=(
                ''
                if new_state in POSITIVE_LEDGER_STATES
                else (
                    str(required_environment or '').strip()
                    or (str(existing.get('required_environment', '') or '') if existing and new_state == STATE_CONDITION_BLOCKED else '')
                )
            ),
        )

    @staticmethod
    def _propagate_staleness(
        store,
        *,
        task_id: str,
        source_expert_id: str,
        point_id: str,
        new_state: str,
        delivery_id: str = '',
    ) -> list[str]:
        vuln_key = f'{source_expert_id}:{point_id}'
        reason = (
            f'upstream vulnerability {vuln_key!r} transitioned to {new_state}'
            + (f' (by {delivery_id})' if delivery_id else '')
        )
        active_packets = list_packets(store, task_id, allow_provisional=True)

        direct_ids: set[str] = set()
        stale_chain_ids: set[str] = set()
        stale_work_orders: set[str] = set()

        for pkt in active_packets:
            if pkt.port_type not in DOWNSTREAM_VULN_PORTS:
                continue
            if _packet_references_point(pkt, source_expert_id, point_id):
                direct_ids.add(pkt.packet_id)
                stale_work_orders.add(pkt.work_order_id)
                for cid in pkt.summary_meta.get('chain_ids') or ():
                    if cid:
                        stale_chain_ids.add(str(cid))

        # Transitive cascade: if an AttackChainSet packet became stale, also mark any
        # VerifiedExploitSet / ProductReportBundle packet referencing its chain_ids or work_order_id
        changed = True
        while changed:
            changed = False
            for pkt in active_packets:
                if pkt.packet_id in direct_ids or pkt.port_type not in DOWNSTREAM_VULN_PORTS:
                    continue
                pkt_chains = {str(c) for c in (pkt.summary_meta.get('chain_ids') or ()) if c}
                pkt_wos = {str(w) for w in (pkt.summary_meta.get('upstream_work_orders') or ()) if w}
                if (stale_chain_ids and pkt_chains & stale_chain_ids) or (
                    stale_work_orders and pkt_wos & stale_work_orders
                ):
                    direct_ids.add(pkt.packet_id)
                    stale_work_orders.add(pkt.work_order_id)
                    stale_chain_ids.update(pkt_chains)
                    changed = True

        if not direct_ids:
            return []
        return mark_packets_stale(
            store,
            task_id,
            packet_ids=direct_ids,
            reason=reason,
        )


def _infer_unlisted_prober_outcome(deliv_body: dict, result_doc: dict) -> tuple[str, str, str]:
    """Determine truthful non-positive outcome for unlisted VERIFYING points in a prober delivery.

    Distinguishes:
    - ``condition_blocked``: delivery reported runtime prerequisite gaps or env/condition mismatch
      in ``open_items`` / ``reason`` (never falsified!).
    - ``untested``: delivery ended ``partial`` / ``blocked`` without an explicit env-mismatch gap
      (rolls back to ``STATIC_CANDIDATE`` so remaining candidates stay queued).
    - ``not_reproduced``: delivery completed normally on a matching instance without reproducing.
    """
    output = deliv_body.get('output') if isinstance(deliv_body.get('output'), dict) else {}
    rt_gaps = output.get('runtime_prerequisite_gaps') or ()
    open_items = [str(x).strip() for x in (output.get('open_items') or ()) if str(x).strip()]
    deliv_reason = str(deliv_body.get('reason') or '').strip()
    deliv_disp = str(deliv_body.get('disposition') or '').strip().lower()
    out_status = str(output.get('status') or '').strip().lower()

    if isinstance(rt_gaps, list) and rt_gaps:
        gap_notes: list[str] = []
        req_envs: list[str] = []
        for gap in rt_gaps[:3]:
            if isinstance(gap, dict):
                obs = str(gap.get('observed_state') or gap.get('condition_kind') or '').strip()
                unlock = str(gap.get('minimum_unlock_condition') or '').strip()
                if obs:
                    gap_notes.append(obs)
                if unlock:
                    req_envs.append(unlock)
        return (
            'condition_blocked',
            '; '.join(gap_notes)[:180] or 'runtime prerequisite gap blocked verification',
            '; '.join(req_envs)[:180],
        )

    matched_open = [
        item for item in open_items
        if any(tok in item.lower() for tok in _CONDITION_BLOCKED_HINT_TOKENS)
    ]
    if matched_open:
        return (
            'condition_blocked',
            '; '.join(matched_open[:2])[:180],
            matched_open[0][:180],
        )

    if deliv_reason and any(tok in deliv_reason.lower() for tok in _CONDITION_BLOCKED_HINT_TOKENS):
        return ('condition_blocked', deliv_reason[:180], deliv_reason[:180])

    has_unresolved_coverage = any(
        isinstance(row, dict)
        and str(row.get('verdict') or '').strip().lower() not in ('met', 'not_applicable')
        for row in (output.get('goal_coverage') or ())
    )
    if (deliv_disp in ('partial', 'blocked')
            or out_status in ('partial', 'blocked')
            or deliv_body.get('accepted_with_gaps') is True
            or deliv_reason.startswith('accepted_with_gaps:')
            or has_unresolved_coverage):
        return ('untested', '; '.join(open_items[:2])[:180] or 'partial dynamic verification delivery', '')

    return ('not_reproduced', '', '')


def _packet_references_point(pkt: PortPacket, source_expert_id: str, point_id: str) -> bool:
    vuln_key = f'{source_expert_id}:{point_id}'
    meta = pkt.summary_meta or {}
    candidates: list[str] = []
    for key in (
        'referenced_points',
        'referenced_vuln_keys',
        'point_ids',
        'verified_keys',
        'vuln_keys',
    ):
        val = meta.get(key)
        if isinstance(val, (list, tuple, set)):
            candidates.extend(str(item) for item in val if item)
        elif isinstance(val, str) and val.strip():
            candidates.append(val.strip())

    for token in candidates:
        if token in (point_id, vuln_key):
            return True
        src, pid = _parse_qualified_point(token)
        if pid == point_id and (not src or not source_expert_id or src == source_expert_id):
            return True
    return False


def _parse_token_list(raw_val) -> list[str]:
    if isinstance(raw_val, (list, tuple, set)):
        return [str(x).strip() for x in raw_val if str(x).strip()]
    if not isinstance(raw_val, str) or not raw_val.strip():
        return []
    text = raw_val.strip()
    if text.startswith('['):
        try:
            parsed = json.loads(text)
            if isinstance(parsed, list):
                return [str(x).strip() for x in parsed if str(x).strip()]
        except json.JSONDecodeError:
            pass
    return [part.strip() for part in text.replace(';', ',').split(',') if part.strip()]


def _safe_read_json(item: dict, evidence, task_id: str) -> dict:
    try:
        doc = json.loads(_read_bytes(item, evidence, task_id).decode('utf-8'))
        return doc if isinstance(doc, dict) else {}
    except Exception:
        return {}


def _safe_read_csv(item: dict, evidence, task_id: str) -> list[dict[str, str]]:
    try:
        text = _read_bytes(item, evidence, task_id).decode('utf-8')
        return list(csv.DictReader(io.StringIO(text, newline='')))
    except Exception:
        return []


def _read_bytes(item: dict, evidence, task_id: str) -> bytes:
    if 'bytes_data' in item and isinstance(item['bytes_data'], (bytes, bytearray)):
        return bytes(item['bytes_data'])
    if 'content' in item and isinstance(item['content'], (bytes, str)):
        val = item['content']
        return val if isinstance(val, bytes) else val.encode('utf-8')
    return evidence.read_bytes(task_id, str(item['artifact_ref']))


_BINARY_EXPLOIT_EXPERTS = frozenset({
    'binary_symbol_resolver',
    'heap_layout_planner',
    'runtime_object_forger',
    'remote_oracle_planner',
    'binary_exploit_architect',
})
_TIER0_RCE_EXPERTS = frozenset({
    'vuln_code_exec',
    'vuln_deserialization',
    'vuln_route_bypass',
    'vuln_mem_primitive',
    'vuln_rop_chain',
})
_TIER1_PIVOT_EXPERTS = frozenset({
    'vuln_file_access',
    'vuln_server_injection',
    'vuln_sqli',
    'vuln_object_injection',
    'vuln_protocol_auth',
    'auth_rce_expert',
    'vuln_sandbox_app',
    'vuln_sandbox_runtime',
})
_TIER2_NET_EXPERTS = frozenset({
    'vuln_ssrf',
    'vuln_xxe_xml',
    'vuln_http_protocol',
    'vuln_crypto_misuse',
})
_EXPLICIT_UNAUTH_TOKENS = ('anon', 'unauth', 'pre_auth', 'pre-auth', 'no_auth', 'no-auth')
_UNAUTH_TOKENS = (*_EXPLICIT_UNAUTH_TOKENS, 'public', 'none', 'bypass')
_ADMIN_TOKENS = (
    'admin', 'superuser', 'root_role', 'high_privilege',
    'system_admin', 'internal_only', 'privileged',
)
_LOW_PRIV_TOKENS = ('low', 'guest', 'default', 'user', 'member', 'standard', 'authenticated', 'auth')
_RCE_CLASS_TOKENS = (
    'rce', 'code_exec', 'command', 'deserial', 'eval',
    'ssti', 'template', 'jndi', 'mem_', 'overflow',
)
_ROP_CLASS_RE = re.compile(r'\b(?:rop|rop_chain)\b')
_DISRUPTIVE_CANDIDATE_TOKENS = (
    'supervisor',
    'restart',
    'reboot',
    'vmoptions',
    'jvm_arg',
    'argv',
    'lifecycle',
    'daemon_reload',
    'container_restart',
)


def _has_rce_class_token(combined_cls: str) -> bool:
    return any(t in combined_cls for t in _RCE_CLASS_TOKENS) or bool(_ROP_CLASS_RE.search(combined_cls))


def is_disruptive_candidate(entry: VulnLedgerEntry | dict | None) -> bool:
    """Return True if a candidate ledger entry indicates lifecycle/service-restart mutation."""
    if entry is None:
        return False
    if isinstance(entry, dict):
        parts = [
            str(entry.get('point_id') or ''),
            str(entry.get('vuln_key') or ''),
            str(entry.get('summary') or ''),
        ]
        conds = entry.get('exploitation_conditions') or ()
        blocking = str(entry.get('blocking_condition') or '')
    else:
        parts = [
            str(entry.point_id or ''),
            str(entry.vuln_key or ''),
            str(entry.summary or ''),
        ]
        conds = entry.exploitation_conditions or ()
        blocking = str(entry.blocking_condition or '')
    if isinstance(conds, (list, tuple)):
        parts.extend(str(c) for c in conds)
    if blocking:
        parts.append(blocking)
    haystack = ' '.join(parts).lower()
    return any(tok in haystack for tok in _DISRUPTIVE_CANDIDATE_TOKENS)


def candidate_verification_priority_key(
    entry: VulnLedgerEntry | dict | None,
    vuln_key: str = '',
    *,
    is_disruptive: bool = False,
) -> tuple[int, int, int, int, str]:
    """Deterministic RCE-first verification priority tuple for ``dynamic_prober`` & blackboard queue.

    Tuple layout: ``(disruptive_rank, auth_tier, rce_sink_tier, has_blocking_ctrl, vuln_key)``
    where lower values dispatch first. Guarantees anonymous/pre-auth RCE & auth-bypass candidates
    always verify ahead of ``vuln_admin_surface`` or high-privilege findings.
    """
    if isinstance(entry, VulnLedgerEntry):
        src_expert = entry.source_expert_id
        auth_raw = entry.auth_mode
        vclass = entry.vuln_class
        summary = entry.summary
        blocking = entry.blocking_condition
        key = vuln_key or entry.vuln_key
    elif isinstance(entry, dict):
        src_expert = str(entry.get('source_expert_id') or '')
        auth_raw = str(entry.get('auth_mode') or '')
        vclass = str(entry.get('vuln_class') or '')
        summary = str(entry.get('summary') or '')
        blocking = str(entry.get('blocking_condition') or '')
        key = vuln_key or str(entry.get('vuln_key') or '')
    else:
        src_expert = vuln_key.split(':', 1)[0] if ':' in vuln_key else ''
        auth_raw = ''
        vclass = ''
        summary = ''
        blocking = ''
        key = vuln_key

    auth_low = auth_raw.strip().lower()
    if not auth_low or auth_low == 'unknown':
        auth_tier = 2
    elif any(tok in auth_low for tok in _EXPLICIT_UNAUTH_TOKENS):
        auth_tier = 0
    elif any(tok in auth_low for tok in _ADMIN_TOKENS):
        auth_tier = 3
    elif any(tok in auth_low for tok in _UNAUTH_TOKENS):
        auth_tier = 0
    elif any(tok in auth_low for tok in _LOW_PRIV_TOKENS):
        auth_tier = 1
    else:
        auth_tier = 2

    combined_cls = f'{vclass} {summary}'.lower().strip()
    is_rce_cls = _has_rce_class_token(combined_cls)
    if src_expert in _TIER0_RCE_EXPERTS or (src_expert == 'free_auditor' and (is_rce_cls or not combined_cls)):
        sink_tier = 0
    elif src_expert in _TIER1_PIVOT_EXPERTS or is_rce_cls:
        sink_tier = 1
    elif src_expert in _TIER2_NET_EXPERTS or src_expert == 'free_auditor':
        sink_tier = 2
    else:
        sink_tier = 3

    has_blocker = 1 if str(blocking or '').strip() else 0
    return (1 if is_disruptive else 0, auth_tier, sink_tier, has_blocker, key)


def reduce_delivery_into_ledger(
    store,
    evidence,
    *,
    task_id: str,
    expert_id: str,
    delivery_id: str,
    artifacts: Sequence[dict],
    product_id: str = '',
) -> dict:
    """Module-level entrypoint delegating to ``VulnLedgerReducer.ingest_delivery``."""
    return VulnLedgerReducer.ingest_delivery(
        store,
        evidence,
        task_id=task_id,
        expert_id=expert_id,
        delivery_id=delivery_id,
        artifacts=artifacts,
        product_id=product_id,
    )
