"""Publish product-scoped findings from accepted expert bytes."""

from __future__ import annotations

import csv
import hashlib
import io
import json
import os
import re
import shutil
import tempfile
from dataclasses import dataclass
from pathlib import Path, PurePosixPath

from plumb.contracts.io_registry import PortType
from plumb.kernel.port_bus import list_packets

FINDINGS_SCHEMA = 'plumb.product_findings/v2'
DELIVERABLES_ROOT = 'deliverables'
_SAFE_ID = re.compile(r'^[A-Za-z0-9][A-Za-z0-9_.-]{0,128}$')


class ProductFindingsError(ValueError):
    """An accepted downstream delivery cannot be published as a user-facing finding."""


@dataclass(frozen=True)
class AcceptedDelivery:
    order: object
    delivery: dict

    @property
    def work_order_id(self):
        return self.order.work_order_id

    @property
    def depends_on(self):
        return tuple(self.order.depends_on)


def publish_product_findings(*, store, evidence, task_id):
    """Materialize one immutable package per accepted, reported unauthenticated RCE."""
    task = store.load_task(task_id)
    if task is None:
        raise ProductFindingsError(f'Cannot publish findings for missing task {task_id!r}.')
    product_id = task.record.product_id
    require_identifier(product_id, 'product_id')
    require_identifier(task_id, 'task_id')
    roots = Path(store.sessions_root)
    _mkdir_without_symlink(Path(DELIVERABLES_ROOT), roots)
    result = {
        'schema': FINDINGS_SCHEMA, 'product_id': product_id, 'task_id': task_id,
        'category': 'unauthenticated_remote_code_execution', 'finding_count': 0,
        'findings': [], 'unpublished_rows': [], 'publish_root': str(
            (roots / DELIVERABLES_ROOT / product_id / task_id).resolve()),
    }
    with _catalog_lock(roots / DELIVERABLES_ROOT):
        chain_entries = _accepted_deliveries(store, task_id, 'chain_analyst')
        poc_entries = _accepted_deliveries(store, task_id, 'poc_author')
        report_entries = _accepted_deliveries(store, task_id, 'report_writer')
        if not (chain_entries and poc_entries):
            _publish_index(roots, result, locked=True)
            return result
        chain_rows = _index_rows(evidence, task_id, chain_entries, 'chain_index.csv', 'chain_id')
        poc_rows = _index_rows(evidence, task_id, poc_entries, 'poc_index.csv', 'poc_id')
        report_rows = _report_rows(evidence, task_id, report_entries)
        for poc_id, candidates in poc_rows.items():
            selected_pocs = candidates
            if len(candidates) > 1:
                selected_pocs = _disambiguate_duplicate_pocs(
                    store, task_id, candidates, report_rows,
                )
                if len(selected_pocs) != 1:
                    del_ids = sorted({c.entry.delivery.get('delivery_id', '') for c in candidates})
                    result['unpublished_rows'].append({
                        'poc_id': poc_id,
                        'chain_id': candidates[0].row.get('chain_id', ''),
                        'reason': (
                            f'Duplicate accepted poc_id {poc_id!r}: {len(candidates)} author deliveries '
                            f'({del_ids}) cannot be uniquely disambiguated by formal report lineage.'
                        ),
                    })
                    continue
            for poc in selected_pocs:
                issue = None
                finding = None
                try:
                    finding = _build_finding(
                        store=store, evidence=evidence, task_id=task_id, product_id=product_id,
                        roots=roots, chain_rows=chain_rows, poc=poc, report_rows=report_rows,
                    )
                    issue = finding.issue
                except (OSError, UnicodeError, json.JSONDecodeError, csv.Error) as error:
                    issue = f'accepted final artifact could not be parsed: {error}'
                except ProductFindingsError as error:
                    issue = str(error)
                if issue:
                    result['unpublished_rows'].append({
                        'poc_id': poc.row.get('poc_id', ''),
                        'chain_id': poc.row.get('chain_id', ''), 'reason': issue,
                    })
                    continue
                if finding and finding.path:
                    result['findings'].append(finding.path)
        result['finding_count'] = len(result['findings'])
        _publish_index(roots, result, locked=True)
        return result


@dataclass(frozen=True)
class IndexRow:
    row: dict
    entry: AcceptedDelivery


@dataclass
class FindingCandidate:
    issue: str | None
    path: dict | None = None


def _accepted_deliveries(store, task_id, expert_id):
    orders = [stored.record for stored in store.list_work_orders(task_id)]
    replaced = {order.replacement_of for order in orders if getattr(order, 'replacement_of', '')}
    entries = []
    for order in orders:
        if (order.expert_id != expert_id or order.work_order_id in replaced
                or order.exit_review_for or order.expert_id.startswith('review_')
                or getattr(order, 'research_stage', '') == 'host:limited_report'):
            continue
        delivery = _accepted_delivery(store, order)
        if delivery is not None:
            entries.append(AcceptedDelivery(order=order, delivery=delivery))
    if expert_id == 'report_writer':
        entries = current_report_entries(store, task_id, entries)
    return tuple(sorted(entries, key=lambda item: item.order.attempts))


def current_report_entries(store, task_id, entries):
    packets = list_packets(store, task_id, port_type=PortType.PRODUCT_REPORT_BUNDLE,
                           include_inactive=True)
    if not packets:
        return tuple(entries)
    # PortBus owns report succession; historical acceptance does not keep an old version current.
    current = [packet for packet in packets if packet.status in ('accepted', 'provisional')]
    if not current:
        current = [packet for packet in packets if packet.status == 'stale']
    sources = {(packet.work_order_id, packet.delivery_id) for packet in current
               if packet.status != 'provisional'}
    orders = {entry.work_order_id: entry.order for entry in entries}
    selected = []
    for work_id, delivery_id in sorted(sources):
        if work_id not in orders:
            continue
        order = orders[work_id]
        selected.extend(AcceptedDelivery(order, delivery)
                        for delivery in store.list_deliveries_for_work_order(work_id)
                        if delivery['delivery_id'] == delivery_id
                        and delivery['disposition'] == 'accepted' and delivery['attempt'] == order.attempts)
    return tuple(selected)


def _accepted_delivery(store, order):
    if order.status != 'completed':
        return None
    accepted = [row for row in store.list_deliveries_for_work_order(order.work_order_id)
                if row.get('disposition') == 'accepted'
                and row.get('attempt', 0) == order.attempts]
    if not accepted:
        return None
    return max(accepted, key=lambda row: row.get('attempt', 0))


def _index_rows(evidence, task_id, entries, index_path, identity):
    rows_by_id = {}
    for entry in entries:
        artifact = _delivery_artifact(entry.delivery, index_path)
        if artifact is None:
            raise ProductFindingsError(
                f'Accepted {entry.order.expert_id} delivery has no {index_path}.')
        rows = list(csv.DictReader(io.StringIO(
            evidence.read_bytes(task_id, artifact['artifact_ref']).decode('utf-8-sig'), newline='')))
        for row in rows:
            value = row.get(identity, '')
            rows_by_id.setdefault(value, []).append(IndexRow(row=row, entry=entry))
    return rows_by_id


def _report_rows(evidence, task_id, entries):
    mapped = {}
    for entry in entries:
        artifact = _delivery_artifact(entry.delivery, 'report.json')
        if artifact is None:
            continue
        document = json.loads(evidence.read_bytes(task_id, artifact['artifact_ref'])
                              .decode('utf-8'))
        rows = document.get('findings', ())
        if not isinstance(rows, list):
            continue
        for row in rows:
            if not isinstance(row, dict):
                continue
            key = (row.get('poc_id', ''), row.get('chain_id', ''))
            mapped.setdefault(key, []).append((row, entry))
    return mapped


def _session_bound_material_scope(store, task_id, delivery):
    """Return exact frozen (artifact_refs, work_order_ids) from session_material_inputs_bound,
    or None when the historical session predates frozen material binding."""
    if store is None or not isinstance(delivery, dict):
        return None
    session_id = str(delivery.get('session_id') or '').strip()
    if not session_id:
        return None
    source_ids = {session_id}
    if hasattr(store, 'load_session'):
        stored_sess = store.load_session(session_id)
        if stored_sess is not None and getattr(stored_sess.record, 'repair_of_session_id', ''):
            source_ids.add(stored_sess.record.repair_of_session_id)
    events = store.list_events(task_id, kinds=('session_material_inputs_bound',))
    event = next((row for row in reversed(events) if row.get('session_id') in source_ids), None)
    if event is None:
        return None
    refs: set[str] = set()
    wo_ids: set[str] = set()
    for packets in (event.get('slots') or {}).values():
        if not isinstance(packets, list):
            continue
        for pkt in packets:
            if not isinstance(pkt, dict):
                continue
            if pkt.get('work_order_id'):
                wo_ids.add(str(pkt['work_order_id']))
            for item in pkt.get('artifacts') or ():
                if isinstance(item, dict) and item.get('artifact_ref'):
                    refs.add(str(item['artifact_ref']))
    return refs, wo_ids


def _fallback_port_artifact_refs(store, task_id, order):
    """When no frozen session_material_inputs_bound event exists (legacy fixtures), resolve
    explicit port_bindings/depends_on or unambiguous single-packet slots without blindly
    unioning competing multi-delivery packets."""
    if store is None:
        return set(), set()
    active_by_port: dict[str, list[dict]] = {}
    by_packet_id: dict[str, dict] = {}
    by_wo_id: dict[str, list[dict]] = {}
    for rec_id, body, _rev in store._repo.list_collection('port_packets', task_id=task_id):
        if body.get('status') not in ('provisional', 'accepted'):
            continue
        pkt_id = str(body.get('packet_id') or rec_id)
        by_packet_id[pkt_id] = body
        pt = str(body.get('port_type') or '')
        if pt:
            active_by_port.setdefault(pt, []).append(body)
        wo_id = str(body.get('work_order_id') or '')
        if wo_id:
            by_wo_id.setdefault(wo_id, []).append(body)

    refs: set[str] = set()
    wo_ids: set[str] = set()

    def _collect(pkt):
        if pkt.get('work_order_id'):
            wo_ids.add(str(pkt['work_order_id']))
        for item in pkt.get('artifacts') or ():
            if isinstance(item, dict) and item.get('artifact_ref'):
                refs.add(str(item['artifact_ref']))

    # 1. Explicit depends_on packets
    for dep_id in getattr(order, 'depends_on', ()) or ():
        for pkt in by_wo_id.get(dep_id, ()):
            _collect(pkt)

    # 2. Explicit port_bindings selectors
    bindings = getattr(order, 'port_bindings', None) or {}
    bound_ports: set[str] = set()
    if isinstance(bindings, dict):
        for selector in bindings.values():
            selectors = [selector] if isinstance(selector, str) else list(selector) if isinstance(selector, (list, tuple)) else []
            for sel in selectors:
                if not isinstance(sel, str):
                    continue
                sel_s = sel.strip()
                if sel_s.startswith(('from_work:', 'from:')):
                    target_wo = sel_s.split(':', 1)[1].strip()
                    for pkt in by_wo_id.get(target_wo, ()):
                        _collect(pkt)
                        bound_ports.add(str(pkt.get('port_type') or ''))
                else:
                    pkt = by_packet_id.get(sel_s.removeprefix('packet:').strip())
                    if pkt is not None:
                        _collect(pkt)
                        bound_ports.add(str(pkt.get('port_type') or ''))

    # 3. Unambiguous single-packet slots for legacy PortBus fixtures without frozen session snapshots
    for pt, pkts in active_by_port.items():
        if pt in bound_ports:
            continue
        if len(pkts) == 1:
            _collect(pkts[0])
    return refs, wo_ids


def _consumed_lineage(store, task_id, order, delivery=None):
    base_refs = set(order.inputs) | set(order.dependency_inputs)
    base_wos = set(getattr(order, 'depends_on', ()) or ())
    bound = _session_bound_material_scope(store, task_id, delivery)
    if bound is not None:
        return base_refs | bound[0], base_wos | bound[1]
    fb_refs, fb_wos = _fallback_port_artifact_refs(store, task_id, order)
    return base_refs | fb_refs, base_wos | fb_wos


def _consumed_artifact_scope(store, task_id, order, delivery=None):
    refs, _wos = _consumed_lineage(store, task_id, order, delivery=delivery)
    return refs


def _disambiguate_duplicate_pocs(store, task_id, candidates, report_rows):
    """Resolve duplicate poc_id strictly by explicit formal report consumption lineage (fail-closed)."""
    matched = []
    for poc in candidates:
        poc_id = poc.row.get('poc_id', '')
        chain_id = poc.row.get('chain_id', '')
        script_ref = _delivery_artifact(poc.entry.delivery, poc.row.get('script_path', ''))
        if script_ref is None:
            continue
        for _rep_row, rep_entry in report_rows.get((poc_id, chain_id), ()):
            rep_refs, rep_wos = _consumed_lineage(store, task_id, rep_entry.order, rep_entry.delivery)
            if (poc.entry.work_order_id in rep_wos
                    or script_ref['artifact_ref'] in rep_refs):
                matched.append(poc)
                break
    return matched


def _has_stale_upstream_packet(store, task_id, work_order_ids):
    if store is None:
        return False
    by_wo: dict[str, list[str]] = {}
    for _id, body, _rev in store._repo.list_collection('port_packets', task_id=task_id):
        wo_id = str(body.get('work_order_id', ''))
        if wo_id in work_order_ids:
            by_wo.setdefault(wo_id, []).append(str(body.get('status', '')))
    for wo_id in work_order_ids:
        statuses = by_wo.get(wo_id, ())
        if statuses and 'stale' in statuses and not any(s in ('provisional', 'accepted') for s in statuses):
            return True
    return False


def _chain_references_withdrawn_vuln(store, task_id, chain):
    if store is None:
        return False
    neg_points = set()
    neg_keys = set()
    for _id, body, _rev in store._repo.list_collection('vuln_ledger', task_id=task_id):
        if body.get('state') in ('WITHDRAWN', 'REFUTED'):
            pid = str(body.get('point_id', '') or '')
            src = str(body.get('source_expert_id', '') or '')
            if pid:
                neg_points.add(pid)
            if src and pid:
                neg_keys.add(f'{src}:{pid}')
    if not neg_points and not neg_keys:
        return False
    for field_name in ('point_id', 'point_ids', 'referenced_points', 'vuln_keys', 'notes', 'evidence_refs'):
        raw = str(chain.get(field_name, '') or '')
        if not raw:
            continue
        for key in neg_keys:
            if key in raw:
                return True
        if field_name in ('point_id', 'point_ids', 'referenced_points', 'vuln_keys'):
            for pid in neg_points:
                if re.search(rf'(?<![A-Za-z0-9_-]){re.escape(pid)}(?![A-Za-z0-9_-])', raw):
                    return True
    return False


def _resolve_chain_report_and_json(*, evidence, task_id, chain_delivery, family_id, chain_id, chain_row, poc_scope):
    chain_dir = f'families/{family_id}/{chain_id}'
    legacy_doc = _delivery_artifact(chain_delivery, f'{chain_dir}/chain.md')
    legacy_json = _delivery_artifact(chain_delivery, f'{chain_dir}/chain.json')
    if legacy_doc is not None and legacy_json is not None:
        if not {legacy_doc['artifact_ref'], legacy_json['artifact_ref']}.issubset(poc_scope):
            return None, 'accepted PoC did not consume the selected chain delivery bytes'
        return {
            'doc_bytes': evidence.read_bytes(task_id, legacy_doc['artifact_ref']),
            'json_bytes': evidence.read_bytes(task_id, legacy_json['artifact_ref']),
            'doc_ref': legacy_doc['artifact_ref'],
            'json_ref': legacy_json['artifact_ref'],
        }, None

    # Canonical top-level chain_analyst contract: chain_index.csv + attack_chain_report.md (+ optional chains.json)
    top_index = _delivery_artifact(chain_delivery, 'chain_index.csv')
    top_report = _delivery_artifact(chain_delivery, 'attack_chain_report.md')
    top_chains_json = _delivery_artifact(chain_delivery, 'chains.json')
    if top_index is None or top_report is None:
        return None, 'chain report is missing from its accepted delivery'
    if not {top_index['artifact_ref'], top_report['artifact_ref']}.issubset(poc_scope):
        return None, 'accepted PoC did not consume the selected chain delivery bytes'

    doc_bytes = evidence.read_bytes(task_id, top_report['artifact_ref'])
    if top_chains_json is not None:
        parsed = json.loads(evidence.read_bytes(task_id, top_chains_json['artifact_ref']).decode('utf-8'))
        matched_obj = None
        if isinstance(parsed, dict):
            items = parsed.get('chains') if isinstance(parsed.get('chains'), list) else ()
            matched_obj = next(
                (it for it in items if isinstance(it, dict) and it.get('chain_id') == chain_id),
                None,
            )
            if matched_obj is None and parsed.get('chain_id') == chain_id:
                matched_obj = parsed
        elif isinstance(parsed, list):
            matched_obj = next(
                (it for it in parsed if isinstance(it, dict) and it.get('chain_id') == chain_id),
                None,
            )
        chain_payload = {**dict(chain_row), **(matched_obj or {})}
        json_bytes = _json_bytes(chain_payload)
        json_ref = top_chains_json['artifact_ref']
    else:
        json_bytes = _json_bytes(dict(chain_row))
        json_ref = top_index['artifact_ref']

    return {
        'doc_bytes': doc_bytes,
        'json_bytes': json_bytes,
        'doc_ref': top_report['artifact_ref'],
        'json_ref': json_ref,
    }, None


def _build_finding(*, store=None, evidence, task_id, product_id, roots, chain_rows, poc, report_rows):
    row = poc.row
    poc_id = row.get('poc_id', '')
    chain_id = row.get('chain_id', '')
    require_identifier(poc_id, 'poc_id')
    require_identifier(chain_id, 'chain_id')
    if row.get('auth_mode') != 'unauth_rce':
        return FindingCandidate('not an unauthenticated RCE PoC')
    if row.get('status') != 'stable_artifact' or row.get('stability_result') != '3_of_3':
        return FindingCandidate('not a stable 3-of-3 PoC artifact')

    poc_scope, poc_wos = _consumed_lineage(store, task_id, poc.entry.order, poc.entry.delivery)
    all_chain_candidates = list(chain_rows.get(chain_id, ()))
    if len(all_chain_candidates) > 1:
        chain_candidates = [
            candidate for candidate in all_chain_candidates
            if (
                candidate.entry.work_order_id in poc_wos
                or (
                    (_delivery_artifact(candidate.entry.delivery, 'chain_index.csv') or {}).get('artifact_ref')
                    in poc_scope
                )
            )
        ]
    else:
        chain_candidates = [
            candidate for candidate in all_chain_candidates
            if (not poc.entry.depends_on or candidate.entry.work_order_id in poc.entry.depends_on)
        ]
        if not chain_candidates and len(all_chain_candidates) == 1:
            chain_candidates = all_chain_candidates
    if len(chain_candidates) != 1:
        if len(all_chain_candidates) > 1:
            del_ids = sorted({c.entry.delivery.get('delivery_id', '') for c in all_chain_candidates})
            return FindingCandidate(
                f'Duplicate accepted chain_id {chain_id!r}: {len(all_chain_candidates)} author deliveries '
                f'({del_ids}) cannot be uniquely disambiguated by PoC lineage'
            )
        return FindingCandidate(f'PoC does not identify exactly one accepted chain for {chain_id!r}')
    chain = chain_candidates[0].row
    if chain.get('auth_mode') != 'unauth_rce':
        return FindingCandidate('accepted chain is not unauthenticated')
    if chain.get('chain_status') != 'complete':
        return FindingCandidate('accepted chain is not complete')
    if not _is_remote_code_execution(chain.get('final_effect', '')):
        return FindingCandidate('accepted chain does not state a remote-code-execution effect')
    if _chain_references_withdrawn_vuln(store, task_id, chain):
        return FindingCandidate('accepted chain references a withdrawn or refuted vulnerability')

    all_report_candidates = list(report_rows.get((poc_id, chain_id), ()))
    report_candidates = [
        item for item in all_report_candidates
        if (not item[1].order.depends_on or poc.entry.work_order_id in item[1].order.depends_on)
    ]
    if not report_candidates and len(all_report_candidates) == 1:
        report_candidates = all_report_candidates
    if len(report_candidates) != 1:
        return FindingCandidate('PoC has no unique accepted final report mapping')
    report, report_entry = report_candidates[0]
    if _has_stale_upstream_packet(
        store,
        task_id,
        {
            chain_candidates[0].entry.work_order_id,
            poc.entry.work_order_id,
            report_entry.work_order_id,
        },
    ):
        return FindingCandidate('accepted upstream packet is stale due to withdrawn vulnerability')

    if report.get('auth_mode') != 'unauth_rce':
        return FindingCandidate('final report does not classify this PoC as unauth_rce')
    report_path = report.get('report_path', '')
    expected_report_path = f'reports/unauth_rce/{chain_id}/{poc_id}/analysis_report.md'
    if report_path != expected_report_path:
        return FindingCandidate('final report path is not the canonical finding report')

    family_id = chain.get('family_id', '')
    require_identifier(family_id, 'family_id')
    script_path = row.get('script_path', '')
    expected = f'poc/unauth_rce/{chain_id}/poc.py'
    if script_path != expected:
        return FindingCandidate(f'unsupported PoC script path {script_path!r}')
    script_ref = _delivery_artifact(poc.entry.delivery, script_path)
    if script_ref is None:
        return FindingCandidate('PoC bytes are missing from its accepted delivery')
    parent = PurePosixPath(script_path).parent
    repro_ref = _delivery_artifact(poc.entry.delivery, str(parent / 'repro.md'))
    evidence_ref = _delivery_artifact(poc.entry.delivery, str(parent / 'evidence.json'))
    final_report_ref = _delivery_artifact(report_entry.delivery, report_path)
    report_json_ref = _delivery_artifact(report_entry.delivery, 'report.json')
    if (repro_ref is None or evidence_ref is None or final_report_ref is None
            or report_json_ref is None):
        return FindingCandidate('complete PoC or final-report files are missing')
    report_scope = _consumed_artifact_scope(store, task_id, report_entry.order, report_entry.delivery)
    if not {script_ref['artifact_ref'], repro_ref['artifact_ref'],
            evidence_ref['artifact_ref']}.issubset(report_scope):
        return FindingCandidate('final report did not consume the selected PoC delivery bytes')

    chain_bundle, chain_issue = _resolve_chain_report_and_json(
        evidence=evidence,
        task_id=task_id,
        chain_delivery=chain_candidates[0].entry.delivery,
        family_id=family_id,
        chain_id=chain_id,
        chain_row=chain,
        poc_scope=poc_scope,
    )
    if chain_issue:
        return FindingCandidate(chain_issue)

    content = [
        ('poc.py', evidence.read_bytes(task_id, script_ref['artifact_ref'])),
        ('repro.md', evidence.read_bytes(task_id, repro_ref['artifact_ref'])),
        ('evidence.json', evidence.read_bytes(task_id, evidence_ref['artifact_ref'])),
        ('analysis_report.md', chain_bundle['doc_bytes']),
        ('chain.json', chain_bundle['json_bytes']),
        ('final_analysis_report.md', evidence.read_bytes(
            task_id, final_report_ref['artifact_ref'])),
    ]
    script_bytes = content[0][1]
    if not script_bytes:
        return FindingCandidate('PoC script is empty')
    script_sha256 = hashlib.sha256(script_bytes).hexdigest()
    if row.get('script_sha256', '').lower() != script_sha256:
        return FindingCandidate('PoC index hash does not match accepted script bytes')
    replay_issue = _validate_replay_evidence(
        evidence, task_id, content[2][1], poc_id=poc_id,
        chain_id=chain_id, script_sha256=script_sha256)
    if replay_issue:
        return FindingCandidate(replay_issue)
    content.append(('report.json', evidence.read_bytes(
        task_id, report_json_ref['artifact_ref'])))

    finding_path = _stage_and_publish(
        sessions_root=roots,
        product_id=product_id,
        task_id=task_id,
        relative=Path('unauth_rce') / chain_id / poc_id,
        content=content,
        manifest={
            'schema': FINDINGS_SCHEMA, 'product_id': product_id, 'task_id': task_id,
            'category': 'unauthenticated_remote_code_execution',
            'poc_id': poc_id, 'chain_id': chain_id, 'family_id': family_id,
            'auth_mode': 'unauth_rce',
            'source_delivery_ids': [
                chain_candidates[0].entry.delivery.get('delivery_id', ''),
                poc.entry.delivery.get('delivery_id', ''),
                report_entry.delivery.get('delivery_id', ''),
            ],
            'artifact_refs': {
                'poc': script_ref['artifact_ref'], 'repro': repro_ref['artifact_ref'],
                'poc_evidence': evidence_ref['artifact_ref'],
                'chain_report': chain_bundle['doc_ref'],
                'chain_json': chain_bundle['json_ref'],
                'final_report': final_report_ref['artifact_ref'],
            },
        },
    )
    return FindingCandidate(None, {
        'poc_id': poc_id, 'chain_id': chain_id, 'family_id': family_id,
        'auth_mode': 'unauth_rce', 'directory_path': finding_path,
        'poc_sha256': script_sha256,
        'source_delivery_ids': [
            chain_candidates[0].entry.delivery.get('delivery_id', ''),
            poc.entry.delivery.get('delivery_id', ''),
            report_entry.delivery.get('delivery_id', ''),
        ],
    })


def _is_remote_code_execution(value):
    value = re.sub(r'[^a-z0-9]+', '_', (value or '').lower()).strip('_')
    return value in {'remote_code_execution', 'unauth_rce', 'auth_rce', 'rce'}


def _validate_replay_evidence(evidence, task_id, data, *, poc_id, chain_id, script_sha256):
    try:
        document = json.loads(data.decode('utf-8'))
    except (UnicodeError, json.JSONDecodeError):
        return 'evidence.json is not valid JSON'
    if not isinstance(document, dict):
        return 'evidence.json is not an object'
    if document.get('poc_id') != poc_id or document.get('chain_id') != chain_id:
        return 'evidence.json identities do not match the PoC index'
    if document.get('auth_mode') != 'unauth_rce':
        return 'evidence.json does not assert unauth_rce'
    if document.get('stability_result') != '3_of_3':
        return 'evidence.json does not assert three successful replays'
    if document.get('poc_sha256', '').lower() != script_sha256:
        return 'evidence.json script hash does not match accepted bytes'
    replays = document.get('successful_replays')
    if not isinstance(replays, list) or len(replays) != 3:
        return 'evidence.json lacks exactly three successful replay records'
    run_ids = set()
    receipt_refs = set()
    fingerprints = set()
    for replay in replays:
        if not isinstance(replay, dict):
            return 'evidence.json replay records must be objects'
        run_id = replay.get('run_id', '')
        raw_reference = str(replay.get('server_evidence_ref', '') or '').strip()
        reference = raw_reference
        if reference and not evidence.exists(task_id, reference) and reference.startswith('ev:'):
            stripped_ref = reference[3:].strip()
            if stripped_ref and evidence.exists(task_id, stripped_ref):
                reference = stripped_ref
        fingerprint = replay.get('environment_fingerprint', '')
        if not run_id or run_id in run_ids:
            return 'evidence.json replay run_id is missing or duplicated'
        if not reference or reference in receipt_refs:
            return 'evidence.json replay receipt is missing or duplicated'
        if not evidence.exists(task_id, reference):
            return 'evidence.json replay cites a missing server evidence record'
        receipt_refs.add(reference)
        if not fingerprint:
            return 'evidence.json replay lacks an environment fingerprint'
        run_ids.add(run_id)
        fingerprints.add(fingerprint)
        if replay.get('chain_id') != chain_id:
            return 'evidence.json replay belongs to another chain'
        if replay.get('poc_sha256', '').lower() != script_sha256:
            return 'evidence.json replay hash does not match accepted PoC bytes'
        try:
            receipt = json.loads(evidence.read_bytes(task_id, reference).decode('utf-8'))
        except (UnicodeError, json.JSONDecodeError):
            return 'evidence.json replay receipt is not valid JSON'
        if not isinstance(receipt, dict):
            return 'evidence.json replay receipt is not an object'
        is_host_lab_run = (
            receipt.get('tool') == 'plumb_lab_run'
            or receipt.get('name') == 'plumb_lab_run'
            or receipt.get('operation') == 'run'
        )
        if is_host_lab_run:
            lab_res = receipt.get('result') if isinstance(receipt.get('result'), dict) else receipt
            if (
                lab_res.get('status') != 'succeeded'
                or lab_res.get('exit_code') != 0
                or not str(lab_res.get('stdout') or '').strip()
            ):
                return 'evidence.json replay host-observation receipt did not succeed with non-empty stdout'
        else:
            run_id_mismatch = ('run_id' in receipt and receipt.get('run_id', '') != run_id)
            if (receipt.get('success') not in (True, 'success', 'succeeded', 'confirmed')
                    or receipt.get('poc_sha256', '').lower() != script_sha256
                    or receipt.get('chain_id') != chain_id
                    or run_id_mismatch
                    or receipt.get('environment_fingerprint', '') != fingerprint
                    or not receipt.get('command_output')):
                return 'evidence.json replay receipt does not independently prove the accepted run'
    if len(fingerprints) != 1:
        return 'evidence.json replays do not share one environment fingerprint'
    return ''


def _stage_and_publish(*, sessions_root, product_id, task_id, relative, content, manifest):
    destination_parent = (sessions_root / DELIVERABLES_ROOT / product_id
                          / task_id / relative)
    package_parent = destination_parent.parent
    _mkdir_without_symlink(
        Path(DELIVERABLES_ROOT) / product_id / task_id / relative.parent, sessions_root)
    manifest_content = manifest
    files = [{'relative_path': path, 'sha256': hashlib.sha256(data).hexdigest(),
              'bytes': len(data)} for path, data in content]
    manifest_content = {**manifest, 'files': files}
    expected = [('manifest.json', _json_bytes(manifest_content)), *content]
    if destination_parent.exists():
        issue = _existing_package_matches(destination_parent, expected)
        if issue:
            raise ProductFindingsError(issue)
        return str(destination_parent.resolve())
    staging = Path(tempfile.mkdtemp(prefix='.staging-', dir=package_parent))
    try:
        for path, data in expected:
            output = staging / path
            if output.exists() or output.is_symlink():
                raise ProductFindingsError(f'unexpected staged file {path!r}')
            output.write_bytes(data)
            with output.open('rb') as stream:
                os.fsync(stream.fileno())
        if destination_parent.is_symlink():
            raise ProductFindingsError('finding destination cannot be a symbolic link')
        os.replace(staging, destination_parent)
        staging = None
    finally:
        if staging is not None:
            shutil.rmtree(staging, ignore_errors=True)
    return str(destination_parent.resolve())


def _existing_package_matches(destination, expected):
    if destination.is_symlink():
        return 'existing finding path is a symbolic link'
    existing_manifest = destination / 'manifest.json'
    if not existing_manifest.is_file() or existing_manifest.is_symlink():
        return 'existing finding package is incomplete or invalid'
    for path, data in expected:
        current = destination / path
        if current.is_symlink() or not current.is_file():
            return f'existing finding file {path!r} is missing or invalid'
        if current.read_bytes() != data:
            return f'existing finding file {path!r} has different bytes'
    return ''


def _mkdir_without_symlink(relative, root):
    current = root
    if current.exists() and current.is_symlink():
        raise ProductFindingsError('product deliverables root cannot be a symbolic link')
    current.mkdir(parents=True, exist_ok=True)
    for part in relative.parts:
        current = current / part
        if current.is_symlink():
            raise ProductFindingsError(f'deliverables path component {part!r} is a symbolic link')
        current.mkdir(parents=False, exist_ok=True)


def _delivery_artifact(delivery, relative_path):
    return next((row for row in delivery.get('artifacts', ())
                 if isinstance(row, dict) and row.get('relative_path') == relative_path
                 and row.get('artifact_ref')), None)


def _json_bytes(document):
    return json.dumps(document, ensure_ascii=False, indent=2, sort_keys=True).encode('utf-8')


def require_identifier(identifier, field='identifier'):
    if not _SAFE_ID.fullmatch(identifier if isinstance(identifier, str) else ''):
        raise ProductFindingsError(f'{field} must be a safe non-traversal identifier.')


def _publish_index(roots, result, *, locked=False):
    _mkdir_without_symlink(Path(DELIVERABLES_ROOT), roots)
    root = roots / DELIVERABLES_ROOT
    product_root = root / result['product_id']
    if locked:
        _publish_index_locked(result, root, product_root, roots)
        return
    with _catalog_lock(root):
        _publish_index_locked(result, root, product_root, roots)


def _publish_index_locked(result, root, product_root, sessions_root):
    task_index = {key: value for key, value in result.items() if key != 'findings'}
    task_index['findings'] = result['findings']
    _atomic_write(product_root / result['task_id'] / 'index.json',
                  _json_bytes(task_index), sessions_root)
    products = []
    product_paths = sorted({item for item in root.glob('*/')
                             if item.is_dir() and not item.is_symlink()})
    for product_path in product_paths:
        for task_path in sorted(product_path.glob('*/index.json')):
            if task_path.is_symlink() or task_path.parent.is_symlink():
                continue
            try:
                document = json.loads(task_path.read_text(encoding='utf-8'))
            except (OSError, json.JSONDecodeError):
                continue
            products.append({
                'product_id': document.get('product_id', product_path.name),
                'task_id': document.get('task_id'),
                'finding_count': document.get('finding_count', 0),
                'index_path': str(task_path.resolve()),
            })
    global_document = {
        'schema': 'plumb.product_findings.catalog/v2',
        'deliverables_root': str(root.resolve()),
        'product_count': len({row['product_id'] for row in products}),
        'finding_count': sum(row.get('finding_count', 0) for row in products),
        'products': products,
    }
    _atomic_write(root / 'index.json', _json_bytes(global_document), sessions_root)


class _catalog_lock:
    def __init__(self, root):
        self.root = root
        self.stream = None

    def __enter__(self):
        import fcntl
        self.root.mkdir(parents=True, exist_ok=True)
        lock_path = self.root / '.index.lock'
        if lock_path.is_symlink():
            raise ProductFindingsError('findings catalog lock cannot be a symbolic link')
        fd = os.open(lock_path, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
        self.stream = os.fdopen(fd, 'a+b')
        fcntl.flock(self.stream.fileno(), fcntl.LOCK_EX)
        return self

    def __exit__(self, exc_type, exc_value, traceback):
        import fcntl
        fcntl.flock(self.stream.fileno(), fcntl.LOCK_UN)
        self.stream.close()


def _atomic_write(path, content, root):
    _mkdir_without_symlink(path.parent.relative_to(root), root)
    fd, temporary = tempfile.mkstemp(prefix='.' + path.name + '.', dir=path.parent)
    try:
        with os.fdopen(fd, 'wb') as stream:
            stream.write(content)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
    finally:
        try:
            os.unlink(temporary)
        except FileNotFoundError:
            pass


def read_product_findings(store, task_id):
    """Read a previously materialized finding index; a run without findings is still visible."""
    task = store.load_task(task_id)
    if task is None:
        return {'schema': FINDINGS_SCHEMA, 'task_id': task_id, 'finding_count': 0,
                'findings': [], 'unpublished_rows': []}
    path = (Path(store.sessions_root) / DELIVERABLES_ROOT / task.record.product_id
            / task_id / 'index.json')
    if not path.is_file():
        return {'schema': FINDINGS_SCHEMA, 'task_id': task_id,
                'product_id': task.record.product_id, 'finding_count': 0,
                'findings': [], 'unpublished_rows': []}
    return json.loads(path.read_text(encoding='utf-8'))
