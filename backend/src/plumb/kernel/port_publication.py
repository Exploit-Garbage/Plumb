"""Kernel Blackboard publication, positive-claim detection, and VulnLedger synchronization."""

from __future__ import annotations

from contextlib import contextmanager
import csv
import io
import json
from pathlib import PurePosixPath
from threading import local
from typing import Sequence

from plumb.contracts.io_registry import EXPERT_IO_REGISTRY, PortType
from plumb.kernel.port_bus import (
    PACKET_ACCEPTED,
    PACKET_PROVISIONAL,
    PORT_PACKETS,
    list_packets,
    publish_packet,
)
from plumb.kernel.port_gate import extract_packet_capabilities_and_meta
from plumb.kernel.vuln_ledger import VulnLedgerReducer

_REGISTRY_PRODUCER_EXPERTS = frozenset({
    'dynamic_prober',
    'bypass_tester',
    'review_attack_validator',
    'review_falsifier',
})
_ZERO_DAY_CLOSURE_EXPERTS = frozenset({
    'report_writer',
    'review_attack_validator',
    'report_compliance',
    'poc_author',
})
_DEFERRED_EXPORTS = local()
_SOURCES_CHANGED = 'Publication sources changed during export; a fresh publication result is required.'


def _active_deferred_queue() -> list | None:
    stack = getattr(_DEFERRED_EXPORTS, 'stack', None)
    return stack[-1] if stack else None


@contextmanager
def defer_port_disk_exports(store, evidence, ids):
    """Defer fsync-heavy registry/0day disk exports until after the primary DB transaction commits."""
    stack = getattr(_DEFERRED_EXPORTS, 'stack', None)
    if stack is None:
        stack = []
        _DEFERRED_EXPORTS.stack = stack
    is_outermost = not stack
    queue = [] if is_outermost else stack[-1]
    stack.append(queue)
    succeeded = False
    try:
        yield
        succeeded = True
    finally:
        stack.pop()
    if is_outermost and succeeded and queue:
        _flush_deferred_exports(store, evidence, ids, queue)


def _flush_deferred_exports(store, evidence, ids, queue: list) -> None:
    seen: set[tuple] = set()
    for kind, work, extra in queue:
        key = (kind, getattr(work, 'task_id', ''), getattr(work, 'work_order_id', ''),
               extra.get('product_id', ''), extra.get('epoch', 0))
        if key in seen:
            continue
        seen.add(key)
        if kind == 'vuln_registry':
            _materialize_and_publish_vuln_registry(
                store, evidence, ids, work,
                product_id=extra['product_id'], epoch=extra['epoch'],
            )
        elif kind == 'zero_day':
            _maybe_stream_export_zero_days(store, evidence, ids, work)


def has_port_bus(store, task_id: str) -> bool:
    """Return True when the task uses the Typed Port Blackboard."""
    if store is None or not hasattr(store, '_repo'):
        return False
    if bool(list_packets(store, task_id, include_inactive=True)):
        return True
    try:
        events = store.list_events(
            task_id,
            kinds=('dag_task_registered', 'product_research_registered', 'dag_port_bus_initialized'),
        )
    except Exception:
        return False
    return any(
        ev.get('regime') == 'DAG'
        or ev.get('kind') in ('dag_task_registered', 'dag_port_bus_initialized')
        for ev in events
    )


def current_dag_epoch(store, task_id: str) -> int:
    """Return the current Epoch number recorded for ``task_id`` (defaults to 1)."""
    if store is None or not hasattr(store, '_repo'):
        return 1
    loaded = store._repo.load('dag_epochs', task_id)
    if loaded is not None and isinstance(loaded[0], dict):
        return max(1, int(loaded[0].get('epoch', 1)))
    return 1


def has_positive_findings(
    expert_id: str,
    delivery,
    artifacts: Sequence[dict],
    evidence,
    task_id: str,
) -> bool:
    """Inspect submitted artifacts (or inline findings) to determine whether positive claims exist."""
    contract = EXPERT_IO_REGISTRY.get(expert_id)
    if not artifacts:
        return bool(getattr(delivery, 'findings', ()))

    raw_by_path: dict[str, bytes] = {}
    for item in artifacts:
        if not isinstance(item, dict) or not item.get('relative_path'):
            continue
        rel = str(item['relative_path']).strip().lstrip('/')
        try:
            if 'bytes_data' in item and isinstance(item['bytes_data'], (bytes, bytearray)):
                raw_by_path[rel] = bytes(item['bytes_data'])
            elif 'content' in item and isinstance(item['content'], (bytes, str)):
                val = item['content']
                raw_by_path[rel] = val if isinstance(val, bytes) else val.encode('utf-8')
            elif item.get('artifact_ref') and evidence is not None:
                raw_by_path[rel] = evidence.read_bytes(task_id, str(item['artifact_ref']))
        except Exception:
            continue

    # Check static candidate point bundles (excluding refuted / not_applicable point.json records)
    point_json_paths = [
        p for p in raw_by_path
        if len(PurePosixPath(p).parts) == 3
        and PurePosixPath(p).parts[0] == 'points'
        and PurePosixPath(p).parts[2] == 'point.json'
    ]
    if point_json_paths:
        for p in point_json_paths:
            try:
                pdoc = json.loads(raw_by_path[p].decode('utf-8'))
            except Exception:
                pdoc = {}
            if not isinstance(pdoc, dict) or str(pdoc.get('coverage_status') or '').strip().lower() not in (
                'refuted', 'not_applicable',
            ):
                return True

    if 'coverage_matrix.csv' in raw_by_path:
        for row in _csv_rows(raw_by_path['coverage_matrix.csv']):
            if row.get('result') == 'candidate':
                return True
        if contract is not None and any(
            s.port_type == PortType.STATIC_CANDIDATE_BUNDLE for s in contract.outputs
        ):
            return False

    if 'dynamic_verification_result.json' in raw_by_path:
        try:
            doc = json.loads(raw_by_path['dynamic_verification_result.json'].decode('utf-8'))
            items = doc.get('verified_vulnerabilities') or []
            return any(
                isinstance(it, dict) and it.get('verdict', 'exists') == 'exists'
                for it in items
            )
        except Exception:
            return False

    if 'verdict_index.csv' in raw_by_path:
        return any(r.get('verdict') == 'exists' for r in _csv_rows(raw_by_path['verdict_index.csv']))

    for csv_name in (
        'chain_index.csv',
        'aggregated_chain_index.csv',
        'poc_index.csv',
        'hardening_bypasses.csv',
        'verified_bypasses.csv',
        'bypass_plan_index.csv',
        'bypass_plans.csv',
        'hardcoded_credentials.csv',
        'credentials_secrets.csv',
        'harvested_materials.csv',
        'module_resolution_index.csv',
        'reclaim_index.csv',
        'fake_object_index.csv',
        'oracle_index.csv',
        'binary_exploit_index.csv',
    ):
        if csv_name in raw_by_path:
            rows = _csv_rows(raw_by_path[csv_name])
            if not rows:
                return False
            if csv_name in ('hardening_bypasses.csv', 'verified_bypasses.csv'):
                verdict_vals = [
                    str(r.get('verdict') or r.get('bypass_status') or r.get('status') or '').strip().lower()
                    for r in rows
                ]
                if any(verdict_vals) and all(
                    v in ('not_bypassed', 'refuted', 'no', 'failed') for v in verdict_vals if v
                ):
                    return False
            return True

    if 'evidence.json' in raw_by_path and 'poc.py' in raw_by_path:
        if not raw_by_path['poc.py'].strip() or not raw_by_path['evidence.json'].strip():
            return False
        try:
            ev_doc = json.loads(raw_by_path['evidence.json'].decode('utf-8'))
        except Exception:
            return False
        if isinstance(ev_doc, dict):
            if ev_doc.get('success') is False or ev_doc.get('auth_ready') is False:
                return False
            if str(ev_doc.get('status', '')).strip().lower() in ('failed', 'blocked', 'none', 'not_found'):
                return False
            return bool(ev_doc)
        if isinstance(ev_doc, list):
            return len(ev_doc) > 0

    for py_or_json in ('poc.py',):
        if py_or_json in raw_by_path and raw_by_path[py_or_json].strip():
            return True

    if contract is not None:
        for slot in contract.outputs:
            _caps, meta = extract_packet_capabilities_and_meta(
                expert_id, slot.name, artifacts, evidence, task_id,
            )
            for count_key in ('candidate_count', 'exists_count', 'chain_count', 'poc_count'):
                if count_key in meta:
                    return int(meta[count_key]) > 0

    return bool(getattr(delivery, 'findings', ()))


def publish_delivery_ports_and_ledger(
    store,
    evidence,
    ids,
    work,
    session_id: str,
    delivery_id: str,
    artifacts: Sequence[dict],
    *,
    provisional: bool = False,
) -> list[dict]:
    """Publish OutputSlot packets onto PortBus and reduce accepted verdicts into VulnLedger."""
    if (
        store is None
        or evidence is None
        or work is None
        or getattr(work, 'acceptance_scope', 'research') == 'delivery_repair'
    ):
        return []
    if getattr(work, 'exit_review_for', ''):
        return []
    contract = EXPERT_IO_REGISTRY.get(work.expert_id)
    if contract is None:
        return []

    task_stored = store.load_task(work.task_id)
    product_id = task_stored.record.product_id if task_stored is not None else ''
    epoch = current_dag_epoch(store, work.task_id)
    pkt_status = PACKET_PROVISIONAL if provisional else PACKET_ACCEPTED

    published_packets: list[dict] = []
    # Blocked-state host:limited_report snapshots (acceptance_effect=none) must never write or
    # supersede the formal singleton PortType.PRODUCT_REPORT_BUNDLE slot; they are tracked solely
    # via limited_report_settled and stage_deliveries limited permissions.
    skip_report_bundle = getattr(work, 'research_stage', '') == 'host:limited_report'
    if artifacts and contract.outputs:
        for slot in contract.outputs:
            if skip_report_bundle and slot.port_type == PortType.PRODUCT_REPORT_BUNDLE:
                continue
            caps, meta = extract_packet_capabilities_and_meta(
                work.expert_id, slot.name, artifacts, evidence, work.task_id,
            )
            if getattr(work, 'depends_on', ()):
                meta = {**meta, 'upstream_work_orders': list(work.depends_on)}
            pkt = publish_packet(
                store,
                task_id=work.task_id,
                port_type=slot.port_type,
                producer_expert_id=work.expert_id,
                work_order_id=work.work_order_id,
                artifacts=artifacts,
                capabilities=caps,
                summary_meta=meta,
                session_id=session_id,
                delivery_id=delivery_id,
                slot_name=slot.name,
                status=pkt_status,
                epoch=epoch,
            )
            published_packets.append(pkt)

    if not provisional and artifacts and not skip_report_bundle:
        VulnLedgerReducer.ingest_delivery(
            store,
            evidence,
            task_id=work.task_id,
            expert_id=work.expert_id,
            delivery_id=delivery_id,
            artifacts=artifacts,
            product_id=product_id,
        )
        from plumb.kernel.work_replacement import (
            reconcile_settled_env_work,
            reconcile_settled_prober_micro_batches,
        )

        reconcile_settled_prober_micro_batches(store, ids, work.task_id)
        if work.expert_id == 'deployment_engineer':
            reconcile_settled_env_work(store, ids, work.task_id)
        if work.expert_id in _REGISTRY_PRODUCER_EXPERTS and product_id:
            _schedule_vuln_registry(
                store, evidence, ids, work, product_id=product_id, epoch=epoch,
            )
    if not provisional:
        if not skip_report_bundle:
            _schedule_zero_day_export(store, evidence, ids, work)
        from plumb.kernel.material_input_state import reconcile_material_inputs

        reconcile_material_inputs(store, evidence, ids, work.task_id,
                                  reason='Accepted material publication changed the available inputs.')

    return published_packets


def _schedule_vuln_registry(store, evidence, ids, work, *, product_id: str, epoch: int) -> None:
    queue = _active_deferred_queue()
    if queue is not None:
        queue.append(('vuln_registry', work, {'product_id': product_id, 'epoch': epoch}))
        return
    _materialize_and_publish_vuln_registry(
        store, evidence, ids, work, product_id=product_id, epoch=epoch,
    )


def _schedule_zero_day_export(store, evidence, ids, work) -> None:
    queue = _active_deferred_queue()
    if queue is not None:
        queue.append(('zero_day', work, {}))
        return
    _maybe_stream_export_zero_days(store, evidence, ids, work)


def promote_provisional_packets(store, evidence, ids, source_work, delivery_id: str) -> None:
    """Upgrade any provisional PortPackets of ``source_work`` to accepted and sync VulnLedger."""
    if store is None or evidence is None or source_work is None:
        return
    accepted = next((row for row in reversed(store.list_deliveries_for_work_order(source_work.work_order_id))
        if row.get('disposition') == 'accepted'
        and delivery_id in (row['delivery_id'], row.get('source_delivery_id'))), None)
    if accepted is None:
        raise ValueError('Port promotion requires the exact accepted source Delivery.')
    delivery_id = accepted['delivery_id']
    with store.transaction() as tx:
        repo = tx._repo
        promoted_artifacts: list[dict] = []
        session_id = ''
        for rec_id, body, rev in repo.list_collection(PORT_PACKETS, task_id=source_work.task_id):
            if (
                body.get('work_order_id') == source_work.work_order_id
                and body.get('status') == PACKET_PROVISIONAL
                and body.get('delivery_id') in (accepted['delivery_id'], accepted.get('source_delivery_id'))
                and body.get('session_id') == accepted['session_id']
            ):
                updated = {**body, 'status': PACKET_ACCEPTED, 'delivery_id': delivery_id or body.get('delivery_id', '')}
                repo.save(PORT_PACKETS, rec_id, updated, rev)
                if not promoted_artifacts and body.get('artifacts'):
                    promoted_artifacts = list(body['artifacts'])
                session_id = session_id or str(body.get('session_id', ''))

    if not promoted_artifacts:
        promoted_artifacts = list(accepted.get('artifacts') or ())
        session_id = str(accepted['session_id'])

    if promoted_artifacts:
        publish_delivery_ports_and_ledger(
            store,
            evidence,
            ids,
            source_work,
            session_id,
            delivery_id,
            promoted_artifacts,
            provisional=False,
        )
    else:
        if getattr(source_work, 'research_stage', '') != 'host:limited_report':
            _schedule_zero_day_export(store, evidence, ids, source_work)


def _maybe_stream_export_zero_days(store, evidence, ids, work) -> None:
    """Publish after acceptance and retain a visible result for the evaluated sources."""
    if store is None or evidence is None or work is None:
        return
    expert_id = getattr(work, 'expert_id', '')
    task_id = getattr(work, 'task_id', '')
    if not task_id:
        return
    if expert_id not in _ZERO_DAY_CLOSURE_EXPERTS:
        if expert_id not in ('review_falsifier', 'dynamic_prober'):
            return
        if not store.list_events(task_id, kinds=('zero_day_exported',)):
            return
    export_and_record_zero_days(store, evidence, ids, task_id, work=work)


def export_and_record_zero_days(store, evidence, ids, task_id, *, work=None, record_empty=False):
    from plumb.kernel.product_findings import ProductFindingsError
    from plumb.kernel.publication_status import publication_source_basis, record_publication_diagnostic
    from plumb.kernel.zero_day_exporter import ZeroDayExportError, export_zero_day_outputs

    basis = publication_source_basis(store, task_id)
    try:
        export_res = export_zero_day_outputs(store=store, evidence=evidence, task_id=task_id)
    except Exception as error:
        record_publication_diagnostic(store, ids, task_id, basis, status='failed', reason=str(error),
                                      diagnostics=[{'code': type(error).__name__, 'reason': str(error)}],
                                      work=work)
        expected = (OSError, UnicodeError, json.JSONDecodeError, csv.Error,
                    ProductFindingsError, ZeroDayExportError)
        if not isinstance(error, expected):
            raise
        return
    record_publication_result(store, ids, task_id, basis, export_res, work=work, record_empty=record_empty)
    return export_res


def _export_pairs(events):
    active, retracted = set(), set()
    for event in events:
        if event['kind'] not in ('zero_day_exported', 'zero_day_retracted'):
            continue
        for item in event.get('findings') or ([event] if event.get('directory_path') else ()):
            pair = (item['directory_path'], item.get('poc_sha256', ''))
            if event['kind'] == 'zero_day_exported':
                active.add(pair)
                retracted.discard(pair)
            else:
                active.discard(pair)
                retracted.add(pair)
    return active, retracted


def _published_event(task_id, work, basis, result, item, diagnostics, *, outdated=False):
    status = 'outdated' if outdated else 'partial' if diagnostics else 'published'
    reason = _SOURCES_CHANGED if outdated else (
        'Some findings did not meet publication requirements.' if diagnostics else '')
    return {'kind': 'zero_day_exported', 'task_id': task_id,
            'work_order_id': work.work_order_id if work else '', 'expert_id': work.expert_id if work else '',
            **{key: item.get(key, '') for key in ('product_name', 'product_version', 'vul_name',
                                                 'chain_id', 'poc_id', 'directory_path', 'poc_sha256')},
            'output_root': result.get('output_root', ''), 'exported_count': 1,
            'publication_exported_count': result['exported_count'],
            'finding_count': result['finding_count'], 'findings': [item],
            'source_basis': basis, 'publication_status': status, 'reason': reason,
            'diagnostics': diagnostics, 'simulation': True}


def _retracted_event(task_id, work, basis, item):
    return {'kind': 'zero_day_retracted', 'task_id': task_id,
            'work_order_id': work.work_order_id if work else '', 'expert_id': work.expert_id if work else '',
            **{key: item.get(key, '') for key in ('vul_name', 'directory_path', 'retracted_path',
                                                 'poc_sha256', 'reason')},
            'source_basis': basis, 'simulation': True}


def record_publication_result(store, ids, task_id, basis, result, *, work=None, record_empty=False):
    from plumb.kernel.publication_status import (
        PUBLICATION_EVENTS, append_publication_event, export_diagnostics,
        has_publication_sources, latest_publication_result, publication_source_basis,
        record_publication_diagnostic,
    )

    diagnostics = export_diagnostics(result)
    with store.transaction() as transaction:
        # Disk export runs outside the acceptance transaction; late sources cannot inherit its success.
        current_basis = publication_source_basis(transaction, task_id)
        outdated = basis != current_basis
        if outdated:
            diagnostics.append({'code': 'publication_sources_changed', 'reason': _SOURCES_CHANGED,
                                'current_source_basis': current_basis})
        events = transaction.list_events(task_id, kinds=PUBLICATION_EVENTS)
        active, retracted = _export_pairs(events)
        for item in result.get('retracted_findings', ()):
            if (item['directory_path'], item.get('poc_sha256', '')) not in retracted:
                append_publication_event(transaction, ids, _retracted_event(task_id, work, basis, item))
        latest = latest_publication_result(events, basis)
        needs_result = (latest is None or latest['kind'] != 'zero_day_exported'
                        or latest.get('diagnostics', []) != diagnostics
                        or latest.get('publication_exported_count') != result['exported_count'])
        for item in result.get('findings', ()):
            pair = (item['directory_path'], item.get('poc_sha256', ''))
            if pair not in active or needs_result:
                append_publication_event(transaction, ids,
                    _published_event(task_id, work, basis, result, item, diagnostics, outdated=outdated))
                needs_result = False
        if not result['exported_count'] and (outdated or record_empty or has_publication_sources(basis)):
            reason = '; '.join(dict.fromkeys(row['reason'] for row in diagnostics))
            if not reason and not has_publication_sources(basis):
                reason = '本次检查没有可发布候选：已接纳的 chain/poc/report 作者来源尚未齐备。'
            record_publication_diagnostic(
                transaction, ids, task_id, basis,
                status='outdated' if outdated else 'blocked' if diagnostics else 'empty',
                reason=reason or 'No findings meet strict publication requirements.',
                diagnostics=diagnostics, work=work)


def _materialize_and_publish_vuln_registry(
    store,
    evidence,
    ids,
    work,
    *,
    product_id: str,
    epoch: int,
) -> None:
    from plumb.kernel.validated_vulnerability_registry import (
        REGISTRY_NAME,
        build_validated_vulnerability_registry,
        registry_path,
        write_validated_vulnerability_registry,
    )

    try:
        rows = build_validated_vulnerability_registry(store, evidence, product_id=product_id)
    except Exception:
        return
    receipt = write_validated_vulnerability_registry(
        rows, sessions_root=store.sessions_root, product_id=product_id,
    )
    csv_file = registry_path(store.sessions_root, product_id)
    raw_bytes = csv_file.read_bytes() if csv_file.is_file() else None
    ref_id = None
    if raw_bytes is not None:
        ref_id = f'vuln-registry-{work.task_id}-{ids.mint("ev") if ids is not None else "latest"}'
        evidence.put(work.task_id, ref_id, raw_bytes, kind='validated_vulnerability_registry')
    active_count = sum(1 for r in rows if r.get('row_state') == 'active')
    event_id = ids.mint('evt') if ids is not None else None
    with store.transaction() as tx:
        if event_id is not None:
            tx.append_event(event_id, {
                **receipt,
                'task_id': work.task_id,
                'work_order_id': work.work_order_id,
                'simulation': True,
            })
        if raw_bytes is not None and ref_id is not None:
            publish_packet(
                tx,
                task_id=work.task_id,
                port_type=PortType.VALIDATED_VULN_REGISTRY,
                producer_expert_id=work.expert_id,
                work_order_id=work.work_order_id,
                artifacts=[{
                    'relative_path': REGISTRY_NAME,
                    'artifact_ref': ref_id,
                    'bytes': len(raw_bytes),
                    'media_type': 'text/csv',
                }],
                summary_meta={
                    'row_count': len(rows),
                    'exists_count': active_count,
                    'active_row_count': active_count,
                },
                status=PACKET_ACCEPTED,
                epoch=epoch,
            )


def _csv_rows(raw: bytes) -> list[dict[str, str]]:
    try:
        return list(csv.DictReader(io.StringIO(raw.decode('utf-8'), newline='')))
    except Exception:
        return []
