"""Current accepted report files, independently of Goal and strict finding publication."""

import json
import os
from pathlib import PurePosixPath
import posixpath
import re
import tempfile
from urllib.parse import unquote, urlsplit
from zipfile import ZipFile, ZipInfo, ZIP_DEFLATED

from plumb.kernel.product_findings import AcceptedDelivery, current_report_entries
from plumb.service.expert_deliveries import expert_deliveries
from plumb.service.source_reports import ArtifactNotFound
from plumb.service.stage_navigation import ENTRY, navigation_html


def stage_deliveries(store, task_id):
    task = store.load_task(task_id).record
    works = {row.record.work_order_id: row.record for row in store.list_work_orders(task_id)}
    replaced = {work.replacement_of for work in works.values() if work.replacement_of}
    packets = [body for _, body, _ in store._repo.list_collection('port_packets', task_id=task_id)]
    limited = _limited_permissions(store, task_id)
    stage_experts = ('report_writer', 'poc_author', 'chain_analyst')
    deliveries = expert_deliveries(store, task_id, expert_ids=stage_experts)
    reports = [AcceptedDelivery(works[row['work_order_id']], row) for row in deliveries
               if row['expert_id'] == 'report_writer' and row['accepted']]
    current_reports = {entry.delivery['delivery_id']
                       for entry in current_report_entries(store, task_id, reports)}
    rows = []
    for delivery in deliveries:
        if (not delivery['accepted'] or not delivery['artifacts']
                or delivery['work_order_id'] in replaced
                or delivery['expert_id'] not in stage_experts):
            continue
        work = works[delivery['work_order_id']]
        permission = limited.get(delivery['delivery_id'])
        if work.research_stage == 'host:limited_report' and not permission:
            continue
        if (not permission and delivery['expert_id'] == 'report_writer'
                and delivery['delivery_id'] not in current_reports):
            continue
        related = [p for p in packets if p.get('work_order_id') == delivery['work_order_id']]
        current = [p for p in related if p['status'] == 'accepted'
                   and p.get('delivery_id') == delivery['delivery_id']]
        if related and not current and not permission:
            continue
        directory = store.sessions_root / task.product_id / task_id / delivery['session_id']
        directory /= 'out-' + delivery['session_id']
        rows.append(_stage_row(delivery, directory, current, permission))
    return rows


def _stage_row(delivery, directory, packets, permission):
    expert_id = delivery['expert_id']
    if permission:
        title = '有限用途报告'
        scope = 'limited_report'
    elif expert_id == 'report_writer':
        title = '研究报告'
        scope = 'accepted_stage_materials'
    elif expert_id == 'chain_analyst':
        title = '攻击链验证材料（待 PoC 固化与独立双审）'
        scope = 'accepted_stage_chain_unverified_poc'
    else:
        title = 'PoC 材料'
        scope = 'accepted_stage_materials'
    return {**delivery, 'packet_ids': [p['packet_id'] for p in packets],
            'directory': str(directory.resolve()), 'title': title,
            'publication_scope': scope,
            'permission_id': permission or '',
            'artifacts': [{**a, 'path': str((directory / a['relative_path']).resolve())}
                          for a in delivery['artifacts']]}


def _limited_permissions(store, task_id):
    from plumb.kernel.limited_report import PURPOSE_CLOSURE_REPORT, current, requests, settlement

    permissions = {}
    for request in requests(store, task_id):
        if request.get('purpose') == PURPOSE_CLOSURE_REPORT:
            continue
        result = settlement(store, request)
        if result and result['state'] == 'accepted' and current(store, request):
            permissions[result['delivery_id']] = request['request_id']
    return permissions


def stage_report(store, evidence, task_id, *, materialize: bool = True):
    rows = stage_deliveries(store, task_id)
    directory = store.sessions_root / 'stage-deliveries' / 'v2' / task_id
    for row in rows:
        try:
            if materialize:
                path = _package(store, evidence, task_id, row)
            else:
                path = directory / (row['delivery_id'] + '.zip')
                if not path.exists():
                    continue
            row['archive_path'] = str(path.resolve())
            with ZipFile(path) as archive:
                manifest = json.loads(archive.read('_plumb/manifest.json'))
            row['package_issues'] = manifest['issues']
            row['navigation_entry'] = manifest['navigation_entry']
        except OSError as error:
            # A local export failure must not hide the accepted source files.
            row['package_error'] = str(error)
    return rows


def read_stage_package(store, evidence, task_id, delivery_id):
    row = next((row for row in stage_deliveries(store, task_id)
                if row['delivery_id'] == delivery_id), None)
    if row is None:
        raise ArtifactNotFound('该交付当前不具备阶段成果包发布资格。')
    path = _package(store, evidence, task_id, row)
    return path.name, path.read_bytes()


def _package(store, evidence, task_id, delivery):
    # Keep v1 downloads immutable while the new package adds a derived navigator.
    directory = store.sessions_root / 'stage-deliveries' / 'v2' / task_id
    destination = directory / (delivery['delivery_id'] + '.zip')
    if destination.exists():
        return destination
    files, issues = _package_files(store, evidence, task_id, delivery)
    manifest = {'schema': 'plumb.stage_delivery/v2', 'simulation': True,
                'task_id': task_id, 'delivery_id': delivery['delivery_id'],
                'purpose': delivery['publication_scope'], 'packet_ids': delivery['packet_ids'],
                'permission_id': delivery['permission_id'], 'navigation_entry': ENTRY,
                'files': [{k: v for k, v in row.items() if k != 'content'} for row in files],
                'issues': issues}
    directory.mkdir(parents=True, exist_ok=True)
    fd, name = tempfile.mkstemp(prefix='stage-', suffix='.zip', dir=directory)
    try:
        with os.fdopen(fd, 'wb') as stream, ZipFile(stream, 'w') as archive:
            for row in files:
                _zip_write(archive, row['package_path'], row['content'])
            _zip_write(archive, '_plumb/manifest.json',
                       json.dumps(manifest, ensure_ascii=False, indent=2).encode('utf-8'))
            _zip_write(archive, ENTRY, navigation_html(manifest))
        os.replace(name, destination)
    finally:
        if os.path.exists(name):
            os.unlink(name)
    return destination


def _zip_write(archive, path, content):
    # Fixed archive metadata makes repeated downloads of one Delivery identical.
    item = ZipInfo(path)
    item.compress_type = ZIP_DEFLATED
    archive.writestr(item, content)


def _package_files(store, evidence, task_id, delivery):
    sources = [(delivery, artifact) for artifact in delivery['artifacts']]
    work = store.load_work_order(delivery['work_order_id']).record
    consumed = set(work.inputs) | set(work.dependency_inputs)
    sources.extend(_consumed_artifacts(store, task_id, consumed, delivery['delivery_id']))
    is_limited = getattr(work, 'research_stage', '') == 'host:limited_report'
    selected, issues = _package_paths(sources, delivery['delivery_id'], archival_sources=is_limited)
    files = []
    for path, source, artifact in selected:
        files.append({'package_path': path, 'relative_path': artifact['relative_path'],
                      'artifact_ref': artifact['artifact_ref'], 'delivery_id': source['delivery_id'],
                      'expert_id': source['expert_id'],
                      'content': evidence.read_bytes(task_id, artifact['artifact_ref'])})
    issues.extend(_missing_links(files))
    return files, list(dict.fromkeys(issues))


def _consumed_artifacts(store, task_id, consumed, owner_id):
    # The report binds exact historical bytes; a later author attempt does not replace those refs.
    for stored in store.list_work_orders(task_id):
        work = stored.record
        for delivery in store.list_deliveries_for_work_order(work.work_order_id):
            if delivery['disposition'] != 'accepted' or delivery['delivery_id'] == owner_id:
                continue
            source = {'delivery_id': delivery['delivery_id'], 'expert_id': work.expert_id}
            yield from ((source, artifact) for artifact in delivery.get('artifacts', ())
                        if artifact['artifact_ref'] in consumed)


def _package_paths(sources, owner_id, *, archival_sources=False):
    groups = {}
    for source, artifact in sources:
        groups.setdefault(artifact['relative_path'], {})[artifact['artifact_ref']] = (source, artifact)
    selected, issues = [], []
    for path, entries in groups.items():
        owner = next((ref for ref, (source, _) in entries.items()
                      if source['delivery_id'] == owner_id), None)
        root_ref = owner or (next(iter(entries)) if len(entries) == 1 else None)
        for ref, (source, artifact) in entries.items():
            output = path
            if ref != root_ref or path.startswith('_plumb/'):
                output = f'_plumb/sources/{source["delivery_id"]}/{path}'
                # For host:limited_report snapshots, archiving historical consumed source files
                # under _plumb/sources/<del-id>/... is expected layout, not a packaging collision.
                if not (archival_sources and source['delivery_id'] != owner_id):
                    issues.append(f'同路径或保留目录中的原件另存为 {output}；未改写报告引用。')
            selected.append((output, source, artifact))
    return selected, issues


def _missing_links(files):
    paths = {row['package_path'] for row in files}
    issues = []
    for row in files:
        if not row['package_path'].endswith('.md'):
            continue
        for target in re.findall(r'\]\(([^\s)]+)(?:\s+"[^"]*")?\)', row['content'].decode('utf-8')):
            link = urlsplit(target)
            if link.scheme or link.netloc or not link.path:
                continue
            path = str(PurePosixPath(row['package_path']).parent / unquote(link.path))
            if posixpath.normpath(path) not in paths:
                issues.append(f'{row["package_path"]} 的引用 {target} 未在包内解析。')
    return issues
