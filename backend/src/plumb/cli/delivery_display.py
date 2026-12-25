"""Show archived counts without publishing rejected files or inferring goal acceptance."""

from pathlib import PurePosixPath

from plumb.cli.i18n import is_en, tr


def delivery_text(rows):
    if not rows:
        return ''
    lines = []
    for row in rows:
        attempt = (
            tr(f'第 {row["attempt"]} 次尝试', f'attempt {row["attempt"]}')
            if row['attempt']
            else tr('尝试编号未记录', 'attempt unrecorded')
        )
        lines.append(tr(
            f'- {row["work_order_id"]} · {attempt}：归档记录 {row["archived_artifact_count"]} 份；{_state(row)}。',
            f'- {row["work_order_id"]} · {attempt}: {row["archived_artifact_count"]} archived artifact(s); {_state(row)}.',
        ))
    return tr('交付状态：\n', 'Delivery status:\n') + '\n'.join(lines)


def _state(row):
    if row['accepted']:
        return tr('交付已接纳', 'delivery accepted')
    if not row['current_attempt']:
        return (
            tr('较早尝试的交付记录，不能作为当前接纳结果', 'earlier attempt record, not current acceptance')
            if row['attempt']
            else tr('当前尝试归属未确认', 'current attempt ownership unconfirmed')
        )
    if row['disposition'] == 'review_required':
        return tr('待独立复核，交付尚未接纳', 'awaiting independent review, not yet accepted')
    if row['disposition'] == 'partial':
        return tr('部分交付，尚未接纳', 'partial delivery, not yet accepted')
    return tr('交付尚未接纳', 'delivery not yet accepted')


def _stage_delivery_block(header, rows, *, details=False):
    lines = [header]
    for row in rows:
        lines.append(tr(
            f'- {row["title"]} · {row["delivery_id"]} · {len(row["artifacts"])} 个文件',
            f'- {row["title"]} · {row["delivery_id"]} · {len(row["artifacts"])} file(s)',
        ))
        lines.append('  ' + row['directory'])
        if row.get('archive_path'):
            lines.append(tr('  成果包：', '  Archive: ') + row['archive_path'])
        if row.get('navigation_entry'):
            lines.append(tr('  解压后打开文件导航：', '  Entrypoint after extract: ') + row['navigation_entry'])
        if row.get('package_error'):
            lines.append(tr('  成果包生成失败：', '  Archive build failed: ') + row['package_error'])
        lines.extend('  ' + issue for issue in row.get('package_issues', ()))
        if details:
            lines.extend('  ' + artifact['path'] for artifact in row['artifacts'])
    return '\n'.join(lines)


def stage_delivery_text(rows, *, details=False):
    if not rows:
        return ''
    positive = [
        row for row in rows
        if row.get('publication_scope') not in ('limited_report', 'accepted_stage_chain_unverified_poc')
    ]
    chains = [
        row for row in rows
        if row.get('publication_scope') == 'accepted_stage_chain_unverified_poc'
    ]
    limited = [row for row in rows if row.get('publication_scope') == 'limited_report']
    blocks = []
    if positive:
        blocks.append(_stage_delivery_block(
            tr(
                '已有阶段成果（原 Goal 与严格发布另行验收）：',
                'Accepted stage artifacts (Original Goal & Strict Publication verified separately):',
            ),
            positive, details=details,
        ))
    if chains:
        blocks.append(_stage_delivery_block(
            tr(
                '已跑通攻击链材料（待 poc_author 固化标准 PoC 与独立双审，非最终 0day 交付）：',
                'Verified attack chain materials (pending poc_author standard PoC & independent dual review, not final 0-day export):',
            ),
            chains, details=details,
        ))
    if limited:
        blocks.append(_stage_delivery_block(
            tr(
                '受限阻塞快照（仅保存排障现场，不计入漏洞结论；原目标与正式报告另行独立验收）：',
                'Blocked state snapshot (saved for troubleshooting only; Goal & Formal Report are verified separately):',
            ),
            limited, details=details,
        ))
    return '\n\n'.join(blocks)


def publication_text(publication):
    if not publication or publication['status'] == 'not_evaluated':
        return ''
    labels_zh = {'outdated': '待按当前来源重新检查', 'failed': '发布失败',
                 'blocked': '发布条件未满足', 'empty': '没有符合严格出口的成果',
                 'partial': '部分已发布', 'published': '已发布'}
    labels_en = {'outdated': 'Needs re-evaluation against current sources', 'failed': 'Publication failed',
                 'blocked': 'Publication gate unmet', 'empty': 'No strict-export eligible findings',
                 'partial': 'Partially published', 'published': 'Published'}
    labels = labels_en if is_en() else labels_zh
    lines = [tr('严格成果发布：', 'Strict publication: ') + labels[publication['status']]]
    if publication.get('reason'):
        lines.append(publication['reason'])
    for diagnostic in publication.get('diagnostics', ()):
        label = ' / '.join(diagnostic[key] for key in ('poc_id', 'chain_id', 'code') if diagnostic.get(key))
        label = label or tr('发布检查', 'publication check')
        lines.append(tr(f'- {label}：{diagnostic["reason"]}', f'- {label}: {diagnostic["reason"]}'))
    return '\n'.join(lines)


def goal_check_text(goal):
    checks = [row for row in goal.get('verification_checks', ())
              if row.get('verdict') not in ('met', 'not_applicable')]
    if not checks:
        return ''
    sep = tr('：', ': ')
    return tr('本次验收未通过项：\n', 'Unmet verification checks:\n') + '\n'.join(
        f'- {row["item_id"]}{sep}{row["reason"]}' if 'item_id' in row
        else f'- {row["path"]}{sep}{row["message"]}' for row in checks)


def _ingest_zero_day_entry(collected, item):
    if not isinstance(item, dict):
        return
    raw_dir = str(item.get('directory_path') or '').strip().rstrip('/')
    if not raw_dir:
        return
    vul_name = str(
        item.get('vul_name') or PurePosixPath(raw_dir.replace('\\', '/')).name
    ).strip()
    collected[raw_dir] = {
        'directory_path': raw_dir,
        'vul_name': vul_name,
        'poc_sha256': str(item.get('poc_sha256') or ''),
    }


def _ingest_zero_day_container(collected, container):
    if isinstance(container, dict):
        inner = container.get('result') if isinstance(container.get('result'), dict) else container
        if 'finding_count' in inner and int(inner.get('finding_count') or 0) <= 0 and not inner.get('findings'):
            return
        if isinstance(inner.get('findings'), (list, tuple)):
            for row in inner['findings']:
                _ingest_zero_day_entry(collected, row)
        elif inner.get('directory_path'):
            _ingest_zero_day_entry(collected, inner)
    elif isinstance(container, (list, tuple)):
        for elem in container:
            if isinstance(elem, dict) and elem.get('kind') == 'zero_day_retracted':
                raw_dir = str(elem.get('directory_path') or '').strip().rstrip('/')
                collected.pop(raw_dir, None)
            else:
                _ingest_zero_day_container(collected, elem)


def extract_zero_day_findings(data) -> list[dict]:
    """Extract deduplicated active 0day findings from report/status dicts or task event streams."""
    if not isinstance(data, dict):
        return []
    collected: dict[str, dict] = {}

    scopes = (
        data,
        data.get('product_research') if isinstance(data.get('product_research'), dict) else None,
        data.get('research_summary') if isinstance(data.get('research_summary'), dict) else None,
        data.get('progress') if isinstance(data.get('progress'), dict) else None,
    )
    for scope in scopes:
        if not isinstance(scope, dict):
            continue
        for key in ('zero_day_outputs', 'zero_day_output', 'zero_day_exported'):
            if key in scope and scope[key] is not None:
                _ingest_zero_day_container(collected, scope[key])

    events = data.get('events')
    if isinstance(events, (list, tuple)):
        for ev in events:
            if not isinstance(ev, dict):
                continue
            ev_body = ev.get('payload') if isinstance(ev.get('payload'), dict) else ev
            if ev.get('kind') == 'zero_day_exported':
                _ingest_zero_day_container(collected, ev_body)
            elif ev.get('kind') == 'zero_day_retracted':
                raw_dir = str(ev_body.get('directory_path') or '').strip().rstrip('/')
                collected.pop(raw_dir, None)

    return list(collected.values())


def extract_retracted_zero_days(data) -> list[dict]:
    """Extract explicitly retracted 0day records from report/status event streams."""
    if not isinstance(data, dict):
        return []
    active_dirs = {item['directory_path'] for item in extract_zero_day_findings(data)}
    retracted: dict[str, dict] = {}
    events = data.get('events')
    if isinstance(events, (list, tuple)):
        for ev in events:
            if not isinstance(ev, dict) or ev.get('kind') != 'zero_day_retracted':
                continue
            ev_body = ev.get('payload') if isinstance(ev.get('payload'), dict) else ev
            raw_dir = str(ev_body.get('directory_path') or '').strip().rstrip('/')
            if not raw_dir or raw_dir in active_dirs:
                continue
            vul_name = str(
                ev_body.get('vul_name') or PurePosixPath(raw_dir.replace('\\', '/')).name
            ).strip()
            retracted[raw_dir] = {
                'directory_path': raw_dir,
                'vul_name': vul_name,
                'retracted_path': str(ev_body.get('retracted_path') or ''),
                'reason': str(ev_body.get('reason') or ''),
            }
    zd_container = data.get('zero_day_outputs')
    nested_retracted = zd_container.get('retracted') if isinstance(zd_container, dict) else ()
    for row in (*(data.get('retracted_zero_day_outputs') or ()), *(nested_retracted or ())):
        if isinstance(row, dict):
            raw_dir = str(row.get('directory_path') or '').strip().rstrip('/')
            if raw_dir and raw_dir not in active_dirs:
                retracted[raw_dir] = {
                    'directory_path': raw_dir,
                    'vul_name': str(row.get('vul_name') or PurePosixPath(raw_dir.replace('\\', '/')).name),
                    'retracted_path': str(row.get('retracted_path') or ''),
                    'reason': str(row.get('reason') or ''),
                }
    return list(retracted.values())


def zero_day_text(data) -> str:
    items = extract_zero_day_findings(data)
    if not items:
        return ''
    rows = [
        tr(
            f'- {row["directory_path"]}/（含 poc.py、{row["vul_name"]}.md、evidence/）',
            f'- {row["directory_path"]}/ (poc.py, {row["vul_name"]}.md, evidence/)',
        )
        for row in items
    ]
    return tr(
        f'已落盘 0day 成果（共 {len(items)} 项）：\n',
        f'Exported 0-day findings ({len(items)} total):\n',
    ) + '\n'.join(rows)
