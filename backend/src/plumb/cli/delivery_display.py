"""Show archived counts without publishing rejected files or inferring goal acceptance."""

from pathlib import PurePosixPath


def delivery_text(rows):
    if not rows:
        return ''
    lines = []
    for row in rows:
        attempt = f'第 {row["attempt"]} 次尝试' if row['attempt'] else '尝试编号未记录'
        lines.append(f'- {row["work_order_id"]} · {attempt}：'
                     f'归档记录 {row["archived_artifact_count"]} 份；{_state(row)}。')
    return '交付状态：\n' + '\n'.join(lines)


def _state(row):
    if row['accepted']:
        return '交付已接纳'
    if not row['current_attempt']:
        return '较早尝试的交付记录，不能作为当前接纳结果' if row['attempt'] else '当前尝试归属未确认'
    if row['disposition'] == 'review_required':
        return '待独立复核，交付尚未接纳'
    if row['disposition'] == 'partial':
        return '部分交付，尚未接纳'
    return '交付尚未接纳'


def _stage_delivery_block(header, rows, *, details=False):
    lines = [header]
    for row in rows:
        lines.append(f'- {row["title"]} · {row["delivery_id"]} · {len(row["artifacts"])} 个文件')
        lines.append('  ' + row['directory'])
        if row.get('archive_path'):
            lines.append('  成果包：' + row['archive_path'])
        if row.get('navigation_entry'):
            lines.append('  解压后打开文件导航：' + row['navigation_entry'])
        if row.get('package_error'):
            lines.append('  成果包生成失败：' + row['package_error'])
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
            '已有阶段成果（原 Goal 与严格发布另行验收）：', positive, details=details,
        ))
    if chains:
        blocks.append(_stage_delivery_block(
            '已跑通攻击链材料（待 poc_author 固化标准 PoC 与独立双审，非最终 0day 交付）：',
            chains, details=details,
        ))
    if limited:
        blocks.append(_stage_delivery_block(
            '受限阻塞快照（仅记录阻塞现场，acceptance_effect=none；原 Goal 与正式报告另行验收）：',
            limited, details=details,
        ))
    return '\n\n'.join(blocks)


def publication_text(publication):
    if not publication or publication['status'] == 'not_evaluated':
        return ''
    labels = {'outdated': '待按当前来源重新检查', 'failed': '发布失败',
              'blocked': '发布条件未满足', 'empty': '没有符合严格出口的成果',
              'partial': '部分已发布', 'published': '已发布'}
    lines = ['严格成果发布：' + labels[publication['status']]]
    if publication.get('reason'):
        lines.append(publication['reason'])
    for diagnostic in publication.get('diagnostics', ()):
        label = ' / '.join(diagnostic[key] for key in ('poc_id', 'chain_id', 'code') if diagnostic.get(key))
        label = label or '发布检查'
        lines.append(f'- {label}：{diagnostic["reason"]}')
    return '\n'.join(lines)


def goal_check_text(goal):
    checks = [row for row in goal.get('verification_checks', ())
              if row.get('verdict') not in ('met', 'not_applicable')]
    if not checks:
        return ''
    return '本次验收未通过项：\n' + '\n'.join(
        f'- {row["item_id"]}：{row["reason"]}' if 'item_id' in row
        else f'- {row["path"]}：{row["message"]}' for row in checks)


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
            if ev.get('kind') == 'zero_day_exported':
                _ingest_zero_day_container(collected, ev)
            elif ev.get('kind') == 'zero_day_retracted':
                raw_dir = str(ev.get('directory_path') or '').strip().rstrip('/')
                collected.pop(raw_dir, None)

    return list(collected.values())


def zero_day_text(data) -> str:
    items = extract_zero_day_findings(data)
    if not items:
        return ''
    rows = [
        f'- {row["directory_path"]}/（含 poc.py、{row["vul_name"]}.md、evidence/）'
        for row in items
    ]
    return f'已落盘 0day 成果（共 {len(items)} 项）：\n' + '\n'.join(rows)
