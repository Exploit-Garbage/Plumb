"""A derived file navigator; expert reports and evidence remain byte-for-byte originals."""

from html import escape
from urllib.parse import quote

ENTRY = '_plumb/index.html'


def navigation_html(manifest):
    purpose = manifest.get('purpose')
    if purpose == 'limited_report':
        scope = '有限用途报告：仅交付已审查的受限报告，原 Goal 仍须独立验收。'
    elif purpose == 'accepted_stage_chain_unverified_poc':
        scope = '已跑通攻击链阶段材料：尚未经过 poc_author 3/3 固化与独立双审，不构成最终 0day 交付或原 Goal 验收。'
    else:
        scope = '已接纳的阶段材料；原 Goal、严格成果发布与清理状态分别验收。'
    rows = ''.join(_file_row(row) for row in manifest['files'])
    issues = ''.join(f'<li>{escape(issue)}</li>' for issue in manifest['issues'])
    body = f'''<!doctype html>
<html lang="zh-CN"><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>成果文件导航</title>
<style>body{{font:16px/1.6 system-ui;max-width:960px;margin:40px auto;padding:0 20px}}
table{{border-collapse:collapse;width:100%}}td,th{{text-align:left;padding:10px;border-bottom:1px solid #ddd}}
small{{display:block;color:#555;overflow-wrap:anywhere}}a{{overflow-wrap:anywhere}}</style>
<h1>成果文件导航</h1>
<p>仿真材料 · {escape(manifest['task_id'])} · {escape(manifest['delivery_id'])}</p>
<p>{scope}</p>
<p>本页由宿主生成，仅提供原件导航。原报告和证据内容未改写；同路径的不同版本分别列出。</p>
<h2>文件与来源</h2><table><thead><tr><th>文件</th><th>来源</th></tr></thead><tbody>{rows}</tbody></table>
<h2>链接与覆盖限制</h2>{'<ul>' + issues + '</ul>' if issues else '<p>未发现未解析的本地 Markdown 文件链接。</p>'}
<p><a href="manifest.json">查看原件映射清单</a></p></html>'''
    return body.encode('utf-8')


def _file_row(row):
    url = escape('../' + quote(row['package_path'], safe='/'), quote=True)
    return (f'<tr><td><a href="{url}">{escape(row["relative_path"])}</a>'
            f'<small>{escape(row["package_path"])}</small></td><td>'
            f'{escape(row["expert_id"])} · {escape(row["delivery_id"])}'
            f'<small>{escape(row["artifact_ref"])}</small></td></tr>')
