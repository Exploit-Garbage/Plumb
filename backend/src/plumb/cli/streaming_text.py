"""Read-only previews of received JSON string prefixes; never a delivery parser."""

import re

from plumb.cli.i18n import tr
from plumb.contracts.json_preview import string_prefixes

_OPEN_BRACE_NEXT = re.compile(r'\s*(?:"|$)')


def object_start(text):
    text = text.lstrip('\ufeff \t\r\n')
    if text.startswith('{'):
        return text, 0
    quoted, escaped, brackets, outer = False, False, 0, 0
    for position, character in enumerate(text):
        if escaped:
            escaped = False
        elif quoted and character == '\\':
            escaped = True
        elif character == '"':
            quoted = not quoted
        elif not quoted:
            if character == '[':
                outer = position if not brackets else outer
                brackets += 1
            elif character == ']':
                brackets = max(0, brackets - 1)
            elif character == '{' and _OPEN_BRACE_NEXT.match(text, position + 1):
                return text, outer if brackets else position
    return text, None


def without_fence(text):
    text = text.lstrip('\ufeff \t\r\n')
    text = re.sub(r'(?m)^\s*`{1,3}(?:j(?:s(?:o(?:n)?)?)?)?\s*$', '', text)
    text = re.sub(r'```(?:json)?', '', text, flags=re.IGNORECASE)
    return text.strip().lstrip('\ufeff').strip().rstrip('`').rstrip()


def fragments(text):
    """Stable field identities let the terminal append deltas without rewriting earlier rows."""
    for path, value in string_prefixes(text):
        if path == ('progress_narrative',):
            yield path, tr('Lead 提议（是否执行以宿主接纳结果为准）：', 'Lead proposal (subject to host admission): ') + value
        elif len(path) == 2 and path[0] in ('findings', 'open_items') and isinstance(path[1], int):
            title = tr('观察', 'Observation') if path[0] == 'findings' else tr('未决', 'Open')
            yield path, tr(f'- {title}：{value}', f'- {title}: {value}')
        elif len(path) == 3 and path[0] == 'next_work_orders' and isinstance(path[1], int):
            if path[2] == 'goal':
                yield path, '- ' + value
            elif path[2] == 'profile_id':
                yield path, tr('计划调用专家：', 'Planned specialist: ') + value


def body_fragments(body):
    """Project settled parsed objects with the same field identities as streaming fragments."""
    if not isinstance(body, dict):
        return
    for key, value in body.items():
        if key == 'progress_narrative' and isinstance(value, str):
            yield ('progress_narrative',), tr('Lead 提议（是否执行以宿主接纳结果为准）：', 'Lead proposal (subject to host admission): ') + value
        elif key in ('findings', 'open_items') and isinstance(value, list):
            title = tr('观察', 'Observation') if key == 'findings' else tr('未决', 'Open')
            for index, item in enumerate(value):
                if isinstance(item, str):
                    yield (key, index), tr(f'- {title}：{item}', f'- {title}: {item}')
        elif key == 'next_work_orders' and isinstance(value, list):
            for index, row in enumerate(value):
                if not isinstance(row, dict):
                    continue
                for sub_key, sub_value in row.items():
                    if not isinstance(sub_value, str):
                        continue
                    if sub_key == 'goal':
                        yield ('next_work_orders', index, 'goal'), '- ' + sub_value
                    elif sub_key == 'profile_id':
                        yield ('next_work_orders', index, 'profile_id'), tr('计划调用专家：', 'Planned specialist: ') + sub_value


def preview(text):
    parts = [value for _, value in fragments(text)]
    return '\n\n'.join(parts) or tr('正在生成回复…', 'Generating reply…')
