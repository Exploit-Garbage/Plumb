"""Reusable terminal authorization; prompts never supply filesystem or execution grants."""

import json
import shlex
from copy import deepcopy
from pathlib import Path
from tempfile import NamedTemporaryFile

from plumb.contracts.i18n import tr
from plumb.contracts.terminal_settings import (
    DEFAULT_BUDGET,
    TerminalSettings,
    _LOCAL_SCOPE_PREFIX,
)
from plumb.contracts.workflow_profiles import normalize_workflow_profile

__all__ = [
    'DEFAULT_BUDGET',
    'TerminalSettings',
    'configure',
    'load_settings',
    'save_settings',
]


def load_settings(path) -> TerminalSettings:
    return TerminalSettings.from_dict(json.loads(Path(path).read_text(encoding='utf-8')))


def save_settings(path, settings: TerminalSettings):
    _save_json(path, settings.as_dict())


def _save_json(path, body):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    # Replace the whole profile only after writing it, so an interrupted edit keeps the old grant.
    with NamedTemporaryFile(mode='w', encoding='utf-8', dir=path.parent, delete=False) as stream:
        temporary = Path(stream.name)
        json.dump(body, stream, ensure_ascii=False, indent=2)
        stream.write('\n')
    temporary.replace(path)


def configure(
    path,
    *,
    ask,
    out,
    current=None,
    cwd=None,
    goal_mode=False,
    default_workflow_profile: str = '',
) -> TerminalSettings:
    path = Path(path)
    current = current if current is not None else (load_settings(path) if path.exists() else None)
    if current is not None and current.deployment is not None:
        print(tr(
            '当前配置含部署授权，保持原合同；请用 --contract 指定更新后的完整合同。',
            'Current config includes a deployment contract; keeping existing grant (use --contract to replace it).',
        ), file=out)
        return current
    cwd = Path.cwd() if cwd is None else Path(cwd).resolve()
    defaults = current.read_roots if current is not None else (str(cwd.resolve()),)
    print(tr(
        '每个新研究使用明确授权；同一会话中的补充不会扩大范围。',
        'Each new research task uses an explicit grant; follow-ups in the same conversation do not widen scope.',
    ), file=out)
    print(tr(
        '仅授权读取你明确选择的本地路径；prompt 中出现其他路径不会扩大权限。',
        'Only the local paths you explicitly authorize are readable; paths mentioned in prompts do not expand access.',
    ), file=out)
    print(tr(
        '持续记录已观察用量；缺少的 token 或账单仍为 unknown。',
        'Observed usage is recorded continuously; unreported tokens or billing remain unknown.',
    ), file=out)
    print(tr(
        '配置本身不调用模型；已提交的 prompt 将在保存后运行。',
        'Configuration does not call any model; submitted prompts run after saving.',
    ), file=out)
    roots_text = ask(tr(
        f'授权读取路径（多路径用空格分隔，含空格的路径加引号）[{shlex.join(defaults)}]: ',
        f'Authorized read roots (space-separated; quote paths with spaces) [{shlex.join(defaults)}]: ',
    ))
    roots = _configured_roots(roots_text, defaults, cwd)
    scope = current.scope if current is not None else ''
    if not scope or scope.startswith(_LOCAL_SCOPE_PREFIX):
        scope = _LOCAL_SCOPE_PREFIX + ', '.join(roots)
    explicit_default_wp = normalize_workflow_profile(default_workflow_profile, allow_empty=True) if default_workflow_profile else ''
    effective_wp = explicit_default_wp or (current.workflow_profile if current is not None else '')
    settings = TerminalSettings(
        scope=scope, read_roots=roots,
        artifacts=current.artifacts if current is not None else (),
        regime=current.regime if current is not None else 'C',
        max_cycles=current.max_cycles if current is not None else 1,
        lab_observation=current.lab_observation if current is not None else None,
        workflow_profile=effective_wp,
    )
    path = _save_configured_settings(path, settings)
    print(tr(f'范围描述：{settings.scope}', f'Scope: {settings.scope}'), file=out)
    print(tr('实际授权读取：', 'Authorized read roots: ') + shlex.join(settings.read_roots), file=out)
    print(tr(f'终端授权已保存：{path}', f'Terminal authorization saved: {path}'), file=out)
    return settings


def _save_configured_settings(path, settings):
    unified = path.parent / 'plumb.json'
    if unified.exists() and not settings.artifacts:
        body = json.loads(unified.read_text(encoding='utf-8'))
        body.setdefault('research', {}).update(scope=settings.scope, read_roots=list(settings.read_roots))
        if settings.lab_observation is not None:
            body['research']['lab_observation'] = deepcopy(settings.lab_observation)
        else:
            body['research'].pop('lab_observation', None)
        if getattr(settings, 'workflow_profile', ''):
            body['research']['workflow_profile'] = settings.workflow_profile
        _save_json(unified, body)
        return unified
    save_settings(path, settings)
    return path


def _configured_roots(text, defaults, cwd):
    if not text.strip():
        return defaults
    paths = [Path(value).expanduser() for value in shlex.split(text)]
    return tuple(str(path if path.is_absolute() else cwd / path) for path in paths)
