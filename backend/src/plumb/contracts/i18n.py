"""Zero-dependency bilingual (EN / ZH) runtime localization primitives.

Lives in ``plumb.contracts`` so every layer (``service``, ``cli``, etc.) can localize
operator-facing messages without upward imports into ``plumb.cli``.

Language resolution order:
1. Explicit call argument or runtime override via ``set_lang('en' | 'zh')`` (``--lang`` / ``/lang``).
2. ``$PLUMB_LANG`` environment variable (``en*`` -> ``'en'``, ``zh*`` -> ``'zh'``).
3. Optional ``{"ui": {"lang": "en" | "zh"}}`` in ``<workspace>/plumb.json``.
4. Optional ``$PLUMB_AUTO_LOCALE=1`` inspecting ``$LC_ALL`` / ``$LC_MESSAGES`` / ``$LANG``.
5. Real interactive TTY locale configured by ``configure_tty_locale(is_tty=True)``:
   Chinese locales (``zh*`` / ``cn*``) map to ``'zh'``; every other non-Chinese TTY locale
   (``en_*``, ``de_*``, ``C.UTF-8``, ``POSIX``, empty) defaults to ``'en'``.
6. Programmatic non-TTY default ``'zh'`` (preserves backward compatibility for non-TTY tests).
"""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Mapping

_RUNTIME_LANG: str | None = None
_WORKSPACE_LANG: str | None = None
_TTY_LANG: str | None = None


def normalize_lang(raw: str | None) -> str | None:
    """Validate an explicit language setting (``--lang``, ``/lang``, ``$PLUMB_LANG``, ``ui.lang``)."""
    if not raw or not isinstance(raw, str):
        return None
    token = raw.strip().lower().replace('-', '_')
    if token.startswith('en'):
        return 'en'
    if token.startswith(('zh', 'cn')):
        return 'zh'
    return None


def detect_locale_lang(raw_locale: str | None) -> str:
    """Map an OS locale tag for real TTY auto-detection: Chinese -> ``'zh'``, everything else -> ``'en'``."""
    if raw_locale and isinstance(raw_locale, str):
        token = raw_locale.strip().lower().replace('-', '_')
        if token.startswith(('zh', 'cn')):
            return 'zh'
    return 'en'


def set_lang(lang: str | None) -> str:
    global _RUNTIME_LANG, _TTY_LANG
    _RUNTIME_LANG = normalize_lang(lang)
    if lang is None:
        _TTY_LANG = None
    return current_lang()


def snapshot_lang_state() -> tuple[str | None, str | None, str | None]:
    """Capture process-level language globals so embedded/repeated CLI calls can restore cleanly."""
    return (_RUNTIME_LANG, _WORKSPACE_LANG, _TTY_LANG)


def restore_lang_state(state: tuple[str | None, str | None, str | None]) -> None:
    """Restore a previously captured ``snapshot_lang_state()`` tuple."""
    global _RUNTIME_LANG, _WORKSPACE_LANG, _TTY_LANG
    _RUNTIME_LANG, _WORKSPACE_LANG, _TTY_LANG = state


def configure_cli_lang(
    *,
    explicit_lang: str | None,
    workspace: str | Path | None,
    is_tty: bool,
    env: Mapping[str, str] | None = None,
) -> str:
    """Initialize per-invocation CLI language state without leaking prior ``--lang`` overrides."""
    global _RUNTIME_LANG
    _RUNTIME_LANG = normalize_lang(explicit_lang)
    configure_workspace_lang(workspace)
    configure_tty_locale(is_tty=is_tty, env=env)
    return current_lang(env=env)


def configure_tty_locale(*, is_tty: bool, env: Mapping[str, str] | None = None) -> str | None:
    """Auto-detect ``$LC_ALL`` / ``$LC_MESSAGES`` / ``$LANG`` when attached to a real TTY.

    Non-TTY invocations explicitly reset ``_TTY_LANG = None`` so prior TTY calls in the same
    process never leak across programmatic invocations.
    """
    global _TTY_LANG
    if not is_tty:
        _TTY_LANG = None
        return None
    source = os.environ if env is None else env
    locale_tag = source.get('LC_ALL') or source.get('LC_MESSAGES') or source.get('LANG') or ''
    _TTY_LANG = detect_locale_lang(locale_tag)
    return _TTY_LANG


def _read_workspace_ui_lang(workspace: str | Path | None) -> str | None:
    if not workspace:
        return None
    cfg_path = Path(workspace) / 'plumb.json'
    try:
        if cfg_path.is_file():
            data = json.loads(cfg_path.read_text(encoding='utf-8'))
            if isinstance(data, dict) and isinstance(data.get('ui'), dict):
                raw_ui = data['ui'].get('language') or data['ui'].get('lang')
                return normalize_lang(raw_ui)
    except Exception:
        pass
    return None


def configure_workspace_lang(workspace: str | Path | None) -> str:
    """Cache ``ui.language`` / ``ui.lang`` from ``<workspace>/plumb.json`` once at startup (zero render I/O)."""
    global _WORKSPACE_LANG
    _WORKSPACE_LANG = _read_workspace_ui_lang(workspace)
    return current_lang()


def resolve_lang(
    *,
    lang: str | None = None,
    env: Mapping[str, str] | None = None,
    workspace: str | Path | None = None,
) -> str:
    explicit = normalize_lang(lang) or _RUNTIME_LANG
    if explicit:
        return explicit
    source = os.environ if env is None else env
    from_env = normalize_lang(source.get('PLUMB_LANG'))
    if from_env:
        return from_env
    if workspace is not None:
        from_cfg = _read_workspace_ui_lang(workspace)
        if from_cfg:
            return from_cfg
    elif _WORKSPACE_LANG:
        return _WORKSPACE_LANG
    if str(source.get('PLUMB_AUTO_LOCALE', '')).strip().lower() in ('1', 'true', 'yes'):
        locale_tag = source.get('LC_ALL') or source.get('LC_MESSAGES') or source.get('LANG') or ''
        return detect_locale_lang(locale_tag)
    if _TTY_LANG:
        return _TTY_LANG
    return 'zh'


def current_lang(*, env: Mapping[str, str] | None = None, workspace: str | Path | None = None) -> str:
    return resolve_lang(env=env, workspace=workspace)


def is_en(*, lang: str | None = None, env: Mapping[str, str] | None = None) -> bool:
    return resolve_lang(lang=lang, env=env) == 'en'


def tr(zh: str, en: str, *, lang: str | None = None, env: Mapping[str, str] | None = None) -> str:
    """Return ``en`` when resolved language is English, otherwise ``zh``."""
    return en if is_en(lang=lang, env=env) else zh
