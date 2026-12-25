"""Bilingual (EN / ZH) localization and Plumb Empiricism copy helpers.

Re-exports the zero-dependency runtime primitives from ``plumb.contracts.i18n`` so
``plumb.cli`` callers keep their existing import paths while ``plumb.service`` imports
directly from ``plumb.contracts.i18n`` with zero upward coupling.

The core brand primitive ``BRAND_SLOGAN`` ("Gravity doesn't hallucinate.") is intentionally kept
in English across both languages.
"""

from __future__ import annotations

from plumb.contracts.i18n import (
    configure_cli_lang,
    configure_tty_locale,
    configure_workspace_lang,
    current_lang,
    detect_locale_lang,
    is_en,
    normalize_lang,
    resolve_lang,
    restore_lang_state,
    set_lang,
    snapshot_lang_state,
    tr,
)

BRAND_SLOGAN = "Gravity doesn't hallucinate."

__all__ = [
    'BRAND_SLOGAN',
    'configure_cli_lang',
    'configure_tty_locale',
    'configure_workspace_lang',
    'current_lang',
    'detect_locale_lang',
    'human_owner_label',
    'is_en',
    'normalize_lang',
    'resolve_lang',
    'restore_lang_state',
    'set_lang',
    'snapshot_lang_state',
    'tr',
]


def human_owner_label(owner: str, *, lang: str | None = None) -> str:
    """Translate internal responsibility owner codes into clear operator-facing actions."""
    en_map = {
        'host_material_binding': 'Target Material Binding (check authorized read_roots / scope)',
        'host_coordinator': 'Plumb Coordinator (automatic scheduling)',
        'operator': 'You (run /continue or adjust task control)',
        'operator_external_input': 'You (press Shift+Tab on the top card to supply requested info)',
        'controller_config_admin': 'Local Config (update plumb.json, then run /continue)',
        'upstream_work_owner': 'Upstream Specialist Prerequisite',
    }
    zh_map = {
        'host_material_binding': '目标材料挂载（请核对授权目录或制品路径）',
        'host_coordinator': 'Plumb 统筹调度',
        'operator': '你（输入 /continue 或调整控制指令）',
        'operator_external_input': '你（按 Shift+Tab 在上方卡片补充外部信息）',
        'controller_config_admin': '本机配置（修改 plumb.json 后输入 /continue）',
        'upstream_work_owner': '前置专家步骤',
    }
    table = en_map if is_en(lang=lang) else zh_map
    return table.get(owner, owner)
