"""Single source of truth for canonical Plumb workflow profiles and legacy aliases.

Lives in ``plumb.contracts`` with zero imports from ``workflow``, ``service``, or ``cli``
so CLI parsers, runtime configuration, service validation, and the DAG engine share one table.
"""

from __future__ import annotations

CANONICAL_WORKFLOW_PROFILES: tuple[str, ...] = (
    'full_closed_source_deploy',
    'whitebox_source_audit',
    'live_target_fast_verify',
    'verifier_only_blind_triage',
    'native_binary_firmware',
)

WORKFLOW_PROFILES: dict[str, dict[str, object]] = {
    'full_closed_source_deploy': {
        'summary': 'Closed-source package extraction, decompilation, deployment, and full DAG audit.',
        'requires_live_runtime': False,
    },
    'whitebox_source_audit': {
        'summary': 'Readable whitebox source tree audit starting directly at api_extractor.',
        'requires_live_runtime': False,
    },
    'live_target_fast_verify': {
        'summary': 'Fast surface and dynamic verification against a host-verified live target.',
        'requires_live_runtime': True,
    },
    'verifier_only_blind_triage': {
        'summary': 'Blind dynamic verification of imported static candidates against a host-verified live target.',
        'requires_live_runtime': True,
    },
    'native_binary_firmware': {
        'summary': 'Unpacked ELF/PE/firmware binary memory primitive and exploit architecture audit.',
        'requires_live_runtime': False,
    },
}

WORKFLOW_PROFILE_ALIASES: dict[str, str] = {
    'full_deep_audit': 'full_closed_source_deploy',
    'web_blackbox_fast': 'live_target_fast_verify',
}

WORKFLOW_PROFILE_CHOICES: tuple[str, ...] = (
    *CANONICAL_WORKFLOW_PROFILES,
    *WORKFLOW_PROFILE_ALIASES.keys(),
)


def normalize_workflow_profile(profile: str | None, *, allow_empty: bool = False) -> str:
    """Normalize ``profile`` (including legacy aliases) to one of the 5 canonical names.

    When ``allow_empty=True`` and ``profile`` is ``None`` or blank, returns ``''``.
    Otherwise blank/``None`` defaults to ``'full_closed_source_deploy'``.
    """
    if profile is None:
        return '' if allow_empty else 'full_closed_source_deploy'
    if not isinstance(profile, str):
        raise ValueError(f'Unsupported workflow_profile {profile!r}.')
    cleaned = profile.strip()
    if not cleaned:
        return '' if allow_empty else 'full_closed_source_deploy'
    canonical = WORKFLOW_PROFILE_ALIASES.get(cleaned, cleaned)
    if canonical not in WORKFLOW_PROFILES:
        raise ValueError(
            f'Unsupported workflow_profile {profile!r}; expected one of {sorted(WORKFLOW_PROFILES)}.'
        )
    return canonical
