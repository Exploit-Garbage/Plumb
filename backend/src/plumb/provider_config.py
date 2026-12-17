"""Boot-time backend selection — <workspace>/providers.json picks the codex backend.

The unified file is the one place a deployment declares how tasks reach a model:

    {
      "provider": "custom",                      # 当前启用的后端;official = 官方 codex 登录
      "custom": {"base_url": ".../v1", "api_key_env": "...", "api_key": "...", "model": "..."},
      "other":  {"...同上..."},
      "official": {}
    }

Selection resolves into the existing ``PLUMB_CODEX_*`` environment contract
(``plumb.executor.provider.CodexProvider.from_env``), which keeps the executor and its
validation as the single execution semantics — this module is only a boot front-end, so
the file wins over stale environment variables, an absent file leaves the environment
untouched, and ``official`` clears the contract so codex falls back to its own login.
``_``-prefixed keys are documentation and ignored.
"""

import json
import os
from pathlib import Path

from plumb.executor.output_schema import (
    OUTPUT_SCHEMA_MODE_ENV,
    normalize_output_schema_mode,
)

PROVIDER_CONFIG_FILENAME = 'providers.json'
PROVIDER_ENV_CONTRACT = ('PLUMB_CODEX_PROVIDER', 'PLUMB_CODEX_BASE_URL',
                         'PLUMB_CODEX_API_KEY_ENV', 'PLUMB_CODEX_MODEL',
                         OUTPUT_SCHEMA_MODE_ENV)
OFFICIAL = 'official'


class ProviderConfigError(RuntimeError):
    """The unified provider file exists but cannot be honored as written."""


def read_provider_config(workspace) -> dict | None:
    """Return the parsed file mapping, or None when the deployment declares no backend file."""
    path = Path(workspace) / PROVIDER_CONFIG_FILENAME
    if not path.is_file():
        return None
    try:
        config = json.loads(path.read_text(encoding='utf-8'))
    except (OSError, json.JSONDecodeError) as error:
        raise ProviderConfigError(f'{path}: {error}') from error
    if not isinstance(config, dict):
        raise ProviderConfigError(f'{path}: top level must be a JSON object.')
    return config


def resolve_env_updates(config: dict) -> dict:
    """Pure projection of one provider file into PLUMB_CODEX_* updates.

    An absent/empty selection exports nothing; 'official' clears the contract; every
    other selection must name a section with base_url, api_key_env and model.
    """
    selected = config.get('provider')
    if not selected:
        return {}
    if not isinstance(selected, str):
        raise ProviderConfigError(f'"provider" must be a backend name string, got {selected!r}.')
    if selected == OFFICIAL:
        return {name: None for name in PROVIDER_ENV_CONTRACT}
    section = config.get(selected)
    if not isinstance(section, dict):
        raise ProviderConfigError(f'"provider" 选择了 {selected!r},但文件里没有 [{selected}] 段。')
    fields = {key: value for key, value in section.items() if not key.startswith('_')}
    for required in ('base_url', 'api_key_env', 'model'):
        if not fields.get(required):
            raise ProviderConfigError(f'[{selected}] 缺少必填字段 {required!r}。')
    updates = {
        'PLUMB_CODEX_PROVIDER': selected,
        'PLUMB_CODEX_BASE_URL': fields['base_url'],
        'PLUMB_CODEX_API_KEY_ENV': fields['api_key_env'],
        'PLUMB_CODEX_MODEL': fields['model'],
    }
    raw_mode = fields.get('output_schema_mode')
    if raw_mode is not None and raw_mode != '':
        try:
            updates[OUTPUT_SCHEMA_MODE_ENV] = normalize_output_schema_mode(raw_mode)
        except ValueError as error:
            raise ProviderConfigError(f'[{selected}] {error}') from error
    else:
        updates[OUTPUT_SCHEMA_MODE_ENV] = None
    api_key = fields.get('api_key')
    updates[fields['api_key_env']] = api_key if api_key else None
    return updates


def apply_provider_config(workspace, environ=None) -> None:
    """Apply the workspace's provider selection to the environment (or a copy passed in).

    Raises ProviderConfigError for a file that cannot be honored; a deployment without
    the file keeps whatever environment it already has.
    """
    config = read_provider_config(workspace)
    if config is None:
        return
    updates = resolve_env_updates(config)
    environ = os.environ if environ is None else environ
    for name, value in updates.items():
        if value is None:
            environ.pop(name, None)
        else:
            environ[name] = value