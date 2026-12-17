"""Explicit provider settings for the Codex runtime; credentials stay in its environment."""

import json
import os
import re
import stat
from dataclasses import dataclass
from ipaddress import ip_address
from pathlib import Path
from urllib.parse import urlsplit

from plumb.executor.base import ExecutorError
from plumb.executor.output_schema import (
    DEFAULT_OUTPUT_SCHEMA_MODE,
    OUTPUT_SCHEMA_MODE_ENV,
    normalize_output_schema_mode,
)

_PROVIDER_ID = re.compile(r'[A-Za-z0-9][A-Za-z0-9_-]{0,63}')
_ENV_NAME = re.compile(r'[A-Za-z_][A-Za-z0-9_]*')
_BUILTIN_PROVIDERS = frozenset({'openai', 'ollama', 'lmstudio', 'amazon-bedrock'})
_CONFIG_ENV = ('PLUMB_CODEX_PROVIDER', 'PLUMB_CODEX_BASE_URL', 'PLUMB_CODEX_API_KEY_ENV',
               'PLUMB_CODEX_MODEL_CATALOG')


@dataclass(frozen=True, slots=True)
class CodexProvider:
    provider_id: str
    base_url: str
    api_key_env: str
    model_catalog_json: str | None = None
    output_schema_mode: str = DEFAULT_OUTPUT_SCHEMA_MODE

    def __post_init__(self):
        if (not isinstance(self.provider_id, str) or not _PROVIDER_ID.fullmatch(self.provider_id)
                or self.provider_id.lower() in _BUILTIN_PROVIDERS):
            raise ValueError('Custom provider id must be a non-reserved local identifier.')
        _validate_base_url(self.base_url)
        if not isinstance(self.api_key_env, str) or not _ENV_NAME.fullmatch(self.api_key_env):
            raise ValueError('Provider API key setting must name an environment variable.')
        # Home selection is recorded and normalized, so it must never contain a credential.
        if self.api_key_env in ('HOME', 'CODEX_HOME'):
            raise ValueError('Provider API key variable must not be HOME or CODEX_HOME.')
        if self.model_catalog_json is not None:
            catalog = Path(self.model_catalog_json)
            if not catalog.is_absolute() or not catalog.is_file():
                raise ValueError('Model catalog must be an existing absolute local file.')
        normalize_output_schema_mode(self.output_schema_mode)

    @classmethod
    def from_env(cls, environ=None):
        environ = os.environ if environ is None else environ
        values = tuple(environ.get(name, '') for name in _CONFIG_ENV)
        if not any(values):
            return None
        provider_id, base_url, api_key_env, catalog = values
        if not all((provider_id, base_url, api_key_env)):
            raise ValueError('Set PLUMB_CODEX_PROVIDER, PLUMB_CODEX_BASE_URL, and '
                             'PLUMB_CODEX_API_KEY_ENV together.')
        output_schema_mode = normalize_output_schema_mode(environ.get(OUTPUT_SCHEMA_MODE_ENV))
        return cls(provider_id, base_url, api_key_env, catalog or None,
                   output_schema_mode=output_schema_mode)

    def validate_for_run(self, model, environ=None):
        if not isinstance(model, str) or not model.strip():
            raise ValueError('A custom provider requires an explicit model.')
        environ = os.environ if environ is None else environ
        if not environ.get(self.api_key_env, '').strip():
            raise ValueError('The configured provider API key environment variable is empty.')

    def config_overrides(self) -> tuple[str, ...]:
        prefix = f'model_providers.{self.provider_id}'
        values = {
            'model_provider': self.provider_id,
            f'{prefix}.name': self.provider_id,
            f'{prefix}.base_url': self.base_url,
            f'{prefix}.env_key': self.api_key_env,
            f'{prefix}.wire_api': 'responses',
            f'{prefix}.requires_openai_auth': False,
            f'{prefix}.supports_websockets': False,
            # Codex needs this variable for transport, but its shell tools must not receive it.
            'shell_environment_policy.exclude': [self.api_key_env],
        }
        if self.model_catalog_json is not None:
            values['model_catalog_json'] = self.model_catalog_json
        return tuple(f'{key}={json.dumps(value, ensure_ascii=False)}' for key, value in values.items())


def provider_catalog_identity(provider):
    if provider is None or provider.model_catalog_json is None:
        return {'configured': False}
    path = Path(provider.model_catalog_json)
    try:
        observed = path.stat()
    except OSError:
        raise _catalog_identity_error() from None
    if not stat.S_ISREG(observed.st_mode):
        raise _catalog_identity_error()
    # Keep the selected path, including a file symlink; do not inspect catalog contents.
    return {'path': str(path), 'mtime_ns': observed.st_mtime_ns, 'size': observed.st_size}


def _catalog_identity_error():
    return ExecutorError('executor_capability_unsupported: Provider model catalog identity is unreadable.',
        diagnostics={'error_kind': 'executor_capability_unsupported', 'capability_state': 'unreadable',
            'probe_failure_code': 'capability_identity_unreadable', 'process_started': False,
            'turn_start_attempted': False, 'retryable_startup': False, 'self_check_started': False})


def _validate_base_url(value):
    message = 'Provider URL requires HTTPS or loopback HTTP, without credentials, query, or fragment.'
    if (not isinstance(value, str) or any(char.isspace() or ord(char) < 32 for char in value)
            or any(char in value for char in '\\?#')):
        raise ValueError(message)
    try:
        url = urlsplit(value)
        port = url.port
        host = url.hostname
    except ValueError:
        raise ValueError(message) from None
    if (url.scheme not in ('http', 'https') or not host or url.username is not None
            or url.password is not None or port == 0):
        raise ValueError(message)
    if url.scheme == 'http' and not _is_loopback(host):
        raise ValueError(message)


def _is_loopback(host):
    if host == 'localhost':
        return True
    try:
        return ip_address(host).is_loopback
    except ValueError:
        return False
