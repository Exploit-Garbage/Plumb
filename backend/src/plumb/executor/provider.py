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
from plumb.executor.protocol_gateway import (
    LEGACY_KEYLESS_PLACEHOLDERS,
    SUPPORTED_PROTOCOLS,
    ensure_protocol_gateway,
)

_PROVIDER_ID = re.compile(r'[A-Za-z0-9][A-Za-z0-9_-]{0,63}')
_ENV_NAME = re.compile(r'[A-Za-z_][A-Za-z0-9_]*')
_BUILTIN_PROVIDERS = frozenset({'openai', 'ollama', 'lmstudio', 'amazon-bedrock'})
PROTOCOL_ENV = 'PLUMB_CODEX_PROTOCOL'
ALLOW_INSECURE_HTTP_ENV = 'PLUMB_CODEX_ALLOW_INSECURE_HTTP'
AUTH_MODE_ENV = 'PLUMB_CODEX_AUTH_MODE'
KEYLESS_TOKEN_ENV = 'PLUMB_CODEX_KEYLESS_TOKEN'
_CONFIG_ENV = ('PLUMB_CODEX_PROVIDER', 'PLUMB_CODEX_BASE_URL', 'PLUMB_CODEX_API_KEY_ENV',
               'PLUMB_CODEX_MODEL_CATALOG')


@dataclass(frozen=True, slots=True)
class CodexProvider:
    provider_id: str
    base_url: str
    api_key_env: str
    model_catalog_json: str | None = None
    output_schema_mode: str = DEFAULT_OUTPUT_SCHEMA_MODE
    protocol: str = 'responses'
    allow_insecure_http: bool = False
    auth_mode: str = 'env'

    def __post_init__(self):
        if not isinstance(self.provider_id, str) or not _PROVIDER_ID.fullmatch(self.provider_id):
            raise ValueError('Custom provider id must be a valid local identifier.')
        if self.protocol not in SUPPORTED_PROTOCOLS:
            raise ValueError(
                f'Unsupported model protocol {self.protocol!r}; expected one of {sorted(SUPPORTED_PROTOCOLS)}.'
            )
        if self.auth_mode not in ('env', 'none'):
            raise ValueError(f'Unsupported auth_mode {self.auth_mode!r}; expected "env" or "none".')
        _validate_base_url(self.base_url, allow_insecure_http=bool(self.allow_insecure_http))
        if self.auth_mode == 'none' and not self.allows_keyless():
            raise ValueError('auth_mode="none" is only permitted for local/LAN or authorized keyless providers.')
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

    @property
    def wire_provider_id(self) -> str:
        """Non-colliding Codex TOML provider identifier when user selects a reserved name like 'ollama'."""
        if self.provider_id.lower() in _BUILTIN_PROVIDERS:
            return f'custom_{self.provider_id}'
        return self.provider_id

    def wire_base_url(self, environ=None) -> str:
        """Return direct upstream URL for ``responses``, or a live loopback translation gateway URL."""
        if self.protocol == 'responses':
            from plumb.executor.gateway_translate import normalize_responses_wire_base_url

            return normalize_responses_wire_base_url(self.base_url)
        if self.auth_mode == 'none':
            api_key = ''
        else:
            active_env = os.environ if environ is None else environ
            raw_key = (active_env.get(self.api_key_env) or '').strip()
            api_key = '' if raw_key in LEGACY_KEYLESS_PLACEHOLDERS else raw_key
        return ensure_protocol_gateway(
            protocol=self.protocol,
            upstream_url=self.base_url,
            api_key=api_key,
            output_schema_mode=self.output_schema_mode,
        )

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
        protocol = (environ.get(PROTOCOL_ENV) or 'responses').strip() or 'responses'
        allow_http = str(environ.get(ALLOW_INSECURE_HTTP_ENV) or '').strip().lower() in ('1', 'true', 'yes')
        raw_auth_mode = (environ.get(AUTH_MODE_ENV) or 'env').strip().lower() or 'env'
        return cls(
            provider_id,
            base_url,
            api_key_env,
            catalog or None,
            output_schema_mode=output_schema_mode,
            protocol=protocol,
            allow_insecure_http=allow_http,
            auth_mode=raw_auth_mode,
        )

    def validate_for_run(self, model, environ=None):
        if not isinstance(model, str) or not model.strip():
            raise ValueError('A custom provider requires an explicit model.')
        if self.auth_mode == 'none' and self.allows_keyless():
            return
        environ = os.environ if environ is None else environ
        raw_key = environ.get(self.api_key_env, '').strip()
        if (not raw_key or raw_key in LEGACY_KEYLESS_PLACEHOLDERS) and not self.allows_keyless():
            raise ValueError('The configured provider API key environment variable is empty.')

    def allows_keyless(self) -> bool:
        return allows_keyless_provider(
            self.protocol,
            self.base_url,
            allow_insecure_http=bool(self.allow_insecure_http),
        )

    def config_overrides(self, environ=None) -> tuple[str, ...]:
        wire_id = self.wire_provider_id
        prefix = f'model_providers.{wire_id}'
        values = {
            'model_provider': wire_id,
            f'{prefix}.name': wire_id,
            f'{prefix}.base_url': self.wire_base_url(environ),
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


def _validate_base_url(value, *, allow_insecure_http: bool = False):
    message = 'Provider URL requires HTTPS or loopback/authorized HTTP, without credentials or fragment.'
    if (not isinstance(value, str) or any(char.isspace() or ord(char) < 32 for char in value)
            or any(char in value for char in '\\#')):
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
    if url.scheme == 'http' and not (_is_loopback_or_docker_gateway(host) or allow_insecure_http):
        raise ValueError(message)


def _is_loopback_or_docker_gateway(host):
    if host in ('localhost', 'host.docker.internal', 'gateway.docker.internal'):
        return True
    try:
        return ip_address(host).is_loopback
    except ValueError:
        return False


def _is_private_or_local_host(host: str) -> bool:
    low = (host or '').strip().lower()
    if _is_loopback_or_docker_gateway(low):
        return True
    if low.endswith(('.local', '.internal', '.lan')):
        return True
    try:
        addr = ip_address(low)
        return addr.is_loopback or addr.is_private or addr.is_link_local
    except ValueError:
        return False


def allows_keyless_provider(
    protocol: str,
    base_url: str,
    *,
    allow_insecure_http: bool = False,
    keyless: bool = False,
) -> bool:
    """Keyless local/LAN providers (Ollama/vLLM) are allowed on loopback, private LAN, or authorized HTTP."""
    if protocol not in ('chat_completions', 'anthropic_messages'):
        return False
    if allow_insecure_http:
        return True
    try:
        host = urlsplit(str(base_url or '')).hostname
    except ValueError:
        return False
    if not host:
        return False
    if keyless:
        return _is_private_or_local_host(host)
    return _is_private_or_local_host(host)
