"""Workspace model settings shared by the onboarding form and its live probe."""

from __future__ import annotations

from dataclasses import dataclass, field
from ipaddress import ip_address
import json
import os
from pathlib import Path
import re
from tempfile import NamedTemporaryFile
from urllib.parse import urlsplit

from plumb.cli.i18n import tr
from plumb.executor.gateway_translate import infer_default_protocol
from plumb.executor.provider import (
    KEYLESS_TOKEN_ENV,
    LEGACY_KEYLESS_PLACEHOLDERS,
    SUPPORTED_PROTOCOLS,
    allows_keyless_provider,
)
from plumb.runtime_config import provider_auth_mode
from plumb.runtime_env import source_environ
from plumb.runtime_secrets import RuntimeConfigError, Secret

_DEFAULT_ENV = 'PLUMB_MODEL_API_KEY'


def _has_real_key(value: str | None) -> bool:
    return bool(value and value.strip() and value.strip() not in LEGACY_KEYLESS_PLACEHOLDERS)


@dataclass(frozen=True)
class EndpointSpec:
    base_url: str
    model: str
    protocol: str
    auth_mode: str = 'env'
    allow_insecure_http: bool = False
    api_key_env: str = _DEFAULT_ENV
    _credential: Secret | None = field(default=None, repr=False, compare=False)

    @property
    def keyless(self) -> bool:
        return self.auth_mode == 'none'

    def fingerprint(self) -> tuple[str, str, str, str]:
        return (self.base_url.rstrip('/'), self.model, self.protocol, self.auth_mode)

    @classmethod
    def from_provider(cls, data: dict, *, environ=None) -> EndpointSpec:
        destination = data.get('api_key_env') or _DEFAULT_ENV
        source_env = data.get('source_env', destination)
        source = data.get('api_key', {'env': source_env} if source_env else '')
        return cls(
            base_url=data.get('base_url') or '',
            model=data.get('model') or '',
            protocol=data.get('protocol') or 'responses',
            auth_mode=provider_auth_mode(data, environ),
            allow_insecure_http=bool(data.get('allow_insecure_http')),
            api_key_env=destination,
            _credential=Secret(source),
        )

    @property
    def source_env(self) -> str | None:
        if self._credential is None:
            return self.api_key_env
        source = self._credential.source
        return source.get('env') if isinstance(source, dict) else None

    def resolve_key(self, environ) -> str:
        if self.keyless:
            return ''
        # api_key_env is the runtime destination. Only an omitted source defaults to that name.
        secret = self._credential or Secret({'env': self.api_key_env})
        value = secret.resolve(environ).strip()
        if not _has_real_key(value):
            raise RuntimeConfigError('The configured credential is empty or unavailable.')
        return value

    def as_dict(self) -> dict:
        # A form may be cached and rendered. File paths and inline values stay in the workspace.
        return {
            'base_url': self.base_url,
            'model': self.model,
            'protocol': self.protocol,
            'auth_mode': self.auth_mode,
            'keyless': self.keyless,
            'allow_insecure_http': self.allow_insecure_http,
            'api_key_env': self.api_key_env,
            'source_env': self.source_env,
            'fingerprint': self.fingerprint(),
        }


def is_local_or_private_host(host: str | None) -> bool:
    if not host:
        return False
    lower = host.strip().lower()
    if lower in ('localhost', 'host.docker.internal', 'gateway.docker.internal') or lower.endswith('.local'):
        return True
    try:
        addr = ip_address(lower)
        return bool(addr.is_loopback or addr.is_private or addr.is_link_local)
    except ValueError:
        return False


def atomic_update_plumb_json(ws: Path, mutator) -> Path:
    ws.mkdir(parents=True, exist_ok=True)
    cfg_path = ws / 'plumb.json'
    cfg = json.loads(cfg_path.read_text(encoding='utf-8')) if cfg_path.is_file() else {}
    if not isinstance(cfg, dict):
        cfg = {}
    mutator(cfg)
    with NamedTemporaryFile(mode='w', encoding='utf-8', dir=ws, prefix='.plumb-json-', delete=False) as fh:
        tmp_path = Path(fh.name)
        json.dump(cfg, fh, ensure_ascii=False, indent=2)
        fh.write('\n')
    try:
        os.chmod(tmp_path, 0o600)
        tmp_path.replace(cfg_path)
    except BaseException:
        tmp_path.unlink(missing_ok=True)
        raise
    return cfg_path


def _workspace_models(workspace: str | Path | None) -> dict:
    if not workspace:
        return {}
    try:
        config = json.loads((Path(workspace) / 'plumb.json').read_text(encoding='utf-8'))
    except (OSError, UnicodeError, json.JSONDecodeError):
        return {}
    models = config.get('models') if isinstance(config, dict) else None
    return models if isinstance(models, dict) else {}


def _provider(models: dict, name: str) -> dict | None:
    providers = models.get('providers')
    spec = providers.get(name) if isinstance(providers, dict) else None
    return spec if isinstance(spec, dict) else None


def _provider_readiness(provider: dict, env) -> tuple[bool, str]:
    base_url = str(provider.get('base_url') or '').strip()
    model = str(provider.get('model') or '').strip()
    protocol = provider.get('protocol') or 'responses'
    if not base_url or not model or protocol not in SUPPORTED_PROTOCOLS:
        return False, 'incomplete_provider_spec'
    explicit = provider.get('auth_mode') == 'none' or provider.get('keyless') is True
    if provider_auth_mode(provider, env) == 'none':
        allowed = allows_keyless_provider(
            protocol, base_url, allow_insecure_http=bool(provider.get('allow_insecure_http')), keyless=explicit,
        )
        if explicit:
            return (True, 'keyless_provider') if allowed else (False, 'keyless_disallowed')
        return (True, 'legacy_keyless_provider') if allowed else (False, 'placeholder_api_key')
    try:
        EndpointSpec.from_provider(provider, environ=env).resolve_key(env)
    except RuntimeConfigError:
        return False, 'missing_api_key'
    return True, 'configured_provider'


def workspace_model_readiness(workspace: str | Path | None, environ: dict | None = None) -> tuple[bool, str]:
    """A UI-only workspace isn't a configured provider."""
    env = source_environ() if environ is None else environ
    models = _workspace_models(workspace)
    selected = str(models.get('default') or '').strip()
    if selected == 'official':
        if _has_real_key(env.get('OPENAI_API_KEY')) or _has_real_key(env.get(_DEFAULT_ENV)):
            return True, 'official_env'
        return False, 'missing_official_api_key'
    if selected:
        provider = _provider(models, selected)
        if provider is None:
            return False, 'missing_provider_spec'
        return _provider_readiness(provider, env)

    # Fall back to explicit process environment configuration only when complete
    base_url_env = (env.get('PLUMB_CODEX_BASE_URL') or '').strip()
    auth_mode_env = (env.get('PLUMB_CODEX_AUTH_MODE') or '').strip().lower()
    protocol_env = (env.get('PLUMB_CODEX_PROTOCOL') or 'responses').strip()
    if base_url_env:
        if auth_mode_env == 'none' and allows_keyless_provider(
            protocol_env,
            base_url_env,
            allow_insecure_http=(env.get('PLUMB_CODEX_ALLOW_INSECURE_HTTP') == '1'),
            keyless=True,
        ):
            return True, 'env_keyless_provider'
        key_var = (env.get('PLUMB_CODEX_API_KEY_ENV') or 'PLUMB_MODEL_API_KEY').strip()
        if _has_real_key(env.get(key_var)) or _has_real_key(env.get('PLUMB_MODEL_API_KEY')):
            return True, 'env_custom_provider'
        return False, 'env_missing_api_key'
    if _has_real_key(env.get('OPENAI_API_KEY')) or _has_real_key(env.get('PLUMB_MODEL_API_KEY')):
        return True, 'env_official_key'
    return False, 'unconfigured'


def load_configured_endpoint(workspace: str | Path | None, last_endpoint: dict | None = None) -> EndpointSpec | None:
    cached = EndpointSpec.from_provider(last_endpoint) if last_endpoint else None
    models = _workspace_models(workspace)
    if not models:
        return cached
    data = _provider(models, models.get('default') or 'custom')
    if not data or not data.get('base_url') or not data.get('model'):
        return None
    try:
        configured = EndpointSpec.from_provider(data)
    except RuntimeConfigError:
        return None
    # Step 2 runs in a worker. Don't verify another endpoint if the file changed after Step 1.
    if cached and cached.fingerprint() != configured.fingerprint():
        return None
    return configured


def load_onboard_prefill(workspace: str | Path | None, last_endpoint: dict | None = None) -> str:
    spec = load_configured_endpoint(workspace, last_endpoint)
    if spec is None:
        return ''
    return f'{spec.base_url} {spec.model} {spec.protocol} {spec.auth_mode}'


def _parse_model(raw_spec: str) -> tuple[str, str, str, str, bool, bool]:
    parts = raw_spec.strip().split()
    if len(parts) < 2:
        raise ValueError(tr(
            '请按 "<base_url> <model_name> [responses|chat_completions|anthropic_messages] [none|env]" 格式填写。',
            'Expected "<base_url> <model_name> [responses|chat_completions|anthropic_messages] [none|env]".',
        ))
    base_url, model_name = parts[0].strip(), parts[1].strip()
    if any(ch.isspace() or ch in '\\#' for ch in base_url):
        raise ValueError(tr('模型端点 URL 格式无效。', 'Invalid model endpoint URL.'))
    try:
        parsed_url = urlsplit(base_url)
        host = parsed_url.hostname
        _port = parsed_url.port
    except ValueError as error:
        raise ValueError(tr(f'模型端点 URL 解析失败：{error}', f'Invalid model endpoint URL: {error}')) from None
    if parsed_url.scheme not in ('http', 'https') or not host or parsed_url.username or parsed_url.password:
        raise ValueError(tr(
            '模型端点 URL 需以 https:// 或本地/内网 http:// 开头，且不能内嵌账号密码。',
            'Model endpoint URL must use https:// (or local/LAN http://) without embedded credentials.',
        ))
    is_local_lan = is_local_or_private_host(host)
    if parsed_url.scheme == 'http' and not is_local_lan:
        raise ValueError(tr(
            '公网模型端点必须使用 https://（仅本机或私有内网端点允许 http://）。',
            'Public model endpoints require https:// (http:// is allowed only for loopback/private LAN).',
        ))

    protocol = parts[2].lower() if len(parts) >= 3 else infer_default_protocol(base_url, model_name)
    if protocol not in SUPPORTED_PROTOCOLS:
        raise ValueError(tr(
            '协议仅支持 responses、chat_completions 或 anthropic_messages。',
            'Protocol must be responses, chat_completions, or anthropic_messages.',
        ))

    explicit_auth = parts[3].lower() if len(parts) >= 4 else ''
    if explicit_auth and explicit_auth not in ('none', 'env'):
        raise ValueError(tr(
            '鉴权模式仅支持 none 或 env。',
            'Auth mode must be none or env.',
        ))
    return base_url, model_name, protocol, explicit_auth, is_local_lan, parsed_url.scheme == 'http'


def _model_entry(parts, previous: dict, env) -> dict:
    base_url, model, protocol, auth, local, http = parts
    same_endpoint = (
        (previous.get('base_url') or '').rstrip('/') == base_url.rstrip('/')
        and (previous.get('protocol') or 'responses') == protocol
    )
    # Never transplant an inline value or a private reference to a different upstream.
    existing = previous if same_endpoint else {}
    key_env = existing.get('api_key_env') or _DEFAULT_ENV
    if key_env in (KEYLESS_TOKEN_ENV, 'PLUMB_KEYLESS_LOCAL_TOKEN') or not re.fullmatch(r'[A-Za-z_][A-Za-z0-9_]*', key_env):
        key_env = _DEFAULT_ENV
    previous_mode = provider_auth_mode(existing, env)
    if not auth:
        if existing:
            auth = previous_mode
        else:
            auth = 'none' if local and protocol != 'responses' and not _has_real_key(env.get(key_env)) else 'env'
    if auth == 'none' and not allows_keyless_provider(protocol, base_url, allow_insecure_http=http, keyless=True):
        raise ValueError(tr(
            '仅本机或私网非 responses 端点支持免密模式（auth_mode=none）。',
            'Keyless auth_mode=none is only permitted for local/private LAN non-responses endpoints.',
        ))

    entry = dict(previous, base_url=base_url, model=model, protocol=protocol, auth_mode=auth, api_key_env=key_env)
    if not same_endpoint:
        entry.pop('allow_insecure_http', None)
    if http:
        entry['allow_insecure_http'] = True
    if existing and auth == previous_mode and not existing.get('auth_mode') and not existing.get('keyless'):
        # Keep an implicit mode responsive to later changes in its source environment.
        entry.pop('auth_mode')
    elif auth == 'none':
        entry.update(keyless=True, api_key='')
    else:
        entry.pop('keyless', None)
        if not existing.get('api_key') or previous_mode == 'none':
            entry['api_key'] = {'env': key_env}
    return entry


def parse_and_save_onboard_model(
    workspace: Path, raw_spec: str, *, environ: dict | None = None,
) -> EndpointSpec:
    env = source_environ() if environ is None else environ
    parts = _parse_model(raw_spec)
    saved: EndpointSpec

    def _mutate(cfg: dict) -> None:
        nonlocal saved
        models = cfg.setdefault('models', {})
        providers = models.setdefault('providers', {})
        selected = models.get('default')
        if selected == 'official' or not selected or selected not in providers:
            selected = 'custom'
        entry = _model_entry(parts, providers.get(selected) or {}, env)
        saved = EndpointSpec.from_provider(entry, environ=env)
        providers.setdefault('official', {})
        providers[selected] = entry
        models['default'] = selected

    atomic_update_plumb_json(workspace, _mutate)
    return saved
