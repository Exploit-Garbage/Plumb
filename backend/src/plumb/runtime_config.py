"""One workspace configuration for model transport, laboratory nodes, and services."""

import json
import os
import re
from dataclasses import dataclass, field
from pathlib import Path

from plumb.contracts.lab import remote_path
from plumb.contracts.app_server import APP_SERVER_ENV, AppServerPolicy
from plumb.contracts.scheduling import SchedulingPolicy
from plumb.contracts.web_origin import web_origin
from plumb.contracts.deployment_policy import policy_from_config
from plumb.contracts.workflow_profiles import (
    CANONICAL_WORKFLOW_PROFILES,
    WORKFLOW_PROFILE_ALIASES as _WORKFLOW_PROFILE_ALIASES,
    normalize_workflow_profile as _normalize_wp_contract,
)
from plumb.executor.output_schema import OUTPUT_SCHEMA_MODE_ENV, normalize_output_schema_mode
from plumb.executor.protocol_gateway import LEGACY_KEYLESS_PLACEHOLDERS, LOOPBACK_PLACEHOLDER_TOKEN, SUPPORTED_PROTOCOLS
from plumb.executor.provider import AUTH_MODE_ENV, KEYLESS_TOKEN_ENV, allows_keyless_provider
from plumb.provider_config import read_provider_config, resolve_env_updates
from plumb.runtime_env import apply_env_updates, source_environ
from plumb.runtime_secrets import RuntimeConfigError, Secret

CONFIG_FILENAME = 'plumb.json'
WORKFLOW_PROFILE_ENV = 'PLUMB_WORKFLOW_PROFILE'
_VALID_WORKFLOW_PROFILES = frozenset(CANONICAL_WORKFLOW_PROFILES)


def _normalize_config_workflow_profile(value: str) -> str | None:
    if not isinstance(value, str):
        return None
    cleaned = value.strip()
    if not cleaned:
        return None
    try:
        return _normalize_wp_contract(cleaned)
    except ValueError:
        return None
_SECTIONS = {'models', 'compute', 'services', 'research', 'scheduling', 'ui'}


@dataclass(frozen=True, slots=True)
class NodeAuth:
    password: str | None = field(default=None, repr=False)
    identity_file: str | None = field(default=None, repr=False)


@dataclass(frozen=True, slots=True)
class NodeConfig:
    node_id: str
    host: str
    user: str
    port: int = 22
    python: str = 'python3'
    remote_root: str = '/opt/plumb-lab'
    allow_setup: bool = False
    dedicated: bool = False
    authorized: bool = False
    auth: NodeAuth = field(default_factory=NodeAuth, repr=False)
    product_dir: str | None = None
    proxy_node: str | None = None
    proxy: "NodeConfig | None" = field(default=None, repr=False)
    transport: str = 'ssh'
    container: str | None = None
    host_volume_root: str | None = None

    def public(self):
        values = {name: getattr(self, name) for name in (
            'node_id', 'host', 'user', 'port', 'python', 'remote_root', 'allow_setup',
            'dedicated', 'authorized')}
        if self.transport != 'ssh':
            values['transport'] = self.transport
        if self.container is not None:
            values['container'] = self.container
        if self.product_dir is not None:
            values['product_dir'] = self.product_dir
        return values


@dataclass(frozen=True, slots=True)
class ServiceConfig:
    name: str
    enabled: bool
    options: dict = field(repr=False)
    credential: Secret = field(repr=False)
    environ: dict | None = field(default=None, repr=False, compare=False)

    def api_key(self):
        return self.credential.resolve(self.environ)


@dataclass(frozen=True, slots=True)
class RuntimeConfig:
    workspace: Path
    source: str | None
    models: dict = field(default_factory=dict, repr=False)
    compute: dict = field(default_factory=dict, repr=False)
    services: dict = field(default_factory=dict, repr=False)
    research: dict = field(default_factory=dict, repr=False)
    environ: dict | None = field(default=None, repr=False, compare=False)
    scheduling: dict = field(default_factory=dict)

    def scheduling_policy(self):
        provider = self.models.get('default') or 'default'
        active_env = os.environ if self.environ is None else self.environ
        if provider == 'official' and active_env.get('PLUMB_CODEX_PROVIDER'):
            provider = active_env['PLUMB_CODEX_PROVIDER']
        spec = self.models.get('providers', {}).get(provider, {})
        total = self.scheduling.get('max_inflight', SchedulingPolicy().max_inflight)
        return SchedulingPolicy(total, self.scheduling.get('max_inflight_per_task', total),
                                spec.get('max_inflight'), provider)

    def compute_node(self, name=None):
        return self._compute_node(name, set())

    def _compute_node(self, name, seen):
        selected = name or self.research.get('default_node') or self.compute.get('default')
        if not selected:
            return None
        if selected in seen:
            raise RuntimeConfigError('Compute proxy nodes must not form a cycle.')
        spec = self.compute.get('nodes', {}).get(selected)
        if not isinstance(spec, dict):
            raise RuntimeConfigError('The selected compute node is not configured.')
        values = _node_values(selected, spec)
        proxy = None
        if (proxy_name := values.get('proxy_node')) is not None:
            proxy = self._compute_node(proxy_name, seen | {selected})
        auth = spec.get('auth', {})
        password = Secret(auth['password']).resolve(self.environ) if 'password' in auth else None
        return NodeConfig(
            **values,
            auth=NodeAuth(password, auth.get('identity_file')),
            proxy=proxy,
        )

    def compute_node_public(self, name=None):
        selected = name or self.research.get('default_node') or self.compute.get('default')
        if not selected:
            return None
        spec = self.compute.get('nodes', {}).get(selected)
        if not isinstance(spec, dict):
            raise RuntimeConfigError('The selected compute node is not configured.')
        return _public_node_values(selected, spec)

    def service(self, name):
        spec = self.services.get(name)
        if spec is None:
            return None
        if not isinstance(spec, dict):
            raise RuntimeConfigError('Service settings must be an object.')
        enabled = spec.get('enabled', True)
        if type(enabled) is not bool:
            raise RuntimeConfigError('Service enabled must be a boolean.')
        key = spec.get('api_key', spec.get('client_key', ''))
        options = {key: value for key, value in spec.items()
                   if key not in ('api_key', 'client_key', 'enabled')}
        return ServiceConfig(name, enabled, options, Secret(key), self.environ)

    def public(self):
        return {'source': self.source, 'model': self.models.get('default'),
                'compute': self.compute.get('default'),
                'services': {name: spec.get('enabled', True) for name, spec in self.services.items()},
                'scheduling': self.scheduling_policy().as_dict(),
                'app_server': {**AppServerPolicy().as_dict(), **self.models.get('app_server', {})},
                **({'workflow_profile': self.research['workflow_profile']}
                   if self.research.get('workflow_profile') else {})}

    def terminal_settings(self):
        from plumb.contracts.terminal_settings import TerminalSettings

        roots = self.research.get('read_roots', [])
        scope = self.research.get('scope', 'Research within configured local paths and dedicated laboratory.')
        return TerminalSettings(
            scope,
            tuple(roots),
            lab_observation=self.research.get('lab_observation'),
            workflow_profile=self.research.get('workflow_profile', '') or '',
        )

    def secret_paths(self):
        paths = {str((self.workspace / name).absolute()) for name in
                 (CONFIG_FILENAME, 'providers.json')}
        for section in (self.models, self.compute, self.services):
            paths.update(_credential_paths(section))
        paths.update(str(Path(path).resolve()) for path in tuple(paths))
        return tuple(sorted(paths))

    def secret_env_names(self):
        names = set()
        for section in (self.models, self.compute, self.services):
            names.update(_credential_env_names(section))
        for name, spec in self.models.get('providers', {}).items():
            if name != 'official' and isinstance(spec, dict):
                names.add(spec.get('api_key_env', 'PLUMB_MODEL_API_KEY'))
        return tuple(sorted(names))


def load_runtime_config(workspace, environ=None):
    workspace = Path(workspace)
    active_env = os.environ if environ is None else environ
    env_wp_raw = (active_env.get(WORKFLOW_PROFILE_ENV) or '').strip()
    env_wp = _normalize_config_workflow_profile(env_wp_raw) if env_wp_raw else ''
    if env_wp_raw and not env_wp:
        raise RuntimeConfigError(
            f'PLUMB_WORKFLOW_PROFILE must be one of: {", ".join(sorted(_VALID_WORKFLOW_PROFILES))}.'
        )
    path = workspace / CONFIG_FILENAME
    if not path.is_file():
        legacy = read_provider_config(workspace)
        models = {} if legacy is None else _legacy_models(legacy)
        _validate_models(models)
        research = {'workflow_profile': env_wp} if env_wp else {}
        return RuntimeConfig(workspace, 'providers.json' if legacy is not None else None,
                             models=models, research=research, environ=environ)
    try:
        body = json.loads(path.read_text(encoding='utf-8'))
    except (OSError, UnicodeError, json.JSONDecodeError):
        raise RuntimeConfigError('plumb.json could not be read as UTF-8 JSON.') from None
    if not isinstance(body, dict) or set(body) - _SECTIONS - {'_comment'}:
        raise RuntimeConfigError('plumb.json accepts models, compute, services, research, and scheduling sections.')
    sections = {name: body.get(name, {}) for name in _SECTIONS if name != 'ui'}
    if 'ui' in body and not isinstance(body['ui'], dict):
        raise RuntimeConfigError('Runtime configuration sections must be objects.')
    if any(not isinstance(value, dict) for value in sections.values()):
        raise RuntimeConfigError('Runtime configuration sections must be objects.')
    _validate_sections(sections)
    if env_wp:
        sections['research'] = {**sections['research'], 'workflow_profile': env_wp}
    return RuntimeConfig(workspace, CONFIG_FILENAME, environ=environ, **sections)


def apply_model_config(config, environ=None):
    env = os.environ if environ is None else environ
    updates = {APP_SERVER_ENV[k]: str(v) for k, v in config.models.get('app_server', {}).items()}
    if config.research.get('workflow_profile') and not (env.get(WORKFLOW_PROFILE_ENV) or '').strip():
        updates[WORKFLOW_PROFILE_ENV] = config.research['workflow_profile']
    if 'executable' in config.models:
        updates['PLUMB_CODEX_EXECUTABLE'] = config.models['executable']

    selected = config.models.get('default')
    explicit = env.get('PLUMB_CODEX_PROVIDER') or env.get('PLUMB_CODEX_BASE_URL')
    if selected and not (selected == 'official' and explicit):
        section = config.models.get('providers', {}).get(selected)
        provider = {'provider': selected}
        if selected != 'official':
            source = config.environ if config.environ is not None else env
            provider[selected] = _configured_provider(section, source_environ() if source is os.environ else source)
        updates.update(resolve_env_updates(provider))
        updates['PLUMB_CODEX_MODEL_CATALOG'] = (section or {}).get('model_catalog')
    apply_env_updates(updates, env)


def provider_auth_mode(section, environ=None):
    """Infer legacy local auth without reading a file or conflating source and export names."""
    if section.get('keyless') is True:
        return 'none'
    if mode := section.get('auth_mode'):
        return mode
    name = section.get('api_key_env') or 'PLUMB_MODEL_API_KEY'
    key = section.get('api_key', {'env': name})
    if key == {'env': name}:
        env = source_environ() if environ is None else environ
        key = env.get(name, '')
    if not isinstance(key, str) or (key.strip() and key.strip() not in LEGACY_KEYLESS_PLACEHOLDERS):
        return 'env'
    allowed = allows_keyless_provider(
        section.get('protocol'), section.get('base_url', ''),
        allow_insecure_http=bool(section.get('allow_insecure_http')),
    )
    return 'none' if allowed else 'env'


def _configured_provider(section, source):
    if not isinstance(section, dict):
        raise RuntimeConfigError('The selected model provider is not configured.')
    protocol = section.get('protocol', 'responses')
    if protocol not in SUPPORTED_PROTOCOLS:
        raise RuntimeConfigError(
            'Model protocol must be one of: responses, chat_completions, anthropic_messages.'
        )
    key_name = section.get('api_key_env', 'PLUMB_MODEL_API_KEY')
    _credential_variable(key_name)
    if provider_auth_mode(section, source) == 'none':
        if not section.get('auth_mode') and not section.get('keyless'):
            return {**section, 'api_key_env': key_name, 'api_key': LOOPBACK_PLACEHOLDER_TOKEN}
        if not allows_keyless_provider(
            protocol, section.get('base_url', ''),
            allow_insecure_http=bool(section.get('allow_insecure_http')), keyless=True,
        ):
            raise RuntimeConfigError(
                'Model auth_mode="none" is only permitted for local/LAN or authorized keyless providers.'
            )
        return {**section, 'auth_mode': 'none', 'api_key_env': KEYLESS_TOKEN_ENV, 'api_key': ''}

    key = section.get('api_key', {'env': key_name})
    resolved_key = Secret(key).resolve(source).strip()
    if not resolved_key or resolved_key in LEGACY_KEYLESS_PLACEHOLDERS:
        raise RuntimeConfigError('The configured credential is empty or holds a keyless placeholder.')
    return {**section, 'api_key_env': key_name, 'api_key': resolved_key}


def _legacy_models(value):
    return {'default': value.get('provider'), 'providers': {
        name: spec for name, spec in value.items()
        if name != 'provider' and not name.startswith('_')}}


def _credential_variable(name):
    reserved = {'HOME', 'home', 'PATH', 'CODEX_HOME', 'PLUMB_WORKSPACE', 'PLUMB_PRODUCT',
                'PYTHONPATH', 'PYTHONHOME', 'LD_PRELOAD', 'DYLD_INSERT_LIBRARIES',
                'PLUMB_CODEX_PROVIDER', 'PLUMB_CODEX_BASE_URL', 'PLUMB_CODEX_API_KEY_ENV',
                'PLUMB_CODEX_MODEL', 'PLUMB_CODEX_MODEL_CATALOG', 'PLUMB_CODEX_EXECUTABLE',
                'PLUMB_CODEX_PROTOCOL', 'PLUMB_CODEX_ALLOW_INSECURE_HTTP',
                AUTH_MODE_ENV, KEYLESS_TOKEN_ENV,
                WORKFLOW_PROFILE_ENV, OUTPUT_SCHEMA_MODE_ENV}
    reserved.update(APP_SERVER_ENV.values())
    if not isinstance(name, str) or not re.fullmatch(r'[A-Za-z_][A-Za-z0-9_]*', name) or name in reserved:
        raise RuntimeConfigError('Model api_key_env must name a dedicated credential variable.')


def _credential_paths(value):
    if not isinstance(value, dict):
        return
    if set(value) == {'file'} and isinstance(value['file'], str):
        yield str(Path(value['file']).absolute())
    identity = value.get('identity_file')
    if isinstance(identity, str):
        yield str(Path(identity).absolute())
    for item in value.values():
        yield from _credential_paths(item)


def _credential_env_names(value):
    if not isinstance(value, dict):
        return
    reference = value.get('env') if set(value) == {'env'} else value.get('api_key_env')
    if isinstance(reference, str):
        yield reference
    for item in value.values():
        yield from _credential_env_names(item)


def _validate_sections(sections):
    models, compute = sections['models'], sections['compute']
    _validate_models(models)
    _validate_research(sections['research'])
    try:
        SchedulingPolicy.from_dict(sections['scheduling'])
    except ValueError as error:
        raise RuntimeConfigError(str(error)) from None
    if not isinstance(compute.get('nodes', {}), dict):
        raise RuntimeConfigError('compute.nodes must be an object.')
    if compute.get('default') is not None and not isinstance(compute['default'], str):
        raise RuntimeConfigError('compute.default must be a node name or null.')
    for name, spec in compute.get('nodes', {}).items():
        _node_values(name, spec)
    _validate_compute_proxies(compute.get('nodes', {}))
    for name, spec in sections['services'].items():
        if name not in ('fofa', 'shodan', 'yescaptcha') or not isinstance(spec, dict):
            raise RuntimeConfigError('Supported service names are fofa, shodan, and yescaptcha.')
        for key in ('api_key', 'client_key'):
            if key in spec:
                Secret(spec[key])


def _validate_models(models):
    if 'executable' in models and (not isinstance(models['executable'], str)
                                     or not Path(models['executable']).is_absolute()):
        raise RuntimeConfigError('models.executable must be an absolute executable path.')
    try:
        AppServerPolicy.from_dict(models.get('app_server', {}))
    except ValueError as error:
        raise RuntimeConfigError(str(error)) from None
    if models.get('default') is not None and not isinstance(models['default'], str):
        raise RuntimeConfigError('models.default must be a provider name or null.')
    providers = models.get('providers', {})
    if not isinstance(providers, dict):
        raise RuntimeConfigError('models.providers must be an object.')
    for spec in providers.values():
        if not isinstance(spec, dict):
            raise RuntimeConfigError('Each model provider requires object settings.')
        if 'max_inflight' in spec and (type(spec['max_inflight']) is not int or spec['max_inflight'] < 1):
            raise RuntimeConfigError('Model provider max_inflight must be a positive integer.')
        for field_name in ('base_url', 'model', 'protocol', 'model_catalog'):
            if field_name in spec and (not isinstance(spec[field_name], str) or not spec[field_name]):
                raise RuntimeConfigError(f'Model {field_name} must be nonempty text.')
        if 'protocol' in spec and spec['protocol'] not in SUPPORTED_PROTOCOLS:
            raise RuntimeConfigError(
                'Model protocol must be one of: responses, chat_completions, anthropic_messages.'
            )
        if 'allow_insecure_http' in spec and type(spec['allow_insecure_http']) is not bool:
            raise RuntimeConfigError('Model allow_insecure_http must be a boolean.')
        if 'auth_mode' in spec and spec['auth_mode'] not in ('env', 'none'):
            raise RuntimeConfigError('Model auth_mode must be "env" or "none".')
        if 'keyless' in spec and type(spec['keyless']) is not bool:
            raise RuntimeConfigError('Model keyless must be a boolean.')
        if 'api_key_env' in spec:
            _credential_variable(spec['api_key_env'])
        if 'api_key' in spec:
            if not (
                spec['api_key'] == ''
                and (spec.get('auth_mode') == 'none' or spec.get('keyless') is True)
            ):
                Secret(spec['api_key'])
        if 'model_catalog' in spec and not Path(spec['model_catalog']).is_absolute():
            raise RuntimeConfigError('Model model_catalog must be an absolute file path.')
        if 'output_schema_mode' in spec:
            try:
                normalize_output_schema_mode(spec['output_schema_mode'])
            except ValueError as error:
                raise RuntimeConfigError(str(error)) from None


def _validate_research(research):
    for name in ('read_roots', 'external_services', 'captcha_allowed_origins'):
        values = research.get(name, [])
        if not isinstance(values, list) or any(not isinstance(value, str) or not value for value in values):
            raise RuntimeConfigError(f'research.{name} must be an array of nonempty strings.')
    if set(research.get('external_services', [])) - {'fofa', 'shodan', 'yescaptcha'}:
        raise RuntimeConfigError('Research service grants must name fofa, shodan, or yescaptcha.')
    if research.get('default_node') is not None and not isinstance(research['default_node'], str):
        raise RuntimeConfigError('research.default_node must be a node name or null.')
    if research.get('environment_preparation', 'auto') != 'auto':
        raise RuntimeConfigError('research.environment_preparation currently supports auto only.')
    if 'workflow_profile' in research and research['workflow_profile'] is not None:
        wp = research['workflow_profile']
        norm_wp = _normalize_config_workflow_profile(wp) if isinstance(wp, str) else None
        if not norm_wp:
            raise RuntimeConfigError(
                f'research.workflow_profile must be one of: {", ".join(sorted(_VALID_WORKFLOW_PROFILES))}.'
            )
        research['workflow_profile'] = norm_wp
    try:
        policy_from_config(research.get('deployment'))
    except ValueError as error:
        raise RuntimeConfigError(str(error)) from None
    try:
        origins = [web_origin(value, origin_only=True)
                   for value in research.get('captcha_allowed_origins', [])]
    except ValueError as error:
        raise RuntimeConfigError(str(error)) from None
    if 'captcha_allowed_origins' in research:
        research['captcha_allowed_origins'] = origins


def _node_values(name, spec):
    if (not isinstance(spec, dict) or not isinstance(name, str)
            or not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_-]{0,63}', name)):
        raise RuntimeConfigError('Each compute node requires a name and object settings.')
    transport = spec.get('transport', 'ssh')
    if transport not in ('ssh', 'docker'):
        raise RuntimeConfigError('Compute node transport must be ssh or docker.')
    host_default = spec.get('container') if transport == 'docker' and 'host' not in spec else spec.get('host')
    user_default = spec.get('user', 'root') if transport == 'docker' else spec.get('user')
    for key, val, pattern in (('host', host_default, r'[A-Za-z0-9][A-Za-z0-9._:-]{0,253}'),
                              ('user', user_default, r'[A-Za-z_][A-Za-z0-9_-]{0,63}')):
        if not isinstance(val, str) or not re.fullmatch(pattern, val):
            raise RuntimeConfigError(f'Compute node {key} must be an explicit endpoint value.')
    port = spec.get('port', 22)
    if type(port) is not int or not 1 <= port <= 65535:
        raise RuntimeConfigError('Compute node port must be between 1 and 65535.')
    proxy_node = spec.get('proxy_node')
    if proxy_node is not None and (not isinstance(proxy_node, str)
                                   or not proxy_node or '/' in proxy_node):
        raise RuntimeConfigError('Node proxy_node must name another compute node.')
    if proxy_node is not None and proxy_node == name:
        raise RuntimeConfigError('A compute node cannot proxy through itself.')
    auth = spec.get('auth', {})
    if not isinstance(auth, dict) or set(auth) - {'password', 'identity_file'} or len(auth) > 1:
        raise RuntimeConfigError('Node auth accepts one password or identity_file.')
    if 'password' in auth:
        Secret(auth['password'])
    if 'identity_file' in auth and (not isinstance(auth['identity_file'], str)
                                   or not Path(auth['identity_file']).is_absolute()):
        raise RuntimeConfigError('Node identity_file must be an absolute local path.')
    flags = {key: spec.get(key, False) for key in ('allow_setup', 'dedicated', 'authorized')}
    if any(type(value) is not bool for value in flags.values()):
        raise RuntimeConfigError('Node allow_setup, dedicated, and authorized must be booleans.')
    root = spec.get('remote_root', '/opt/plumb-lab')
    python = spec.get('python', 'python3')
    if not isinstance(root, str) or not root.startswith('/') or '\x00' in root:
        raise RuntimeConfigError('Node remote_root must be an absolute remote path.')
    if not isinstance(python, str) or not python or '\x00' in python:
        raise RuntimeConfigError('Node python must name the remote Python executable.')
    values = {'node_id': name, 'host': host_default, 'user': user_default, 'port': port,
              'python': python, 'remote_root': root, **flags}
    if transport != 'ssh':
        values['transport'] = transport
    if 'container' in spec:
        if not isinstance(spec['container'], str) or not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9._-]{0,127}', spec['container']):
            raise RuntimeConfigError('Compute node container must be a valid Docker container name or ID.')
        values['container'] = spec['container']
    if 'host_volume_root' in spec and spec['host_volume_root'] is not None:
        if not isinstance(spec['host_volume_root'], str) or not Path(spec['host_volume_root']).is_absolute():
            raise RuntimeConfigError('Compute node host_volume_root must be an absolute host path.')
        values['host_volume_root'] = spec['host_volume_root']
    if proxy_node is not None:
        values['proxy_node'] = proxy_node
    if spec.get('product_dir') is not None:
        try:
            values['product_dir'] = remote_path(spec['product_dir'])
        except ValueError as error:
            raise RuntimeConfigError(f'Node product_dir: {error}') from None
    return values


def _public_node_values(name, spec):
    """Return the persisted lab/node contract shape, without jump topology or host bind path."""
    return {key: value for key, value in _node_values(name, spec).items()
            if key not in ('proxy_node', 'host_volume_root')}


def _validate_compute_proxies(nodes):
    """Validate proxy references and all hop chains when loading a workspace."""
    for name, spec in nodes.items():
        proxy = spec.get('proxy_node')
        seen = {name}
        while proxy is not None:
            if proxy in seen:
                raise RuntimeConfigError('Compute proxy nodes must not form a cycle.')
            if not isinstance(proxy, str) or proxy not in nodes:
                raise RuntimeConfigError('Node proxy_node must name another compute node.')
            seen.add(proxy)
            proxy = nodes[proxy].get('proxy_node')
