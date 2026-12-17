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
from plumb.executor.output_schema import OUTPUT_SCHEMA_MODE_ENV, normalize_output_schema_mode
from plumb.provider_config import read_provider_config, resolve_env_updates
from plumb.runtime_secrets import RuntimeConfigError, Secret

CONFIG_FILENAME = 'plumb.json'
_SECTIONS = {'models', 'compute', 'services', 'research', 'scheduling'}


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

    def public(self):
        values = {name: getattr(self, name) for name in (
            'node_id', 'host', 'user', 'port', 'python', 'remote_root', 'allow_setup',
            'dedicated', 'authorized')}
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
                'app_server': {**AppServerPolicy().as_dict(), **self.models.get('app_server', {})}}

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
    path = workspace / CONFIG_FILENAME
    if not path.is_file():
        legacy = read_provider_config(workspace)
        models = {} if legacy is None else _legacy_models(legacy)
        _validate_models(models)
        return RuntimeConfig(workspace, 'providers.json' if legacy is not None else None,
                             models=models, environ=environ)
    try:
        body = json.loads(path.read_text(encoding='utf-8'))
    except (OSError, UnicodeError, json.JSONDecodeError):
        raise RuntimeConfigError('plumb.json could not be read as UTF-8 JSON.') from None
    if not isinstance(body, dict) or set(body) - _SECTIONS - {'_comment'}:
        raise RuntimeConfigError('plumb.json accepts models, compute, services, research, and scheduling sections.')
    sections = {name: body.get(name, {}) for name in _SECTIONS}
    if any(not isinstance(value, dict) for value in sections.values()):
        raise RuntimeConfigError('Runtime configuration sections must be objects.')
    _validate_sections(sections)
    return RuntimeConfig(workspace, CONFIG_FILENAME, environ=environ, **sections)


def apply_model_config(config, environ=None):
    environ = os.environ if environ is None else environ
    if 'executable' in config.models:
        environ['PLUMB_CODEX_EXECUTABLE'] = config.models['executable']
    for name, value in config.models.get('app_server', {}).items():
        environ[APP_SERVER_ENV[name]] = str(value)
    selected = config.models.get('default')
    if not selected:
        return
    if selected == 'official' and (
            environ.get('PLUMB_CODEX_PROVIDER') or environ.get('PLUMB_CODEX_BASE_URL')):
        return
    provider = {'provider': selected}
    if selected != 'official':
        section = config.models.get('providers', {}).get(selected)
        if not isinstance(section, dict):
            raise RuntimeConfigError('The selected model provider is not configured.')
        if section.get('protocol', 'responses') != 'responses':
            raise RuntimeConfigError('The model executor currently supports Responses HTTP/SSE only.')
        key_name = section.get('api_key_env', 'PLUMB_MODEL_API_KEY')
        _credential_variable(key_name)
        key = section.get('api_key', {'env': key_name})
        provider[selected] = {**section, 'api_key_env': key_name,
                              'api_key': Secret(key).resolve(
                                  environ if config.environ is None else config.environ)}
    updates = resolve_env_updates(provider)
    for name, value in updates.items():
        if value is None:
            environ.pop(name, None)
        else:
            environ[name] = value
    catalog = config.models.get('providers', {}).get(selected, {}).get('model_catalog')
    if catalog:
        environ['PLUMB_CODEX_MODEL_CATALOG'] = catalog
    else:
        environ.pop('PLUMB_CODEX_MODEL_CATALOG', None)


def _legacy_models(value):
    return {'default': value.get('provider'), 'providers': {
        name: spec for name, spec in value.items()
        if name != 'provider' and not name.startswith('_')}}


def _credential_variable(name):
    reserved = {'HOME', 'home', 'PATH', 'CODEX_HOME', 'PLUMB_WORKSPACE', 'PLUMB_PRODUCT',
                'PYTHONPATH', 'PYTHONHOME', 'LD_PRELOAD', 'DYLD_INSERT_LIBRARIES',
                'PLUMB_CODEX_PROVIDER', 'PLUMB_CODEX_BASE_URL', 'PLUMB_CODEX_API_KEY_ENV',
                'PLUMB_CODEX_MODEL', 'PLUMB_CODEX_MODEL_CATALOG', 'PLUMB_CODEX_EXECUTABLE',
                OUTPUT_SCHEMA_MODE_ENV}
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
        if 'api_key_env' in spec:
            _credential_variable(spec['api_key_env'])
        if 'api_key' in spec:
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
    for key, pattern in (('host', r'[A-Za-z0-9][A-Za-z0-9.:-]{0,253}'),
                         ('user', r'[A-Za-z_][A-Za-z0-9_-]{0,63}')):
        if not isinstance(spec.get(key), str) or not re.fullmatch(pattern, spec[key]):
            raise RuntimeConfigError(f'Compute node {key} must be an explicit SSH endpoint value.')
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
    values = {'node_id': name, 'host': spec['host'], 'user': spec['user'], 'port': port,
              'python': python, 'remote_root': root, **flags}
    if proxy_node is not None:
        values['proxy_node'] = proxy_node
    if spec.get('product_dir') is not None:
        try:
            values['product_dir'] = remote_path(spec['product_dir'])
        except ValueError as error:
            raise RuntimeConfigError(f'Node product_dir: {error}') from None
    return values


def _public_node_values(name, spec):
    """Return the persisted lab/node contract shape, without jump topology."""
    return {key: value for key, value in _node_values(name, spec).items()
            if key != 'proxy_node'}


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
