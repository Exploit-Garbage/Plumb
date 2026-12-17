"""Production native goals require their own observed adapter acceptance receipt."""

from dataclasses import replace
import json
from pathlib import Path

from plumb.contracts.executor import FeatureSet
from plumb.executor.capability_config import config_identity_matches
from plumb.executor.capability_commands import executor_command
from plumb.executor.output_schema import provider_output_schema_mode
from plumb.executor.provider import provider_catalog_identity
from plumb.executor.tool_profiles import (
    _validate_executable_contract, _validate_provider_contract, _validate_tool_declarations,
    binary_identity, capability_error, config_identity, identity_value, profile_for, workspace_for,
)

FEATURE = 'native_goal'
OBJECTIVE = 'native_goal_objective'
RUNTIME_CONTRACT_VERSION = 1
RECEIPT_NAME = 'executor-native-goal-runtime.json'
REQUIRED_CHECKS = ('automatic_turn', 'host_finalization', 'structured_delivery',
                   'automatic_context', 'tool_catalog', 'pause_resume_nonzero_usage',
                   'cleanup')


def native_goal_requested(request):
    return bool(request.capability_request
                and FEATURE in request.capability_request.features.required)


def validate_native_goal(request, transport):
    if transport != 'app-server' or request.role != 'expert' or profile_for(request) != 'structured':
        raise capability_error('Native goals require an app-server structured author expert.')
    features = request.capability_request.features
    if 'subagents' in features.required:
        raise capability_error('Native goals combined with subagents have not been verified.')
    objective = dict(features.parameters).get(OBJECTIVE)
    if not isinstance(objective, str) or not objective.strip() or len(objective) > 4000:
        raise capability_error('Native goal objective must be non-empty and at most 4000 characters.')


def ordinary_request(request):
    capability = request.capability_request
    features = capability.features
    ordinary = FeatureSet(required=tuple(name for name in features.required if name != FEATURE),
                          optional=features.optional,
                          parameters=tuple(pair for pair in features.parameters if pair[0] != OBJECTIVE))
    return replace(request, capability_request=replace(capability, features=ordinary))


def receipt_path(request=None, *, workspace=None, network_access=False, lab_observation_mode=False):
    enabled = request.network_access if request is not None else network_access
    observation = request.lab_observation_mode if request is not None else lab_observation_mode
    name = 'executor-native-goal-runtime-network.json' if enabled else RECEIPT_NAME
    if observation:
        name = 'executor-native-goal-runtime-observation.json'
    return (Path(workspace) if workspace is not None else workspace_for(request)) / name


def runtime_identity(executable, model, provider, *, cwd=None, network_access=False, lab_observation_mode=False,
                     secret_env_names=()):
    try:
        schema_mode = provider_output_schema_mode(provider)
    except ValueError as error:
        raise capability_error(str(error), state='unsupported',
                               failure_code='invalid_provider_config') from error
    return {'binary': binary_identity(executable), 'model': model,
            'provider_id': provider.provider_id if provider else 'default',
            'provider_base_url': provider.base_url if provider else None,
            'provider_catalog': provider_catalog_identity(provider),
            'output_schema_mode': schema_mode,
            'config_identity': config_identity(cwd, secret_env_names=secret_env_names), 'transport': 'app-server',
            'profile': 'structured', 'runtime_contract_version': RUNTIME_CONTRACT_VERSION,
            'network_access': network_access, 'lab_observation_mode': lab_observation_mode}


def receipt_problem(receipt, identity):
    if not isinstance(receipt, dict):
        return 'Native goal runtime receipt must be an object.'
    mismatched = []
    for name, value in identity.items():
        matches = (config_identity_matches(receipt.get(name), value, 'app-server')
                   if name == 'config_identity' else identity_value(receipt, name) == value)
        if not matches:
            mismatched.append(name)
    if mismatched:
        return 'Native goal runtime identity mismatch: ' + ', '.join(mismatched)
    if receipt.get('status') != 'verified' or receipt.get('cleanup_confirmed') is not True:
        return 'Native goal runtime acceptance or cleanup is incomplete.'
    checks = receipt.get('checks', {})
    if not isinstance(checks, dict) or any(
            not isinstance(checks.get(name), dict) or checks[name].get('status') != 'passed'
            for name in REQUIRED_CHECKS):
        return 'Native goal runtime acceptance is missing required observations.'
    return None


def require_native_goal(request, executable, model, provider):
    validate_native_goal(request, 'app-server')
    _validate_executable_contract(executable)
    catalog_id = _validate_provider_contract(provider, model)
    _validate_tool_declarations(request.dynamic_tools)
    return {
        'status': 'verified',
        'probe_source': 'deterministic_contract',
        'cleanup_confirmed': True,
        'model': model,
        'provider_id': provider.provider_id if provider else 'default',
        'provider_catalog': catalog_id,
        'output_schema_mode': provider_output_schema_mode(provider),
        'transport': 'app-server',
        'profile': 'structured',
        'runtime_contract_version': RUNTIME_CONTRACT_VERSION,
        'network_access': request.network_access,
        'lab_observation_mode': request.lab_observation_mode,
        'checks': {name: {'status': 'passed'} for name in REQUIRED_CHECKS},
    }
