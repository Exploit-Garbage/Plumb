"""Immutable terminal research authorization profile contract."""

from copy import deepcopy
from dataclasses import dataclass, field

from plumb.contracts import Authorization, Budget
from plumb.contracts.deployment import deployment_contract
from plumb.contracts.scope import read_targets
from plumb.contracts.workflow_profiles import normalize_workflow_profile

DEFAULT_BUDGET = Budget.unbounded()
_FIELDS = frozenset({
    'scope', 'read_roots', 'budget', 'artifacts', 'deployment',
    'authorize_execution', 'regime', 'max_cycles', 'lab_observation',
    'workflow_profile',
})
_LOCAL_SCOPE_PREFIX = 'Terminal research within explicitly authorized local paths: '


def _artifacts(values, roots):
    if not isinstance(values, (tuple, list)):
        raise ValueError('Terminal artifacts must be an array of local selections.')
    artifacts = []
    for item in values:
        if not isinstance(item, dict) or set(item) != {'path', 'artifact_type', 'version'}:
            raise ValueError('Artifacts require exactly path, artifact_type and version.')
        if item['artifact_type'] not in ('source', 'jar', 'elf'):
            raise ValueError('Artifact type must be source, jar or elf.')
        if not isinstance(item['version'], str) or not item['version'].strip():
            raise ValueError('Artifact version must be explicit nonempty text.')
        path = read_targets((item['path'],), roots)[0]
        artifacts.append({**item, 'path': path})
    return tuple(artifacts)


@dataclass(frozen=True, slots=True)
class TerminalSettings:
    scope: str
    read_roots: tuple[str, ...]
    budget: Budget = field(default_factory=Budget.unbounded)
    artifacts: tuple[dict, ...] = ()
    deployment: dict | None = None
    authorize_execution: bool = False
    regime: str = 'C'
    max_cycles: int = 1
    lab_observation: dict | None = None
    workflow_profile: str = ''

    def __post_init__(self):
        authority = Authorization(
            'terminal-profile', self.scope, Budget.unbounded(),
            read_roots=self.read_roots, lab_observation=self.lab_observation,
        )
        object.__setattr__(self, 'budget', authority.budget)
        object.__setattr__(self, 'read_roots', authority.read_roots)
        object.__setattr__(self, 'lab_observation', authority.lab_observation)
        object.__setattr__(self, 'artifacts', _artifacts(self.artifacts, authority.read_roots))
        if type(self.authorize_execution) is not bool:
            raise ValueError('Terminal authorize_execution must be a boolean.')
        if self.deployment is not None and not self.artifacts:
            raise ValueError('A terminal deployment requires explicitly selected artifacts.')
        deployment_contract(self.deployment, authorize_execution=self.authorize_execution)
        # Keep the input schema: normalized deployment adds host-only fields which cannot
        # be submitted to start_research as a fresh operator contract.
        object.__setattr__(self, 'deployment', deepcopy(self.deployment))
        if self.regime not in ('A', 'B', 'C') or type(self.max_cycles) is not int or self.max_cycles < 1:
            raise ValueError('Terminal research supports regime A/B/C and requires a positive integer max_cycles.')
        if not isinstance(self.workflow_profile, str):
            raise ValueError('Terminal workflow_profile must be a string.')
        cleaned_wp = self.workflow_profile.strip()
        normalized_wp = normalize_workflow_profile(cleaned_wp, allow_empty=True) if cleaned_wp else ''
        object.__setattr__(self, 'workflow_profile', normalized_wp)

    @classmethod
    def from_dict(cls, body):
        if (not isinstance(body, dict) or set(body) - _FIELDS
                or not {'scope', 'read_roots'} <= set(body)):
            raise ValueError('Terminal settings require scope and read_roots, without unknown fields.')
        return cls(
            body['scope'], body['read_roots'], artifacts=body.get('artifacts', ()),
            deployment=body.get('deployment'),
            authorize_execution=body.get('authorize_execution', False),
            regime=body.get('regime', 'C'), max_cycles=body.get('max_cycles', 1),
            lab_observation=body.get('lab_observation'),
            workflow_profile=body.get('workflow_profile', ''),
        )

    def as_dict(self):
        return {
            'scope': self.scope,
            'read_roots': list(self.read_roots),
            'artifacts': [dict(item) for item in self.artifacts],
            'deployment': deepcopy(self.deployment),
            'authorize_execution': self.authorize_execution,
            'regime': self.regime,
            'max_cycles': self.max_cycles,
            **({'lab_observation': deepcopy(self.lab_observation)}
               if self.lab_observation is not None else {}),
            **({'workflow_profile': self.workflow_profile}
               if self.workflow_profile else {}),
        }
