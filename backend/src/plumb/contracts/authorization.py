"""Authorization — the task contract the kernel requires before it starts anything.

This file carries one of the lines that must never be sanded away (docs/06 §7.4): Plumb only
acts inside an authorized scope, in simulation. The authorization object *is* that identity —
not defensive validation. The kernel's start gate is a single clean line:

    if task.authorization is None: reject

No contract → no start (docs/06 §4 P1 seam). The ``mode`` and ``simulation`` markers are a
product feature (every artifact is tagged simulation), not a check to be optimized out.
"""

from dataclasses import dataclass, field
from pathlib import Path

from plumb.contracts.budget import Budget
from plumb.contracts.lab_observation import normalize_lab_observation

SIMULATION_ONLY = 'simulation_only'


@dataclass(frozen=True, slots=True)
class Authorization:
    """The authority under which one task may run, independent of usage accounting.

    ``scope`` is the authorized target description (what the operator sanctioned). ``mode`` is
    fixed to ``simulation_only`` in v1 — the field exists so the isolated-lab marker travels
    with the contract and onto every artifact for authorized private lab runs.
    """

    task_id: str
    scope: str
    budget: Budget = field(default_factory=Budget.unbounded)
    mode: str = SIMULATION_ONLY
    read_roots: tuple[str, ...] = ()
    goal_criteria: tuple[str, ...] = ()
    lab_observation: dict | None = None

    def __post_init__(self) -> None:
        if not isinstance(self.scope, str) or not self.scope.strip():
            raise ValueError('Authorization scope must not be empty.')
        if self.mode != SIMULATION_ONLY:
            raise ValueError('Authorization mode must be simulation_only.')
        criteria = _validate_goal(self.goal_criteria)
        object.__setattr__(self, 'goal_criteria', criteria)
        object.__setattr__(self, 'lab_observation', normalize_lab_observation(self.lab_observation))
        # Legacy callers may still submit cap fields. They no longer constrain any mode.
        object.__setattr__(self, 'budget', Budget.unbounded())
        if not isinstance(self.read_roots, (tuple, list)):
            raise ValueError('Authorization read roots must be an array of local paths.')
        roots = []
        for root in self.read_roots:
            if not isinstance(root, str):
                raise ValueError('Authorization read root must be an absolute local path.')
            path = Path(root)
            if not path.is_absolute() or not path.exists():
                raise ValueError('Authorization read root must be an existing absolute local path.')
            roots.append(str(path.resolve()))
        # Bind symlinks once at authorization, so a later proposal cannot expand the grant.
        object.__setattr__(self, 'read_roots', tuple(roots))


def _validate_goal(criteria):
    if not isinstance(criteria, (tuple, list)) or any(
        not isinstance(item, str) or not item.strip() for item in criteria
    ):
        raise ValueError('Goal acceptance must be an array of nonempty criteria.')
    return tuple(dict.fromkeys(criteria))
