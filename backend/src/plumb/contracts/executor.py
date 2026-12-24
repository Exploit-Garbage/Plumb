"""Executor seam contracts (docs/03 §1) — implementation-agnostic.

The kernel hands an executor a ``SessionRequest`` (a mount session directory + a
``taskpack.json``) and gets back a ``SessionResult``. Any backend satisfying this can
replace Codex (docs/03 stance). Metering is best-effort: a missing token category is
``None``, never ``0`` (docs/03 §1 "don't write 0 to fake it").
"""

from dataclasses import dataclass, field
from typing import Callable


@dataclass(frozen=True, slots=True)
class FeatureSet:
    """Version-neutral feature names and parameter keys requested from an executor.

    Codex adds transport fields faster than Plumb can release a new kernel. Keeping the
    request as names plus opaque parameter values lets an adapter negotiate new features
    without changing the kernel contract or silently dropping a requested option.
    """

    required: tuple[str, ...] = ()
    optional: tuple[str, ...] = ()
    parameters: tuple[tuple[str, object], ...] = ()

    def __post_init__(self):
        required = tuple(self.required)
        optional = tuple(self.optional)
        if any(not isinstance(name, str) or not name.strip() for name in (*required, *optional)):
            raise ValueError('Feature names must be non-empty strings.')
        if len(set(required)) != len(required) or len(set(optional)) != len(optional):
            raise ValueError('Feature names must be unique.')
        if set(required) & set(optional):
            raise ValueError('A feature cannot be both required and optional.')
        keys = tuple(name for name, _ in self.parameters)
        invalid_key = any(not isinstance(name, str) or not name.strip() for name in keys)
        if len(set(keys)) != len(keys) or invalid_key:
            raise ValueError('Feature parameter names must be unique non-empty strings.')

    @classmethod
    def from_dict(cls, body: dict | None) -> 'FeatureSet':
        body = body or {}
        parameters = body.get('parameters', {})
        if not isinstance(parameters, dict):
            raise ValueError('Feature parameters must be an object.')
        return cls(tuple(body.get('required', ())), tuple(body.get('optional', ())),
                   tuple(sorted(parameters.items())))

    def as_dict(self) -> dict:
        return {'required': list(self.required), 'optional': list(self.optional),
                'parameters': dict(self.parameters)}


@dataclass(frozen=True, slots=True)
class CapabilityRequest:
    """Executor capabilities a Session may require before process startup."""

    transport: str | None = None
    profile: str | None = None
    features: FeatureSet = field(default_factory=FeatureSet)

    def __post_init__(self):
        if self.transport is not None and (not isinstance(self.transport, str) or not self.transport.strip()):
            raise TypeError('CapabilityRequest.transport must be None or a non-empty string.')
        if self.profile is not None and (not isinstance(self.profile, str) or not self.profile.strip()):
            raise TypeError('CapabilityRequest.profile must be None or a non-empty string.')
        if not isinstance(self.features, FeatureSet):
            raise TypeError('CapabilityRequest.features must be a FeatureSet.')

    @classmethod
    def from_dict(cls, body: 'CapabilityRequest | dict | None') -> 'CapabilityRequest | None':
        if body is None:
            return None
        if isinstance(body, cls):
            return body
        if not isinstance(body, dict):
            raise TypeError('CapabilityRequest must be a CapabilityRequest, dict, or None.')
        features = body.get('features')
        feature_set = features if isinstance(features, FeatureSet) else FeatureSet.from_dict(features)
        return cls(
            transport=body.get('transport'),
            profile=body.get('profile'),
            features=feature_set,
        )

    def as_dict(self) -> dict:
        return {'transport': self.transport, 'profile': self.profile,
                'features': self.features.as_dict()}


@dataclass(frozen=True, slots=True)
class UsageRecord:
    """Best-effort token accounting. Unknown stays unknown.

    ``provider`` / ``response_id`` are ``None`` when the backend does not surface them, so a
    reader can tell "we have no billing receipt" apart from a genuine zero. ``complete`` is
    True only when every token category and all observed execution are covered by the
    counters. Uncovered child activity keeps a parent-only count incomplete, even when the
    parent's categories are complete. This does not assert that a billing receipt was supplied.
    """

    provider: str | None = None
    response_id: str | None = None
    input_tokens: int | None = None
    cached_input_tokens: int | None = None
    output_tokens: int | None = None
    complete: bool = False
    cost_usd: float | None = None

    @property
    def total_tokens(self) -> int | None:
        """Input already includes cached input; cache is a breakdown, not another charge."""
        if self.input_tokens is None or self.output_tokens is None:
            return None
        return self.input_tokens + self.output_tokens

    @classmethod
    def from_dict(cls, body: dict) -> 'UsageRecord':
        # Boundary deserialize for the metering ledger: a missing category reads back as None,
        # never 0 — the honest "we have no count" signal is preserved across persistence.
        return cls(
            provider=body.get('provider'),
            response_id=body.get('response_id'),
            input_tokens=body.get('input_tokens'),
            cached_input_tokens=body.get('cached_input_tokens'),
            output_tokens=body.get('output_tokens'),
            complete=body.get('complete', False),
            cost_usd=body.get('cost_usd'),
        )

    def as_dict(self) -> dict:
        # None stays None on the way to disk; we never write 0 to fake a missing count (docs/03 §1).
        return {
            'provider': self.provider,
            'response_id': self.response_id,
            'input_tokens': self.input_tokens,
            'cached_input_tokens': self.cached_input_tokens,
            'output_tokens': self.output_tokens,
            'total_tokens': self.total_tokens,
            'complete': self.complete,
            'cost_usd': self.cost_usd,
        }


@dataclass(frozen=True, slots=True)
class SessionRequest:
    """What the kernel gives an executor to run one work order.

    ``session_dir`` is the mount session directory (holds ``AGENTS.md``, injected verbatim —
    docs/03 §3). ``taskpack_path`` points at the ``taskpack.json`` the kernel wrote. ``prompt``
    is the explicit instruction text; ``output_schema`` is requested from the backend and
    independently validated by the host. ``scope`` and ``allowed_read_roots`` carry the admitted
    authorization boundary. Legacy timeout/token/cost fields are read for compatibility but
    do not impose research budgets. Protocol readiness and cleanup have their own deadlines;
    observed usage is still recorded and unavailable billing remains unknown. ``is_cancelled``
    is polled so a persisted pause or stop interrupts a session.
    """

    task_id: str | None
    session_dir: str
    taskpack_path: str
    prompt: str
    output_schema: dict | None = None
    model: str | None = None
    timeout_s: float | None = None
    soft_timeout_s: float | None = None
    idle_timeout_s: float | None = None
    max_tool_calls: int | None = None
    max_lab_ops: int | None = None
    max_stagnation_turns: int | None = None
    auto_extend_lease: bool = False
    lease_extension_s: float = 900.0
    lease_extension_tool_calls: int = 120
    max_total_timeout_s: float = 86400.0
    scope: str = ''
    allowed_read_roots: tuple[str, ...] = field(default_factory=tuple)
    is_cancelled: Callable[[], bool] | None = None
    token_limit: int | None = None
    cost_limit_usd: float | None = None
    role: str = 'expert'
    # A local resource owner can pass its live lock to subprocesses across host interruption.
    resource_lock_fd: int | None = None
    publish_runtime: Callable[[dict], object] | None = None
    # Agent identity survives attempts; an executor thread is bound before the first turn.
    agent_id: str | None = None
    thread_id: str | None = None
    agent_dir: str | None = None
    pending_input: Callable[[], list[dict]] | None = None
    input_delivered: Callable[[str], None] | None = None
    dynamic_tools: tuple[dict, ...] = field(default_factory=tuple)
    call_tool: Callable[[str, dict, str], dict] | None = field(default=None, repr=False)
    denied_read_paths: tuple[str, ...] = field(default_factory=tuple)
    secret_env_names: tuple[str, ...] = field(default_factory=tuple)
    # Hosted documentation lookup is separate from the local shell's network permission.
    documentation_search: bool = False
    # This controls the executor command sandbox, not separately authorized host tools.
    network_access: bool = False
    # Operator-selected collection boundary, frozen with the Task rather than inferred from its goal.
    lab_observation_mode: bool = False
    # Native app-server turn items, currently localImage entries staged by the kernel.
    input_items: tuple[dict, ...] = field(default_factory=tuple)
    tool_profile: str = 'legacy'
    tool_contract_version: int = 1
    # Frozen at Task creation; older and paused native threads keep full tool receipts.
    tool_result_projection: str = 'full'
    capability_receipt: dict | None = field(default=None, repr=False)
    prior_tool_contract: dict | None = field(default=None, repr=False)
    # Optional extension point for Codex-version-specific capabilities. Legacy callers leave it
    # unset and retain the existing profile/tool-contract negotiation.
    capability_request: CapabilityRequest | None = field(default=None, repr=False)
    # Only a confirmed operator pause may retain a native goal across executor processes.
    native_goal_resume: dict | None = field(default=None, repr=False)
    native_goal_pause_requested: Callable[[], bool] | None = field(default=None, repr=False)
    # Bounded single-turn recovery for substantive_finalization: keeps the original tool
    # contract verbatim for thread/resume while routing to single-turn _Runtime instead of
    # restarting a multi-turn NativeGoalRuntime research loop.
    finalization_only: bool = False
    # A dialogue is owned by a conversation, even before any research Task exists.
    conversation_id: str | None = None
    # Text responses still require a successful terminal receipt; a missing schema is not a mode.
    output_format: str = 'json'
    # Correlated host control messages cannot also become a final response. Candidates
    # may be excluded before acknowledgement; this callback never grants recovery.
    interim_messages: Callable[[str, str], tuple[dict, ...]] | None = field(default=None, repr=False)

    def __post_init__(self):
        if self.output_format not in ('json', 'text'):
            raise ValueError('output_format must be json or text.')
        if self.output_format == 'text' and self.output_schema is not None:
            raise ValueError('Text output cannot request a JSON output schema.')
        if self.capability_request is not None and not isinstance(self.capability_request, CapabilityRequest):
            raise TypeError('SessionRequest.capability_request must be a CapabilityRequest or None.')


@dataclass(frozen=True, slots=True)
class SessionResult:
    """What an executor returns from one session.

    ``output`` is the parsed structured reply (or ``None`` in explicit text mode).
    Text mode preserves the accepted response in ``final_text``.
    ``raw_events`` keeps the backend's event lines for forensics. ``usage`` is best-effort;
    interrupted counts are known lower bounds with ``complete=False``. ``stop_reason`` is None
    on completion, otherwise cancellation or an execution/protocol failure. An
    interrupted session has no acceptable output, even if a partial message was already emitted.
    ``output_error`` describes a completed reply that could not be decoded. Format recovery
    is separate from research rework; original final text survives either outcome.
    """

    task_id: str | None
    output: dict | None
    usage: UsageRecord
    raw_events: tuple[str, ...] = field(default_factory=tuple)
    stop_reason: str | None = None
    output_error: str | None = None
    thread_id: str | None = None
    turn_id: str | None = None
    final_text: str | None = None
    # Host assembly of an explicit author patch; raw wire bytes remain separately archived.
    submission_provenance: dict | None = None
    # Executor observations do not override later host settlement or fill historical gaps.
    usage_diagnostics: dict | None = None
    # A completed control reply is distinct from malformed substantive output. Recovery
    # still requires the kernel's persisted identity, cleanup and allowance checks.
    finalization_diagnostics: dict | None = None
