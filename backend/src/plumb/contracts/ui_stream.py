"""Pure value contracts for incremental UI update streams and interactive cards.

Zero reverse imports: this module depends strictly on Python stdlib.
"""

from dataclasses import dataclass, field

RESPONSE_FORMAT_LEGACY_JSON = 'legacy_json_v1'
RESPONSE_FORMAT_NATIVE_V2 = 'native_text_v2'
RESPONSE_FORMAT_NATIVE_V3 = 'native_text_v3'
NATIVE_TEXT_FORMATS = frozenset({RESPONSE_FORMAT_NATIVE_V2, RESPONSE_FORMAT_NATIVE_V3})
VALID_RESPONSE_FORMATS = frozenset({
    RESPONSE_FORMAT_LEGACY_JSON,
    RESPONSE_FORMAT_NATIVE_V2,
    RESPONSE_FORMAT_NATIVE_V3,
})

STREAM_CHANNEL_THINKING = 'thinking'
STREAM_CHANNEL_FINAL = 'final'
VALID_STREAM_CHANNELS = frozenset({STREAM_CHANNEL_THINKING, STREAM_CHANNEL_FINAL})

CARD_KINDS = frozenset({
    'authorization',
    'proposal',
    'external_input',
    'reply_failure',
    'reply_resume',
    'clarification',
})


def normalize_cursors(cursors: dict[str, int] | tuple[tuple[str, int], ...] | None) -> tuple[tuple[str, int], ...]:
    if not cursors:
        return ()
    if isinstance(cursors, dict):
        items = ((str(key), int(value)) for key, value in cursors.items())
    else:
        items = ((str(key), int(value)) for key, value in cursors)
    return tuple(sorted(items))


def cursors_dict(cursors: tuple[tuple[str, int], ...] | dict[str, int] | None) -> dict[str, int]:
    if not cursors:
        return {}
    if isinstance(cursors, dict):
        return {str(key): int(value) for key, value in cursors.items()}
    return {str(key): int(value) for key, value in cursors}


@dataclass(frozen=True, slots=True)
class UpdateCursor:
    """Immutable cursor across repository version and per-session stream sequences."""

    repo_version: int
    conversation_id: str
    task_id: str | None = None
    dialogue_cursors: tuple[tuple[str, int], ...] = ()
    research_cursors: tuple[tuple[str, int], ...] = ()

    def __post_init__(self):
        if type(self.repo_version) is not int or self.repo_version < 0:
            raise ValueError('UpdateCursor.repo_version must be a non-negative integer.')
        if not isinstance(self.conversation_id, str) or not self.conversation_id:
            raise ValueError('UpdateCursor.conversation_id must be nonempty text.')
        object.__setattr__(self, 'dialogue_cursors', normalize_cursors(self.dialogue_cursors))
        object.__setattr__(self, 'research_cursors', normalize_cursors(self.research_cursors))

    def dialogue_map(self) -> dict[str, int]:
        return cursors_dict(self.dialogue_cursors)

    def research_map(self) -> dict[str, int]:
        return cursors_dict(self.research_cursors)


@dataclass(frozen=True, slots=True)
class CardAction:
    """One explicit keyboard-activatable action on a non-hijacking interaction card."""

    key: str
    label: str
    action_id: str
    primary: bool = False
    destructive: bool = False

    def __post_init__(self):
        if not self.key or not self.label or not self.action_id:
            raise ValueError('CardAction requires nonempty key, label and action_id.')


@dataclass(frozen=True, slots=True)
class PendingInteractionCard:
    """Structured operator decision item surfaced in the non-hijacking card deck."""

    card_id: str
    kind: str
    title: str
    summary: str
    detail_lines: tuple[str, ...] = ()
    actions: tuple[CardAction, ...] = ()
    metadata: dict = field(default_factory=dict)
    priority: int = 50

    def __post_init__(self):
        if not self.card_id:
            raise ValueError('PendingInteractionCard.card_id must be nonempty.')
        if self.kind not in CARD_KINDS:
            raise ValueError(f'Unknown interaction card kind: {self.kind}')
        object.__setattr__(self, 'detail_lines', tuple(str(line) for line in self.detail_lines))
        object.__setattr__(self, 'actions', tuple(self.actions))


@dataclass(frozen=True, slots=True)
class UiDeltaBatch:
    """Incremental update emitted by PlumbService.poll_updates / subscribe_updates."""

    cursor: UpdateCursor
    conversation_changed: bool = False
    task_changed: bool = False
    dialogue_frames: tuple[dict, ...] = ()
    research_frames: tuple[dict, ...] = ()
    wake_reason: str = 'poll'

    @property
    def has_changes(self) -> bool:
        return (
            self.conversation_changed
            or self.task_changed
            or bool(self.dialogue_frames)
            or bool(self.research_frames)
        )
