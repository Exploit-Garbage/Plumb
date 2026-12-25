"""Laboratory execution effect classification constants shared across kernel and service."""

SOURCE_READ = 'source_read'
PRIVATE_PROCESSING = 'session_private_write'
RUNTIME_OBSERVATION = 'runtime_observation'
SHARED_OR_UNKNOWN = 'shared_or_unknown'
PARALLEL_READ_SIDE_CLASSIFICATIONS = frozenset({
    SOURCE_READ,
    PRIVATE_PROCESSING,
    RUNTIME_OBSERVATION,
})
EFFECT_VERSION = 1

__all__ = [
    'EFFECT_VERSION',
    'PARALLEL_READ_SIDE_CLASSIFICATIONS',
    'PRIVATE_PROCESSING',
    'RUNTIME_OBSERVATION',
    'SHARED_OR_UNKNOWN',
    'SOURCE_READ',
]
