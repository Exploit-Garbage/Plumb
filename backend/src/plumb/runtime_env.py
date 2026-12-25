"""Keep CLI configuration writes local to the invoking command."""

from contextlib import contextmanager
from contextvars import ContextVar
import os


_changes = ContextVar('runtime_env_changes', default=None)


def _assign(env, name, value):
    if value is None:
        env.pop(name, None)
    else:
        env[name] = value


def apply_env_updates(updates, environ=None):
    env = os.environ if environ is None else environ
    changes = _changes.get() if env is os.environ else None
    for name, value in updates.items():
        if changes is not None:
            current = env.get(name)
            original, written = changes.get(name, (current, current))
            # A host override between reloads becomes the new value to restore.
            changes[name] = (original if current == written else current), value
        _assign(env, name, value)


def _restore_changes(env, changes):
    for name, (original, written) in changes.items():
        # An embedding host can update its own environment while the CLI is open.
        if env.get(name) == written:
            _assign(env, name, original)


def source_environ():
    """An earlier provider's exported value is not input for the next provider."""
    changes = _changes.get()
    if not changes:
        return os.environ
    source = os.environ.copy()
    _restore_changes(source, changes)
    return source


@contextmanager
def scoped_runtime_env():
    changes = {}
    token = _changes.set(changes)
    try:
        yield
    finally:
        _changes.reset(token)
        _restore_changes(os.environ, changes)
