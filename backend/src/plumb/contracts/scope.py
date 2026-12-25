"""Resolve local read authority at admission and again at the filesystem execution boundary."""

from pathlib import Path


def read_targets(targets: tuple[str, ...], allowed_read_roots: tuple[str, ...]) -> tuple[str, ...]:
    roots = tuple(Path(root).resolve() for root in allowed_read_roots)
    resolved = []
    for target in targets:
        if not isinstance(target, str):
            raise ValueError('Scope targets must be absolute local paths.')
        # Without local read authority, even an existence check would disclose host state.
        if not roots:
            raise ValueError('Local target denied: this task has no authorized read roots.')
        path = Path(target)
        if not path.is_absolute() or not path.exists():
            raise ValueError('Scope target must be an existing absolute local path.')
        path = path.resolve()
        if not any(path.is_relative_to(root) for root in roots):
            raise ValueError('Scope target is outside the authorized read roots.')
        resolved.append(str(path))
    # Empty targets grant only the mounted expert knowledge, never all authorized target roots.
    return tuple(resolved)

