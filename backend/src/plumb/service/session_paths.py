"""Resolve only this Session and its explicitly authorized expert knowledge mounts."""

from pathlib import Path

from plumb.contracts.session_resources import knowledge_documents, snapshot_files


def local_name(root, name):
    supplied = name.removeprefix('capability:')
    documents = knowledge_documents(root) if supplied.startswith(('common/', 'experts/')) else ()
    for row in documents:
        if supplied in (row['doc_id'], row['doc_id'] + '.md'):
            return row['path']
    if name.startswith('capability:'):
        raise ValueError('Unknown capability document ID; use capability.documents in taskpack.json.')
    # Older threads may retain inputs/<id>.json. Resolve only the exact assigned ID
    # through its index; never guess another file or change the stored evidence.
    prefix = 'context/originals' if name.startswith('context/originals/') else 'inputs'
    for row in snapshot_files(root, prefix) if name.startswith(prefix + '/') else ():
        if name == prefix + '/' + row['evidence_id'] + '.json':
            return row['path']
    return name


def resolve_session_path(root, name, allowed_roots=(), denied_paths=(), *, aliases=True):
    supplied = Path(name)
    if supplied.is_absolute():
        # Work-order targets are materialized as absolute allowed-read roots by the kernel.
        # Admission resolved each exact target against task scope; this boundary rechecks it
        # before every host read rather than trusting a guessed path.
        source = _authorized_absolute_path(supplied, allowed_roots, denied_paths)
        if source is None:
            raise ValueError("Absolute path is outside this work order's authorized targets.")
        return str(source), source
    if '..' in supplied.parts:
        raise ValueError('Session paths must be relative and cannot contain .. components.')
    logical = local_name(root, name) if aliases else name
    resolved_root = Path(root).resolve()
    source = (resolved_root / logical).resolve()
    if any(source.is_relative_to(Path(path).resolve()) for path in denied_paths):
        raise ValueError('This path is excluded by the task read policy.')
    if source.is_relative_to(resolved_root):
        return logical, source
    first = Path(logical).parts[0] if Path(logical).parts else ''
    mount = (resolved_root / first).resolve()
    authorized = {Path(path).resolve() for path in allowed_roots}
    if first in ('docs', 'common') and mount in authorized and source.is_relative_to(mount):
        return logical, source
    raise ValueError('This path is outside the Session and its authorized expert knowledge mounts.')


def _authorized_absolute_path(supplied, allowed_roots, denied_paths):
    source = supplied.resolve()
    roots = [Path(path).resolve() for path in allowed_roots]
    if not any(source == root or source.is_relative_to(root) for root in roots):
        return None
    denied = [Path(path).resolve() for path in denied_paths]
    if any(source == path or source.is_relative_to(path) for path in denied):
        return None
    return source


def input_media(root, path):
    prefix = 'context/originals' if path.startswith('context/originals/') else 'inputs'
    row = next((item for item in snapshot_files(root, prefix) if item['path'] == path), None)
    return row['media_type'] if row else None
