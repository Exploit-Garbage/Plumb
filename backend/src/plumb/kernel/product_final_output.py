"""Project validated findings into the host-facing final deliverable directory.

The internal ``deliverables`` tree keeps the complete audit chain. This module is a deliberately
tiny projection layer: every accepted finding for one product version becomes a public directory
containing only an executable PoC and its matching analysis report.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import tempfile
from pathlib import Path

from plumb.kernel.product_findings import read_product_findings

FINAL_OUTPUT_SCHEMA = 'plumb.product_final_output/v1'
FINAL_FILES = frozenset({'poc.py', 'analysis.md'})
_SAFE_DIRECTORY_ID = re.compile(r'^[A-Za-z0-9][A-Za-z0-9_.-]{0,128}$')


class ProductFinalOutputError(ValueError):
    """A finding cannot be projected into the final output directory."""


def final_output_root(output_root=None):
    """Return the configured host-level output root."""
    if output_root is not None:
        return Path(output_root).expanduser()
    return Path.home() / '.plumb' / 'output'


def publish_final_product_outputs(*, store, task_id, output_root=None):
    """Write only ``poc.py`` and ``analysis.md`` for each validated finding."""
    task = store.load_task(task_id)
    if task is None:
        raise ProductFinalOutputError(f'Cannot publish outputs for missing task {task_id!r}.')
    product_id = task.record.product_id
    _require_directory_id(product_id, 'product_id')
    try:
        findings = read_product_findings(store, task_id).get('findings', [])
    except (OSError, UnicodeError, json.JSONDecodeError) as error:
        raise ProductFinalOutputError(
            f'Internal finding index cannot be read: {error}') from error
    root = final_output_root(output_root)
    if not findings:
        return {
            'schema': FINAL_OUTPUT_SCHEMA, 'task_id': task_id, 'product_id': product_id,
            'output_root': str(root), 'finding_count': 0, 'findings': [],
        }

    version = _product_version_directory(store, task_id)
    published = []
    with _publication_lock(root):
        for finding in findings:
            package = _verified_finding_package(
                finding=finding, product_id=product_id, task_id=task_id)
            directory = _publish_finding(
                root=root, product_id=product_id, version=version, finding=package)
            published.append({
                'finding_id': package['finding_id'],
                'directory_path': str(directory.resolve()),
                'poc_sha256': package['poc_sha256'],
            })
    return {
        'schema': FINAL_OUTPUT_SCHEMA, 'task_id': task_id, 'product_id': product_id,
        'product_version': version, 'output_root': str(root.resolve()),
        'finding_count': len(published), 'findings': published,
    }


def _product_version_directory(store, task_id):
    """Derive the version directory from immutable task source-binding events."""
    versions = []
    for event in store.list_events(task_id, kinds=('artifact_import', 'source_bound')):
        if event.get('kind') == 'artifact_import':
            versions.extend(
                row.get('version', '') for row in event.get('artifacts', ())
                if isinstance(row, dict))
        elif event.get('kind') == 'source_bound':
            versions.append(event.get('version', ''))
    versions = list(dict.fromkeys(
        version.strip() for version in versions
        if isinstance(version, str) and version.strip()))
    if not versions:
        return _version_slug('unversioned')
    if len(versions) != 1:
        keys = ', '.join(repr(version) for version in versions[:5])
        raise ProductFinalOutputError(f'Task binds multiple product versions: {keys}.')
    return _version_slug(versions[0])


def _version_slug(version):
    slug = re.sub(r'[^A-Za-z0-9_.-]+', '-', version).strip('-')
    if not slug or not re.match(r'^[A-Za-z0-9]', slug):
        slug = 'version-' + slug
    if slug != version or len(slug) > 96:
        slug = f'{slug[:96]}__{hashlib.sha256(version.encode("utf-8")).hexdigest()[:12]}'
    _require_directory_id(slug, 'version')
    return slug


def _verified_finding_package(*, finding, product_id, task_id):
    if not isinstance(finding, dict):
        raise ProductFinalOutputError('Finding index entry must be an object.')
    chain_id = finding.get('chain_id', '')
    poc_id = finding.get('poc_id', '')
    _require_directory_id(chain_id, 'chain_id')
    _require_directory_id(poc_id, 'poc_id')
    directory = Path(finding.get('directory_path', ''))
    if directory.is_symlink() or not directory.is_dir():
        raise ProductFinalOutputError(f'Internal finding package is missing for {poc_id!r}.')

    manifest_path = directory / 'manifest.json'
    if manifest_path.is_symlink() or not manifest_path.is_file():
        raise ProductFinalOutputError(f'Internal finding package has no manifest for {poc_id!r}.')
    try:
        manifest = json.loads(manifest_path.read_text(encoding='utf-8'))
    except (OSError, UnicodeError, json.JSONDecodeError) as error:
        raise ProductFinalOutputError(
            f'Internal finding manifest cannot be parsed for {poc_id!r}: {error}') from error
    if (manifest.get('product_id') != product_id
            or manifest.get('task_id') != task_id
            or manifest.get('poc_id') != poc_id
            or manifest.get('chain_id') != chain_id
            or manifest.get('auth_mode') != 'unauth_rce'
            or manifest.get('category') != 'unauthenticated_remote_code_execution'):
        raise ProductFinalOutputError(f'Internal finding manifest does not match {poc_id!r}.')

    content = {}
    for relative in FINAL_FILES:
        internal_name = 'poc.py' if relative == 'poc.py' else 'final_analysis_report.md'
        content[relative] = _manifest_file_bytes(
            directory=directory, manifest=manifest, relative_path=internal_name)
        if not content[relative]:
            raise ProductFinalOutputError(
                f'Internal finding {poc_id!r} has an empty {internal_name}.')

    actual_poc_hash = hashlib.sha256(content['poc.py']).hexdigest()
    if finding.get('poc_sha256', '').lower() != actual_poc_hash:
        raise ProductFinalOutputError(f'Finding index hash does not match {poc_id!r} bytes.')
    return {
        'finding_id': _finding_id(chain_id, poc_id), 'chain_id': chain_id,
        'poc_id': poc_id, 'poc_sha256': actual_poc_hash, 'content': content,
    }


def _finding_id(chain_id, poc_id):
    """Build a readable, bounded ID that is unique even if component IDs contain separators."""
    chain_slug = chain_id[:32] + ('-' if len(chain_id) > 32 else '')
    poc_slug = poc_id[:32] + ('-' if len(poc_id) > 32 else '')
    chain_hash = hashlib.sha256(chain_id.encode('utf-8')).hexdigest()[:12]
    poc_hash = hashlib.sha256(poc_id.encode('utf-8')).hexdigest()[:12]
    finding_id = f'unauth_rce__c-{chain_slug}{chain_hash}__p-{poc_slug}{poc_hash}'
    _require_directory_id(finding_id, 'finding_id')
    return finding_id


def _manifest_file_bytes(*, directory, manifest, relative_path):
    entry = next(
        (row for row in manifest.get('files', ())
         if isinstance(row, dict) and row.get('relative_path') == relative_path), None)
    if entry is None:
        raise ProductFinalOutputError(f'Internal manifest is missing {relative_path!r}.')
    path = directory / relative_path
    if path.is_symlink() or not path.is_file():
        raise ProductFinalOutputError(
            f'Internal finding file {relative_path!r} is missing or invalid.')
    data = path.read_bytes()
    digest = hashlib.sha256(data).hexdigest()
    if entry.get('sha256', '').lower() != digest or entry.get('bytes') != len(data):
        raise ProductFinalOutputError(
            f'Internal finding file {relative_path!r} does not match its manifest.')
    return data


def _publish_finding(*, root, product_id, version, finding):
    root = Path(root).expanduser()
    destination = root / product_id / version / finding['finding_id']
    expected = dict(finding['content'])
    _mkdir_without_symlink(root, root / product_id / version)
    if destination.is_symlink() or destination.exists():
        _require_idempotent_directory(destination, finding, expected)
        return destination

    parent = root / product_id / version
    staging = Path(tempfile.mkdtemp(prefix=f'.{finding["finding_id"]}.', dir=parent))
    try:
        for name, data in expected.items():
            output = staging / name
            if output.exists() or output.is_symlink():
                raise ProductFinalOutputError(f'Unexpected staged final file {name!r}.')
            output.write_bytes(data)
            with output.open('rb') as stream:
                os.fsync(stream.fileno())
        if destination.is_symlink() or destination.exists():
            raise ProductFinalOutputError(
                f'Final output destination for {finding["finding_id"]!r} appeared during publication.')
        os.replace(staging, destination)
    finally:
        if staging.exists():
            shutil.rmtree(staging, ignore_errors=True)
    return destination


def _require_idempotent_directory(destination, finding, expected):
    if destination.is_symlink() or not destination.is_dir():
        raise ProductFinalOutputError(
            f'Final output destination for {finding["finding_id"]!r} is invalid.')
    try:
        paths = list(destination.iterdir())
        for path in paths:
            if path.is_symlink() or not path.is_file():
                raise ProductFinalOutputError(
                    f'Final output entry {path.name!r} for {finding["finding_id"]!r} is not a regular file.')
        existing = {path.name: path.read_bytes() for path in paths}
    except OSError as error:
        raise ProductFinalOutputError(
            f'Final output directory for {finding["finding_id"]!r} cannot be read: {error}') from error
    if set(existing) != FINAL_FILES:
        raise ProductFinalOutputError(
            f'Final output directory for {finding["finding_id"]!r} does not contain exactly '
            f'{sorted(FINAL_FILES)}.')
    for name, data in expected.items():
        if existing[name] != data:
            raise ProductFinalOutputError(
                f'Final output {name!r} for {finding["finding_id"]!r} has different bytes.')


def _mkdir_without_symlink(root, destination):
    """Create all parents below one physical output root and reject symlink escapes."""
    root = Path(root).expanduser()
    destination = Path(destination).expanduser()
    if root.is_symlink():
        raise ProductFinalOutputError('Final output root cannot be a symbolic link.')
    root.mkdir(parents=True, exist_ok=True)
    try:
        relative = destination.relative_to(root)
    except ValueError as error:
        raise ProductFinalOutputError('Final output path escapes the output root.') from error
    current = root
    for part in relative.parts:
        current = current / part
        if current.is_symlink():
            raise ProductFinalOutputError(
                f'Final output path component {part!r} is a symbolic link.')
        if not current.exists():
            current.mkdir()
        elif not current.is_dir():
            raise ProductFinalOutputError(
                f'Final output path component {part!r} is not a directory.')


def _require_directory_id(value, field):
    if not _SAFE_DIRECTORY_ID.fullmatch(value if isinstance(value, str) else ''):
        raise ProductFinalOutputError(f'{field} must be a safe non-traversal identifier.')


class _publication_lock:
    """Serialize final-output publication and conflict checks on one host."""

    def __init__(self, root):
        self.root = Path(root).expanduser()
        self.stream = None

    def __enter__(self):
        import fcntl
        if self.root.is_symlink():
            raise ProductFinalOutputError('Final output root cannot be a symbolic link.')
        self.root.mkdir(parents=True, exist_ok=True)
        lock_path = self.root / '.publish.lock'
        if lock_path.is_symlink():
            raise ProductFinalOutputError(
                'Final output publication lock cannot be a symbolic link.')
        fd = os.open(lock_path, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
        self.stream = os.fdopen(fd, 'a+b')
        fcntl.flock(self.stream.fileno(), fcntl.LOCK_EX)
        return self

    def __exit__(self, exc_type, exc_value, traceback):
        import fcntl
        fcntl.flock(self.stream.fileno(), fcntl.LOCK_UN)
        self.stream.close()
