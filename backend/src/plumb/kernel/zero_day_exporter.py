"""Dedicated `~/.plumb/0day/` exporter for blind-replay-confirmed `unauth_rce` findings.

Enforces three non-negotiable guarantees:
1. Scope lock: ONLY complete, 3-of-3 reproducible `unauth_rce` findings with full chain and final
   analysis report are eligible (`auth_rce` and non-RCE classes never enter `0day/`).
2. B-class blind-replay hard gate (`require_blind_replay=True` by default): requires an accepted
   `review_attack_validator` delivery confirming `yes_on_target` with non-empty `marker` and
   `evidence_ref`, and zero `no_on_target` / `WITHDRAWN` / `REFUTED` vetoes.
3. Atomic staging + `fcntl.flock` + post-hoc retraction into `_retracted/.../<vul_name>__retracted/`
   with `RETRACTION_REASON.txt` if any upstream vulnerability is later refuted or withdrawn.
"""

from __future__ import annotations

import csv
import hashlib
import io
import json
import os
import re
import shutil
import tempfile
from pathlib import Path, PurePosixPath
from typing import Iterable, Sequence

from plumb.kernel.port_bus import PORT_PACKETS, VULN_LEDGER
from plumb.kernel.product_findings import (
    DELIVERABLES_ROOT,
    ProductFindingsError,
    _accepted_deliveries,
    publish_product_findings,
    read_product_findings,
)
from plumb.kernel.store import Stored
from plumb.kernel.vuln_ledger import (
    NEGATIVE_LEDGER_STATES,
    STATE_INDEPENDENTLY_CONFIRMED,
    VALID_LEDGER_STATES,
    VulnLedgerReducer,
)

ZERO_DAY_SCHEMA = 'plumb.zero_day_output/v1'
ZERO_DAY_INDEX_SCHEMA = 'plumb.zero_day_output.catalog/v1'
BLIND_REPLAY_SCHEMA = 'plumb.zero_day_blind_replay_verdict/v1'
ZERO_DAY_ENV = 'PLUMB_0DAY_ROOT'
ZERO_DAY_EXPORTED_EVENT = 'zero_day_exported'
ZERO_DAY_RETRACTED_EVENT = 'zero_day_retracted'
RETRACTED_DIRNAME = '_retracted'

_SAFE_SEGMENT_RE = re.compile(r'^[A-Za-z0-9][A-Za-z0-9_.-]{0,79}$')
_QUALIFIED_TOKEN_RE = re.compile(r'\b([a-z][a-z0-9_]{2,48}:[A-Za-z0-9_.:-]{1,96})\b')
_STRIP_SLUG_WORDS = frozenset({
    'unauth',
    'unauthenticated',
    'rce',
    'remote',
    'code',
    'execution',
})


class ZeroDayExportError(ValueError):
    """Raised when an internal finding or target output root violates 0day safety invariants."""


class _AcceptedOrderViewStore:
    """Read-through view projecting orders with an accepted current-attempt delivery as completed.

    Allows streaming hooks in ``port_publication.py`` (invoked right after ``append_delivery`` and
    just before ``save_work_order(COMPLETED)``) to materialize findings without mutating SQLite
    work-order revisions prematurely.
    """

    def __init__(self, backing):
        self._backing = backing

    def __getattr__(self, name):
        return getattr(self._backing, name)

    def list_work_orders(self, task_id: str):
        orders = self._backing.list_work_orders(task_id)
        projected = []
        for stored in orders:
            order = stored.record
            if order.status in ('running', 'waiting') and not order.exit_review_for:
                deliveries = self._backing.list_deliveries_for_work_order(order.work_order_id)
                has_accepted_current = any(
                    row.get('disposition') == 'accepted'
                    and row.get('attempt', 0) == order.attempts
                    for row in deliveries
                )
                if has_accepted_current:
                    projected.append(Stored(order.with_status('completed'), stored.revision))
                    continue
            projected.append(stored)
        return projected


def zero_day_output_root(
    output_root: str | Path | None = None,
    *,
    store=None,
    task_id: str | None = None,
) -> Path:
    """Resolve the target `0day` root with sandbox & simulation fallback safety."""
    if output_root is not None and str(output_root).strip():
        return Path(output_root).expanduser()

    env_root = os.environ.get(ZERO_DAY_ENV, '').strip()
    if env_root:
        return Path(env_root).expanduser()

    fallback_root = (
        Path(store.sessions_root).expanduser().parent / '0day'
        if store is not None and getattr(store, 'sessions_root', None) is not None
        else None
    )
    auth_mode = _task_authorization_mode(store, task_id)
    if auth_mode == 'simulation_only' and fallback_root is not None:
        return fallback_root

    home = Path.home().expanduser()
    if (
        auth_mode == 'simulation'
        and fallback_root is not None
        and _is_temp_path(fallback_root)
        and not _is_temp_path(home)
    ):
        return fallback_root

    candidate = home / '.plumb' / '0day'
    if _can_write_target(candidate):
        return candidate
    if fallback_root is not None:
        return fallback_root
    return candidate


def export_zero_day_outputs(
    *,
    store,
    evidence,
    task_id: str,
    output_root: str | Path | None = None,
    require_blind_replay: bool = True,
) -> dict:
    """Export verified, blind-replayed `unauth_rce` packages to `<0day_root>/<product>/<version>/<vul_name>/`."""
    if store is None:
        raise ZeroDayExportError('Cannot export 0day outputs without a store.')
    stored_task = store.load_task(task_id)
    if stored_task is None:
        raise ZeroDayExportError(f'Cannot export 0day outputs for missing task {task_id!r}.')

    task = stored_task.record
    product_id = task.product_id
    root = zero_day_output_root(output_root, store=store, task_id=task_id)
    view_store = _AcceptedOrderViewStore(store)

    findings_doc = _refresh_or_read_internal_findings(view_store, evidence, task_id, product_id)
    internal_findings = list(findings_doc.get('findings') or ())
    unpublished_rows = list(findings_doc.get('unpublished_rows') or ())

    report_doc = _load_latest_report_json(view_store, evidence, task_id, internal_findings)
    product_name = _resolve_product_name(store, task, report_doc)
    version = _resolve_product_version(store, task_id, report_doc)

    index_exists = not root.is_symlink() and (root / 'index.json').is_file()
    if not internal_findings and not index_exists:
        return {
            'schema': ZERO_DAY_SCHEMA,
            'task_id': task_id,
            'product_id': product_id,
            'product_name': product_name,
            'product_version': version,
            'output_root': str(root),
            'require_blind_replay': bool(require_blind_replay),
            'finding_count': 0,
            'exported_count': 0,
            'newly_written_count': 0,
            'findings': [],
            'newly_exported': [],
            'pending_blind_replay': [],
            'skipped_findings': [],
            'unpublished_rows': unpublished_rows,
            'retracted_count': 0,
            'retracted_findings': [],
        }

    validator_records = _collect_attack_validator_records(store, evidence, task_id)
    falsifier_negatives = _collect_falsifier_negatives(store, evidence, task_id)

    verified_candidates: list[dict] = []
    pending_blind_replay: list[dict] = []
    skipped_findings: list[dict] = []
    vetoed_identities: dict[tuple[str, str], str] = {}

    for row in unpublished_rows:
        if isinstance(row, dict):
            reason = str(row.get('reason', '') or '')
            if any(tok in reason.lower() for tok in ('withdrawn', 'refuted', 'stale')):
                key = (str(row.get('chain_id', '')), str(row.get('poc_id', '')))
                vetoed_identities[key] = reason

    for finding_entry in internal_findings:
        pkg = _verify_internal_finding_package(
            finding_entry=finding_entry,
            product_id=product_id,
            task_id=task_id,
        )
        chain_id = pkg['chain_id']
        poc_id = pkg['poc_id']
        chain_doc = pkg['chain_doc']
        report_finding = pkg['report_finding']
        ref_points = _extract_referenced_points(store, task_id, chain_doc, report_finding, pkg['manifest'])

        live_retraction_reason = _live_invalidation_reason(
            store=store,
            task_id=task_id,
            chain_id=chain_id,
            poc_id=poc_id,
            chain_doc=chain_doc,
            ref_points=ref_points,
            manifest=pkg['manifest'],
            validator_records=validator_records,
            falsifier_negatives=falsifier_negatives,
        )
        if live_retraction_reason:
            vetoed_identities[(chain_id, poc_id)] = live_retraction_reason
            skipped_findings.append({
                'chain_id': chain_id,
                'poc_id': poc_id,
                'reason': live_retraction_reason,
            })
            continue

        gate_ok, verdict_doc, gate_reason, matched_points = _evaluate_blind_replay_gate(
            store=store,
            task_id=task_id,
            chain_id=chain_id,
            poc_id=poc_id,
            ref_points=ref_points,
            validator_records=validator_records,
            require_blind_replay=require_blind_replay,
        )
        if not gate_ok:
            skip_entry = {
                'chain_id': chain_id,
                'poc_id': poc_id,
                'reason': gate_reason,
            }
            skipped_findings.append(skip_entry)
            if gate_reason == 'awaiting_review_attack_validator_blind_replay':
                pending_blind_replay.append(dict(skip_entry))
            elif 'no_on_target' in gate_reason:
                vetoed_identities[(chain_id, poc_id)] = gate_reason
            continue

        all_tracked_points = sorted(
            {f'{src}:{pid}' if src else pid for src, pid in (*ref_points, *matched_points) if pid}
        )
        verified_candidates.append({
            **pkg,
            'verdict_doc': verdict_doc,
            'tracked_points': all_tracked_points,
            'ref_tuples': tuple(dict.fromkeys((*ref_points, *matched_points))),
            'source_work_order_ids': list(pkg['manifest'].get('_resolved_work_order_ids') or ()),
        })

    if not verified_candidates and not index_exists:
        return {
            'schema': ZERO_DAY_SCHEMA,
            'task_id': task_id,
            'product_id': product_id,
            'product_name': product_name,
            'product_version': version,
            'output_root': str(root),
            'require_blind_replay': bool(require_blind_replay),
            'finding_count': 0,
            'exported_count': 0,
            'newly_written_count': 0,
            'findings': [],
            'newly_exported': [],
            'pending_blind_replay': pending_blind_replay,
            'skipped_findings': skipped_findings,
            'unpublished_rows': unpublished_rows,
            'retracted_count': 0,
            'retracted_findings': [],
        }

    published: list[dict] = []
    newly_exported: list[dict] = []
    retracted_now: list[dict] = []

    with _zero_day_lock(root):
        catalog = _load_catalog(root)
        retracted_now = _reconcile_retractions_locked(
            root=root,
            store=store,
            task_id=task_id,
            catalog=catalog,
            active_keys={(c['chain_id'], c['poc_id']) for c in verified_candidates},
            vetoed_identities=vetoed_identities,
            validator_records=validator_records,
            falsifier_negatives=falsifier_negatives,
        )

        for candidate in verified_candidates:
            vul_name = _resolve_vul_name_locked(
                catalog=catalog,
                task_id=task_id,
                product_name=product_name,
                version=version,
                candidate=candidate,
            )
            destination, created_now = _stage_and_publish_zero_day(
                root=root,
                product_name=product_name,
                version=version,
                vul_name=vul_name,
                candidate=candidate,
            )
            resolved_dir = str(destination.resolve())
            record = {
                'task_id': task_id,
                'product_id': product_id,
                'product_name': product_name,
                'product_version': version,
                'vul_name': vul_name,
                'chain_id': candidate['chain_id'],
                'poc_id': candidate['poc_id'],
                'family_id': candidate['family_id'],
                'auth_mode': 'unauth_rce',
                'category': 'unauthenticated_remote_code_execution',
                'poc_sha256': candidate['poc_sha256'],
                'directory_path': resolved_dir,
                'poc_path': str((destination / 'poc.py').resolve()),
                'markdown_path': str((destination / f'{vul_name}.md').resolve()),
                'evidence_dir': str((destination / 'evidence').resolve()),
                'tracked_points': candidate['tracked_points'],
                'source_delivery_ids': candidate['source_delivery_ids'],
                'source_work_order_ids': candidate['source_work_order_ids'],
            }
            published.append(record)
            if created_now:
                newly_exported.append(record)
            _upsert_catalog_finding(catalog, record)
            _sync_ledger_exported(
                store=store,
                task_id=task_id,
                ref_tuples=candidate['ref_tuples'],
                directory_path=resolved_dir,
                vul_name=vul_name,
            )

        _write_catalog_locked(root, catalog)

    return {
        'schema': ZERO_DAY_SCHEMA,
        'task_id': task_id,
        'product_id': product_id,
        'product_name': product_name,
        'product_version': version,
        'output_root': str(root.resolve()),
        'require_blind_replay': bool(require_blind_replay),
        'finding_count': len(published),
        'exported_count': len(published),
        'newly_written_count': len(newly_exported),
        'findings': published,
        'newly_exported': newly_exported,
        'pending_blind_replay': pending_blind_replay,
        'skipped_findings': skipped_findings,
        'unpublished_rows': unpublished_rows,
        'retracted_count': len(retracted_now),
        'retracted_findings': retracted_now,
    }


def read_zero_day_outputs(store, task_id: str, output_root: str | Path | None = None) -> dict:
    """Read currently active exported 0day entries for ``task_id`` without modifying disk."""
    root = zero_day_output_root(output_root, store=store, task_id=task_id)
    index_path = root / 'index.json'
    if root.is_symlink() or not index_path.is_file() or index_path.is_symlink():
        return {
            'schema': ZERO_DAY_SCHEMA,
            'task_id': task_id,
            'output_root': str(root),
            'finding_count': 0,
            'findings': [],
            'retracted_findings': [],
        }
    try:
        catalog = json.loads(index_path.read_text(encoding='utf-8'))
    except (OSError, UnicodeError, json.JSONDecodeError):
        return {
            'schema': ZERO_DAY_SCHEMA,
            'task_id': task_id,
            'output_root': str(root),
            'finding_count': 0,
            'findings': [],
            'retracted_findings': [],
        }
    active = [
        row for row in (catalog.get('findings') or ())
        if isinstance(row, dict) and row.get('task_id') == task_id
    ]
    retracted = [
        row for row in (catalog.get('retracted') or ())
        if isinstance(row, dict) and row.get('task_id') == task_id
    ]
    return {
        'schema': ZERO_DAY_SCHEMA,
        'task_id': task_id,
        'output_root': str(root.resolve()),
        'finding_count': len(active),
        'findings': active,
        'retracted_findings': retracted,
    }


# ---------------------------------------------------------------------------
# Internal Helpers: Root Resolution & Filesystem Safety
# ---------------------------------------------------------------------------

def _task_authorization_mode(store, task_id: str | None) -> str:
    if store is None or not task_id:
        return ''
    try:
        stored = store.load_task(task_id)
    except Exception:
        return ''
    if stored is None:
        return ''
    rec = stored.record
    auth_obj = getattr(rec, 'authorization', None)
    if auth_obj is not None and getattr(auth_obj, 'mode', None):
        return str(auth_obj.mode)
    return str(getattr(rec, 'mode', '') or '')


def _is_temp_path(path: Path) -> bool:
    try:
        resolved = path.resolve()
    except OSError:
        resolved = path
    candidates = {Path(tempfile.gettempdir())}
    try:
        candidates.add(Path(tempfile.gettempdir()).resolve())
    except OSError:
        pass
    for tmp_base in candidates:
        try:
            resolved.relative_to(tmp_base)
            return True
        except ValueError:
            continue
    return False


def _can_write_target(target: Path) -> bool:
    current = target
    while not current.exists():
        parent = current.parent
        if parent == current:
            return False
        current = parent
    if current.is_symlink() or not current.is_dir():
        return False
    try:
        with tempfile.NamedTemporaryFile(prefix='.plumb-0day-probe-', dir=current, delete=True):
            return True
    except OSError:
        return False


def _require_safe_segment(value: str, field_name: str) -> str:
    if not isinstance(value, str) or value in ('.', '..') or not _SAFE_SEGMENT_RE.fullmatch(value):
        raise ZeroDayExportError(f'{field_name} must be a safe non-traversal directory name: {value!r}')
    return value


def _mkdir_without_symlink(root: Path, destination: Path) -> None:
    root = Path(root).expanduser()
    destination = Path(destination).expanduser()
    for ancestor in (root, *root.parents):
        if ancestor.exists() and ancestor.is_symlink():
            raise ZeroDayExportError(f'0day output root or ancestor is a symbolic link: {ancestor}')
    root.mkdir(parents=True, exist_ok=True)
    try:
        relative = destination.relative_to(root)
    except ValueError as error:
        raise ZeroDayExportError('0day destination escapes the configured output root.') from error
    current = root
    for part in relative.parts:
        if part in ('', '.', '..'):
            raise ZeroDayExportError(f'Unsafe path traversal segment {part!r}.')
        current = current / part
        if current.is_symlink():
            raise ZeroDayExportError(f'0day output path component {part!r} is a symbolic link.')
        if not current.exists():
            current.mkdir(mode=0o755)
        elif not current.is_dir():
            raise ZeroDayExportError(f'0day output path component {part!r} is not a directory.')


class _zero_day_lock:
    """Exclusive host-level file lock over `<0day_root>/.zero_day.lock`."""

    def __init__(self, root: Path):
        self.root = Path(root).expanduser()
        self.stream = None

    def __enter__(self):
        import fcntl

        _mkdir_without_symlink(self.root, self.root)
        lock_path = self.root / '.zero_day.lock'
        if lock_path.is_symlink():
            raise ZeroDayExportError('0day lock file cannot be a symbolic link.')
        flags = os.O_RDWR | os.O_CREAT | getattr(os, 'O_NOFOLLOW', 0)
        fd = os.open(lock_path, flags, 0o600)
        self.stream = os.fdopen(fd, 'a+b')
        fcntl.flock(self.stream.fileno(), fcntl.LOCK_EX)
        return self

    def __exit__(self, exc_type, exc_value, traceback):
        import fcntl

        if self.stream is not None:
            try:
                fcntl.flock(self.stream.fileno(), fcntl.LOCK_UN)
            finally:
                self.stream.close()


def _atomic_write_file(path: Path, data: bytes, *, root: Path, mode: int = 0o644) -> None:
    _mkdir_without_symlink(root, path.parent)
    if path.is_symlink():
        raise ZeroDayExportError(f'Refusing to overwrite symbolic link {path}')
    fd, tmp_name = tempfile.mkstemp(prefix=f'.{path.name}.', dir=path.parent)
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, 'wb') as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        os.chmod(tmp_path, mode)
        os.replace(tmp_path, path)
    finally:
        if tmp_path.exists():
            tmp_path.unlink(missing_ok=True)


def _json_bytes(payload: object) -> bytes:
    return (json.dumps(payload, ensure_ascii=False, indent=2, sort_keys=True) + '\n').encode('utf-8')


# ---------------------------------------------------------------------------
# Internal Helpers: Product Name, Version & Semantic Vulnerability Naming
# ---------------------------------------------------------------------------

def _sanitize_segment(raw: str, *, fallback: str, max_len: int = 64) -> str:
    cleaned = re.sub(r'[^A-Za-z0-9_.-]+', '-', str(raw or '').strip()).strip('._-')
    if not cleaned or not re.match(r'^[A-Za-z0-9]', cleaned):
        cleaned = f'{fallback}-{cleaned}'.strip('._-') if cleaned else fallback
    if len(cleaned) > max_len:
        digest = hashlib.sha256(str(raw).encode('utf-8')).hexdigest()[:8]
        cleaned = f'{cleaned[: max_len - 10].rstrip("._-")}--{digest}'
    return _require_safe_segment(cleaned, 'directory_segment')


def _resolve_product_name(store, task, report_doc: dict | None) -> str:
    raw_pid = str(getattr(task, 'product_id', '') or '').strip()
    if raw_pid and raw_pid.lower() != 'default':
        return _sanitize_segment(raw_pid, fallback='unknown-product')

    if isinstance(report_doc, dict):
        target = report_doc.get('target') if isinstance(report_doc.get('target'), dict) else {}
        for candidate in (
            target.get('product_name'),
            target.get('product_id'),
            report_doc.get('product_name'),
            report_doc.get('product_id'),
        ):
            if isinstance(candidate, str) and candidate.strip() and candidate.strip().lower() != 'default':
                return _sanitize_segment(candidate.strip(), fallback='unknown-product')

    from plumb.kernel.store import list_task_events

    try:
        events = list_task_events(
            store,
            task.task_id,
            kinds=('artifact_import', 'product_research_registered', 'dag_task_registered', 'source_bound'),
        )
    except Exception:
        events = ()
    for ev in events:
        kind = ev.get('kind')
        if kind in ('artifact_import', 'product_research_registered', 'dag_task_registered'):
            for item in (ev.get('artifacts') or (ev.get('manifest') or {}).get('artifacts') or ()):
                if not isinstance(item, dict):
                    continue
                for key in ('product_name', 'product_id', 'name', 'relative_path', 'path'):
                    val = str(item.get(key) or '').strip()
                    if val and val.lower() not in ('default', 'read_roots.json'):
                        stem = PurePosixPath(val.replace('\\', '/')).stem or val
                        if stem and stem.lower() != 'default':
                            return _sanitize_segment(stem, fallback='unknown-product')
        elif kind == 'source_bound':
            for key in ('product_name', 'product_id', 'source_id', 'name'):
                val = str(ev.get(key) or '').strip()
                if val and val.lower() != 'default':
                    return _sanitize_segment(val, fallback='unknown-product')

    return 'unknown-product'


def _resolve_product_version(store, task_id: str, report_doc: dict | None) -> str:
    """Extract version strictly in priority: `artifact_import` -> `source_bound` -> `report.json` -> `'unknown'`."""
    from plumb.kernel.store import list_task_events

    try:
        events = list_task_events(
            store,
            task_id,
            kinds=('artifact_import', 'product_research_registered', 'dag_task_registered', 'source_bound'),
        )
    except Exception:
        events = ()

    import_versions: list[str] = []
    for ev in events:
        if ev.get('kind') == 'artifact_import':
            for row in ev.get('artifacts') or ():
                if isinstance(row, dict) and isinstance(row.get('version'), str) and row['version'].strip():
                    import_versions.append(row['version'].strip())
    if not import_versions:
        for ev in events:
            if ev.get('kind') in ('product_research_registered', 'dag_task_registered'):
                manifest = ev.get('manifest') if isinstance(ev.get('manifest'), dict) else {}
                for row in manifest.get('artifacts') or ():
                    if isinstance(row, dict) and isinstance(row.get('version'), str) and row['version'].strip():
                        import_versions.append(row['version'].strip())
    import_versions = list(dict.fromkeys(import_versions))
    if import_versions:
        return _format_version_list(import_versions)

    source_versions = list(dict.fromkeys(
        ev['version'].strip()
        for ev in events
        if ev.get('kind') == 'source_bound'
        and isinstance(ev.get('version'), str)
        and ev['version'].strip()
    ))
    if source_versions:
        return _format_version_list(source_versions)

    if isinstance(report_doc, dict):
        target = report_doc.get('target') if isinstance(report_doc.get('target'), dict) else {}
        report_versions = list(dict.fromkeys(
            val.strip()
            for val in (
                report_doc.get('product_version'),
                report_doc.get('version'),
                target.get('product_version'),
                target.get('version'),
            )
            if isinstance(val, str) and val.strip()
        ))
        if report_versions:
            return _format_version_list(report_versions)

    return 'unknown'


def _format_version_list(versions: list[str]) -> str:
    if not versions:
        return 'unknown'
    if len(versions) == 1:
        raw = versions[0]
        slug = re.sub(r'[^A-Za-z0-9_.-]+', '-', raw).strip('._-')
        if not slug or not re.match(r'^[A-Za-z0-9]', slug):
            slug = f'v-{slug}'.strip('._-') if slug else 'unknown'
        if len(slug) > 64:
            digest = hashlib.sha256(raw.encode('utf-8')).hexdigest()[:8]
            slug = f'{slug[:54].rstrip("._-")}--{digest}'
        return _require_safe_segment(slug, 'version')
    digest = hashlib.sha256('\n'.join(sorted(versions)).encode('utf-8')).hexdigest()[:8]
    return f'multi-{digest}'


def _build_vul_name(
    *,
    report_finding: dict,
    chain_doc: dict,
    chain_id: str,
    poc_id: str,
    disambiguator: str = '',
) -> str:
    """Build deterministic semantic directory name `unauth-rce-<slug>__<poc_id_clean>` (<= 80 chars)."""
    semantic_sources = (
        report_finding.get('vul_name'),
        report_finding.get('slug'),
        report_finding.get('title'),
        report_finding.get('summary'),
        chain_doc.get('title'),
        chain_doc.get('summary'),
        chain_id,
        chain_doc.get('entry_point'),
        chain_doc.get('family_id'),
    )
    slug = ''
    for candidate in semantic_sources:
        if not isinstance(candidate, str) or not candidate.strip():
            continue
        tokens = [tok for tok in re.findall(r'[a-z0-9]+', candidate.lower()) if tok]
        while tokens and tokens[0] in _STRIP_SLUG_WORDS:
            tokens.pop(0)
        if tokens:
            slug = '-'.join(tokens)
            break
    if not slug:
        fallback_tokens = [tok for tok in re.findall(r'[a-z0-9]+', chain_id.lower()) if tok]
        slug = '-'.join(fallback_tokens) or 'chain'

    poc_clean = re.sub(r'[^A-Za-z0-9_.-]+', '-', poc_id).strip('._-')
    if not poc_clean or not re.match(r'^[A-Za-z0-9]', poc_clean):
        poc_clean = 'poc-' + hashlib.sha256(poc_id.encode('utf-8')).hexdigest()[:8]

    needs_hash = bool(disambiguator) or poc_clean != poc_id or len(poc_clean) > 24
    if needs_hash:
        short_hash = (
            disambiguator[:8]
            if disambiguator
            else hashlib.sha256(f'{chain_id}\0{poc_id}'.encode('utf-8')).hexdigest()[:8]
        )
        poc_part = f'{poc_clean[:15].rstrip("._-")}-{short_hash}'
    else:
        poc_part = poc_clean

    prefix = 'unauth-rce-'
    suffix = f'__{poc_part}'
    max_slug_len = 80 - len(prefix) - len(suffix)
    if max_slug_len < 6:
        short_hash = hashlib.sha256(f'{chain_id}\0{poc_id}'.encode('utf-8')).hexdigest()[:8]
        suffix = f'__p-{short_hash}'
        max_slug_len = 80 - len(prefix) - len(suffix)

    trimmed_slug = slug[:max_slug_len].rstrip('._-') or 'finding'
    vul_name = f'{prefix}{trimmed_slug}{suffix}'
    return _require_safe_segment(vul_name, 'vul_name')


def _resolve_vul_name_locked(
    *,
    catalog: dict,
    task_id: str,
    product_name: str,
    version: str,
    candidate: dict,
) -> str:
    base_name = _build_vul_name(
        report_finding=candidate['report_finding'],
        chain_doc=candidate['chain_doc'],
        chain_id=candidate['chain_id'],
        poc_id=candidate['poc_id'],
    )
    for existing in catalog.get('findings') or ():
        if not isinstance(existing, dict):
            continue
        if (
            existing.get('product_name') == product_name
            and existing.get('product_version') == version
            and existing.get('vul_name') == base_name
            and (
                existing.get('task_id') != task_id
                or existing.get('chain_id') != candidate['chain_id']
                or existing.get('poc_id') != candidate['poc_id']
            )
            and existing.get('poc_sha256') != candidate['poc_sha256']
        ):
            return _build_vul_name(
                report_finding=candidate['report_finding'],
                chain_doc=candidate['chain_doc'],
                chain_id=candidate['chain_id'],
                poc_id=candidate['poc_id'],
                disambiguator=candidate['poc_sha256'][:8],
            )
    return base_name


# ---------------------------------------------------------------------------
# Internal Helpers: Finding Verification & Blind-Replay Hard Gate
# ---------------------------------------------------------------------------

def _has_complete_author_triad(view_store, task_id: str) -> bool:
    orders = [row.record for row in view_store.list_work_orders(task_id)]
    replaced = {o.replacement_of for o in orders if getattr(o, 'replacement_of', '')}
    seen_experts: set[str] = set()
    for order in orders:
        if (
            order.expert_id not in ('chain_analyst', 'poc_author', 'report_writer')
            or order.work_order_id in replaced
            or order.exit_review_for
            or getattr(order, 'research_stage', '') == 'host:limited_report'
            or order.status != 'completed'
        ):
            continue
        deliveries = view_store.list_deliveries_for_work_order(order.work_order_id)
        if any(
            d.get('disposition') == 'accepted' and d.get('attempt', 0) == order.attempts
            for d in deliveries
        ):
            seen_experts.add(order.expert_id)
    return seen_experts == {'chain_analyst', 'poc_author', 'report_writer'}


def _refresh_or_read_internal_findings(view_store, evidence, task_id: str, product_id: str) -> dict:
    internal_index = (
        Path(view_store.sessions_root) / DELIVERABLES_ROOT / product_id / task_id / 'index.json'
    )
    if evidence is not None and (_has_complete_author_triad(view_store, task_id) or internal_index.is_file()):
        try:
            return publish_product_findings(store=view_store, evidence=evidence, task_id=task_id)
        except ProductFindingsError as error:
            raise ZeroDayExportError(str(error)) from error
    return read_product_findings(view_store, task_id)


def _load_latest_report_json(view_store, evidence, task_id: str, internal_findings: list[dict]) -> dict | None:
    for item in internal_findings:
        if not isinstance(item, dict) or not item.get('directory_path'):
            continue
        report_file = Path(item['directory_path']) / 'report.json'
        if report_file.is_file() and not report_file.is_symlink():
            try:
                doc = json.loads(report_file.read_text(encoding='utf-8'))
                if isinstance(doc, dict):
                    return doc
            except (OSError, UnicodeError, json.JSONDecodeError):
                continue

    if evidence is None:
        return None
    entries = _accepted_deliveries(view_store, task_id, 'report_writer')
    for entry in reversed(entries):
        for art in entry.delivery.get('artifacts') or ():
            if isinstance(art, dict) and art.get('relative_path') == 'report.json' and art.get('artifact_ref'):
                doc = json.loads(evidence.read_bytes(task_id, art['artifact_ref']).decode('utf-8'))
                if isinstance(doc, dict):
                    return doc
    return None


def _manifest_verified_bytes(directory: Path, manifest: dict, relative_path: str) -> bytes:
    entry = next(
        (
            row for row in (manifest.get('files') or ())
            if isinstance(row, dict) and row.get('relative_path') == relative_path
        ),
        None,
    )
    if entry is None:
        raise ZeroDayExportError(f'Internal finding manifest is missing {relative_path!r}.')
    file_path = directory / relative_path
    if file_path.is_symlink() or not file_path.is_file():
        raise ZeroDayExportError(f'Internal finding file {relative_path!r} is missing or a symbolic link.')
    raw = file_path.read_bytes()
    digest = hashlib.sha256(raw).hexdigest()
    if entry.get('sha256', '').lower() != digest or entry.get('bytes') != len(raw):
        raise ZeroDayExportError(f'Internal finding file {relative_path!r} failed SHA-256 verification.')
    if not raw:
        raise ZeroDayExportError(f'Internal finding file {relative_path!r} is empty.')
    return raw


def _verify_internal_finding_package(*, finding_entry: dict, product_id: str, task_id: str) -> dict:
    if not isinstance(finding_entry, dict):
        raise ZeroDayExportError('Internal finding index entry must be an object.')
    chain_id = str(finding_entry.get('chain_id', '') or '')
    poc_id = str(finding_entry.get('poc_id', '') or '')
    family_id = str(finding_entry.get('family_id', '') or '')
    if finding_entry.get('auth_mode') != 'unauth_rce':
        raise ZeroDayExportError(f'Non-unauth_rce finding {poc_id!r} cannot enter 0day export.')
    _require_safe_segment(chain_id, 'chain_id')
    _require_safe_segment(poc_id, 'poc_id')

    directory = Path(str(finding_entry.get('directory_path', '') or ''))
    if directory.is_symlink() or not directory.is_dir():
        raise ZeroDayExportError(f'Internal finding directory is missing or invalid for {poc_id!r}.')
    manifest_path = directory / 'manifest.json'
    if manifest_path.is_symlink() or not manifest_path.is_file():
        raise ZeroDayExportError(f'Internal finding manifest.json is missing for {poc_id!r}.')
    try:
        manifest = json.loads(manifest_path.read_text(encoding='utf-8'))
    except (OSError, UnicodeError, json.JSONDecodeError) as error:
        raise ZeroDayExportError(f'Internal finding manifest.json is corrupt for {poc_id!r}: {error}') from error

    if (
        manifest.get('product_id') != product_id
        or manifest.get('task_id') != task_id
        or manifest.get('poc_id') != poc_id
        or manifest.get('chain_id') != chain_id
        or manifest.get('auth_mode') != 'unauth_rce'
        or manifest.get('category') != 'unauthenticated_remote_code_execution'
    ):
        raise ZeroDayExportError(f'Internal finding manifest violates unauth_rce scope for {poc_id!r}.')

    poc_bytes = _manifest_verified_bytes(directory, manifest, 'poc.py')
    report_md_bytes = _manifest_verified_bytes(directory, manifest, 'final_analysis_report.md')
    evidence_json_bytes = _manifest_verified_bytes(directory, manifest, 'evidence.json')
    repro_md_bytes = _manifest_verified_bytes(directory, manifest, 'repro.md')
    chain_json_bytes = _manifest_verified_bytes(directory, manifest, 'chain.json')
    report_json_bytes = _manifest_verified_bytes(directory, manifest, 'report.json')

    poc_sha256 = hashlib.sha256(poc_bytes).hexdigest()
    if str(finding_entry.get('poc_sha256', '')).lower() != poc_sha256:
        raise ZeroDayExportError(f'PoC SHA-256 mismatch for {poc_id!r}.')

    ev_doc = json.loads(evidence_json_bytes.decode('utf-8'))
    if (
        ev_doc.get('auth_mode') != 'unauth_rce'
        or ev_doc.get('stability_result') != '3_of_3'
        or len(ev_doc.get('successful_replays') or ()) != 3
    ):
        raise ZeroDayExportError(f'PoC evidence.json for {poc_id!r} is not a 3-of-3 unauth_rce proof.')

    chain_doc = json.loads(chain_json_bytes.decode('utf-8'))
    if not isinstance(chain_doc, dict):
        chain_doc = {'chain_id': chain_id}
    report_doc = json.loads(report_json_bytes.decode('utf-8'))
    report_finding = {}
    if isinstance(report_doc, dict) and isinstance(report_doc.get('findings'), list):
        report_finding = next(
            (
                row for row in report_doc['findings']
                if isinstance(row, dict)
                and row.get('poc_id') == poc_id
                and row.get('chain_id') == chain_id
            ),
            {},
        )

    source_delivery_ids = [
        str(did) for did in (manifest.get('source_delivery_ids') or finding_entry.get('source_delivery_ids') or ())
        if str(did)
    ]
    return {
        'chain_id': chain_id,
        'poc_id': poc_id,
        'family_id': family_id or str(manifest.get('family_id', '') or ''),
        'poc_sha256': poc_sha256,
        'poc_bytes': poc_bytes,
        'report_md_bytes': report_md_bytes,
        'evidence_json_bytes': evidence_json_bytes,
        'repro_md_bytes': repro_md_bytes,
        'chain_json_bytes': chain_json_bytes,
        'chain_doc': chain_doc,
        'report_doc': report_doc,
        'report_finding': report_finding,
        'manifest': manifest,
        'source_delivery_ids': source_delivery_ids,
        'source_work_order_ids': [],
    }


def _parse_point_token(raw_token: str, default_source: str = '', runlog_ref: str = '') -> tuple[str, str]:
    source = str(default_source or '').strip()
    token = str(raw_token or '').strip()
    if not token:
        return ('', '')
    if ':' in token:
        parts = [p for p in token.split(':') if p]
        if len(parts) == 3 and parts[1].startswith('pkt-'):
            return (source or parts[0], parts[2])
        if len(parts) == 2:
            return (source or parts[0], parts[1])
    if not source and runlog_ref:
        segs = [s for s in str(runlog_ref).strip().lstrip('/').split('/') if s]
        if len(segs) >= 3 and segs[0] in ('replays', 'verdicts'):
            source = segs[1]
    return (source, token)


def _extract_tokens_from_value(value) -> list[str]:
    if value is None:
        return []
    if isinstance(value, (list, tuple, set)):
        out: list[str] = []
        for item in value:
            out.extend(_extract_tokens_from_value(item))
        return out
    if isinstance(value, dict):
        out = []
        for k in ('vuln_key', 'qualified_point_id', 'point_id', 'claim_id'):
            if value.get(k):
                src = str(value.get('source_expert_id') or '')
                pid = str(value[k])
                out.append(f'{src}:{pid}' if src and ':' not in pid else pid)
        return out
    text = str(value).strip()
    if not text:
        return []
    if text.startswith('[') and text.endswith(']'):
        try:
            parsed = json.loads(text)
            if isinstance(parsed, list):
                return _extract_tokens_from_value(parsed)
        except json.JSONDecodeError:
            pass
    return [tok.strip() for tok in re.split(r'[,;\s]+', text) if tok.strip()]


def _extract_referenced_points(
    store,
    task_id: str,
    chain_doc: dict,
    report_finding: dict,
    manifest: dict,
) -> list[tuple[str, str]]:
    """Collect `(source_expert_id, point_id)` references belonging to a finding's attack chain."""
    pairs: list[tuple[str, str]] = []
    for doc in (chain_doc, report_finding):
        if not isinstance(doc, dict):
            continue
        for key in (
            'point_id',
            'point_ids',
            'referenced_points',
            'referenced_vuln_keys',
            'vuln_keys',
            'steps',
        ):
            for raw_tok in _extract_tokens_from_value(doc.get(key)):
                src, pid = _parse_point_token(raw_tok)
                if pid:
                    pairs.append((src, pid))
        for prose_key in ('evidence_refs', 'notes', 'runtime_binding_refs'):
            raw_text = doc.get(prose_key)
            if isinstance(raw_text, (list, tuple)):
                raw_text = ' '.join(str(x) for x in raw_text)
            for match in _QUALIFIED_TOKEN_RE.findall(str(raw_text or '')):
                src, pid = _parse_point_token(match)
                if src not in ('http', 'https', 'ev', 'obs', 'file', 'ssh', 'dag') and pid:
                    pairs.append((src, pid))

    chain_id = str(chain_doc.get('chain_id') or manifest.get('chain_id') or '')
    delivery_ids = set(manifest.get('source_delivery_ids') or ())
    work_order_ids: list[str] = []
    if store is not None and hasattr(store, '_repo'):
        for _id, body, _rev in store._repo.list_collection(PORT_PACKETS, task_id=task_id):
            meta = body.get('summary_meta') or {}
            pkt_chains = {str(c) for c in (meta.get('chain_ids') or ()) if c}
            if body.get('delivery_id') in delivery_ids or (chain_id and chain_id in pkt_chains):
                if body.get('work_order_id'):
                    work_order_ids.append(str(body['work_order_id']))
                for key in ('referenced_points', 'referenced_vuln_keys', 'point_ids', 'verified_keys', 'vuln_keys'):
                    for raw_tok in _extract_tokens_from_value(meta.get(key)):
                        src, pid = _parse_point_token(raw_tok)
                        if pid:
                            pairs.append((src, pid))
    manifest['_resolved_work_order_ids'] = list(dict.fromkeys(work_order_ids))
    return list(dict.fromkeys(pairs))


def _collect_attack_validator_records(store, evidence, task_id: str) -> list[dict]:
    """Read all accepted `review_attack_validator` delivery rows for `task_id`."""
    if store is None:
        return []
    orders = [row.record for row in store.list_work_orders(task_id)]
    replaced = {o.replacement_of for o in orders if getattr(o, 'replacement_of', '')}

    ledger_by_point: dict[tuple[str, str], dict] = {}
    ledger_by_unqualified: dict[str, list[dict]] = {}
    if hasattr(store, '_repo'):
        for _rid, body, _rev in store._repo.list_collection(VULN_LEDGER, task_id=task_id):
            src = str(body.get('source_expert_id', '') or '')
            pid = str(body.get('point_id', '') or '')
            if pid:
                ledger_by_point[(src, pid)] = body
                ledger_by_unqualified.setdefault(pid, []).append(body)

    records: list[dict] = []
    for order in orders:
        if (
            order.expert_id != 'review_attack_validator'
            or order.work_order_id in replaced
            or order.status in ('cancelled', 'blocked', 'failed')
        ):
            continue
        deliveries = [
            d for d in store.list_deliveries_for_work_order(order.work_order_id)
            if d.get('disposition') == 'accepted' and d.get('attempt', 0) == order.attempts
        ]
        if not deliveries:
            continue
        delivery = deliveries[-1]
        delivery_id = str(delivery.get('delivery_id', '') or '')
        artifacts = [a for a in (delivery.get('artifacts') or ()) if isinstance(a, dict)]
        by_rel = {
            str(a.get('relative_path', '')).strip().lstrip('/'): a
            for a in artifacts
            if a.get('relative_path')
        }
        csv_art = by_rel.get('trigger_verdicts.csv')
        if csv_art is not None:
            raw_csv = _read_artifact_bytes(csv_art, evidence, task_id)
            if raw_csv:
                reader = csv.DictReader(io.StringIO(raw_csv.decode('utf-8'), newline=''))
                fieldnames = set(reader.fieldnames or ())
                for row in reader:
                    src, pid = _parse_point_token(
                        row.get('point_id', '') or row.get('vuln_key', '') or row.get('claim_id', ''),
                        row.get('source_expert_id', ''),
                        row.get('runlog_ref', ''),
                    )
                    ledger_body = _lookup_ledger_body(ledger_by_point, ledger_by_unqualified, src, pid)
                    if not src and ledger_body:
                        src = str(ledger_body.get('source_expert_id', '') or '')
                    marker = _resolve_validator_marker(
                        row=row,
                        fieldnames=fieldnames,
                        by_rel=by_rel,
                        evidence=evidence,
                        task_id=task_id,
                        source_expert_id=src,
                        point_id=pid,
                        ledger_body=ledger_body,
                    )
                    ev_ref = str(row.get('evidence_ref', '') or '').strip()
                    if not ev_ref and 'evidence_ref' not in fieldnames and ledger_body:
                        refs = ledger_body.get('evidence_refs') or ()
                        ev_ref = str(refs[0]).strip() if refs else ''
                    records.append({
                        'work_order_id': order.work_order_id,
                        'delivery_id': delivery_id,
                        'result_id': str(row.get('result_id', '') or '').strip(),
                        'source_expert_id': src,
                        'point_id': pid,
                        'raw_point_id': str(row.get('point_id', '') or '').strip(),
                        'chain_id': str(row.get('chain_id', '') or '').strip(),
                        'poc_id': str(row.get('poc_id', '') or '').strip(),
                        'trigger_result': str(
                            row.get('trigger_result', '') or row.get('verdict', '') or ''
                        ).strip().lower(),
                        'marker': marker,
                        'evidence_ref': ev_ref,
                        'target_ref': str(row.get('target_ref', '') or '').strip(),
                        'lab_instance_ref': str(row.get('lab_instance_ref', '') or '').strip(),
                        'replay_count': str(row.get('replay_count', '') or '').strip(),
                        'runlog_ref': str(row.get('runlog_ref', '') or '').strip(),
                        'status': str(row.get('status', '') or '').strip(),
                        'notes': str(row.get('notes', '') or '').strip(),
                    })
        else:
            # Support accepted review_attack_validator deliveries materialized directly into vuln_ledger
            for (_src, _pid), body in ledger_by_point.items():
                if body.get('last_delivery_id') == delivery_id or any(
                    isinstance(h, dict) and h.get('delivery_id') == delivery_id
                    for h in (body.get('history') or ())
                ):
                    state = str(body.get('state', '') or '')
                    verdict = (
                        'yes_on_target'
                        if (
                            state in (STATE_INDEPENDENTLY_CONFIRMED, 'EXPORTED_0DAY')
                            or body.get('verification_level') == 'independent_replay'
                        )
                        else ('no_on_target' if state in NEGATIVE_LEDGER_STATES else '')
                    )
                    refs = body.get('evidence_refs') or ()
                    records.append({
                        'work_order_id': order.work_order_id,
                        'delivery_id': delivery_id,
                        'result_id': delivery_id,
                        'source_expert_id': _src,
                        'point_id': _pid,
                        'raw_point_id': f'{_src}:{_pid}' if _src else _pid,
                        'chain_id': '',
                        'poc_id': '',
                        'trigger_result': verdict,
                        'marker': str(body.get('marker', '') or '').strip(),
                        'evidence_ref': str(refs[0]).strip() if refs else '',
                        'target_ref': str(body.get('target_ref', '') or '').strip(),
                        'lab_instance_ref': str(body.get('environment_instance_id', '') or '').strip(),
                        'replay_count': '3',
                        'runlog_ref': '',
                        'status': 'achieved' if verdict == 'yes_on_target' else state.lower(),
                        'notes': '',
                    })
    return records


def _lookup_ledger_body(
    by_point: dict[tuple[str, str], dict],
    by_unqualified: dict[str, list[dict]],
    src: str,
    pid: str,
) -> dict | None:
    if not pid:
        return None
    if src and (src, pid) in by_point:
        return by_point[(src, pid)]
    candidates = by_unqualified.get(pid) or []
    return candidates[0] if len(candidates) == 1 else None


def _read_artifact_bytes(item: dict, evidence, task_id: str) -> bytes:
    if 'bytes_data' in item and isinstance(item['bytes_data'], (bytes, bytearray)):
        return bytes(item['bytes_data'])
    if 'content' in item and isinstance(item['content'], (bytes, str)):
        val = item['content']
        return val if isinstance(val, bytes) else val.encode('utf-8')
    ref = item.get('artifact_ref')
    if ref and evidence is not None and evidence.exists(task_id, str(ref)):
        return evidence.read_bytes(task_id, str(ref))
    return b''


def _resolve_validator_marker(
    *,
    row: dict,
    fieldnames: set[str],
    by_rel: dict[str, dict],
    evidence,
    task_id: str,
    source_expert_id: str,
    point_id: str,
    ledger_body: dict | None,
) -> str:
    # If the CSV explicitly supplies a `marker` column, honor it directly (empty means missing marker!)
    if 'marker' in fieldnames:
        explicit = str(row.get('marker', '') or '').strip()
        if explicit:
            return explicit
        if ledger_body and str(ledger_body.get('marker', '') or '').strip():
            return str(ledger_body['marker']).strip()
        return ''

    # Standard 12-column review_attack_validator schema: inspect replay JSONs, evidence_ref JSON, or ledger
    candidate_paths = []
    if row.get('runlog_ref'):
        runlog_rel = str(row['runlog_ref']).strip().lstrip('/')
        candidate_paths.append(runlog_rel)
        parent = str(PurePosixPath(runlog_rel).parent)
        if parent and parent != '.':
            candidate_paths.append(f'{parent}/trigger_result.json')
    if source_expert_id and point_id:
        candidate_paths.append(f'replays/{source_expert_id}/{point_id}/trigger_result.json')
        candidate_paths.append(f'replays/{source_expert_id}/{point_id}/runlog.json')
    if point_id:
        candidate_paths.append(f'replays/{point_id}/trigger_result.json')

    for rel in dict.fromkeys(candidate_paths):
        art = by_rel.get(rel)
        if art is None:
            continue
        raw = _read_artifact_bytes(art, evidence, task_id)
        if not raw:
            continue
        try:
            doc = json.loads(raw.decode('utf-8'))
        except Exception:
            continue
        if isinstance(doc, dict):
            for key in ('marker', 'observed_marker', 'command_output'):
                if isinstance(doc.get(key), str) and doc[key].strip():
                    return doc[key].strip()

    ev_ref = str(row.get('evidence_ref', '') or '').strip()
    if ev_ref and evidence is not None and evidence.exists(task_id, ev_ref):
        try:
            ev_doc = json.loads(evidence.read_bytes(task_id, ev_ref).decode('utf-8'))
            if isinstance(ev_doc, dict):
                for key in ('marker', 'observed_marker', 'command_output'):
                    if isinstance(ev_doc.get(key), str) and ev_doc[key].strip():
                        return ev_doc[key].strip()
        except Exception:
            pass

    if ledger_body and str(ledger_body.get('marker', '') or '').strip():
        return str(ledger_body['marker']).strip()

    for fallback_col in ('control_ref', 'runlog_ref', 'notes'):
        val = str(row.get(fallback_col, '') or '').strip()
        if val:
            return val
    return ''


def _collect_falsifier_negatives(store, evidence, task_id: str) -> list[dict]:
    if store is None:
        return []
    orders = [row.record for row in store.list_work_orders(task_id)]
    replaced = {o.replacement_of for o in orders if getattr(o, 'replacement_of', '')}
    negatives: list[dict] = []
    for order in orders:
        if (
            order.expert_id != 'review_falsifier'
            or order.work_order_id in replaced
            or order.status in ('cancelled', 'blocked', 'failed')
        ):
            continue
        deliveries = [
            d for d in store.list_deliveries_for_work_order(order.work_order_id)
            if d.get('disposition') == 'accepted' and d.get('attempt', 0) == order.attempts
        ]
        if not deliveries:
            continue
        delivery = deliveries[-1]
        for art in delivery.get('artifacts') or ():
            if not isinstance(art, dict) or str(art.get('relative_path', '')).lstrip('/') != 'verdicts.csv':
                continue
            raw = _read_artifact_bytes(art, evidence, task_id)
            if not raw:
                continue
            for row in csv.DictReader(io.StringIO(raw.decode('utf-8'), newline='')):
                holds = str(row.get('claim_holds', '') or '').strip().lower()
                verdict = str(row.get('verdict', '') or '').strip().lower()
                if holds == 'no' or verdict in ('refuted', 'falsified', 'rejected', 'withdrawn'):
                    src, pid = _parse_point_token(
                        row.get('claim_id', '') or row.get('point_id', ''),
                        row.get('claim_owner_expert', '') or row.get('source_expert_id', ''),
                    )
                    negatives.append({
                        'delivery_id': str(delivery.get('delivery_id', '') or ''),
                        'source_expert_id': src,
                        'point_id': pid,
                        'chain_id': str(row.get('chain_id', '') or '').strip(),
                        'verdict': verdict or 'refuted',
                    })
    return negatives


def _record_matches_finding(
    rec: dict,
    *,
    chain_id: str,
    poc_id: str,
    ref_points: Sequence[tuple[str, str]] | list[tuple[str, str]],
) -> bool:
    if rec.get('chain_id') and rec['chain_id'] == chain_id:
        return True
    if rec.get('poc_id') and rec['poc_id'] == poc_id:
        return True
    rec_pid = str(rec.get('point_id', '') or '')
    rec_src = str(rec.get('source_expert_id', '') or '')
    raw_pid = str(rec.get('raw_point_id', '') or '')
    if rec_pid in (chain_id, poc_id) or raw_pid in (chain_id, poc_id):
        return True
    for ref_src, ref_pid in ref_points:
        if not ref_pid:
            continue
        if rec_pid == ref_pid and (not ref_src or not rec_src or ref_src == rec_src):
            return True
    return False


def _live_invalidation_reason(
    *,
    store,
    task_id: str,
    chain_id: str,
    poc_id: str,
    chain_doc: dict,
    ref_points: list[tuple[str, str]],
    manifest: dict,
    validator_records: list[dict],
    falsifier_negatives: list[dict],
) -> str:
    """Return a non-empty reason if any ledger row, packet, or blind reviewer refuted this finding."""
    if store is not None and hasattr(store, '_repo'):
        for _rid, body, _rev in store._repo.list_collection(VULN_LEDGER, task_id=task_id):
            state = str(body.get('state', '') or '')
            if state not in NEGATIVE_LEDGER_STATES:
                continue
            src = str(body.get('source_expert_id', '') or '')
            pid = str(body.get('point_id', '') or '')
            vuln_key = f'{src}:{pid}' if src and pid else pid
            for ref_src, ref_pid in ref_points:
                if pid and pid == ref_pid and (not ref_src or not src or ref_src == src):
                    return f'Upstream vulnerability {vuln_key!r} is {state} in vuln_ledger.'
            for field_name in ('point_id', 'point_ids', 'referenced_points', 'vuln_keys', 'notes', 'evidence_refs'):
                raw = str(chain_doc.get(field_name, '') or '')
                if not raw:
                    continue
                if vuln_key and vuln_key in raw:
                    return f'Chain {chain_id!r} references {state} vulnerability {vuln_key!r}.'
                if pid and field_name in ('point_id', 'point_ids', 'referenced_points', 'vuln_keys'):
                    if re.search(rf'(?<![A-Za-z0-9_-]){re.escape(pid)}(?![A-Za-z0-9_-])', raw):
                        return f'Chain {chain_id!r} references {state} point {pid!r}.'

        wo_ids = set(manifest.get('_resolved_work_order_ids') or ())
        if wo_ids:
            by_wo: dict[str, list[str]] = {}
            for _id, body, _rev in store._repo.list_collection(PORT_PACKETS, task_id=task_id):
                w_id = str(body.get('work_order_id', '') or '')
                if w_id in wo_ids or chain_id in {str(c) for c in ((body.get('summary_meta') or {}).get('chain_ids') or ())}:
                    by_wo.setdefault(w_id or chain_id, []).append(str(body.get('status', '') or ''))
            for key, statuses in by_wo.items():
                if statuses and 'stale' in statuses and not any(s in ('provisional', 'accepted') for s in statuses):
                    return f'Upstream Blackboard packet for {key!r} is marked stale.'

    for neg in falsifier_negatives:
        if _record_matches_finding(neg, chain_id=chain_id, poc_id=poc_id, ref_points=ref_points):
            return (
                f'Refuted by review_falsifier (delivery {neg.get("delivery_id") or "accepted"}): '
                f'point={neg.get("point_id") or chain_id!r}.'
            )

    for rec in validator_records:
        if _record_matches_finding(rec, chain_id=chain_id, poc_id=poc_id, ref_points=ref_points):
            if rec.get('trigger_result') in ('no_on_target', 'refuted', 'withdrawn', 'false_positive'):
                return (
                    f'Rejected by review_attack_validator ({rec.get("trigger_result")}) '
                    f'on {rec.get("raw_point_id") or rec.get("poc_id") or chain_id!r}.'
                )
    return ''


def _evaluate_blind_replay_gate(
    *,
    store,
    task_id: str,
    chain_id: str,
    poc_id: str,
    ref_points: list[tuple[str, str]],
    validator_records: list[dict],
    require_blind_replay: bool,
) -> tuple[bool, dict, str, list[tuple[str, str]]]:
    matched_positive: list[dict] = []
    matched_points: list[tuple[str, str]] = []

    for rec in validator_records:
        if not _record_matches_finding(rec, chain_id=chain_id, poc_id=poc_id, ref_points=ref_points):
            continue
        verdict = rec.get('trigger_result', '')
        if verdict in ('no_on_target', 'refuted', 'withdrawn', 'false_positive'):
            return (
                False,
                {},
                'rejected_by_review_attack_validator_no_on_target',
                [],
            )
        if verdict in ('yes_on_target', 'independently_confirmed', 'confirmed'):
            if rec.get('marker') and rec.get('evidence_ref'):
                matched_positive.append(rec)
                if rec.get('point_id'):
                    matched_points.append((rec.get('source_expert_id', ''), rec['point_id']))

    if matched_positive:
        sorted_verdicts = sorted(
            (
                {
                    'delivery_id': r['delivery_id'],
                    'work_order_id': r['work_order_id'],
                    'result_id': r['result_id'],
                    'source_expert_id': r['source_expert_id'],
                    'point_id': r['point_id'],
                    'raw_point_id': r['raw_point_id'],
                    'chain_id': r['chain_id'] or chain_id,
                    'poc_id': r['poc_id'] or poc_id,
                    'trigger_result': 'yes_on_target',
                    'marker': r['marker'],
                    'evidence_ref': r['evidence_ref'],
                    'target_ref': r['target_ref'],
                    'lab_instance_ref': r['lab_instance_ref'],
                    'replay_count': r['replay_count'],
                    'runlog_ref': r['runlog_ref'],
                    'status': r['status'],
                }
                for r in matched_positive
            ),
            key=lambda item: (item['delivery_id'], item['result_id'], item['raw_point_id']),
        )
        return (
            True,
            {
                'schema': BLIND_REPLAY_SCHEMA,
                'verified': True,
                'blind_replay_required': bool(require_blind_replay),
                'reviewer_expert_id': 'review_attack_validator',
                'trigger_result': 'yes_on_target',
                'chain_id': chain_id,
                'poc_id': poc_id,
                'matched_verdicts': sorted_verdicts,
            },
            '',
            matched_points,
        )

    if not require_blind_replay:
        return (
            True,
            {
                'schema': BLIND_REPLAY_SCHEMA,
                'verified': False,
                'blind_replay_required': False,
                'reviewer_expert_id': 'review_attack_validator',
                'trigger_result': 'not_required',
                'chain_id': chain_id,
                'poc_id': poc_id,
                'matched_verdicts': [],
            },
            '',
            [],
        )

    return (
        False,
        {},
        'awaiting_review_attack_validator_blind_replay',
        [],
    )


# ---------------------------------------------------------------------------
# Internal Helpers: Atomic Directory Staging, Idempotency & Retraction
# ---------------------------------------------------------------------------

def _stage_and_publish_zero_day(
    *,
    root: Path,
    product_name: str,
    version: str,
    vul_name: str,
    candidate: dict,
) -> tuple[Path, bool]:
    _require_safe_segment(product_name, 'product_name')
    _require_safe_segment(version, 'version')
    _require_safe_segment(vul_name, 'vul_name')

    version_dir = root / product_name / version
    destination = version_dir / vul_name
    _mkdir_without_symlink(root, version_dir)

    expected_files: dict[str, bytes] = {
        'poc.py': candidate['poc_bytes'],
        f'{vul_name}.md': candidate['report_md_bytes'],
        'evidence/evidence.json': candidate['evidence_json_bytes'],
        'evidence/repro.md': candidate['repro_md_bytes'],
        'evidence/chain.json': candidate['chain_json_bytes'],
        'evidence/blind_replay_verdict.json': _json_bytes(candidate['verdict_doc']),
    }

    if destination.is_symlink() or destination.exists():
        _verify_existing_zero_day_dir(destination, vul_name, expected_files)
        poc_file = destination / 'poc.py'
        os.chmod(poc_file, 0o755)
        return destination, False

    staging = Path(tempfile.mkdtemp(prefix=f'.staging-{vul_name[:32]}-', dir=version_dir))
    try:
        evidence_staging = staging / 'evidence'
        evidence_staging.mkdir(mode=0o755)
        for rel_path, payload in expected_files.items():
            out_file = staging / rel_path
            if out_file.exists() or out_file.is_symlink():
                raise ZeroDayExportError(f'Unexpected staged collision at {rel_path!r}.')
            out_file.write_bytes(payload)
            with out_file.open('rb') as stream:
                os.fsync(stream.fileno())
            os.chmod(out_file, 0o755 if rel_path == 'poc.py' else 0o644)

        for dir_path in (evidence_staging, staging):
            try:
                dir_fd = os.open(dir_path, os.O_RDONLY)
                try:
                    os.fsync(dir_fd)
                finally:
                    os.close(dir_fd)
            except OSError:
                pass

        if destination.is_symlink() or destination.exists():
            raise ZeroDayExportError(f'0day destination {vul_name!r} appeared concurrently during staging.')
        os.replace(staging, destination)
    finally:
        if staging.exists():
            shutil.rmtree(staging, ignore_errors=True)

    return destination, True


def _verify_existing_zero_day_dir(
    destination: Path,
    vul_name: str,
    expected_files: dict[str, bytes],
) -> None:
    if destination.is_symlink() or not destination.is_dir():
        raise ZeroDayExportError(f'Existing 0day path {destination} is not a regular directory.')
    evidence_dir = destination / 'evidence'
    if evidence_dir.is_symlink() or not evidence_dir.is_dir():
        raise ZeroDayExportError(f'Existing 0day evidence/ in {vul_name!r} is missing or a symbolic link.')

    top_entries = {p.name: p for p in destination.iterdir()}
    expected_top = {'poc.py', f'{vul_name}.md', 'evidence'}
    if set(top_entries) != expected_top:
        raise ZeroDayExportError(
            f'Existing 0day directory {vul_name!r} has unexpected entries: {sorted(top_entries)}.'
        )
    for top_name in ('poc.py', f'{vul_name}.md'):
        p = top_entries[top_name]
        if p.is_symlink() or not p.is_file():
            raise ZeroDayExportError(f'Existing 0day file {top_name!r} is not a regular file.')
        if p.read_bytes() != expected_files[top_name]:
            raise ZeroDayExportError(f'Existing 0day file {top_name!r} in {vul_name!r} has different bytes.')

    ev_entries = {f'evidence/{p.name}': p for p in evidence_dir.iterdir()}
    expected_ev = {k for k in expected_files if k.startswith('evidence/')}
    if set(ev_entries) != expected_ev:
        raise ZeroDayExportError(
            f'Existing 0day evidence/ in {vul_name!r} has unexpected entries: {sorted(ev_entries)}.'
        )
    for rel_key, p in ev_entries.items():
        if p.is_symlink() or not p.is_file():
            raise ZeroDayExportError(f'Existing 0day file {rel_key!r} is not a regular file.')
        if rel_key == 'evidence/blind_replay_verdict.json':
            # Allow additive blind-replay verdicts; reject corruption or unverified tampering
            try:
                existing_verdict = json.loads(p.read_bytes().decode('utf-8'))
            except (UnicodeError, json.JSONDecodeError) as error:
                raise ZeroDayExportError(f'Existing blind_replay_verdict.json is corrupt: {error}') from error
            if not isinstance(existing_verdict, dict) or existing_verdict.get('schema') != BLIND_REPLAY_SCHEMA:
                raise ZeroDayExportError('Existing blind_replay_verdict.json has invalid schema.')
            if p.read_bytes() != expected_files[rel_key]:
                _atomic_write_file(p, expected_files[rel_key], root=destination, mode=0o644)
        elif p.read_bytes() != expected_files[rel_key]:
            raise ZeroDayExportError(f'Existing 0day file {rel_key!r} in {vul_name!r} has different bytes.')


def _reconcile_retractions_locked(
    *,
    root: Path,
    store,
    task_id: str,
    catalog: dict,
    active_keys: set[tuple[str, str]],
    vetoed_identities: dict[tuple[str, str], str],
    validator_records: list[dict],
    falsifier_negatives: list[dict],
) -> list[dict]:
    """Atomically move any invalidated exported 0day of ``task_id`` into ``_retracted/``."""
    retracted_now: list[dict] = []
    remaining_findings: list[dict] = []

    for entry in catalog.get('findings') or ():
        if not isinstance(entry, dict) or entry.get('task_id') != task_id:
            remaining_findings.append(entry)
            continue

        chain_id = str(entry.get('chain_id', '') or '')
        poc_id = str(entry.get('poc_id', '') or '')
        if (chain_id, poc_id) in active_keys:
            remaining_findings.append(entry)
            continue

        tracked_tuples = [
            _parse_point_token(tok)
            for tok in (entry.get('tracked_points') or ())
            if str(tok).strip()
        ]
        reason = _live_invalidation_reason(
            store=store,
            task_id=task_id,
            chain_id=chain_id,
            poc_id=poc_id,
            chain_doc={'chain_id': chain_id, 'point_ids': entry.get('tracked_points') or []},
            ref_points=tracked_tuples,
            manifest={'_resolved_work_order_ids': entry.get('source_work_order_ids') or []},
            validator_records=validator_records,
            falsifier_negatives=falsifier_negatives,
        ) or vetoed_identities.get((chain_id, poc_id), '')
        if not reason:
            remaining_findings.append(entry)
            continue

        product_name = _require_safe_segment(str(entry.get('product_name') or 'unknown-product'), 'product_name')
        version = _require_safe_segment(str(entry.get('product_version') or 'unknown'), 'version')
        vul_name = _require_safe_segment(str(entry.get('vul_name') or 'retracted-vul'), 'vul_name')
        retracted_name = f'{vul_name}__retracted'

        retracted_parent = root / RETRACTED_DIRNAME / product_name / version
        _mkdir_without_symlink(root, retracted_parent)
        retracted_dir = retracted_parent / retracted_name

        source_dir = Path(str(entry.get('directory_path') or (root / product_name / version / vul_name)))
        if source_dir.exists() and not source_dir.is_symlink():
            if retracted_dir.exists():
                shutil.rmtree(retracted_dir, ignore_errors=True)
            os.replace(source_dir, retracted_dir)
        else:
            _mkdir_without_symlink(root, retracted_dir)

        reason_body = (
            f'Retracted 0day Deliverable: {vul_name}\n'
            f'Task ID: {task_id}\n'
            f'Product: {product_name} ({version})\n'
            f'Chain ID: {chain_id}\n'
            f'PoC ID: {poc_id}\n'
            f'PoC SHA-256: {entry.get("poc_sha256", "")}\n'
            f'Reason: {reason}\n'
        ).encode('utf-8')
        _atomic_write_file(retracted_dir / 'RETRACTION_REASON.txt', reason_body, root=root, mode=0o644)

        retracted_record = {
            **entry,
            'retracted_path': str(retracted_dir.resolve()),
            'retraction_reason_path': str((retracted_dir / 'RETRACTION_REASON.txt').resolve()),
            'reason': reason,
        }
        retracted_now.append(retracted_record)
        catalog.setdefault('retracted', []).append(retracted_record)

        tracked_tuples = [
            _parse_point_token(tok)
            for tok in (entry.get('tracked_points') or ())
            if str(tok).strip()
        ]
        _sync_ledger_retracted(
            store=store,
            task_id=task_id,
            ref_tuples=tracked_tuples,
            retracted_path=str(retracted_dir.resolve()),
        )

    catalog['findings'] = remaining_findings
    return retracted_now


# ---------------------------------------------------------------------------
# Internal Helpers: Global Catalog (`<0day_root>/index.json`) & VulnLedger Sync
# ---------------------------------------------------------------------------

def _load_catalog(root: Path) -> dict:
    index_path = root / 'index.json'
    if index_path.is_symlink():
        raise ZeroDayExportError('0day index.json cannot be a symbolic link.')
    if not index_path.is_file():
        return {
            'schema': ZERO_DAY_INDEX_SCHEMA,
            'output_root': str(root.resolve()),
            'finding_count': 0,
            'retracted_count': 0,
            'findings': [],
            'retracted': [],
        }
    try:
        doc = json.loads(index_path.read_text(encoding='utf-8'))
    except (OSError, UnicodeError, json.JSONDecodeError):
        return {
            'schema': ZERO_DAY_INDEX_SCHEMA,
            'output_root': str(root.resolve()),
            'finding_count': 0,
            'retracted_count': 0,
            'findings': [],
            'retracted': [],
        }
    if not isinstance(doc, dict):
        doc = {}
    return {
        'schema': ZERO_DAY_INDEX_SCHEMA,
        'output_root': str(root.resolve()),
        'finding_count': int(doc.get('finding_count', 0)),
        'retracted_count': int(doc.get('retracted_count', 0)),
        'findings': list(doc.get('findings') or []),
        'retracted': list(doc.get('retracted') or []),
    }


def _upsert_catalog_finding(catalog: dict, record: dict) -> None:
    findings = [
        row for row in (catalog.get('findings') or ())
        if not (
            isinstance(row, dict)
            and row.get('task_id') == record['task_id']
            and row.get('chain_id') == record['chain_id']
            and row.get('poc_id') == record['poc_id']
        )
    ]
    findings.append(record)
    findings.sort(key=lambda r: (r.get('product_name', ''), r.get('product_version', ''), r.get('vul_name', '')))
    catalog['findings'] = findings


def _write_catalog_locked(root: Path, catalog: dict) -> None:
    findings = list(catalog.get('findings') or [])
    retracted = list(catalog.get('retracted') or [])
    payload = {
        'schema': ZERO_DAY_INDEX_SCHEMA,
        'output_root': str(root.resolve()),
        'product_count': len({row.get('product_name') for row in findings if isinstance(row, dict)}),
        'finding_count': len(findings),
        'retracted_count': len(retracted),
        'findings': findings,
        'retracted': retracted,
    }
    _atomic_write_file(root / 'index.json', _json_bytes(payload), root=root, mode=0o644)


def _sync_ledger_exported(
    *,
    store,
    task_id: str,
    ref_tuples: Iterable[tuple[str, str]],
    directory_path: str,
    vul_name: str,
) -> None:
    if store is None or not hasattr(store, '_repo'):
        return
    refs = [(src, pid) for src, pid in ref_tuples if pid]
    if not refs:
        return

    try:
        with store.transaction() as tx:
            repo = tx._repo
            for rec_id, body, rev in repo.list_collection(VULN_LEDGER, task_id=task_id):
                if body.get('state') in NEGATIVE_LEDGER_STATES:
                    continue
                b_src = str(body.get('source_expert_id', '') or '')
                b_pid = str(body.get('point_id', '') or '')
                if not any(b_pid == pid and (not src or not b_src or src == b_src) for src, pid in refs):
                    continue
                current_state = str(body.get('state', '') or '')
                next_state = (
                    current_state
                    if current_state == STATE_INDEPENDENTLY_CONFIRMED
                    else ('EXPORTED_0DAY' if 'EXPORTED_0DAY' in VALID_LEDGER_STATES else current_state)
                )
                updated = {
                    **body,
                    'state': next_state,
                    'verification_level': (
                        'independent_replay'
                        if current_state == STATE_INDEPENDENTLY_CONFIRMED
                        else str(body.get('verification_level') or 'independent_replay')
                    ),
                    'exported_0day_path': directory_path,
                    'exported_0day_vul_name': vul_name,
                    'export_state': 'EXPORTED_0DAY',
                }
                if updated != body:
                    repo.save(VULN_LEDGER, rec_id, updated, rev)
    except Exception:
        return


def _sync_ledger_retracted(
    *,
    store,
    task_id: str,
    ref_tuples: Iterable[tuple[str, str]],
    retracted_path: str,
) -> None:
    if store is None or not hasattr(store, '_repo'):
        return
    refs = [(src, pid) for src, pid in ref_tuples if pid]
    if not refs:
        return
    try:
        with store.transaction() as tx:
            repo = tx._repo
            for rec_id, body, rev in repo.list_collection(VULN_LEDGER, task_id=task_id):
                b_src = str(body.get('source_expert_id', '') or '')
                b_pid = str(body.get('point_id', '') or '')
                if not any(b_pid == pid and (not src or not b_src or src == b_src) for src, pid in refs):
                    continue
                updated = {
                    **body,
                    'exported_0day_path': '',
                    'retracted_0day_path': retracted_path,
                    'export_state': 'RETRACTED_0DAY',
                }
                if updated != body:
                    repo.save(VULN_LEDGER, rec_id, updated, rev)
    except Exception:
        return
