"""Resolve host-owned and isolated per-runtime Codex homes without mutating os.environ."""

from __future__ import annotations

import glob
import os
from pathlib import Path
import pwd
import secrets
import shutil
import stat
from tempfile import NamedTemporaryFile
import threading
import tomllib

from plumb.executor.base import ExecutorError

CODEX_HOME_ISOLATED = 'isolated_shadow'
CODEX_HOME_HOST_FALLBACK_KEYRING = 'host_fallback_keyring'
MAX_SNAPSHOT_BYTES = 2 * 1024 * 1024  # 2 MiB ceiling for config.toml / models_cache.json
_SYSTEM_BASE_CONFIG_FILE = Path('/etc/codex/config.toml')
_SYSTEM_MANAGED_CONFIG_FILE = Path('/etc/codex/managed_config.toml')


def filtered_environment(secret_env_names=()):
    environment = dict(os.environ)
    transport_key = environment.get('PLUMB_CODEX_API_KEY_ENV')
    if transport_key in ('HOME', 'CODEX_HOME'):
        raise _configuration_error('the transport credential variable conflicts with a protected home variable')
    for name in secret_env_names:
        if name != transport_key:
            environment.pop(name, None)
    return environment


def _configuration_error(reason):
    return ExecutorError('executor_capability_unsupported: Codex home configuration is unreadable: '
        + reason + '.', diagnostics={'error_kind': 'executor_capability_unsupported',
            'capability_state': 'unreadable', 'probe_failure_code': 'capability_identity_unreadable',
            'process_started': False, 'turn_start_attempted': False, 'retryable_startup': False,
            'self_check_started': False})


def _resolve_home(environment):
    value = environment.get('CODEX_HOME')
    try:
        if value:
            # Relative values belong to the host call, not each temporary Session cwd.
            path = Path(value)
            path = path if path.is_absolute() else Path.cwd() / path
            if not stat.S_ISDIR(path.stat().st_mode):
                raise _configuration_error('the explicit CODEX_HOME is not a directory')
            return path.resolve(strict=True)
        home = environment.get('HOME') or pwd.getpwuid(os.getuid()).pw_dir
        if not home or not Path(home).is_absolute():
            raise _configuration_error('the effective default home is not an absolute directory path')
        # Default .codex may not exist yet; status and preflight must not create it.
        return (Path(home) / '.codex').resolve()
    except (OSError, ValueError, KeyError):
        raise _configuration_error('the selected directory could not be resolved') from None


def configuration_home(secret_env_names=()):
    return _resolve_home(filtered_environment(secret_env_names))


def executor_environment(secret_env_names=(), *, codex_home=None):
    environment = filtered_environment(secret_env_names)
    home = _resolve_home(environment)
    if codex_home is not None:
        environment['CODEX_HOME'] = str(Path(codex_home).resolve())
    elif environment.get('CODEX_HOME'):
        environment['CODEX_HOME'] = str(home)
    # When protocol != 'responses', ensure the loopback translation gateway holds the real upstream
    # API key in Plumb host memory, and scrub the child Codex subprocess env to a loopback placeholder.
    from plumb.executor.protocol_gateway import LOOPBACK_PLACEHOLDER_TOKEN
    from plumb.executor.provider import CodexProvider

    try:
        provider = CodexProvider.from_env(environment)
    except ValueError:
        provider = None
    if provider is not None and provider.protocol != 'responses':
        if environment.get(provider.api_key_env, '').strip() or provider.allows_keyless():
            provider.wire_base_url(environment)
            environment[provider.api_key_env] = LOOPBACK_PLACEHOLDER_TOKEN
    return environment


def _is_regular_file(path: Path) -> bool:
    try:
        return stat.S_ISREG(path.stat().st_mode)
    except OSError:
        return False


def _effective_credentials_store(host_home: Path) -> str:
    store = 'auto'
    # Precedence: system base -> user config.toml -> enterprise managed_config.toml.
    for candidate in (_SYSTEM_BASE_CONFIG_FILE, host_home / 'config.toml', _SYSTEM_MANAGED_CONFIG_FILE):
        if not _is_regular_file(candidate):
            continue
        try:
            st = candidate.stat()
            if st.st_size > MAX_SNAPSHOT_BYTES:
                continue
            parsed = tomllib.loads(candidate.read_text(encoding='utf-8'))
        except (OSError, UnicodeDecodeError, tomllib.TOMLDecodeError):
            continue
        raw = parsed.get('cli_auth_credentials_store')
        if isinstance(raw, str) and raw.strip():
            store = raw.strip().lower()
    return store


def _detect_home_mode(host_home: Path, environment: dict, *, provider) -> tuple[str, str | None]:
    if provider is not None:
        return CODEX_HOME_ISOLATED, None
    if (environment.get('OPENAI_API_KEY') or '').strip():
        return CODEX_HOME_ISOLATED, None
    store = _effective_credentials_store(host_home)
    if store in ('keyring', 'ephemeral'):
        return CODEX_HOME_HOST_FALLBACK_KEYRING, f'cli_auth_credentials_store={store}'
    if store == 'file':
        return CODEX_HOME_ISOLATED, None
    # Default "auto": official login can live either in host auth.json or OS keyring
    # (which hashes canonical CODEX_HOME). Only isolate when auth.json is present.
    if _is_regular_file(host_home / 'auth.json'):
        return CODEX_HOME_ISOLATED, None
    return CODEX_HOME_HOST_FALLBACK_KEYRING, 'official_keyring_or_missing_auth_file'


def _atomic_copy_regular_file(source: Path, dest: Path, *, max_bytes: int = MAX_SNAPSHOT_BYTES,
                              mode: int = 0o600) -> bool:
    try:
        st = source.stat()
    except OSError:
        return False
    if not stat.S_ISREG(st.st_mode) or st.st_size > max_bytes:
        return False
    data = source.read_bytes()
    if len(data) > max_bytes:
        return False
    tmp_path = None
    try:
        with NamedTemporaryFile(dir=dest.parent, prefix='.plumb-snap-', delete=False) as handle:
            tmp_path = Path(handle.name)
            handle.write(data)
            handle.flush()
        os.chmod(tmp_path, mode)
        os.replace(tmp_path, dest)
        tmp_path = None
        return True
    finally:
        if tmp_path is not None:
            tmp_path.unlink(missing_ok=True)


def _sync_auth_symlink(host_auth: Path, shadow_auth: Path) -> None:
    if not _is_regular_file(host_auth):
        if shadow_auth.is_symlink() or shadow_auth.is_file():
            shadow_auth.unlink(missing_ok=True)
        return
    target = str(host_auth.resolve())
    try:
        if shadow_auth.is_symlink() and os.readlink(shadow_auth) == target:
            return
    except OSError:
        pass
    if shadow_auth.is_dir() and not shadow_auth.is_symlink():
        raise _configuration_error('shadow auth.json path is an unexpected directory')
    tmp_link = (
        shadow_auth.parent
        / f'.plumb-auth-{os.getpid()}-{threading.get_ident()}-{secrets.token_hex(4)}.tmp'
    )
    tmp_link.unlink(missing_ok=True)
    try:
        os.symlink(target, tmp_link)
        os.replace(tmp_link, shadow_auth)
    finally:
        tmp_link.unlink(missing_ok=True)


def _ensure_private_dir(path: Path) -> Path:
    if path.is_symlink():
        raise _configuration_error(f'runtime directory must not be a symlink: {path.name}')
    path.mkdir(parents=True, exist_ok=True, mode=0o700)
    try:
        os.chmod(path, 0o700)
    except OSError:
        pass
    return path


def _migrate_native_goal_rollout(host_home: Path, isolated_home: Path, thread_id: str) -> str | None:
    """Copy ONLY the single rollout file for a legacy paused native_goal thread."""
    if (not isinstance(thread_id, str) or not thread_id.strip()
            or '/' in thread_id or '\\' in thread_id or '..' in thread_id):
        return None
    target_sessions = isolated_home / 'sessions'
    for existing in target_sessions.rglob('*.jsonl'):
        if thread_id in existing.name and existing.is_file():
            return None
    host_sessions = host_home / 'sessions'
    if not host_sessions.is_dir() or host_sessions.is_symlink():
        return None
    host_sessions_resolved = host_sessions.resolve()
    escaped_thread = glob.escape(thread_id)
    try:
        for candidate in host_sessions_resolved.rglob(f'*{escaped_thread}*.jsonl'):
            if candidate.is_symlink():
                continue
            resolved = candidate.resolve()
            if not resolved.is_relative_to(host_sessions_resolved) or not _is_regular_file(resolved):
                continue
            relative = resolved.relative_to(host_sessions_resolved)
            destination = target_sessions / relative
            destination.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
            tmp_path = None
            try:
                with NamedTemporaryFile(dir=destination.parent, prefix='.plumb-rollout-', delete=False) as handle:
                    tmp_path = Path(handle.name)
                    with resolved.open('rb') as source:
                        shutil.copyfileobj(source, handle)
                os.chmod(tmp_path, 0o600)
                os.replace(tmp_path, destination)
                tmp_path = None
                return str(destination)
            finally:
                if tmp_path is not None:
                    tmp_path.unlink(missing_ok=True)
    except OSError:
        return None
    return None


def prepare_isolated_codex_home(
    runtime_dir,
    *,
    provider=None,
    secret_env_names=(),
    include_user_config: bool = True,
    copy_models_cache: bool = True,
    migrate_thread_id: str | None = None,
) -> tuple[Path, dict]:
    """Prepare a strict allowlist per-runtime shadow CODEX_HOME.

    Host CODEX_HOME is treated as strictly read-only. Private local ``sessions/`` and
    ``archived_sessions/`` directories guarantee zero host-session backfill and zero
    pollution of the user's personal Codex history.
    """
    environment = filtered_environment(secret_env_names)
    host_home = _resolve_home(environment)
    mode, reason = _detect_home_mode(host_home, environment, provider=provider)
    if mode != CODEX_HOME_ISOLATED:
        return host_home, {
            'isolated': False,
            'mode': mode,
            'reason': reason,
            'host_codex_home': str(host_home),
            'runtime_codex_home': str(host_home),
        }

    runtime_path = _ensure_private_dir(Path(runtime_dir)).resolve()
    isolated_home = _ensure_private_dir(runtime_path / 'codex-home')
    _ensure_private_dir(isolated_home / 'sessions')
    _ensure_private_dir(isolated_home / 'archived_sessions')

    # 1. config.toml: atomic 0o600 snapshot (protects host config from child mutation
    #    while preserving 100% config_identity & disabled_mcp_settings isomorphism).
    shadow_config = isolated_home / 'config.toml'
    host_config = host_home / 'config.toml'
    if include_user_config and _is_regular_file(host_config):
        copied = _atomic_copy_regular_file(host_config, shadow_config, max_bytes=MAX_SNAPSHOT_BYTES, mode=0o600)
        if not copied and (shadow_config.is_symlink() or shadow_config.is_file()):
            shadow_config.unlink(missing_ok=True)
    elif shadow_config.is_symlink() or shadow_config.is_file():
        shadow_config.unlink(missing_ok=True)

    # 2. auth.json: strict least privilege — omitted completely when CodexProvider is active;
    #    symlinked (never copied) only in official file-auth mode.
    shadow_auth = isolated_home / 'auth.json'
    if provider is None:
        _sync_auth_symlink(host_home / 'auth.json', shadow_auth)
    elif shadow_auth.is_symlink() or shadow_auth.is_file():
        shadow_auth.unlink(missing_ok=True)

    # 3. models_cache.json: best-effort bounded cache seed when no explicit catalog is configured.
    if copy_models_cache and (provider is None or getattr(provider, 'model_catalog_json', None) is None):
        shadow_cache = isolated_home / 'models_cache.json'
        host_cache = host_home / 'models_cache.json'
        if not shadow_cache.exists() and _is_regular_file(host_cache):
            try:
                _atomic_copy_regular_file(host_cache, shadow_cache, max_bytes=MAX_SNAPSHOT_BYTES, mode=0o600)
            except OSError:
                pass

    migrated = (_migrate_native_goal_rollout(host_home, isolated_home, migrate_thread_id)
                if migrate_thread_id else None)
    if migrated:
        # Clear any pre-upgrade legacy state DB whose threads.rollout_path still points to
        # host CODEX_HOME so Codex re-indexes the migrated rollout inside isolated_home/sessions/.
        legacy_state = runtime_path / 'state'
        if legacy_state.is_dir() and not legacy_state.is_symlink():
            try:
                shutil.rmtree(legacy_state)
            except OSError:
                pass

    return isolated_home, {
        'isolated': True,
        'mode': CODEX_HOME_ISOLATED,
        'reason': None,
        'host_codex_home': str(host_home),
        'runtime_codex_home': str(isolated_home),
        **({'migrated_rollout': migrated} if migrated else {}),
    }


def reconcile_shadow_auth_on_close(isolated_home: Path | None) -> bool:
    """Remove any regular-file auth.json created by atomic OAuth refresh inside shadow home.

    Plumb never writes back into user-owned host CODEX_HOME. Unlinking a local replacement
    prevents plaintext tokens from lingering inside ``plumb.agents/``; the next spawn
    re-establishes the symlink to host ``auth.json``.
    """
    if isolated_home is None:
        return False
    shadow_auth = Path(isolated_home) / 'auth.json'
    try:
        st = os.lstat(shadow_auth)
    except OSError:
        return False
    if stat.S_ISREG(st.st_mode):
        try:
            shadow_auth.unlink(missing_ok=True)
        except OSError:
            return False
        return True
    return False


def auth_denied_paths(host_home: Path | None, runtime_home: Path | None = None) -> tuple[str, ...]:
    """Return deduplicated auth.json paths to deny inside expert command sandboxes."""
    denied: list[str] = []
    seen: set[str] = set()
    for base in (host_home, runtime_home):
        if base is None:
            continue
        raw = Path(base) / 'auth.json'
        candidates = [str(raw)]
        try:
            candidates.append(str(raw.resolve()))
        except OSError:
            pass
        for item in candidates:
            if item not in seen:
                seen.add(item)
                denied.append(item)
    return tuple(denied)


def _count_rollout_files(directory: Path) -> int:
    if not directory.is_dir() or directory.is_symlink():
        return 0
    total = 0
    try:
        for _root, _dirs, files in os.walk(directory, followlinks=False):
            total += sum(1 for name in files if name.endswith('.jsonl'))
    except OSError:
        return total
    return total


def inspect_codex_home_mode(*, provider=None, secret_env_names=()) -> dict:
    """Read-only CODEX_HOME isolation readiness report for ``operations doctor``."""
    try:
        environment = filtered_environment(secret_env_names)
        host_home = _resolve_home(environment)
    except ExecutorError as error:
        return {'effective_mode': 'unreadable', 'reason': str(error)}
    mode, reason = _detect_home_mode(host_home, environment, provider=provider)
    sessions_count = _count_rollout_files(host_home / 'sessions')
    archived_count = _count_rollout_files(host_home / 'archived_sessions')
    result = {
        'host_codex_home': str(host_home),
        'effective_mode': mode,
        'reason': reason,
        'host_sessions_rollouts': sessions_count,
        'host_archived_rollouts': archived_count,
    }
    if mode == CODEX_HOME_HOST_FALLBACK_KEYRING:
        result['remediation'] = (
            'Official OS keyring auth binds credentials to CODEX_HOME path hash. '
            'For full zero-backfill isolation, configure a provider in plumb.json, '
            'set OPENAI_API_KEY, or set cli_auth_credentials_store = "file".'
        )
    return result
