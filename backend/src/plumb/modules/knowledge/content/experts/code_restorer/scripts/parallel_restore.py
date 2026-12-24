#!/usr/bin/env python3
"""Multi-core SHA-256 deduplicated parallel code-carrier restoration helper.

Implements ``code_restorer`` batch restoration with:
1. SHA-256 deduplication across identical code carriers (emitting ``dedup_map.json``);
2. Default ``standard_runtime_out_of_scope`` exclusion of unmodified language runtimes
   (e.g., ``rt.jar``, ``jrt-fs.jar``, standard ``libpython`` / ``libc`` / .NET shared framework);
3. ``ThreadPoolExecutor`` multi-core execution with per-carrier timeout isolation;
4. Atomic ``restoration-coverage/v3`` ``location.json`` generation.
"""

from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor, as_completed
import fnmatch
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import shlex
import shutil
import subprocess
import sys
import tarfile
import tempfile
from typing import Any
import zipfile

COVERAGE_CONTRACT = 'restoration-coverage/v3'
DEDUP_SCHEMA = 'parallel-restore-dedup/v1'
NESTED_ARCHIVE_SUFFIXES: frozenset[str] = frozenset({
    '.jar', '.war', '.ear', '.zip', '.apk', '.whl', '.egg', '.nupkg', '.asar',
    '.tar', '.tgz', '.tbz2', '.txz',
})
NESTED_BINARY_SUFFIXES: frozenset[str] = frozenset({
    '.so', '.dll', '.exe', '.wasm', '.pyc', '.pyo', '.dex', '.dylib',
})
P1_PRIORITY_KEYWORDS: tuple[str, ...] = (
    'web-inf/classes', '.war', 'auth', 'security', 'idcs', 'oauth', 'oidc', 'jwt',
    'jose', 'saml', 'pki', 'crypto', 'xml', 'parser', 'jdbc', 'task', 'util',
    'sdo', 'gdal', 'map', 'spatial', 'sgtech', 'broker', 'realm', 'login', 'sso',
)

STANDARD_RUNTIME_FILENAMES: frozenset[str] = frozenset({
    'rt.jar',
    'jrt-fs.jar',
    'charsets.jar',
    'jsse.jar',
    'jce.jar',
    'sunec.jar',
    'localedata.jar',
    'cldrdata.jar',
    'nashorn.jar',
    'tools.jar',
    'dt.jar',
    'javaws.jar',
    'deploy.jar',
    'plugin.jar',
    'management-agent.jar',
    'mscorlib.dll',
    'netstandard.dll',
    'coreclr.dll',
    'libcoreclr.so',
    'libjvm.so',
    'libjava.so',
    'libverify.so',
    'libjli.so',
})

STANDARD_RUNTIME_GLOBS: tuple[str, ...] = (
    'libpython*.so*',
    'python3*.dll',
    'python3*.zip',
    'libc.so*',
    'libc-*.so',
    'libstdc++.so*',
    'libpthread.so*',
    'libdl.so*',
    'libm.so*',
    'librt.so*',
    'libgcc_s.so*',
    'ld-linux*.so*',
    'libnode.so*',
    '*.jmod',
)

NON_CODE_EXTENSIONS: frozenset[str] = frozenset({
    '.md', '.txt', '.rst', '.html', '.htm', '.css', '.scss', '.less',
    '.png', '.jpg', '.jpeg', '.gif', '.svg', '.ico', '.webp', '.bmp',
    '.woff', '.woff2', '.ttf', '.eot', '.otf', '.pdf',
    '.json', '.yaml', '.yml', '.xml', '.properties', '.ini', '.conf', '.cfg', '.cnf', '.toml',
    '.csv', '.tsv', '.sql', '.pem', '.crt', '.cer', '.key', '.pub',
    '.log', '.lock', '.sha256', '.md5', '.asc', '.sig',
    '.xsl', '.xslt', '.wsdl', '.xsd', '.dtd', '.tld', '.policy', '.mf',
    '.env', '.prefs', '.template', '.tmpl', '.graphql', '.gql', '.proto',
    '.idl', '.thrift', '.avsc', '.jks', '.keystore', '.truststore',
    '.der', '.p12', '.pfx', '.lic', '.license',
})

READABLE_SOURCE_EXTENSIONS: frozenset[str] = frozenset({
    '.sh', '.bash', '.zsh', '.ksh', '.bat', '.cmd', '.ps1',
    '.jsp', '.jspf', '.jspx', '.jsf', '.tag', '.tagx',
    '.ftl', '.vm', '.ejs', '.hbs', '.twig', '.j2', '.mustache', '.erb', '.cfm',
    '.java', '.py', '.js', '.mjs', '.cjs', '.ts', '.tsx', '.jsx',
    '.go', '.rb', '.php', '.phtml', '.groovy', '.kt', '.scala', '.clj',
    '.cs', '.vb', '.fs', '.c', '.h', '.cc', '.cpp', '.hpp', '.rs', '.swift',
    '.pl', '.pm', '.lua', '.r', '.m', '.mm', '.awk', '.sed',
})

CODE_EXTENSIONS_HINT: frozenset[str] = frozenset({
    '.jar', '.war', '.ear', '.class', '.apk', '.dex',
    '.dll', '.exe', '.pyc', '.pyo', '.pyd', '.whl', '.egg',
    '.asar', '.wasm', '.so', '.dylib', '.ko', '.bin', '.bundle',
})

SHELL_META_RE = re.compile(r'(\|\||&&|[|;<>])')
SAFE_SLUG_RE = re.compile(r'[^A-Za-z0-9_.-]+')

ASSEMBLY_RESOURCE_SUFFIXES: frozenset[str] = frozenset({
    '.xml', '.properties', '.yml', '.yaml', '.json', '.conf', '.cfg', '.ini', '.toml',
    '.wsdl', '.xsd', '.dtd', '.tld', '.proto', '.graphql', '.gql',
    '.jsp', '.jspf', '.jspx', '.jsf', '.tag', '.tagx', '.ftl', '.vm',
    '.sql', '.policy', '.mf', '.sh',
})
MAX_RESOURCE_FILE_BYTES = 2 * 1024 * 1024
MAX_JAVAP_CLASSES_PER_JAR = 32
THIRD_PARTY_CLASS_PREFIXES: tuple[str, ...] = (
    'org/springframework/', 'org/apache/', 'com/fasterxml/', 'com/google/',
    'org/eclipse/', 'org/codehaus/', 'io/netty/', 'org/bouncycastle/',
    'ch/qos/logback/', 'org/slf4j/', 'javax/', 'jakarta/', 'kotlin/', 'scala/',
    'org/hibernate/', 'com/mysql/', 'org/postgresql/', 'oracle/jdbc/',
)


class ParallelRestoreError(ValueError):
    """Raised on invalid restoration arguments or unrecoverable input errors."""


def _atomic_write_json(path: Path, payload: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    text = json.dumps(payload, ensure_ascii=False, indent=2) + '\n'
    fd, tmp_name = tempfile.mkstemp(prefix=f'.{path.name}.tmp-', dir=path.parent)
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, 'w', encoding='utf-8', newline='') as handle:
            handle.write(text)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_path, path)
    finally:
        tmp_path.unlink(missing_ok=True)


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open('rb') as handle:
        for chunk in iter(lambda: handle.read(65536), b''):
            digest.update(chunk)
    return digest.hexdigest()


def _read_magic(path: Path, size: int = 8) -> bytes:
    try:
        with path.open('rb') as handle:
            return handle.read(size)
    except OSError:
        return b''


def _zip_contains_jvm_code(path: Path) -> bool:
    try:
        with zipfile.ZipFile(path, 'r') as zf:
            for name in zf.namelist():
                lower = name.lower()
                if lower.endswith(('.class', '.dex', '.jar', '.war')):
                    return True
    except (OSError, zipfile.BadZipFile):
        return False
    return False


def _zip_has_direct_bytecode(path: Path) -> bool:
    try:
        with zipfile.ZipFile(path, 'r') as zf:
            for name in zf.namelist():
                if name.lower().endswith(('.class', '.dex')):
                    return True
    except (OSError, zipfile.BadZipFile):
        return False
    return False


def _is_nested_member_interesting(member_name: str) -> bool:
    lower = member_name.lower()
    if lower.endswith(('.tar.gz', '.tar.bz2', '.tar.xz')):
        return True
    p = PurePosixPath(lower)
    if p.suffix in NESTED_ARCHIVE_SUFFIXES or p.suffix in NESTED_BINARY_SUFFIXES:
        return True
    if '.so.' in p.name:
        return True
    return False


def _expand_nested_containers(
    candidates: list[tuple[Path, str, bool]],
    *,
    stage_root: Path,
    max_depth: int = 5,
    max_total_bytes: int = 2 * 1024 * 1024 * 1024,
) -> tuple[list[tuple[Path, str, bool]], set[Path], int]:
    """Recursively unpack nested archives/binaries to a fixed point.

    Returns ``(all_candidates, wrapper_only_containers, expanded_container_count)``.
    ``wrapper_only_containers`` holds outer containers (e.g. ``.ear`` or wrapper ``.zip``)
    that contain nested code carriers but zero direct ``.class``/``.dex`` files, so the
    caller can avoid invoking CFR uselessly on the empty wrapper while still restoring
    every extracted child carrier.
    """
    all_items: list[tuple[Path, str, bool]] = list(candidates)
    wrapper_only: set[Path] = set()
    seen_parent_sha: set[str] = set()
    queue: list[tuple[Path, str, bool, int]] = [(p, rel, om, 0) for p, rel, om in candidates]
    extracted_bytes = 0
    expanded_count = 0

    while queue:
        parent_path, parent_rel, parent_omitted, depth = queue.pop(0)
        if depth >= max_depth or not parent_path.is_file():
            continue
        magic = _read_magic(parent_path, 8)
        is_zip = magic.startswith(b'PK\x03\x04') or magic.startswith(b'PK\x05\x06')
        lower_name = parent_path.name.lower()
        is_tar = (
            not is_zip
            and lower_name.endswith(('.tar', '.tgz', '.tar.gz', '.tbz2', '.tar.bz2', '.txz', '.tar.xz'))
        )
        if not (is_zip or is_tar):
            continue

        try:
            parent_sha = _sha256_file(parent_path)
        except OSError:
            continue
        if parent_sha in seen_parent_sha:
            continue

        extracted_children: list[tuple[Path, str]] = []
        has_direct_bytecode = False
        parent_slug = SAFE_SLUG_RE.sub('_', parent_path.name).strip('_')[:48] or 'container'
        child_dir = stage_root / f'd{depth}_{parent_slug}_{parent_sha[:8]}'

        if is_zip:
            try:
                with zipfile.ZipFile(parent_path, 'r') as zf:
                    interesting = []
                    for info in zf.infolist():
                        if info.is_dir() or info.file_size <= 0:
                            continue
                        low = info.filename.lower()
                        if low.endswith(('.class', '.dex')):
                            has_direct_bytecode = True
                        elif _is_nested_member_interesting(info.filename):
                            interesting.append(info)
                    if interesting:
                        seen_parent_sha.add(parent_sha)
                        expanded_count += 1
                        for info in interesting:
                            norm = PurePosixPath(info.filename)
                            if norm.is_absolute() or '..' in norm.parts:
                                continue
                            if extracted_bytes + info.file_size > max_total_bytes:
                                continue
                            dest = child_dir.joinpath(*norm.parts)
                            dest.parent.mkdir(parents=True, exist_ok=True)
                            if not dest.is_file():
                                with zf.open(info, 'r') as src, dest.open('wb') as dst:
                                    shutil.copyfileobj(src, dst)
                            extracted_bytes += info.file_size
                            logical_rel = f'{parent_rel}!{norm.as_posix()}'
                            extracted_children.append((dest.resolve(), logical_rel))
            except (OSError, zipfile.BadZipFile):
                continue
        elif is_tar:
            try:
                with tarfile.open(parent_path, 'r:*') as tf:
                    interesting_t = []
                    for member in tf.getmembers():
                        if not member.isfile() or member.size <= 0:
                            continue
                        if _is_nested_member_interesting(member.name):
                            interesting_t.append(member)
                    if interesting_t:
                        seen_parent_sha.add(parent_sha)
                        expanded_count += 1
                        for member in interesting_t:
                            norm = PurePosixPath(member.name)
                            if norm.is_absolute() or '..' in norm.parts:
                                continue
                            if extracted_bytes + member.size > max_total_bytes:
                                continue
                            dest = child_dir.joinpath(*norm.parts)
                            dest.parent.mkdir(parents=True, exist_ok=True)
                            if not dest.is_file():
                                src_f = tf.extractfile(member)
                                if src_f is None:
                                    continue
                                with src_f, dest.open('wb') as dst:
                                    shutil.copyfileobj(src_f, dst)
                            extracted_bytes += member.size
                            logical_rel = f'{parent_rel}!{norm.as_posix()}'
                            extracted_children.append((dest.resolve(), logical_rel))
            except (OSError, tarfile.TarError):
                continue

        if extracted_children:
            if not has_direct_bytecode:
                wrapper_only.add(parent_path.resolve())
            for child_abs, child_rel in extracted_children:
                all_items.append((child_abs, child_rel, parent_omitted))
                queue.append((child_abs, child_rel, parent_omitted, depth + 1))

    return all_items, wrapper_only, expanded_count


def _carrier_priority(rel_label: str, kind: str) -> tuple[int, str]:
    low = rel_label.lower()
    if kind in ('elf_native', 'wasm'):
        return (2, low)
    if any(k in low for k in P1_PRIORITY_KEYWORDS):
        return (0, low)
    return (1, low)


def _disassemble_native_fallback(
    carrier_path: Path,
    carrier_kind: str,
    out_subdir: Path,
    timeout_s: float,
) -> int:
    """Extract bounded read-only symbols/imports/exports/WAT for native or WASM carriers."""
    if carrier_kind not in ('elf_native', 'wasm', 'pe_or_managed'):
        return 0
    sym_dir = out_subdir / 'native_symbols'
    wrote = 0
    cmds: list[tuple[str, list[str]]] = []
    if carrier_kind == 'wasm':
        w2w = shutil.which('wasm2wat')
        if w2w:
            cmds.append(('module.wat', [w2w, str(carrier_path)]))
    elif carrier_kind == 'pe_or_managed':
        objdump = shutil.which('objdump')
        if objdump:
            cmds.append(('objdump_headers_disasm.txt', [objdump, '-x', '-d', str(carrier_path)]))
    elif carrier_kind == 'elf_native':
        readelf = shutil.which('readelf')
        nm = shutil.which('nm')
        if readelf:
            cmds.append(('readelf_dyn_syms.txt', [readelf, '-d', '-Ws', str(carrier_path)]))
        elif nm:
            cmds.append(('nm_dynamic.txt', [nm, '-D', '--defined-only', str(carrier_path)]))
    for fname, cmd in cmds:
        try:
            proc = subprocess.run(
                cmd, capture_output=True, text=True, timeout=min(timeout_s, 15.0), check=False,
            )
            if proc.returncode == 0 and (proc.stdout or '').strip():
                sym_dir.mkdir(parents=True, exist_ok=True)
                (sym_dir / fname).write_text(proc.stdout[:512 * 1024], encoding='utf-8')
                wrote += 1
        except (OSError, subprocess.TimeoutExpired):
            continue
    return wrote


def _is_plain_text_sample(path: Path) -> tuple[bool, bool]:
    """Return ``(is_plain_text, has_shebang)`` from a bounded 4 KiB read."""
    try:
        with path.open('rb') as handle:
            sample = handle.read(4096)
    except OSError:
        return (False, False)
    if not sample:
        return (True, False)
    if b'\x00' in sample:
        return (False, False)
    has_shebang = sample.startswith(b'#!')
    try:
        sample.decode('utf-8')
        return (True, has_shebang)
    except UnicodeDecodeError:
        return (False, False)


def _is_bundled_or_minified_js(path: Path) -> bool:
    name_lower = path.name.lower()
    if any(tag in name_lower for tag in ('.bundle.', '.min.', '.chunk.', '.packed.')):
        return True
    try:
        sample = path.read_bytes()[:8192].decode('utf-8', errors='ignore')
    except OSError:
        return False
    if any(tok in sample for tok in ('__webpack_require__', 'webpackChunk', '!function(')):
        return True
    lines = [ln for ln in sample.splitlines() if ln.strip()]
    return bool(lines and max(len(ln) for ln in lines) > 300)


def _detect_carrier_kind(path: Path, *, from_explicit_list: bool = False) -> str:
    magic = _read_magic(path, 8)
    if magic.startswith(b'PK\x03\x04') or magic.startswith(b'PK\x05\x06'):
        if _zip_contains_jvm_code(path):
            return 'jvm_archive'
        if path.suffix.lower() in ('.whl', '.egg'):
            return 'python_archive'
        return 'non_code_archive'
    if magic.startswith(b'\xca\xfe\xba\xbe'):
        return 'jvm_class'
    if magic.startswith(b'MZ'):
        return 'pe_or_managed'
    if magic.startswith(b'\x7fELF'):
        return 'elf_native'
    if magic.startswith(b'\x00asm'):
        return 'wasm'
    suffix = path.suffix.lower()
    if suffix in ('.pyc', '.pyo'):
        return 'pyc'
    if suffix == '.asar':
        return 'asar'
    if suffix in NON_CODE_EXTENSIONS:
        return 'non_code_resource'
    if suffix in READABLE_SOURCE_EXTENSIONS:
        if from_explicit_list and suffix in ('.js', '.mjs', '.cjs') and _is_bundled_or_minified_js(path):
            return 'js_bundle'
        return 'already_readable_source'
    if suffix in CODE_EXTENSIONS_HINT:
        return 'generic_code'
    is_text, has_shebang = _is_plain_text_sample(path)
    if is_text:
        return 'already_readable_source' if has_shebang else 'non_code_resource'
    return 'generic_code'


def _is_standard_runtime_carrier(path: Path, rel_str: str) -> bool:
    name_lower = path.name.lower()
    norm_rel = '/' + PurePosixPath(rel_str).as_posix().lstrip('/')
    norm_abs = path.as_posix()

    if name_lower in STANDARD_RUNTIME_FILENAMES:
        return True
    for pat in STANDARD_RUNTIME_GLOBS:
        if fnmatch.fnmatch(name_lower, pat.lower()):
            return True

    for probe in (norm_rel.lower(), norm_abs.lower()):
        if '/jre/lib/' in probe or '/jdk/lib/' in probe or '/jmods/' in probe:
            return True
        if re.search(r'/lib/python\d+\.\d+/', probe) and (
            'site-packages' not in probe and 'dist-packages' not in probe
        ):
            return True
        if '/microsoft.netcore.app/' in probe or '/microsoft.aspnetcore.app/' in probe:
            return True
    if name_lower.startswith('system.') and name_lower.endswith('.dll'):
        if '/microsoft.netcore' in norm_abs.lower() or '/shared/' in norm_abs.lower():
            return True
    return False


def _matches_exclude_patterns(path: Path, rel_str: str, patterns: list[str]) -> bool:
    rel_posix = PurePosixPath(rel_str).as_posix()
    for pat in patterns:
        if not pat:
            continue
        if (
            fnmatch.fnmatch(path.name, pat)
            or fnmatch.fnmatch(rel_posix, pat)
            or fnmatch.fnmatch(path.as_posix(), pat)
        ):
            return True
    return False


def _discover_carriers(
    *,
    carrier_list: Path | None,
    input_root: Path | None,
) -> tuple[list[tuple[Path, str, bool]], bool]:
    """Return ``([(abs_path, rel_label, omitted_from_list), ...], from_explicit_list)``."""
    base_root = input_root.resolve() if input_root is not None else None
    if carrier_list is not None:
        if not carrier_list.is_file():
            raise ParallelRestoreError(f'carrier list file not found: {carrier_list}')
        items: list[tuple[Path, str, bool]] = []
        seen_resolved: set[Path] = set()
        for raw_line in carrier_list.read_text(encoding='utf-8').splitlines():
            line = raw_line.strip()
            if not line or line.startswith('#'):
                continue
            cand = Path(line)
            if not cand.is_absolute():
                cand = (base_root / cand) if base_root is not None else (carrier_list.parent / cand)
            resolved = cand.resolve()
            if base_root is not None:
                try:
                    rel = resolved.relative_to(base_root).as_posix()
                except ValueError:
                    rel = resolved.name
            else:
                rel = line if not Path(line).is_absolute() else resolved.name
            items.append((resolved, rel, False))
            seen_resolved.add(resolved)
        if base_root is not None and base_root.is_dir():
            for root_str, dirnames, filenames in os.walk(base_root):
                dirnames[:] = sorted(d for d in dirnames if d not in ('.git', '__pycache__', 'node_modules/.cache'))
                for fname in sorted(filenames):
                    fpath = Path(root_str) / fname
                    if fpath.is_symlink() or not fpath.is_file():
                        continue
                    resolved = fpath.resolve()
                    if resolved in seen_resolved:
                        continue
                    rel = fpath.relative_to(base_root).as_posix()
                    items.append((resolved, rel, True))
        return items, True

    if base_root is None or not base_root.is_dir():
        raise ParallelRestoreError('supply a valid --carrier-list file or --input-root directory')

    discovered: list[tuple[Path, str, bool]] = []
    for root_str, dirnames, filenames in os.walk(base_root):
        dirnames[:] = sorted(d for d in dirnames if d not in ('.git', '__pycache__', 'node_modules/.cache'))
        for fname in sorted(filenames):
            fpath = Path(root_str) / fname
            if fpath.is_symlink() or not fpath.is_file():
                continue
            rel = fpath.relative_to(base_root).as_posix()
            discovered.append((fpath.resolve(), rel, False))
    return discovered, False


def _version_sort_key(path: Path) -> tuple:
    parts = re.split(r'(\d+)', path.name.lower())
    return tuple((0, int(p)) if p.isdigit() else (1, p) for p in parts)


def _auto_discover_tools(
    *,
    cfr_jar: Path | None,
    ilspy_bin: Path | None,
    enabled: bool = True,
) -> dict[str, Any]:
    tools: dict[str, Any] = {
        'cfr_jar': cfr_jar,
        'jadx_bin': None,
        'cfr_cli': None,
        'ilspy_bin': ilspy_bin,
        'pyc_bin': None,
        'javap_bin': shutil.which('javap') if enabled else None,
        'provenance': {
            'cfr_jar': 'explicit_arg' if cfr_jar is not None else 'none',
            'ilspy_bin': 'explicit_arg' if ilspy_bin is not None else 'none',
            'javap_bin': 'auto_discovered' if (enabled and shutil.which('javap')) else 'none',
        },
    }
    if not enabled:
        return tools
    if tools['cfr_jar'] is None and shutil.which('java'):
        jar_globs = (
            '/opt/plumb/preparation-tools/cfr*/cfr*.jar',
            '/opt/plumb/preparation-tools/cfr/*/cfr*.jar',
            '/opt/cfr*/cfr*.jar',
            '/usr/local/share/java/cfr*.jar',
            '/usr/share/java/cfr*.jar',
        )
        for pattern in jar_globs:
            matches = [
                p for p in Path('/').glob(pattern.lstrip('/'))
                if p.is_file()
                and not p.name.lower().endswith(('-sources.jar', '-javadoc.jar', '-tests.jar'))
            ]
            if matches:
                matches.sort(key=_version_sort_key)
                tools['cfr_jar'] = matches[-1]
                tools['provenance']['cfr_jar'] = f'auto_discovered:{matches[-1]}'
                break
    if tools['cfr_jar'] is None:
        cfr_cli = shutil.which('cfr')
        if cfr_cli:
            tools['cfr_cli'] = cfr_cli
            tools['provenance']['cfr_cli'] = f'auto_discovered:{cfr_cli}'
        jadx_bin = shutil.which('jadx')
        if jadx_bin:
            tools['jadx_bin'] = jadx_bin
            tools['provenance']['jadx_bin'] = f'auto_discovered:{jadx_bin}'
    if tools['ilspy_bin'] is None:
        found_ilspy = shutil.which('ilspycmd')
        if found_ilspy:
            tools['ilspy_bin'] = Path(found_ilspy)
            tools['provenance']['ilspy_bin'] = f'auto_discovered:{found_ilspy}'
        else:
            for ilspy_glob in (
                'opt/plumb/preparation-tools/ilspy*/ilspycmd',
                'opt/plumb/preparation-tools/ilspy/*/ilspycmd',
            ):
                matches = [
                    p for p in Path('/').glob(ilspy_glob)
                    if p.is_file() and os.access(p, os.X_OK)
                ]
                if matches:
                    matches.sort(key=_version_sort_key)
                    tools['ilspy_bin'] = matches[-1]
                    tools['provenance']['ilspy_bin'] = f'auto_discovered:{matches[-1]}'
                    break
    for pyc_tool in ('pycdc', 'uncompyle6', 'decompyle3'):
        found_pyc = shutil.which(pyc_tool)
        if found_pyc:
            tools['pyc_bin'] = (pyc_tool, found_pyc)
            tools['provenance']['pyc_bin'] = f'auto_discovered:{found_pyc}'
            break
    return tools


def _extract_jvm_assembly_resources(carrier_path: Path, out_subdir: Path) -> int:
    """Extract non-media assembly configs/templates/contracts from a ZIP/JAR/WAR into resources/."""
    extracted = 0
    res_root = out_subdir / 'resources'
    try:
        with zipfile.ZipFile(carrier_path, 'r') as zf:
            for info in zf.infolist():
                if info.is_dir() or info.file_size <= 0 or info.file_size > MAX_RESOURCE_FILE_BYTES:
                    continue
                norm = PurePosixPath(info.filename)
                if norm.is_absolute() or '..' in norm.parts:
                    continue
                lower_name = info.filename.lower()
                suffix = norm.suffix.lower()
                keep = (
                    suffix in ASSEMBLY_RESOURCE_SUFFIXES
                    or lower_name.startswith(('meta-inf/services/', 'meta-inf/spring', 'web-inf/'))
                    or lower_name == 'meta-inf/manifest.mf'
                )
                if not keep:
                    continue
                dest = res_root.joinpath(*norm.parts)
                dest.parent.mkdir(parents=True, exist_ok=True)
                with zf.open(info, 'r') as src, dest.open('wb') as dst:
                    shutil.copyfileobj(src, dst)
                extracted += 1
    except (OSError, zipfile.BadZipFile):
        return extracted
    return extracted


def _disassemble_jvm_fallback(
    carrier_path: Path,
    carrier_kind: str,
    out_subdir: Path,
    javap_bin: str | None,
    timeout_s: float,
) -> int:
    """Run bounded javap disassembly when no .java source decompiler is available."""
    if not javap_bin:
        return 0
    javap_dir = out_subdir / 'javap'
    if carrier_kind == 'jvm_class':
        javap_dir.mkdir(parents=True, exist_ok=True)
        out_file = javap_dir / f'{carrier_path.stem}.javap.txt'
        try:
            proc = subprocess.run(
                [javap_bin, '-p', '-c', '-s', str(carrier_path)],
                capture_output=True, text=True, timeout=min(timeout_s, 15.0), check=False,
            )
            if proc.returncode == 0 and (proc.stdout or '').strip():
                out_file.write_text(proc.stdout, encoding='utf-8')
                return 1
        except (OSError, subprocess.TimeoutExpired):
            return 0
        return 0

    if carrier_kind != 'jvm_archive':
        return 0
    try:
        with zipfile.ZipFile(carrier_path, 'r') as zf:
            class_entries = [
                name for name in zf.namelist()
                if name.endswith('.class') and '$' not in name and not name.endswith('module-info.class')
            ]
    except (OSError, zipfile.BadZipFile):
        return 0
    if not class_entries:
        return 0
    first_party = [c for c in class_entries if not c.startswith(THIRD_PARTY_CLASS_PREFIXES)]
    if not first_party:
        return 0
    selected = [c[:-6].replace('/', '.') for c in first_party[:MAX_JAVAP_CLASSES_PER_JAR]]
    javap_dir.mkdir(parents=True, exist_ok=True)
    out_file = javap_dir / 'disassembly.javap.txt'
    try:
        proc = subprocess.run(
            [javap_bin, '-cp', str(carrier_path), '-p', '-c', '-s', *selected],
            capture_output=True, text=True, timeout=min(timeout_s, 20.0), check=False,
        )
        if (proc.stdout or '').strip():
            out_file.write_text(proc.stdout, encoding='utf-8')
            return 1
    except (OSError, subprocess.TimeoutExpired):
        return 0
    return 0


def _build_command(
    carrier_path: Path,
    carrier_kind: str,
    out_subdir: Path,
    *,
    cmd_template: str | None,
    cfr_jar: Path | None,
    ilspy_bin: Path | None,
    auto_tools: dict[str, Any] | None = None,
    omitted_from_list: bool = False,
) -> list[str] | None:
    if cmd_template and not omitted_from_list:
        if SHELL_META_RE.search(cmd_template):
            rendered = (
                cmd_template
                .replace('{input}', shlex.quote(str(carrier_path)))
                .replace('{output}', shlex.quote(str(out_subdir)))
            )
            return ['/bin/sh', '-c', rendered]
        tokens = shlex.split(cmd_template)
        return [
            tok.replace('{input}', str(carrier_path)).replace('{output}', str(out_subdir))
            for tok in tokens
        ]

    tools = auto_tools or {}
    eff_cfr_jar = cfr_jar if cfr_jar is not None else tools.get('cfr_jar')
    eff_ilspy = ilspy_bin if ilspy_bin is not None else tools.get('ilspy_bin')

    if carrier_kind in ('jvm_archive', 'jvm_class') or (cfr_jar is not None and carrier_kind == 'generic_code'):
        if eff_cfr_jar is not None:
            return ['java', '-jar', str(eff_cfr_jar), str(carrier_path), '--outputdir', str(out_subdir)]
        if tools.get('cfr_cli'):
            return [str(tools['cfr_cli']), str(carrier_path), '--outputdir', str(out_subdir)]
        if tools.get('jadx_bin') and carrier_kind == 'jvm_archive':
            return [str(tools['jadx_bin']), '-d', str(out_subdir), str(carrier_path)]

    if carrier_kind == 'pe_or_managed' or (ilspy_bin is not None and carrier_kind == 'generic_code'):
        if eff_ilspy is not None:
            return [str(eff_ilspy), '-p', '-o', str(out_subdir), str(carrier_path)]

    if carrier_kind == 'pyc' and tools.get('pyc_bin'):
        tool_name, tool_bin = tools['pyc_bin']
        out_py = out_subdir / f'{carrier_path.stem}.py'
        if tool_name == 'pycdc':
            return ['/bin/sh', '-c', f'{shlex.quote(tool_bin)} {shlex.quote(str(carrier_path))} > {shlex.quote(str(out_py))}']
        return [tool_bin, '-o', str(out_subdir), str(carrier_path)]

    return None


def _has_nonempty_restored_files(out_subdir: Path) -> int:
    if not out_subdir.is_dir():
        return 0
    count = 0
    for item in out_subdir.rglob('*'):
        if item.name == '.plumb_restore_meta.json':
            continue
        if item.is_file() and item.stat().st_size > 0:
            count += 1
    return count


def _write_restore_meta(out_subdir: Path, meta: dict[str, Any]) -> None:
    try:
        (out_subdir / '.plumb_restore_meta.json').write_text(
            json.dumps(meta, ensure_ascii=False),
            encoding='utf-8',
        )
    except OSError:
        pass


def _restore_one_unique_carrier(
    *,
    sha256: str,
    carrier_path: Path,
    rel_label: str,
    carrier_kind: str,
    src_root: Path,
    cmd_template: str | None,
    cfr_jar: Path | None,
    ilspy_bin: Path | None,
    timeout_s: float,
    auto_tools: dict[str, Any] | None = None,
    omitted_from_list: bool = False,
) -> dict[str, Any]:
    slug_parts = [SAFE_SLUG_RE.sub('_', p).strip('_') or 'unit' for p in PurePosixPath(rel_label.replace('!', '/')).parts]
    rel_stem = '_'.join(slug_parts)
    if len(rel_stem) > 100:
        rel_stem = rel_stem[-100:].lstrip('_') or 'unit'
    subdir_name = f'{rel_stem}__{sha256[:8]}'
    out_subdir = src_root / subdir_name
    out_subdir.mkdir(parents=True, exist_ok=True)

    meta_file = out_subdir / '.plumb_restore_meta.json'
    existing_files = _has_nonempty_restored_files(out_subdir)
    if existing_files > 0:
        if meta_file.is_file():
            try:
                saved = json.loads(meta_file.read_text(encoding='utf-8'))
                if isinstance(saved, dict) and saved.get('status') in ('restored', 'unresolved'):
                    return {
                        'sha256': sha256,
                        'status': saved['status'],
                        'output_subdir': subdir_name,
                        'file_count': existing_files,
                        'resource_files': int(saved.get('resource_files', 0) or 0),
                        'disassembled': bool(saved.get('disassembled', False)),
                        'reason': 'reused_checkpoint',
                    }
            except (OSError, ValueError):
                pass
        return {
            'sha256': sha256,
            'status': 'restored',
            'output_subdir': subdir_name,
            'file_count': existing_files,
            'resource_files': 0,
            'disassembled': False,
            'reason': 'reused_checkpoint',
        }

    resource_files = 0
    if carrier_kind == 'jvm_archive':
        resource_files = _extract_jvm_assembly_resources(carrier_path, out_subdir)

    if cfr_jar is not None and not cmd_template and not cfr_jar.is_file():
        disassembled = _disassemble_jvm_fallback(
            carrier_path, carrier_kind, out_subdir, (auto_tools or {}).get('javap_bin'), timeout_s
        )
        res = {
            'sha256': sha256,
            'status': 'unresolved',
            'output_subdir': subdir_name,
            'file_count': _has_nonempty_restored_files(out_subdir),
            'resource_files': resource_files,
            'disassembled': bool(disassembled),
            'reason': f'capability_missing: cfr_jar not found at {cfr_jar}',
        }
        if res['file_count'] > 0:
            _write_restore_meta(out_subdir, res)
        return res
    if ilspy_bin is not None and not cmd_template and not (
        ilspy_bin.is_file() or shutil.which(str(ilspy_bin))
    ):
        return {
            'sha256': sha256,
            'status': 'unresolved',
            'output_subdir': subdir_name,
            'file_count': 0,
            'resource_files': 0,
            'disassembled': False,
            'reason': f'capability_missing: ilspy_bin not found at {ilspy_bin}',
        }

    argv = _build_command(
        carrier_path,
        carrier_kind,
        out_subdir,
        cmd_template=cmd_template,
        cfr_jar=cfr_jar,
        ilspy_bin=ilspy_bin,
        auto_tools=auto_tools,
        omitted_from_list=omitted_from_list,
    )
    if not argv:
        disassembled = _disassemble_jvm_fallback(
            carrier_path, carrier_kind, out_subdir, (auto_tools or {}).get('javap_bin'), timeout_s
        )
        if not disassembled and carrier_kind in ('elf_native', 'wasm'):
            disassembled = _disassemble_native_fallback(
                carrier_path, carrier_kind, out_subdir, timeout_s
            )
        reason = (
            f'omitted_from_carrier_list_{carrier_kind}'
            if omitted_from_list
            else f'no_restoration_tool_configured_for_{carrier_kind}'
        )
        res = {
            'sha256': sha256,
            'status': 'unresolved',
            'output_subdir': subdir_name,
            'file_count': _has_nonempty_restored_files(out_subdir),
            'resource_files': resource_files,
            'disassembled': bool(disassembled),
            'reason': reason,
        }
        if res['file_count'] > 0:
            _write_restore_meta(out_subdir, res)
        return res

    try:
        proc = subprocess.run(
            argv,
            capture_output=True,
            text=True,
            timeout=timeout_s,
            check=False,
        )
    except subprocess.TimeoutExpired:
        res = {
            'sha256': sha256,
            'status': 'unresolved',
            'output_subdir': subdir_name,
            'file_count': _has_nonempty_restored_files(out_subdir),
            'resource_files': resource_files,
            'disassembled': False,
            'reason': f'timeout_after_{timeout_s}s',
        }
        if res['file_count'] > 0:
            _write_restore_meta(out_subdir, res)
        return res
    except OSError as exc:
        res = {
            'sha256': sha256,
            'status': 'unresolved',
            'output_subdir': subdir_name,
            'file_count': _has_nonempty_restored_files(out_subdir),
            'resource_files': resource_files,
            'disassembled': False,
            'reason': f'exec_error: {exc}',
        }
        if res['file_count'] > 0:
            _write_restore_meta(out_subdir, res)
        return res

    produced = _has_nonempty_restored_files(out_subdir)
    decompiled_files = max(0, produced - resource_files)
    if proc.returncode == 0 and (decompiled_files > 0 or (produced > 0 and resource_files == 0)):
        res = {
            'sha256': sha256,
            'status': 'restored',
            'output_subdir': subdir_name,
            'file_count': produced,
            'resource_files': resource_files,
            'disassembled': False,
            'reason': 'ok',
        }
        _write_restore_meta(out_subdir, res)
        return res

    stderr_tail = (proc.stderr or proc.stdout or '').strip()[-240:]
    disassembled_native = False
    if carrier_kind == 'pe_or_managed' and produced == 0:
        disassembled_native = bool(_disassemble_native_fallback(carrier_path, carrier_kind, out_subdir, timeout_s))
        produced = _has_nonempty_restored_files(out_subdir)
    res = {
        'sha256': sha256,
        'status': 'unresolved',
        'output_subdir': subdir_name,
        'file_count': produced,
        'resource_files': resource_files,
        'disassembled': disassembled_native,
        'reason': f'exit_code={proc.returncode}' + (f': {stderr_tail}' if stderr_tail else ''),
    }
    if res['file_count'] > 0:
        _write_restore_meta(out_subdir, res)
    return res


def _resolve_output_layout(
    *,
    out_dir: Path | None,
    artifact_id: str | None,
    location: Path | None,
) -> tuple[Path, Path, Path, str]:
    """Return ``(artifact_dir, src_dir, location_path, resolved_artifact_id)``."""
    if out_dir is None and location is None:
        raise ParallelRestoreError('supply --out-dir and/or --location')

    if out_dir is not None:
        resolved_out = out_dir.resolve()
        if resolved_out.name == 'src':
            artifact_dir = resolved_out.parent
            src_dir = resolved_out
        else:
            artifact_dir = resolved_out
            src_dir = artifact_dir / 'src'
    else:
        loc_resolved = location.resolve()
        artifact_dir = loc_resolved.parent
        src_dir = artifact_dir / 'src'

    resolved_id = (artifact_id or '').strip() or artifact_dir.name or 'default'
    loc_path = location.resolve() if location is not None else (artifact_dir / 'location.json')
    return artifact_dir, src_dir, loc_path, resolved_id


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    default_workers = min(8, max(1, os.cpu_count() or 2))
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--carrier-list', type=Path, default=None,
                        help='Newline-delimited file of target code carrier paths')
    parser.add_argument('--input-root', type=Path, default=None,
                        help='Root directory to resolve relative carriers or scan carriers from')
    parser.add_argument('--out-dir', type=Path, default=None,
                        help='Artifact restoration directory (writes src/ and dedup_map.json)')
    parser.add_argument('--artifact-id', type=str, default=None,
                        help='Logical artifact identifier recorded in location.json')
    parser.add_argument('--cmd-template', type=str, default=None,
                        help='Command template with {input} and {output} placeholders')
    parser.add_argument('--cfr-jar', type=Path, default=None,
                        help='Path to CFR jar for magic-byte JVM archive/class restoration')
    parser.add_argument('--ilspy-bin', type=Path, default=None,
                        help='Path to ilspycmd binary for PE/managed assembly restoration')
    parser.add_argument('--workers', type=int, default=default_workers,
                        help=f'Concurrent worker count (default: {default_workers})')
    parser.add_argument('--timeout', type=float, default=120.0,
                        help='Per-carrier command timeout in seconds (default: 120)')
    parser.add_argument('--exclude-pattern', action='append', default=[],
                        help='Glob pattern of carriers to exclude (repeatable)')
    parser.add_argument('--include-standard-runtime', action='store_true',
                        help='Do not skip unmodified standard language runtime carriers')
    parser.add_argument('--no-auto-discover', action='store_true',
                        help='Disable automatic discovery of installed lab decompilers/javap')
    parser.add_argument('--no-recursive-nested', action='store_true',
                        help='Disable recursive unpacking of nested .ear/.war/.jar/.zip/.tar containers')
    parser.add_argument('--max-nest-depth', type=int, default=5,
                        help='Maximum recursive nested archive unpacking depth (default: 5)')
    parser.add_argument('--location', type=Path, default=None,
                        help='Explicit output path for restoration-coverage/v3 location.json')
    parser.add_argument('--dedup-map', type=Path, default=None,
                        help='Optional explicit output path for dedup_map.json')
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    try:
        if args.workers < 1:
            raise ParallelRestoreError('--workers must be >= 1')
        if args.timeout <= 0:
            raise ParallelRestoreError('--timeout must be > 0')

        artifact_dir, src_dir, location_path, artifact_id = _resolve_output_layout(
            out_dir=args.out_dir,
            artifact_id=args.artifact_id,
            location=args.location,
        )
        src_dir.mkdir(parents=True, exist_ok=True)
        dedup_map_path = (
            args.dedup_map.resolve() if args.dedup_map is not None else (artifact_dir / 'dedup_map.json')
        )

        candidates, from_explicit_list = _discover_carriers(
            carrier_list=args.carrier_list,
            input_root=args.input_root,
        )
        wrapper_only_containers: set[Path] = set()
        nested_containers_expanded = 0
        if not args.no_recursive_nested:
            candidates, wrapper_only_containers, nested_containers_expanded = _expand_nested_containers(
                candidates,
                stage_root=artifact_dir / '_nested_stage',
                max_depth=max(1, args.max_nest_depth),
            )
        auto_tools = _auto_discover_tools(
            cfr_jar=args.cfr_jar,
            ilspy_bin=args.ilspy_bin,
            enabled=not args.no_auto_discover,
        )

        excluded_carriers: list[dict[str, str]] = []
        missing_carriers: list[str] = []
        in_scope: list[tuple[Path, str, str, str]] = []  # (path, rel, kind, sha256)
        by_sha: dict[str, dict[str, Any]] = {}
        non_code_archive_resources = 0

        for abs_path, rel_label, omitted_from_list in candidates:
            if not abs_path.is_file():
                missing_carriers.append(str(abs_path))
                continue
            if abs_path.resolve() in wrapper_only_containers:
                slug_parts = [SAFE_SLUG_RE.sub('_', p).strip('_') or 'unit' for p in PurePosixPath(rel_label.replace('!', '/')).parts]
                rel_s = '_'.join(slug_parts)[-90:].lstrip('_') or 'wrap'
                non_code_archive_resources += _extract_jvm_assembly_resources(
                    abs_path,
                    src_dir / (rel_s + '__cfg'),
                )
                excluded_carriers.append({'path': str(abs_path), 'reason': 'container_expanded'})
                continue
            if _matches_exclude_patterns(abs_path, rel_label, args.exclude_pattern or []):
                excluded_carriers.append({'path': str(abs_path), 'reason': 'excluded_by_pattern'})
                continue
            if not args.include_standard_runtime and _is_standard_runtime_carrier(abs_path, rel_label):
                excluded_carriers.append({
                    'path': str(abs_path),
                    'reason': 'standard_runtime_out_of_scope',
                })
                continue

            kind = _detect_carrier_kind(
                abs_path,
                from_explicit_list=(from_explicit_list and not omitted_from_list),
            )
            if kind in ('non_code_archive', 'non_code_resource', 'already_readable_source'):
                if kind == 'non_code_archive':
                    slug_parts = [SAFE_SLUG_RE.sub('_', p).strip('_') or 'unit' for p in PurePosixPath(rel_label).parts]
                    non_code_archive_resources += _extract_jvm_assembly_resources(
                        abs_path,
                        src_dir / ('_'.join(slug_parts) + '__cfg'),
                    )
                excluded_carriers.append({'path': str(abs_path), 'reason': kind})
                continue

            digest = _sha256_file(abs_path)
            in_scope.append((abs_path, rel_label, kind, digest))
            if digest not in by_sha:
                by_sha[digest] = {
                    'sha256': digest,
                    'canonical_carrier': str(abs_path),
                    'canonical_rel': rel_label,
                    'kind': kind,
                    'path_obj': abs_path,
                    'omitted_from_list': omitted_from_list,
                    'duplicates': [],
                }
            else:
                if not omitted_from_list:
                    by_sha[digest]['omitted_from_list'] = False
                by_sha[digest]['duplicates'].append(str(abs_path))

        results_by_sha: dict[str, dict[str, Any]] = {}
        if by_sha:
            ordered_items = sorted(
                by_sha.items(),
                key=lambda kv: _carrier_priority(kv[1]['canonical_rel'], kv[1]['kind']),
            )
            max_workers = min(args.workers, len(ordered_items))
            with ThreadPoolExecutor(max_workers=max_workers) as pool:
                future_to_sha = {
                    pool.submit(
                        _restore_one_unique_carrier,
                        sha256=sha,
                        carrier_path=info['path_obj'],
                        rel_label=info['canonical_rel'],
                        carrier_kind=info['kind'],
                        src_root=src_dir,
                        cmd_template=args.cmd_template,
                        cfr_jar=args.cfr_jar,
                        ilspy_bin=args.ilspy_bin,
                        timeout_s=args.timeout,
                        auto_tools=auto_tools,
                        omitted_from_list=bool(info.get('omitted_from_list')),
                    ): sha
                    for sha, info in ordered_items
                }
                for fut in as_completed(future_to_sha):
                    sha = future_to_sha[fut]
                    results_by_sha[sha] = fut.result()

        dedup_entries: list[dict[str, Any]] = []
        for sha, info in by_sha.items():
            res = results_by_sha[sha]
            dedup_entries.append({
                'sha256': sha,
                'canonical_carrier': info['canonical_carrier'],
                'duplicates': info['duplicates'],
                'kind': info['kind'],
                'status': res['status'],
                'output_subdir': res['output_subdir'],
                'restored_file_count': res['file_count'],
                'reason': res['reason'],
            })

        total_primary = len(in_scope) + len(missing_carriers)
        restored_primary = sum(
            1 for _p, _r, _k, sha in in_scope
            if results_by_sha.get(sha, {}).get('status') == 'restored'
        )
        unresolved_primary = total_primary - restored_primary
        unresolved_by_kind: dict[str, int] = {}
        for _p, _r, kind, sha in in_scope:
            if results_by_sha.get(sha, {}).get('status') != 'restored':
                unresolved_by_kind[kind] = unresolved_by_kind.get(kind, 0) + 1
        if missing_carriers:
            unresolved_by_kind['missing_file'] = len(missing_carriers)
        std_skipped = sum(
            1 for item in excluded_carriers if item['reason'] == 'standard_runtime_out_of_scope'
        )
        readable_skipped = sum(
            1 for item in excluded_carriers if item['reason'] == 'already_readable_source'
        )
        non_code_skipped = sum(
            1 for item in excluded_carriers
            if item['reason'] in ('non_code_resource', 'non_code_archive')
        )

        resource_extracted_carriers = sum(
            1 for _p, _r, _k, sha in in_scope
            if int(results_by_sha.get(sha, {}).get('resource_files', 0) or 0) > 0
        )
        disassembled_carriers = sum(
            1 for _p, _r, _k, sha in in_scope
            if results_by_sha.get(sha, {}).get('disassembled') is True
        )
        extracted_resource_files = non_code_archive_resources + sum(
            int(res.get('resource_files', 0) or 0) for res in results_by_sha.values()
        )

        dedup_payload = {
            'schema': DEDUP_SCHEMA,
            'artifact_id': artifact_id,
            'tool_provenance': dict(auto_tools.get('provenance') or {}),
            'unique_carrier_count': len(by_sha),
            'duplicate_carrier_count': sum(len(info['duplicates']) for info in by_sha.values()),
            'excluded_standard_runtime_count': std_skipped,
            'already_readable_source_count': readable_skipped,
            'extracted_resource_file_count': extracted_resource_files,
            'resource_extracted_carrier_count': resource_extracted_carriers,
            'disassembled_carrier_count': disassembled_carriers,
            'non_code_resource_count': non_code_skipped,
            'nested_containers_expanded': nested_containers_expanded,
            'unresolved_by_kind': dict(sorted(unresolved_by_kind.items())),
            'missing_carrier_paths': missing_carriers,
            'entries': dedup_entries,
            'excluded_carriers': excluded_carriers,
        }
        _atomic_write_json(dedup_map_path, dedup_payload)

        location_payload = {
            'coverage_contract': COVERAGE_CONTRACT,
            'artifact_id': artifact_id,
            'source_root_abs': str(src_dir.resolve()),
            'tool_provenance': dict(auto_tools.get('provenance') or {}),
            'already_readable_source_count': readable_skipped + extracted_resource_files,
            'standalone_readable_source_count': readable_skipped,
            'extracted_resource_file_count': extracted_resource_files,
            'resource_extracted_carrier_count': resource_extracted_carriers,
            'disassembled_carrier_count': disassembled_carriers,
            'carrier_closure': {
                'primary_code_carrier_count': total_primary,
                'restored_primary_carrier_count': restored_primary,
                'unresolved_primary_carrier_count': unresolved_primary,
                'unknown_code_carrier_count': 0,
            },
        }
        _atomic_write_json(location_path, location_payload)

        print(json.dumps({
            'ok': True,
            'location_path': str(location_path),
            'dedup_map_path': str(dedup_map_path),
            'location': location_payload,
            'unique_carrier_count': len(by_sha),
            'duplicate_carrier_count': dedup_payload['duplicate_carrier_count'],
            'excluded_standard_runtime_count': std_skipped,
            'already_readable_source_count': readable_skipped,
            'non_code_resource_count': non_code_skipped,
            'nested_containers_expanded': nested_containers_expanded,
            'unresolved_by_kind': dict(sorted(unresolved_by_kind.items())),
            'delivery_hint': {
                'submit_relative_path': f'restored_code/{artifact_id}/location.json',
                'required_exit_gate_ids': ['g2', 'g3', 'g5', 'g6', 'g7', 'g8', 'g9', 'g10', 'g11', 'gz'],
                'checklist': [
                    'Call plumb_artifact_submit ONCE on submit_relative_path and copy returned staged-artifact-* into Delivery.artifact_refs (never leave artifact_refs=[]).',
                    'Verify exact spelling: evidence_produced (top-level), goal_coverage[].evidence_refs (plural), and non-empty exit_gate_coverage covering all required_exit_gate_ids.',
                    'When primary business carriers are restored with only minor non-core residuals, record residuals in open_items and emit status="complete" so RestoredSourceTree publishes to PortBus.',
                ],
            },
        }, ensure_ascii=False, indent=2))
        return 0
    except (ParallelRestoreError, OSError) as exc:
        print(json.dumps({'ok': False, 'error': str(exc)}, ensure_ascii=False), file=sys.stderr)
        return 2


if __name__ == '__main__':
    raise SystemExit(main())
