"""Fixed stdlib preparation operations sent to the authorized node, not a shell API."""

import json
import bz2
import gzip
from concurrent.futures import ThreadPoolExecutor, as_completed
from contextlib import contextmanager
import os
from pathlib import Path, PurePosixPath
import pwd
import shutil
import stat
import subprocess
import signal
import sys
import tarfile
import zipfile

MAX_FILE = 1024 * 1024
MAX_TOTAL = 8 * MAX_FILE
MAX_DISK_FILE = 64 * 1024 * 1024
DISK_RESERVE = 16 * 1024 * 1024
MAX_DISK_SCAN_BYTES = 512 * 1024 * 1024
MAX_FULL_DISK_SCAN_BYTES = 32 * 1024 * 1024 * 1024
CFR_VERSION = '0.152'
CFR_BATCH_TOTAL_BYTES = 2 * 1024 * 1024 * 1024
CFR_BATCH_TIMEOUT_S = 180.0
CFR_BATCH_TIMEOUT_PER_CLASS_S = 0.03
CFR_BATCH_TIMEOUT_MAX_S = 900.0
CFR_BATCH_WORKERS = 8
CFR_BATCH_LARGE_CLASS_THRESHOLD = 1000
CFR_BATCH_LARGE_WORKERS = 1
CFR_BATCH_JVM_XMX = '512m'
CFR_BATCH_SHARD_CLASSES = 512
CFR_BATCH_CARRIER_DISK_FILE = 256 * 1024 * 1024
CFR_BATCH_SHARD_CLASS_BYTES = 56 * 1024 * 1024
CFR_BATCH_SHARD_FILE_BYTES = 64 * 1024 * 1024
ILSPY_VERSION = '9.1.0.7988'


class ArchiveSelectionError(ValueError):
    def __init__(self, code, message, **details):
        super().__init__(message)
        self.issue = {'code': code, **details}


def execute(request):
    kind, parameters = request['action_kind'], request['parameters']
    handlers = {'disk': disk, 'path_access': path_access, 'accounts': accounts, 'packages': packages,
                'listeners': listeners, 'tools': tools, 'archive_extract': archive_extract,
                'source_map': source_map, 'javap': javap, 'cfr': cfr, 'cfr_batch': cfr_batch, 'ilspy': ilspy,
                'service_state': service_state, 'user_path_access': user_path_access,
                'container_state': container_state,
                'archive_extract_disk': archive_extract_disk}
    output = Path(request['output_root'])
    checked_path(output.parent, request['workspace_root'], missing=True)
    output.mkdir(parents=True, exist_ok=False, mode=0o700)
    try:
        result = handlers[kind](parameters, request)
        result = {'status': 'succeeded', **result}
    except ArchiveSelectionError as error:
        result = {'status': 'blocked', 'blocker_code': error.issue['code'],
                  'error': str(error), 'constraint_issue': error.issue}
    except (OSError, ValueError, KeyError, tarfile.TarError, zipfile.BadZipFile,
            subprocess.SubprocessError) as error:
        result = {'status': 'blocked', 'blocker_code': 'capability_missing' if isinstance(error, FileNotFoundError)
                  else 'preparation_failed', 'error': str(error)}
    result.update(action_kind=kind, derived=kind in ('archive_extract', 'archive_extract_disk', 'source_map', 'javap', 'cfr', 'cfr_batch', 'ilspy'),
                  node_instance_id=Path('/proc/sys/kernel/random/boot_id').read_text().strip()
                  if Path('/proc/sys/kernel/random/boot_id').is_file() else None)
    temporary = output / 'result.tmp'
    temporary.write_text(json.dumps(result, ensure_ascii=False), encoding='utf-8')
    temporary.replace(output / 'result.json')
    return result


def checked_path(value, root, *, missing=False):
    path, boundary = Path(value), Path(root)
    if not path.is_absolute() or '..' in path.parts or not path.is_relative_to(boundary):
        raise ValueError('Path is outside its fixed authorized root.')
    for component in (*path.parents, path):
        if component.is_symlink():
            raise ValueError('Symlink traversal is not a preparation capability.')
    if not missing and not path.exists():
        raise FileNotFoundError(str(path))
    return path


def source(parameters, request):
    path = checked_path(parameters['path'], request['source_root'])
    require_source_identity(path, request.get('expected_source_identity'))
    return path


def source_identity(path):
    info = path.stat()
    return {key: getattr(info, key) for key in
            ('st_dev', 'st_ino', 'st_size', 'st_mtime_ns', 'st_ctime_ns')}


def require_source_identity(path, expected):
    if expected is None:
        return
    actual = source_identity(path)
    if (not isinstance(expected, dict)
            or any(type(expected.get(key)) is not int for key in actual)
            or expected != actual):
        raise ArchiveSelectionError(
            'input_changed',
            'Preparation source identity changed after its host observation; observe it again.',
            expected=expected, actual=actual)


def disk(parameters, request):
    rows = []
    for value in parameters['paths']:
        path = Path(value)
        while not path.exists() and path != path.parent:
            path = path.parent
        usage = shutil.disk_usage(path)
        rows.append({'path': value, 'measured_at': str(path), 'total': usage.total, 'free': usage.free})
    return {'observations': rows}


def path_access(parameters, request):
    rows = []
    for value in parameters['paths']:
        path = Path(value)
        if not path.exists():
            rows.append({'path': value, 'exists': False})
            continue
        info = path.lstat()
        rows.append({'path': value, 'exists': True, 'mode': info.st_mode, 'uid': info.st_uid,
                     'gid': info.st_gid, 'readable_by_executor': os.access(path, os.R_OK),
                     'writable_by_executor': os.access(path, os.W_OK)})
    return {'observations': rows}


def accounts(parameters, request):
    rows = []
    for name in parameters['names']:
        try:
            entry = pwd.getpwnam(name)
        except KeyError:
            rows.append({'name': name, 'exists': False})
        else:
            rows.append({'name': name, 'exists': True, 'uid': entry.pw_uid, 'gid': entry.pw_gid})
    return {'observations': rows}


def fixed_command(argv):
    result = subprocess.run(argv, capture_output=True, text=True, timeout=45, check=False,
                            env={'PATH': '/usr/bin:/bin', 'LANG': 'C', 'HOME': '/nonexistent'})
    if len(result.stdout.encode('utf-8')) > MAX_FILE:
        raise ValueError('Fixed operation output exceeds one-file capture limit; select a smaller input.')
    return {'argv': argv, 'exit_code': result.returncode, 'stdout': result.stdout,
            'stderr': result.stderr[:4096]}


def packages(parameters, request):
    if Path('/usr/bin/dpkg-query').is_file():
        prefix = ['/usr/bin/dpkg-query', '-W', '-f=${Package}\t${Version}\t${Status}\n', '--']
    elif Path('/usr/bin/rpm').is_file():
        prefix = ['/usr/bin/rpm', '-q', '--qf', '%{NAME}\t%{VERSION}\n', '--']
    else:
        raise FileNotFoundError('No supported read-only package inventory adapter exists.')
    return {'observations': [fixed_command(prefix + [name]) for name in parameters['names']]}


def listeners(parameters, request):
    rows = []
    for table in ('tcp', 'tcp6', 'udp', 'udp6'):
        lines = Path('/proc/net/' + table).read_text(encoding='ascii').splitlines()[1:]
        for line in lines:
            fields = line.split()
            port = int(fields[1].split(':')[1], 16)
            if port in parameters['ports'] and (table.startswith('udp') or fields[3] == '0A'):
                rows.append({'protocol': table, 'port': port, 'encoded_bind': fields[1], 'state': fields[3]})
    return {'observations': rows, 'ports_checked': parameters['ports'], 'point_in_time': True}


def tools(parameters, request):
    rows = []
    for name in parameters['names']:
        path = next((Path(root) / name for root in ('/usr/bin', '/bin') if (Path(root) / name).is_file()), None)
        rows.append({'name': name, 'path': str(path) if path else None, 'available': path is not None})
    return {'observations': rows}


CONTAINER_RUNTIME_COMMANDS = (
    {'runtime': 'docker', 'path': '/usr/bin/docker'},
    {'runtime': 'docker', 'path': '/bin/docker'},
    {'runtime': 'podman', 'path': '/usr/bin/podman'},
    {'runtime': 'podman', 'path': '/bin/podman'},
)
MISSING_CONTAINER_MARKERS = ('no such object', 'no such container')


def required_container_runtime():
    for candidate in CONTAINER_RUNTIME_COMMANDS:
        if Path(candidate['path']).is_file():
            return candidate
    raise FileNotFoundError('No supported read-only container runtime adapter exists.')


def container_state(parameters, request):
    """Read exact named container metadata without shells or target-code execution.

    This is a point-in-time observation. A missing container is successful negative
    evidence; an unavailable runtime or malformed runtime response remains a blocker.
    """
    runtime = required_container_runtime()
    rows = []
    for name in parameters['names']:
        result = fixed_command([runtime['path'], 'container', 'inspect',
                                '--format', '{{json .}}', '--', name])
        if result['exit_code']:
            message = result['stderr'].lower()
            if result['stdout'].strip() or not any(marker in message
                                                  for marker in MISSING_CONTAINER_MARKERS):
                raise ValueError('Container state diagnostic failed: ' + result['stderr'])
            rows.append({'name': name, 'exists': False, 'runtime': runtime['runtime']})
            continue
        try:
            inspected = json.loads(result['stdout'])
        except json.JSONDecodeError as error:
            raise ValueError('Container state diagnostic returned invalid JSON: ' + str(error))
        if not isinstance(inspected, dict):
            raise ValueError('Container state diagnostic returned an invalid object.')
        state = inspected.get('State') if isinstance(inspected.get('State'), dict) else {}
        host = inspected.get('HostConfig') if isinstance(inspected.get('HostConfig'), dict) else {}
        settings = (inspected.get('NetworkSettings')
                    if isinstance(inspected.get('NetworkSettings'), dict) else {})
        networks_object = settings.get('Networks') if isinstance(settings.get('Networks'), dict) else {}
        networks = {}
        for network_name, values in networks_object.items():
            if not isinstance(values, dict):
                networks[network_name] = {}
                continue
            networks[network_name] = {
                'network_id': values.get('NetworkID'),
                'container_ip': values.get('IPAddress'),
                'gateway': values.get('Gateway'),
                'mac_address': values.get('MacAddress'),
            }
        bindings = host.get('PortBindings') if isinstance(host.get('PortBindings'), dict) else {}
        port_bindings = {}
        for port_protocol, bindings_for_port in bindings.items():
            port_bindings[port_protocol] = [
                {'host_ip': row.get('HostIp'), 'host_port': row.get('HostPort')}
                for row in bindings_for_port if isinstance(row, dict)
            ] if isinstance(bindings_for_port, list) else []
        rows.append({
            'name': name,
            'exists': True,
            'runtime': runtime['runtime'],
            'container_id': inspected.get('Id'),
            'image': inspected.get('Image'),
            'state': state.get('Status'),
            'running': state.get('Running') is True,
            'pid': state.get('Pid'),
            'started_at': state.get('StartedAt'),
            'exit_code': state.get('ExitCode'),
            'oom_killed': state.get('OOMKilled') is True,
            'network_mode': host.get('NetworkMode'),
            'network_interfaces': networks,
            'port_bindings': port_bindings,
        })
    return {'observations': rows, 'point_in_time': True, 'readiness_verified': False}


def service_state(parameters, request):
    rows = []
    fields = ('LoadState', 'ActiveState', 'SubState', 'UnitFileState')
    for name in parameters['names']:
        result = fixed_command(['/usr/bin/systemctl', 'show', '--no-pager', '--all',
                                '--property=' + ','.join(fields), '--', name])
        if result['exit_code']:
            raise ValueError('Service state diagnostic failed: ' + result['stderr'])
        values = dict(line.split('=', 1) for line in result['stdout'].splitlines() if '=' in line)
        if not all(field in values for field in fields):
            raise ValueError('Service state diagnostic returned incomplete properties.')
        rows.append({'name': name, 'load_state': values['LoadState'],
                     'active_state': values['ActiveState'], 'sub_state': values['SubState'],
                     'unit_file_state': values['UnitFileState'],
                     'exists': values['LoadState'] != 'not-found',
                     'active': values['ActiveState'] == 'active'})
    return {'observations': rows, 'point_in_time': True, 'readiness_verified': False}


USER_ACCESS_PROBE = '''import json, os, sys
rows = []
for path in json.loads(sys.argv[1]):
    try:
        info = os.stat(path)
    except FileNotFoundError:
        rows.append({'path': path, 'exists': False, 'readable': False, 'writable': False, 'executable': False})
    except PermissionError:
        rows.append({'path': path, 'exists': None, 'traversal_denied': True,
                     'readable': False, 'writable': False, 'executable': False})
    else:
        rows.append({'path': path, 'exists': True, 'mode': info.st_mode,
                     'readable': os.access(path, os.R_OK), 'writable': os.access(path, os.W_OK),
                     'executable': os.access(path, os.X_OK)})
print(json.dumps(rows))
'''


def user_path_access(parameters, request):
    name = parameters['user']
    try:
        account = pwd.getpwnam(name)
    except KeyError:
        return {'user': name, 'user_exists': False, 'observations': [], 'point_in_time': True}
    # The host chooses this exact program and drops identity before starting it. A failed
    # identity switch is an execution error, never a negative access observation.
    result = subprocess.run([sys.executable, '-I', '-c', USER_ACCESS_PROBE, json.dumps(parameters['paths'])],
        user=account.pw_uid, group=account.pw_gid, extra_groups=os.getgrouplist(name, account.pw_gid),
        cwd='/', capture_output=True, text=True, timeout=45, check=False,
        env={'PATH': '/usr/bin:/bin', 'LANG': 'C', 'HOME': '/nonexistent'})
    if result.returncode:
        raise ValueError('User access diagnostic failed: ' + result.stderr[:4096])
    if len(result.stdout.encode('utf-8')) > MAX_FILE:
        raise ValueError('User access diagnostic output exceeds the fixed capture limit.')
    rows = json.loads(result.stdout)
    if not isinstance(rows, list) or [row.get('path') for row in rows] != parameters['paths']:
        raise ValueError('User access diagnostic returned incomplete paths.')
    return {'user': name, 'uid': account.pw_uid, 'gid': account.pw_gid, 'user_exists': True,
            'observations': rows, 'point_in_time': True}


def member_path(name, output, *, archive_member=False):
    normalized = archive_member_output(name) if archive_member else member_output(name)
    if normalized is None:
        raise ValueError('Unsafe archive/source member name.')
    path = PurePosixPath(normalized)
    return checked_path(Path(output) / path, output, missing=True)


def member_output(name):
    if not isinstance(name, str) or not name:
        return None
    path = PurePosixPath(name)
    if (path.is_absolute() or '\\' in name or '\x00' in name
            or any(part in ('', '.', '..') for part in name.split('/'))):
        return None
    return name


def archive_member_output(name):
    if not isinstance(name, str) or not name:
        return None
    if member_output(name) is not None:
        return name
    if name.startswith('./') and member_output(name[2:]) is not None:
        return name[2:]
    return None


def write_file(name, data, request, *, archive_member=False):
    if len(data) > MAX_FILE:
        raise ValueError('Selected file exceeds the fixed 1 MiB material capture limit.')
    path = member_path(name, Path(request['output_root']) / 'files', archive_member=archive_member)
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open('xb') as stream:
        stream.write(data)
    try:
        text = data.decode('utf-8')
        if '\x00' in text:
            text = None
    except UnicodeError:
        text = None
    return {'name': name, 'path': str(path), 'bytes': len(data), 'text': text,
            'readable_text': text is not None}


def archive_extract(parameters, request):
    path = source(parameters, request)
    expected = request.get('expected_source_identity')
    with path.open('rb') as stream:
        identity = file_identity(stream)
        if expected is not None and identity != expected:
            raise ArchiveSelectionError(
                'input_changed',
                'Archive source identity changed after its host observation; observe it again.',
                expected=expected, actual=identity)
        if zipfile.is_zipfile(stream):
            stream.seek(0)
            files = zip_members(stream, parameters['members'], request)
        else:
            stream.seek(0)
            files = tar_members(stream, parameters['members'], request)
        current = file_identity(stream)
        comparator = expected if expected is not None else identity
        if current != comparator:
            raise ArchiveSelectionError(
                'input_changed',
                'Archive source identity changed during extraction; no material was published.',
                expected=comparator, actual=current)
    return {'files': files, 'coverage': parameters['members'], 'tool': 'python-stdlib',
            'tool_version': sys.version.split()[0], 'source_path': str(path),
            'source_identity': current}


def archive_extract_disk(parameters, request):
    profile = parameters.get('scan_profile', 'full')
    if profile not in ('bounded', 'full'):
        raise ValueError('Archive disk scan profile must be bounded or full.')
    path, name = source(parameters, request), parameters['member']
    expected = request.get('expected_source_identity')
    output = member_path(name, Path(request['output_root']) / 'files', archive_member=True)
    output.parent.mkdir(parents=True, exist_ok=True)
    temporary = output.with_name(output.name + '.partial')
    try:
        # Hold one stable file descriptor through selection and publication. A pathname
        # replacement after host observation cannot swap this read even before the final check.
        with path.open('rb') as stream:
            identity = file_identity(stream)
            if expected is not None and identity != expected:
                raise ArchiveSelectionError(
                    'input_changed',
                    'Archive source identity changed after its host observation; observe it again.',
                    expected=expected, actual=identity)
            if zipfile.is_zipfile(stream):
                size = zip_disk_member(stream, name, temporary)
            else:
                size = tar_disk_member(stream, name, temporary, profile=profile)
            current = file_identity(stream)
            comparator = expected if expected is not None else identity
            if current != comparator:
                raise ArchiveSelectionError(
                'input_changed',
                'Archive source identity changed during extraction; no material was published.',
                expected=comparator, actual=current)
        if output.exists():
            raise ValueError('Prepared output already exists; preserve its original receipt.')
        temporary.replace(output)
    finally:
        temporary.unlink(missing_ok=True)
    return {'files': [{'name': name, 'path': str(output), 'bytes': size, 'storage': 'remote',
                      'text': None, 'readable_text': False,
                      'read_action': {'tool': 'plumb_lab_read', 'arguments': {'path': str(output)}}}],
            'coverage': [name], 'tool': 'python-stdlib', 'tool_version': sys.version.split()[0],
            'source_path': str(path), 'source_identity': current,
            'disk_file_limit_bytes': MAX_DISK_FILE,
            'scan_profile': profile,
            'scan_bytes': MAX_FULL_DISK_SCAN_BYTES if profile == 'full' else MAX_DISK_SCAN_BYTES,
            'limitations': ['File bytes remain on the node; read needed text in pages. Encoding is not inferred.']}


def copy_disk_member(stream, size, destination, *, limit=MAX_DISK_FILE, code='member_disk_limit'):
    if size > limit:
        raise ArchiveSelectionError(code, 'Selected member exceeds its fixed disk-file protection.',
                                    bytes=size, limit_bytes=limit)
    if shutil.disk_usage(destination.parent).free < size + DISK_RESERVE:
        raise ArchiveSelectionError('disk_space', 'Insufficient free space for the member and 16 MiB reserve.')
    written = 0
    with destination.open('xb') as output:
        while chunk := stream.read(min(65536, size - written + 1)):
            written += len(chunk)
            if written > size:
                raise ValueError('Archive member exceeded its declared size; partial output was not published.')
            output.write(chunk)
    if written != size:
        raise ValueError('Archive member ended before its declared size; partial output was not published.')
    return written


def file_identity(stream):
    info = os.fstat(stream.fileno())
    return {key: getattr(info, key) for key in
            ('st_dev', 'st_ino', 'st_size', 'st_mtime_ns', 'st_ctime_ns')}


def zip_disk_member(stream, name, destination):
    with zipfile.ZipFile(stream) as archive:
        matches = [item for item in archive.infolist() if item.filename == name]
        if len(matches) != 1:
            raise ArchiveSelectionError('archive_member_selection', 'Select exactly one existing archive member.',
                                        member=name, count=len(matches))
        item = matches[0]
        if item.is_dir() or stat.S_IFMT(item.external_attr >> 16) not in (0, stat.S_IFREG):
            raise ValueError('Only regular archive members can become prepared files.')
        if item.compress_type not in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED, zipfile.ZIP_BZIP2):
            raise ValueError('Selected ZIP compression has no bounded decoder.')
        with archive.open(item) as stream:
            return copy_disk_member(stream, item.file_size, destination)


def tar_disk_member(stream, name, destination, *, profile='full'):
    limit = MAX_FULL_DISK_SCAN_BYTES if profile == 'full' else MAX_DISK_SCAN_BYTES
    count, selected_size = 0, None
    with disk_tar_archive(stream, limit) as archive:
        for index, item in enumerate(archive):
            if index >= 100000:
                raise ValueError('Archive selection scan exceeds its entry-count protection.')
            if item.name == name:
                count += 1
                selected_size = copy_tar_disk_member(archive, item, destination, count)
            archive.members.clear()
    if selected_size is None:
        raise ArchiveSelectionError('archive_member_missing', 'Selected TAR member was not found.', member=name)
    return selected_size


def copy_tar_disk_member(archive, item, destination, count):
    if count > 1 or not item.isfile():
        raise ValueError('Selected TAR member is duplicated or is not a regular file.')
    with archive.extractfile(item) as stream:
        return copy_disk_member(stream, item.size, destination)


class DiskScanReader:
    def __init__(self, stream, limit=512 * 1024 * 1024):
        self.stream, self.limit, self.used = stream, limit, 0

    def read(self, count):
        data = self.stream.read(min(count, self.limit - self.used + 1))
        self.used += len(data)
        if self.used > self.limit:
            raise ValueError('Archive selection scan exceeded its decoded-read protection.')
        return data


@contextmanager
def disk_tar_archive(source, limit=MAX_DISK_SCAN_BYTES):
    # This runner is sent as a standalone file, so its bounded reader is kept local.
    source.seek(0)
    magic = source.read(6)
    source.seek(0)
    decoded = disk_decoder(source, magic)
    try:
        with tarfile.open(fileobj=DiskScanReader(decoded, limit), mode='r|') as archive:
            yield archive
    finally:
        if decoded is not source:
            decoded.close()


def disk_decoder(source, magic):
    if magic.startswith(b'\x1f\x8b'):
        return gzip.GzipFile(fileobj=source)
    if magic.startswith(b'BZh'):
        return bz2.BZ2File(source)
    if magic.startswith(b'\xfd7zXZ\x00'):
        raise ValueError('XZ disk extraction has no bounded decoder.')
    return source


def zip_members(source, names, request):
    files = []
    with zipfile.ZipFile(source) as archive:
        rows = [(item.filename, item.file_size,
                 not item.is_dir() and stat.S_IFMT(item.external_attr >> 16) in (0, stat.S_IFREG), item)
                for item in archive.infolist()]
        for item in selected_members(rows, names, request):
            with archive.open(item) as stream:
                files.append(write_file(item.filename, stream.read(MAX_FILE + 1), request,
                                        archive_member=True))
    return files


def tar_members(source, names, request):
    files = []
    with tarfile.open(fileobj=source, mode='r:*') as archive:
        rows = [(item.name, item.size, item.isfile(), item) for item in archive.getmembers()]
        for item in selected_members(rows, names, request):
            with archive.extractfile(item) as stream:
                files.append(write_file(item.name, stream.read(MAX_FILE + 1), request,
                                        archive_member=True))
    return files


def selected_members(rows, names, request):
    selected, total, outputs = [], 0, set()
    for name in names:
        matched = [row for row in rows if row[0] == name]
        if not matched:
            raise ArchiveSelectionError('archive_member_missing', f'Selected member was not found: {name}',
                                        member=name)
        if len(matched) != 1:
            raise ArchiveSelectionError('archive_member_duplicate', f'Selected member occurs {len(matched)} times: {name}',
                                        member=name, count=len(matched))
        _, size, regular, item = matched[0]
        if not regular:
            raise ArchiveSelectionError('archive_member_not_regular', f'Selected member is not a regular file: {name}',
                                        member=name)
        normalized = archive_member_output(name)
        if normalized is None:
            raise ValueError('Unsafe archive/source member name.')
        if normalized in outputs:
            raise ValueError('Archive member names converge on one output path.')
        outputs.add(normalized)
        member_path(name, Path(request['output_root']) / 'files', archive_member=True)
        if size > MAX_FILE:
            raise ArchiveSelectionError('member_capture_limit',
                member_capture_limit_message(name, size, MAX_FILE, disk=False, at_least=False),
                member=name, bytes=size, limit_bytes=MAX_FILE)
        total += size
        if total > MAX_TOTAL:
            raise ArchiveSelectionError('total_capture_limit',
                f'Selected members total {total} bytes at {name!r}; fixed batch limit is {MAX_TOTAL} bytes. '
                'Split the selection into smaller batches while keeping every file within the per-file limit.',
                member=name, selected_total_bytes=total, limit_bytes=MAX_TOTAL)
        selected.append(item)
    # No selected output is written until every name, type, path and size has passed.
    return selected


def member_capture_limit_message(name: str, size: int, limit: int, *, disk: bool = False,
                                 at_least: bool = False) -> str:
    size_phrase = f'at least {size}' if at_least else str(size)
    guidance = (
        ''
        if disk
        else ' For a file needed on disk, archive_extract_disk can stream one evidenced member up to 64 MiB; '
             'read its output in pages. If plumb_lab_run is available, inspect or unpack read-only under $PLUMB_SESSION_WORK instead.'
    )
    return (
        f'Selected member {name!r} is {size_phrase} bytes; the fixed per-file limit for this action is {limit} bytes. '
        'Select a smaller evidenced member or report this capability blocker. '
        'Splitting requests or changing offsets cannot capture this oversized file.'
        + guidance
    )


def source_map(parameters, request):
    path = source(parameters, request)
    if path.stat().st_size > MAX_TOTAL:
        raise ValueError('Source map exceeds fixed input limit.')
    body = json.loads(path.read_text(encoding='utf-8'))
    names, contents = body['sources'], body['sourcesContent']
    if body.get('version') != 3 or len(names) != len(contents):
        raise ValueError('Source map must contain version 3 sources and matching sourcesContent.')
    files = []
    for name in parameters['sources']:
        if names.count(name) != 1 or not isinstance(contents[names.index(name)], str):
            raise ValueError('Source map lacks exactly one embedded text for ' + name)
        files.append(write_file(name, contents[names.index(name)].encode('utf-8'), request))
    return {'files': files, 'coverage': parameters['sources'], 'tool': 'source-map-v3-embedded',
            'source_path': str(path), 'tool_version': '1', 'semantic_equivalence_verified': False}


def _resolve_trusted_jdk_binary(name: str) -> Path:
    for candidate_str in (f'/usr/bin/{name}', f'/usr/local/bin/{name}'):
        cand = Path(candidate_str)
        if cand.is_file() and os.access(cand, os.X_OK):
            return cand
    jvm_root = Path('/usr/lib/jvm')
    if jvm_root.is_dir():
        for cand in sorted(jvm_root.glob(f'*/bin/{name}')):
            if cand.is_file() and os.access(cand, os.X_OK):
                return cand
    raise FileNotFoundError(
        f'capability_missing: {name} is not installed in /usr/bin, /usr/local/bin, or /usr/lib/jvm/*/bin.'
    )


def javap(parameters, request):
    path = source(parameters, request)
    if path.suffix != '.class':
        raise ValueError('javap accepts one actual .class file, not a shell classpath.')
    tool = _resolve_trusted_jdk_binary('javap')
    result = fixed_command([str(tool), '-p', '-c', '-s', str(path)])
    if result['exit_code']:
        raise ValueError('javap failed: ' + result['stderr'])
    file = write_file(path.name + '.javap.txt', result['stdout'].encode(), request)
    return {'files': [file], 'coverage': [str(path)], 'tool': str(tool),
            'tool_version': fixed_command([str(tool), '-version'])['stdout'], 'source_path': str(path)}


def trusted_tool(request, name, fixed_version):
    tools = request.get('trusted_tools', {})
    tool = tools.get(name)
    if (not isinstance(tool, dict) or not isinstance(tool.get('path'), str)
            or not tool['path'].strip() or tool.get('version') != fixed_version):
        raise FileNotFoundError(
            f'capability_missing: administrator-configured preparation_tools.{name} '
            f'must identify fixed version {fixed_version}.')
    executable = Path(tool['path'])
    if not executable.is_absolute() or not executable.is_file():
        raise FileNotFoundError(
            f'capability_missing: administrator-configured {name} tool is unavailable.')
    forbidden_roots = [request['source_root'], request['workspace_root'], *request.get('target_roots', [])]
    if any(executable.is_relative_to(root) for root in forbidden_roots):
        raise ValueError('Target-supplied files cannot become preparation tools.')
    for path in (executable, *executable.parents):
        info = path.lstat()
        if path.is_symlink() or info.st_uid != 0 or info.st_mode & 0o022:
            raise ValueError('Preparation tool paths must be root-owned, non-writable and contain no links.')
    return executable



def _bulk_archive_members(path, members, staging_root):
    """Stage selected JVM carriers with a batch-specific bounded budget.

    Ordinary one-file extraction remains capped at ``MAX_DISK_FILE``. Java archives,
    however, are only code containers and can legitimately carry resource bytes. This
    path therefore has an independent per-carrier and aggregate budget, and rejects a
    request before copying when either budget would be exceeded.
    """
    selected, found, total_bytes = set(members), {}, 0

    def stage(stream, name, size):
        nonlocal total_bytes
        if name in found:
            raise ArchiveSelectionError(
                'archive_member_batch_invalid',
                'CFR batch member is duplicated.', member=name)
        if size > CFR_BATCH_CARRIER_DISK_FILE:
            raise ArchiveSelectionError(
                'cfr_batch_carrier_limit',
                'Selected JVM carrier exceeds the fixed CFR batch staging limit.',
                member=name, bytes=size, limit_bytes=CFR_BATCH_CARRIER_DISK_FILE)
        if total_bytes + size > CFR_BATCH_TOTAL_BYTES:
            raise ArchiveSelectionError(
                'cfr_batch_total_limit',
                'Selected CFR batch members exceed the fixed aggregate-disk limit.',
                member=name, bytes=total_bytes + size, limit_bytes=CFR_BATCH_TOTAL_BYTES)
        destination = member_path(name, staging_root, archive_member=True)
        destination.parent.mkdir(parents=True, exist_ok=True)
        written = copy_disk_member(stream, size, destination,
                                   limit=CFR_BATCH_CARRIER_DISK_FILE,
                                   code='cfr_batch_carrier_limit')
        class_count, class_bytes = _carrier_class_metrics(destination)
        found[name] = {'path': str(destination), 'bytes': written,
                       'class_files': class_count,
                       'class_uncompressed_bytes': class_bytes}
        total_bytes += written

    if path.is_dir():
        for name in members:
            normalized = name[2:] if isinstance(name, str) and name.startswith('./') else name
            try:
                candidate = checked_path(path / normalized, path, missing=True)
            except ValueError as error:
                raise ArchiveSelectionError(
                    'archive_member_batch_invalid',
                    str(error),
                    member=name) from None
            if not candidate.exists():
                continue
            if name in found or not candidate.is_file():
                raise ArchiveSelectionError(
                    'archive_member_batch_invalid',
                    'CFR batch member is duplicated or not a regular file.',
                    member=name)
            size = candidate.stat().st_size
            with candidate.open('rb') as stream:
                stage(stream, name, size)
    else:
        with path.open('rb') as source_stream:
            if zipfile.is_zipfile(source_stream):
                with zipfile.ZipFile(source_stream) as archive:
                    for item in archive.infolist():
                        if item.filename not in selected:
                            continue
                        if (item.filename in found or item.is_dir()
                                or stat.S_IFMT(item.external_attr >> 16) not in (0, stat.S_IFREG)):
                            raise ArchiveSelectionError(
                                'archive_member_batch_invalid',
                                'CFR batch member is duplicated or not a regular file.',
                                member=item.filename)
                        with archive.open(item) as stream:
                            stage(stream, item.filename, item.file_size)
            else:
                with disk_tar_archive(source_stream, MAX_FULL_DISK_SCAN_BYTES) as archive:
                    for item in archive:
                        if item.name not in selected:
                            archive.members.clear()
                            continue
                        if item.name in found or not item.isfile():
                            raise ArchiveSelectionError(
                                'archive_member_batch_invalid',
                                'CFR batch member is duplicated or not a regular file.',
                                member=item.name)
                        with archive.extractfile(item) as stream:
                            stage(stream, item.name, item.size)
                        archive.members.clear()
    missing = sorted(set(members) - set(found))
    if missing:
        raise ArchiveSelectionError(
            'archive_member_batch_missing', 'Some selected archive members were not found.',
            members=missing[:10], missing_count=len(missing))
    return found

def _carrier_class_count(path):
    try:
        with zipfile.ZipFile(path) as archive:
            return sum(name.endswith('.class') for name in archive.namelist())
    except (OSError, ValueError, zipfile.BadZipFile):
        return None


def _carrier_class_metrics(path):
    """Return class count and uncompressed class bytes for safe sharding decisions."""
    with zipfile.ZipFile(path) as archive:
        infos = [info for info in archive.infolist() if info.filename.endswith('.class')]
        return len(infos), sum(int(info.file_size) for info in infos)


def cfr_batch_policy(materials):
    """Product-neutral resource guard: size the run from frozen source metrics.

    A batch that contains a discovered large JVM carrier is deliberately serialized.
    The timeout grows with class count, but remains host-bounded. A policy was needed
    because repeated whole-carrier executions under the same 180-second cap did not
    converge and could exhaust the preparation node.
    """
    counts = [int(value.get('class_files') or 0) for value in materials.values()]
    class_bytes = [int(value.get('class_uncompressed_bytes') or 0) for value in materials.values()]
    max_classes = max(counts) if counts else 0
    # Either excessive class count or excessive class bytes forces bounded sharding.
    large = (max_classes > CFR_BATCH_LARGE_CLASS_THRESHOLD
             or any(classes <= CFR_BATCH_LARGE_CLASS_THRESHOLD and classes > 0
                    and bytes_ > CFR_BATCH_SHARD_CLASS_BYTES
                    for classes, bytes_ in zip(counts, class_bytes)))
    timeout_s = CFR_BATCH_TIMEOUT_S
    if large:
        timeout_s = min(CFR_BATCH_TIMEOUT_MAX_S,
                         CFR_BATCH_TIMEOUT_S + max_classes * CFR_BATCH_TIMEOUT_PER_CLASS_S)
    workers = CFR_BATCH_LARGE_WORKERS if large else CFR_BATCH_WORKERS
    return {
        'version': 1,
        'max_class_files': max_classes,
        'large_carrier': large,
        'workers': max(1, min(workers, len(materials) if materials else 1)),
        'timeout_s': float(timeout_s),
        'jvm_xmx': CFR_BATCH_JVM_XMX,
        'sharded': large,
        'shard_class_limit': CFR_BATCH_SHARD_CLASSES,
        'carrier_disk_file_limit_bytes': CFR_BATCH_CARRIER_DISK_FILE,
        'shard_uncompressed_bytes_limit': CFR_BATCH_SHARD_CLASS_BYTES,
        'shard_bytes_limit': CFR_BATCH_SHARD_FILE_BYTES,
        'aggregate_disk_limit_bytes': CFR_BATCH_TOTAL_BYTES,
    }


def _terminate_process_group(process):
    try:
        os.killpg(os.getpgid(process.pid), signal.SIGTERM)
    except (ProcessLookupError, PermissionError):
        if process.poll() is None:
            process.terminate()
    try:
        process.communicate(timeout=5)
        return
    except subprocess.TimeoutExpired:
        pass
    try:
        os.killpg(os.getpgid(process.pid), signal.SIGKILL)
    except (ProcessLookupError, PermissionError):
        if process.poll() is None:
            process.kill()
    process.communicate(timeout=10)


def _shard_large_carriers(materials, staging_root):
    """Split oversized class carriers into bounded class subsets.

    Bounding uses both class count and uncompressed class bytes. Count protects process
    startup/time; bytes protect JVM memory. A single class larger than the shard budget
    is rejected rather than silently creating an unbounded execution. Provenance keeps
    the original carrier and shard identity so restoration can attribute every output.
    """
    tasks = {}
    for member, material in materials.items():
        original = material.get('source_member', member)
        count = int(material.get('class_files') or 0)
        class_bytes = int(material.get('class_uncompressed_bytes') or 0)
        if (count <= CFR_BATCH_LARGE_CLASS_THRESHOLD
                and class_bytes <= CFR_BATCH_SHARD_CLASS_BYTES):
            tasks[original] = [{
                'member': member,
                'material': {**material, 'original_member': original},
            }]
            continue

        with zipfile.ZipFile(material['path']) as archive:
            class_infos = [info for info in archive.infolist() if info.filename.endswith('.class')]

        def flush(selected, shard_bytes, shard_index, shard_count):
            shard_member = f"{original}#plumb-shard-{shard_index}"
            shard_path = member_path(shard_member, staging_root, archive_member=True)
            shard_path = shard_path.with_name(f"{shard_path.name}.jar")
            shard_path.parent.mkdir(parents=True, exist_ok=True)
            with zipfile.ZipFile(material['path']) as source, zipfile.ZipFile(shard_path, 'w') as destination:
                for info in selected:
                    copy = zipfile.ZipInfo(info.filename, date_time=info.date_time)
                    copy.compress_type = zipfile.ZIP_DEFLATED
                    copy.external_attr = info.external_attr
                    with source.open(info, 'r') as inbound, destination.open(copy, 'w') as outbound:
                        while chunk := inbound.read(65536):
                            outbound.write(chunk)
            actual_bytes = shard_path.stat().st_size
            if actual_bytes > CFR_BATCH_SHARD_FILE_BYTES:
                shard_path.unlink(missing_ok=True)
                raise ArchiveSelectionError(
                    'cfr_batch_shard_limit',
                    'Generated CFR shard exceeds the fixed compressed-file budget.',
                    member=original, shard=shard_member,
                    bytes=actual_bytes, limit_bytes=CFR_BATCH_SHARD_FILE_BYTES,
                    class_uncompressed_bytes=shard_bytes)
            tasks[original].append({
                'member': shard_member,
                'material': {
                    'path': str(shard_path),
                    'bytes': actual_bytes,
                    'class_files': len(selected),
                    'class_uncompressed_bytes': shard_bytes,
                    'source_path': material['path'],
                    'source_member': original,
                    'original_member': original,
                    'shard_index': shard_index,
                    'shard_count': shard_count,
                },
            })

        # First calculate the exact shard count without writing partial source JARs.
        grouped, selected, shard_bytes = [], [], 0
        for info in class_infos:
            if info.file_size > CFR_BATCH_SHARD_CLASS_BYTES:
                raise ArchiveSelectionError(
                    'cfr_batch_shard_class_limit',
                    'A JVM class exceeds the fixed per-shard byte budget.',
                    member=original, class_member=info.filename,
                    bytes=info.file_size, limit_bytes=CFR_BATCH_SHARD_CLASS_BYTES)
            if selected and ((len(selected) >= CFR_BATCH_SHARD_CLASSES)
                             or shard_bytes + info.file_size > CFR_BATCH_SHARD_CLASS_BYTES):
                grouped.append((selected, shard_bytes))
                selected, shard_bytes = [], 0
            selected.append(info)
            shard_bytes += info.file_size
        if selected:
            grouped.append((selected, shard_bytes))
        tasks[original] = []
        for index, (candidates, shard_byte_total) in enumerate(grouped, start=1):
            flush(candidates, shard_byte_total, index, len(grouped))
    return tasks

def _run_cfr_carrier(member, material, executable, output_root, *, timeout_s, jvm_xmx):
    destination = Path(str(member_path(member, output_root, archive_member=True)) + '.src')
    destination.mkdir(parents=True, exist_ok=True)
    argv = ['/usr/bin/java', f'-Xmx{jvm_xmx}', '-jar', str(executable), material['path'],
            '--caseinsensitivefs', 'true', '--silent', 'true', '--outputdir', str(destination)]
    process = subprocess.Popen(argv, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                               start_new_session=True, env={'PATH': '/usr/bin:/bin', 'LANG': 'C',
                                                             'HOME': '/nonexistent'})
    try:
        stdout, stderr = process.communicate(timeout=timeout_s)
    except subprocess.TimeoutExpired:
        _terminate_process_group(process)
        java_files = sum(1 for _ in destination.rglob('*.java'))
        return {
            'member': member, 'original_member': material.get('original_member', member),
            'source_path': material.get('source_path', material['path']),
            'shard_path': material['path'], 'output_root': str(destination),
            'class_files': material.get('class_files'), 'java_files': java_files,
            'status': 'timed_out', 'timeout_s': float(timeout_s), 'partial_output': java_files > 0,
            'error': f'CFR exceeded {timeout_s:g}s and its process group was terminated.',
        }
    java_files = sum(1 for _ in destination.rglob('*.java'))
    common = {
        'member': member, 'original_member': material.get('original_member', member),
        'source_path': material.get('source_path', material['path']),
        'shard_path': material['path'], 'output_root': str(destination),
        'class_files': material.get('class_files'), 'java_files': java_files,
        'timeout_s': float(timeout_s), 'exit_code': process.returncode,
    }
    if process.returncode:
        common.update({'status': 'failed',
                       'error': stderr.decode('utf-8', 'replace')[-1024:]})
    else:
        common.update({'status': 'completed'})
    return common


def cfr_batch(parameters, request):
    path, jar = source(parameters, request), trusted_cfr(request)
    stage = Path(request['output_root']) / 'staged-carriers'
    source_root = Path(request['output_root']) / 'decompiled-source'
    stage.mkdir(parents=True, exist_ok=True)
    source_root.mkdir(parents=True, exist_ok=True)
    materials = _bulk_archive_members(path, parameters['members'], stage)
    policy = cfr_batch_policy(materials)

    # A JVM archive with no classes cannot yield Java source. It is a resource carrier,
    # not a decompilation candidate. Keep an explicit completed row and do not spawn CFR.
    classification_rows = {}
    decompilation_materials = {}
    for member, material in materials.items():
        count = material.get('class_files')
        if count == 0:
            classification_rows[member] = [{
                'member': member,
                'source_path': material['path'],
                'staged_path': material['path'],
                'output_root': None,
                'class_files': 0,
                'java_files': 0,
                'status': 'no_direct_jvm_classes',
                'classification': 'no_direct_jvm_classes',
                'decompilation_attempted': False,
            }]
        else:
            decompilation_materials[member] = material

    if policy['sharded']:
        tasks = _shard_large_carriers(decompilation_materials, stage)
    else:
        tasks = {member: [{'member': member,
                           'material': {**material, 'original_member': member}}]
                 for member, material in decompilation_materials.items()}
    for member, rows in classification_rows.items():
        tasks.setdefault(member, []).extend(rows)

    futures = {}
    rows_by_member = {member: list(classification_rows.get(member, []))
                      for member in parameters['members']}
    with ThreadPoolExecutor(max_workers=policy['workers']) as executor:
        for member, subtasks in tasks.items():
            for subtask in subtasks:
                if 'material' not in subtask:
                    continue  # Resource-only classification rows are final and never execute.
                future = executor.submit(
                    _run_cfr_carrier, subtask['member'], subtask['material'], jar,
                    source_root,
                    timeout_s=policy['timeout_s'], jvm_xmx=policy['jvm_xmx'])
                futures[future] = member
        for future in as_completed(futures):
            rows_by_member[futures[future]].append(future.result())

    ordered_rows = []
    for member in parameters['members']:
        shard_rows = rows_by_member[member]
        if not shard_rows:
            continue
        completed = sum(row['status'] == 'completed' for row in shard_rows)
        failed = sum(row['status'] == 'failed' for row in shard_rows)
        timed_out = sum(row['status'] == 'timed_out' for row in shard_rows)
        classified = sum(row['status'] == 'no_direct_jvm_classes' for row in shard_rows)
        if completed == len(shard_rows):
            status = 'completed'
        elif classified == len(shard_rows):
            status = 'no_direct_jvm_classes'
        elif timed_out:
            status = 'timed_out'
        elif failed == len(shard_rows):
            status = 'failed'
        else:
            status = 'partial'
        output_roots = list(dict.fromkeys(row.get('output_root') for row in shard_rows
                                          if isinstance(row.get('output_root'), str)
                                          and row.get('classification') is None))
        ordered_rows.append({
            'member': member,
            'source_path': shard_rows[0].get('source_path'),
            'output_root': str(output_roots[0]) if len(output_roots) == 1 else None,
            'output_roots': output_roots,
            'class_files': int(materials[member].get('class_files') or 0),
            'java_files': sum(row.get('java_files') or 0 for row in shard_rows),
            'status': status,
            'classification': next((row.get('classification') for row in shard_rows if row.get('classification')), None),
            'decompilation_attempted': any(row.get('decompilation_attempted', True) is not False
                                           for row in shard_rows),
            'shards': shard_rows,
            })

    completed = sum(row['status'] == 'completed' for row in ordered_rows)
    failed = sum(row['status'] == 'failed' for row in ordered_rows)
    timed_out = sum(row['status'] == 'timed_out' for row in ordered_rows)
    partial = sum(row['status'] == 'partial' for row in ordered_rows)
    manifest = {
        'version': 1, 'kind': 'cfr_batch', 'source_path': str(path),
        'source_root': str(source_root), 'tool': str(jar), 'tool_version': CFR_VERSION,
        'requested_members': len(parameters['members']), 'completed': completed,
        'failed': failed, 'timed_out': timed_out,
        'partial': partial,
        'no_direct_jvm_classes': sum(row['status'] == 'no_direct_jvm_classes' for row in ordered_rows),
        'rows': ordered_rows, 'policy': policy, 'semantic_equivalence_verified': False,
    }
    coverage_lines = ''.join(
        json.dumps({key: row.get(key) for key in
                    ('member', 'source_path', 'output_root', 'class_files', 'java_files', 'status')},
                   ensure_ascii=False) + '\n' for row in ordered_rows)
    files = [
        write_file('cfr_batch_manifest.json', json.dumps(manifest, ensure_ascii=False).encode('utf-8'), request),
        write_file('cfr_batch_coverage.jsonl', coverage_lines.encode('utf-8'), request),
        write_file('cfr_batch_source_root.json',
                   json.dumps({'version': 1, 'source_root': str(source_root),
                               'member_count': len(parameters['members']), 'tool_version': CFR_VERSION,
                               'policy': policy}, ensure_ascii=False).encode('utf-8'), request),
    ]
    return {'files': files, 'coverage': parameters['members'], 'tool': str(jar),
            'tool_version': CFR_VERSION, 'tool_name': 'cfr', 'source_path': str(path),
            'source_root': str(source_root), 'completed': completed, 'failed': failed,
            'timed_out': timed_out, 'partial': partial,
            'no_direct_jvm_classes': sum(row['status'] == 'no_direct_jvm_classes' for row in ordered_rows),
            'not_attempted': len(parameters['members']) - len(ordered_rows),
            'rows': ordered_rows,
            'policy': policy, 'semantic_equivalence_verified': False}


def trusted_cfr(request):
    return trusted_tool(request, 'cfr', CFR_VERSION)


def cfr(parameters, request):
    path, jar = source(parameters, request), trusted_cfr(request)
    if path.suffix not in ('.class', '.jar'):
        raise ValueError('CFR accepts an explicitly selected class or jar.')
    if path.suffix == '.jar':
        member = parameters.get('member')
        if not member or not member.endswith('.class'):
            raise ValueError('Select one exact class member; whole-jar conversion is not supported.')
        path = Path(zip_members(path, [member], request)[0]['path'])
    java_bin = _resolve_trusted_jdk_binary('java')
    # Stdout mode gives class/package names no output-path authority. The host writes one fixed name.
    result = fixed_command([str(java_bin), '-jar', str(jar), str(path), '--silent', 'true'])
    if result['exit_code']:
        raise ValueError('CFR failed: ' + result['stderr'])
    if not result['stdout'].strip():
        raise ValueError('CFR produced no readable Java source.')
    file = write_file('converted.java', result['stdout'].encode('utf-8'), request)
    file['source_member'] = parameters.get('member')
    return {'files': [file], 'coverage': [parameters.get('member') or parameters['path']], 'tool': str(jar),
            'tool_version': CFR_VERSION, 'tool_name': 'cfr', 'source_path': parameters['path'],
            'semantic_equivalence_verified': False}


def trusted_ilspy(request):
    return trusted_tool(request, 'ilspy', ILSPY_VERSION)


def ilspy(parameters, request):
    path, binary = source(parameters, request), trusted_ilspy(request)
    if path.suffix.lower() not in ('.dll', '.exe'):
        raise ValueError('ILSpy accepts one exact managed .NET .dll or .exe assembly.')
    selected_type = parameters.get('type')
    prefix = [str(binary), '--disable-updatecheck']
    argv = [*prefix, '-t', selected_type, str(path)] if selected_type else [*prefix, str(path)]
    result = fixed_command(argv)
    if result['exit_code']:
        raise ValueError('ILSpy failed: ' + result['stderr'])
    if not result['stdout'].strip():
        raise ValueError('ILSpy produced no readable C# source.')
    file = write_file(path.name + ('.type.cs' if selected_type else '.cs'), result['stdout'].encode('utf-8'), request)
    file['selected_type'] = selected_type
    return {'files': [file], 'coverage': [str(path)], 'tool': str(binary), 'tool_version': ILSPY_VERSION,
            'tool_name': 'ilspy', 'source_path': parameters['path'],
            'semantic_equivalence_verified': False}


def prepare_disk_process():
    import resource
    import signal

    # ZIP central directories and extended TAR metadata also need a process memory boundary.
    resource.setrlimit(resource.RLIMIT_AS, (512 * 1024 * 1024, 512 * 1024 * 1024))
    signal.signal(signal.SIGTERM, interrupted_disk)


def interrupted_disk(_signal, _frame):
    raise InterruptedError('Disk extraction cancelled; partial output is not a prepared material.')


if __name__ == '__main__':
    request = json.loads(sys.argv[1])
    if request['action_kind'] == 'archive_extract_disk':
        prepare_disk_process()
    print(json.dumps(execute(request), ensure_ascii=False))
