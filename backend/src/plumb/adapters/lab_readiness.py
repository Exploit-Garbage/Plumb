"""Fixed, local-to-ECS readiness probes; this stdlib-only file is sent as a temporary script."""

import http.client
import json
import os
from pathlib import Path
import shlex
import socket
import subprocess
import sys
import threading
import time
from urllib.parse import urlsplit


_DEADLINE_ERROR = 'Readiness HTTP probe exceeded its 15 second deadline.'


class _WaitExpired(TimeoutError):
    pass


class _Deadline:
    def __init__(self, seconds, clock, started=None):
        self.clock = clock
        self.end = (clock() if started is None else started) + seconds

    def remaining(self):
        return max(0, self.end - self.clock())


def _timeout(deadline, limit):
    if deadline is None:
        return limit
    remaining = deadline.remaining()
    if remaining <= 0:
        raise _WaitExpired('Readiness wait deadline expired.')
    return min(limit, remaining)


def validation(spec):
    from plumb.contracts.lab_verify import validation as validate

    return validate(spec)


def command(python, spec, wait=None):
    from plumb.contracts.lab_verify import validate_wait

    normalized = validation(spec)
    wait = validate_wait(wait)
    script = Path(__file__).read_text(encoding='utf-8')
    arguments = [python, '-c', script, json.dumps(normalized)]
    if wait is not None:
        arguments.append(json.dumps(wait))
    return shlex.join(arguments)


def _execute(arguments, deadline=None):
    return subprocess.run(arguments, capture_output=True, text=True,
                          timeout=_timeout(deadline, 10), check=False)


def _identity(pid, deadline=None):
    _timeout(deadline, 10)
    if type(pid) is not int or pid <= 1:
        raise ValueError('The service has no live main process identifier.')
    name = Path(f'/proc/{pid}/comm').read_text(encoding='utf-8').strip()
    if not name:
        raise ValueError('The service process identity is empty.')
    stat = Path(f'/proc/{pid}/stat').read_text(encoding='utf-8').rsplit(')', 1)[1].split()
    boot_id = Path('/proc/sys/kernel/random/boot_id').read_text(encoding='utf-8').strip()
    return {'pid': pid, 'comm': name, 'state': stat[0],
            'start_ticks': int(stat[19]), 'boot_id': boot_id}


def _failed(details, reason, error, *, stop_reason='terminal', retryable=False):
    return False, {**details, 'reason': reason, 'error': error,
                   'stop_reason': stop_reason, 'retryable': retryable}


def _process(pid, deadline=None):
    try:
        details = _identity(pid, deadline)
    except FileNotFoundError:
        return _failed({'pid': pid, 'state': 'exited'}, 'process_missing',
                       'The observed service process no longer exists.')
    if details['state'] in ('Z', 'X'):
        return _failed(details, 'process_exited', 'The service process has exited.')
    if details['state'] in ('T', 't'):
        return _failed(details, 'process_stopped', 'The service process is stopped.', stop_reason='not_ready')
    return True, details


def _service_process(details, pid, deadline):
    passed, process = _process(pid, deadline)
    return passed, {**process, **details, 'process_state': process.get('state'),
                    **{key: process[key] for key in ('reason', 'error', 'stop_reason', 'retryable')
                       if key in process}}


def _systemd(name, deadline=None):
    properties = 'LoadState,ActiveState,SubState,MainPID,Result,ExecMainCode,ExecMainStatus'
    observed = _execute(['systemctl', 'show', '--property=' + properties, name], deadline)
    if observed.returncode:
        return _failed({'service': name, 'probe_exit_code': observed.returncode}, 'service_observation_failed',
                       observed.stderr.strip() or 'systemctl show failed.', stop_reason='probe_error')
    fields = dict(line.split('=', 1) for line in observed.stdout.splitlines() if '=' in line)
    status = fields.get('ExecMainStatus', '')
    details = {'service': name, 'state': fields.get('ActiveState'), 'sub_state': fields.get('SubState'),
               'main_pid': fields.get('MainPID'), 'result': fields.get('Result'),
               'exit_code': int(status) if status.lstrip('-').isdigit() else None,
               'exec_main_code': fields.get('ExecMainCode')}
    if fields.get('LoadState') == 'not-found':
        return _failed(details, 'service_missing', 'The systemd service does not exist.')
    if details['state'] in ('inactive', 'failed'):
        return _failed(details, 'service_terminated',
                       f"Service is {details['state']}; result={details['result']}, exit_code={details['exit_code']}.")
    if details['state'] in ('activating', 'reloading', 'deactivating'):
        return _failed(details, 'service_transitioning', f"Service is {details['state']}.",
                       stop_reason='not_ready', retryable=True)
    if details['state'] != 'active':
        return _failed(details, 'service_observation_failed', 'systemctl returned no supported service state.',
                       stop_reason='probe_error')
    return _service_process(details, int(fields.get('MainPID', '0')), deadline)


def _parse_docker_ports(raw_ports):
    mappings = {}
    if not isinstance(raw_ports, dict):
        return mappings
    for key, bindings in raw_ports.items():
        if not isinstance(key, str) or '/' not in key:
            continue
        port_part, proto = key.split('/', 1)
        if proto != 'tcp' or not port_part.isdigit() or not isinstance(bindings, list):
            continue
        container_port = int(port_part)
        for binding in bindings:
            if not isinstance(binding, dict):
                continue
            host_port_raw = str(binding.get('HostPort', ''))
            if not host_port_raw.isdigit():
                continue
            host_port = int(host_port_raw)
            host_ip = binding.get('HostIp') or '0.0.0.0'
            entries = mappings.setdefault(host_port, [])
            entry = {'container_port': container_port, 'host_ip': host_ip}
            if entry not in entries:
                entries.append(entry)
    return mappings


def _parse_docker_ips(ip_address, networks):
    ips = []
    if isinstance(ip_address, str) and ip_address.strip():
        ips.append(ip_address.strip())
    if isinstance(networks, dict):
        for net in networks.values():
            if isinstance(net, dict):
                candidate = net.get('IPAddress')
                if isinstance(candidate, str) and candidate.strip() and candidate.strip() not in ips:
                    ips.append(candidate.strip())
    return ips


def _docker(name, deadline=None):
    template = ('{"state":{{json .State}},"network_mode":{{json .HostConfig.NetworkMode}},'
                '"container_id":{{json .Id}},"restart_count":{{json .RestartCount}},'
                '"ports":{{json .NetworkSettings.Ports}},'
                '"ip_address":{{json .NetworkSettings.IPAddress}},'
                '"networks":{{json .NetworkSettings.Networks}}}')
    inspected = _execute(['docker', 'inspect', '--type=container', '--format', template, name], deadline)
    if inspected.returncode:
        return _failed({'container': name, 'probe_exit_code': inspected.returncode}, 'service_observation_failed',
                       inspected.stderr.strip() or 'docker inspect failed.', stop_reason='probe_error')
    observed = json.loads(inspected.stdout)
    if not isinstance(observed, dict) or not isinstance(observed.get('state'), dict):
        raise ValueError('Docker inspect did not return a process state object.')
    state = observed['state']
    published_ports = _parse_docker_ports(observed.get('ports'))
    container_ips = _parse_docker_ips(observed.get('ip_address'), observed.get('networks'))
    details = {'container': name, 'container_id': observed.get('container_id'),
               'started_at': state.get('StartedAt'), 'restart_count': observed.get('restart_count'),
               'running': state.get('Running'), 'pid': state.get('Pid'),
               'paused': bool(state.get('Paused')), 'restarting': bool(state.get('Restarting')),
               'network_mode': observed.get('network_mode'), 'state': state.get('Status'),
               'exit_code': state.get('ExitCode'), 'oom_killed': bool(state.get('OOMKilled')),
               'finished_at': state.get('FinishedAt'), 'state_error': state.get('Error', ''),
               'published_ports': published_ports, 'container_ips': container_ips}
    if state.get('Dead') or details['state'] in ('exited', 'dead', 'removing'):
        return _failed(details, 'service_terminated', state.get('Error') or
                       f"Container is {details['state'] or 'dead'}; exit_code={details['exit_code']}, "
                       f"oom_killed={details['oom_killed']}.")
    if state.get('Running') is not True or details['paused'] or details['restarting']:
        return _failed(details, 'service_not_running', f"Container is {details['state'] or 'not running'}.",
                       stop_reason='not_ready', retryable=details['state'] in ('created', 'restarting'))
    return _service_process(details, state.get('Pid'), deadline)


def _service(spec, deadline=None):
    if spec['kind'] == 'systemd':
        return _systemd(spec['name'], deadline)
    if spec['kind'] == 'docker':
        return _docker(spec['name'], deadline)
    return _process(spec['pid'], deadline)


def _descendants(pid, deadline=None):
    parents = {}
    for path in Path('/proc').glob('[0-9]*/stat'):
        _timeout(deadline, 10)
        try:
            fields = path.read_text(encoding='utf-8').rsplit(')', 1)[1].split()
            if fields[0] not in ('Z', 'X', 'T', 't'):
                parents[int(path.parent.name)] = int(fields[1])
        except (OSError, ValueError, IndexError):
            continue  # Processes can exit or be unreadable during the snapshot.
    family = {pid}
    while children := {child for child, parent in parents.items() if parent in family} - family:
        _timeout(deadline, 10)
        family.update(children)
    return family


def _socket_inodes(processes, deadline=None):
    sockets = set()
    for pid in processes:
        _timeout(deadline, 10)
        try:
            descriptors = list(Path(f'/proc/{pid}/fd').iterdir())
        except OSError:
            continue
        for descriptor in descriptors:
            _timeout(deadline, 10)
            try:
                target = os.readlink(descriptor)
            except OSError:
                continue
            if target.startswith('socket:[') and target.endswith(']'):
                sockets.add(target[8:-1])
    return sockets


def _address(value, family):
    words = [value[index:index + 8] for index in range(0, len(value), 8)]
    packed = b''.join(int(word, 16).to_bytes(4, sys.byteorder) for word in words)
    return socket.inet_ntop(family, packed)


def _listeners(family, hosts, port, deadline=None, *, net_dir='/proc/net'):
    table = 'tcp6' if family == socket.AF_INET6 else 'tcp'
    wildcard = '::' if family == socket.AF_INET6 else '0.0.0.0'
    allowed = ({hosts, wildcard} if isinstance(hosts, str) else {*hosts, wildcard})
    listeners = set()
    table_path = Path(net_dir) / table
    if not table_path.is_file():
        return listeners
    for line in table_path.read_text(encoding='ascii').splitlines()[1:]:
        _timeout(deadline, 10)
        fields = line.split()
        address, encoded_port = fields[1].split(':')
        if fields[3] == '0A' and int(encoded_port, 16) == port:
            if _address(address, family) in allowed:
                listeners.add(fields[9])
    return listeners


def _container_listeners(container_pid, ports, allowed_ips, deadline=None):
    net_dir = f'/proc/{container_pid}/net'
    v4_hosts = [ip for ip in allowed_ips if ':' not in ip]
    v6_hosts = ([ip for ip in allowed_ips if ':' in ip]
                + ['::ffff:' + ip for ip in v4_hosts])
    found = set()
    for target_port in ports:
        found |= _listeners(socket.AF_INET, v4_hosts, target_port, deadline, net_dir=net_dir)
        found |= _listeners(socket.AF_INET6, v6_hosts, target_port, deadline, net_dir=net_dir)
    return found


def _published(service_details):
    """Docker reports published host ports as strings; compare them as integers."""
    raw = service_details.get('published_ports') or {}
    published = {}
    for key, value in raw.items():
        try:
            published[int(key)] = value
        except (TypeError, ValueError):
            continue
    return published


def _ownership(connection, processes, deadline=None, *, service_details=None, requested_port=None):
    host, peer_port = connection.getpeername()[:2]
    port = requested_port if requested_port is not None else peer_port
    network_mode = (service_details or {}).get('network_mode')
    if service_details and 'container' in service_details and network_mode not in (None, '', 'host'):
        container_pid = service_details['pid']
        published = _published(service_details)
        container_ips = service_details.get('container_ips') or []
        if port in published:
            target_ports = [row['container_port'] for row in published[port]]
            listeners = _container_listeners(container_pid, target_ports, container_ips, deadline)
        else:
            listeners = _container_listeners(container_pid, [peer_port], [host, *container_ips], deadline)
        owned = _socket_inodes(processes, deadline)
        passed = bool(listeners) and listeners <= owned
        return passed, {'port': port, 'peer': host, 'peer_port': peer_port,
                        'network_mode': network_mode, 'service_pids': sorted(processes),
                        'listener_inodes': sorted(listeners),
                        'owned_listener_inodes': sorted(listeners & owned),
                        'ownership_confirmed': passed}
    listeners = _listeners(connection.family, host, peer_port, deadline)
    if connection.family == socket.AF_INET and not listeners:
        listeners = _listeners(socket.AF_INET6, '::ffff:' + host, peer_port, deadline)
    owned = _socket_inodes(processes, deadline)
    # Shared listeners owned by another process make the endpoint ambiguous, not ready.
    passed = bool(listeners) and listeners <= owned
    return passed, {'port': port, 'peer': host, 'service_pids': sorted(processes),
                    'listener_inodes': sorted(listeners), 'owned_listener_inodes': sorted(listeners & owned),
                    'ownership_confirmed': passed}


def _local_socket(host, port, timeout, deadline=None, *, service_details=None):
    addresses = list(('127.0.0.1', '::1') if host == 'localhost' else (host,))
    if (service_details and 'container' in service_details
            and service_details.get('network_mode') not in (None, '', 'host')):
        published = _published(service_details)
        container_ips = service_details.get('container_ips') or []
        if port not in published and container_ips:
            addresses = [*container_ips, *addresses]
    failure = OSError('No candidate endpoint address configured.')
    for address in addresses:
        try:
            return socket.create_connection((address, port), timeout=_timeout(deadline, timeout))
        except OSError as error:
            failure = error
    raise failure


def _tcp(port, processes, deadline=None, *, service_details=None):
    with _local_socket('localhost', port, 5, deadline, service_details=service_details) as connection:
        return _ownership(connection, processes, deadline,
                          service_details=service_details, requested_port=port)


class _HTTPConnection(http.client.HTTPConnection):
    def connect(self):
        raw = _local_socket(self.host, self.port, self.timeout, self.wait_deadline,
                            service_details=getattr(self, 'service_details', None))
        with self.probe_lock:
            _publish_socket(self, raw)
            self.sock = raw


class _HTTPSConnection(http.client.HTTPSConnection):
    def connect(self):
        raw = _local_socket(self.host, self.port, self.timeout, self.wait_deadline,
                            service_details=getattr(self, 'service_details', None))
        try:
            with self.probe_lock:
                _publish_socket(self, raw)
                self.sock = self._context.wrap_socket(raw, server_hostname=self.host, do_handshake_on_connect=False)
                _publish_socket(self, self.sock)
            self.sock.do_handshake()
        except Exception:
            raw.close()
            raise


def _contains(response, expected):
    needle, tail = expected.encode('utf-8'), b''
    if not needle:
        return True
    while chunk := response.read(65536):
        current = tail + chunk
        if needle in current:
            return True
        tail = current[-len(needle):]
    return False


def _expire(connection, expired):
    # HTTPResponse can own the socket after HTTPConnection has cleared its own reference.
    with connection.probe_lock:
        expired.set()
        active = connection.probe_socket
        if active is not None:
            _abort_socket(active)


def _abort_socket(active):
    try:
        active.shutdown(socket.SHUT_RDWR)
    except OSError:
        pass
    active.close()


def _publish_socket(connection, active):
    # Caller holds probe_lock: a connect that finishes after expiry cannot escape the watchdog.
    if connection.probe_expired.is_set():
        _abort_socket(active)
        raise TimeoutError(_DEADLINE_ERROR)
    connection.probe_socket = active


def _http_expired(wait_deadline):
    if wait_deadline is not None and wait_deadline.remaining() <= 0:
        return _WaitExpired('Readiness wait deadline expired during the HTTP check.')
    return TimeoutError(_DEADLINE_ERROR)


def _redirect_protocol_state(status: int, location: str | None) -> str | None:
    if status not in (301, 302, 303, 307, 308):
        return None
    if location is None:
        return 'redirect_missing_location'
    if not location.strip():
        return 'redirect_empty_location'
    return 'redirect_observed'


def _http_result(spec, status, matched, ownership, location=None):
    details = {'url': spec['url'], 'status': status, 'expected_status': spec['status'],
               'contains_matched': matched, 'redirects_followed': False, 'ownership': ownership}
    redirect_state = _redirect_protocol_state(status, location)
    if redirect_state is not None:
        details['location'] = location or ''
        details['redirect_protocol_state'] = redirect_state
    if redirect_state in ('redirect_missing_location', 'redirect_empty_location'):
        details['error'] = f'HTTP redirect protocol was invalid: {redirect_state}.'
        details['probe_assertion_result'] = 'failed'
        return 'error' not in details, details
    if status != spec['status']:
        message = f"HTTP status {status} did not match expected status {spec['status']}."
        if redirect_state == 'redirect_observed':
            message += f' Redirect Location={details["location"]} was observed but not followed.'
        elif redirect_state:
            message += f' Redirect target was invalid: {redirect_state}.'
        details['error'] = message
        details['probe_assertion_result'] = 'failed'
    elif matched is False:
        details['error'] = 'HTTP response did not satisfy the configured body condition.'
        details['probe_assertion_result'] = 'failed'
    else:
        details['probe_assertion_result'] = 'passed'
    return 'error' not in details, details

def _http(spec, processes, wait_deadline=None, *, service_details=None):
    parsed = urlsplit(spec['url'])
    connection_type = _HTTPSConnection if parsed.scheme == 'https' else _HTTPConnection
    port = parsed.port or (443 if parsed.scheme == 'https' else 80)
    connection = connection_type(parsed.hostname, port, timeout=_timeout(wait_deadline, 5))
    connection.wait_deadline = wait_deadline
    connection.service_details = service_details
    connection.probe_socket = None
    connection.probe_lock = threading.Lock()
    expired = connection.probe_expired = threading.Event()
    deadline = threading.Timer(_timeout(wait_deadline, 15), _expire, args=(connection, expired))
    deadline.daemon = True
    deadline.start()
    response = None
    try:
        connection.connect()
        owned, ownership = _ownership(connection.probe_socket, processes, wait_deadline,
                                      service_details=service_details, requested_port=port)
        if not owned:
            return False, {'url': spec['url'], 'error': 'HTTP endpoint ownership could not be verified for this service.',
                           'ownership': ownership}
        path = parsed.path or '/'
        connection.request('GET', path + ('?' + parsed.query if parsed.query else ''))
        response = connection.getresponse()
        matched = _contains(response, spec['contains']) if 'contains' in spec else None
        location = response.getheader('Location')
        if expired.is_set():
            raise _http_expired(wait_deadline)
        return _http_result(spec, response.status, matched, ownership, location=location)
    except (OSError, http.client.HTTPException):
        if expired.is_set():
            raise _http_expired(wait_deadline) from None
        raise
    finally:
        deadline.cancel()
        if response is not None:
            response.close()
        connection.close()


def _check(kind, probe, argument, deadline=None):
    try:
        _timeout(deadline, 15)
        passed, details = probe(argument)
        return {'kind': kind, 'passed': passed, 'details': details}
    except _WaitExpired as error:
        return {'kind': kind, 'passed': False,
                'details': {'error': str(error), 'stop_reason': 'exhausted'}}
    except (OSError, ValueError, TypeError, subprocess.SubprocessError, http.client.HTTPException) as error:
        return {'kind': kind, 'passed': False,
                'details': {'error': str(error), **({'stop_reason': 'probe_error'} if kind == 'service' else {})}}


def _skipped(kind, reason):
    return {'kind': kind, 'passed': None, 'details': {'status': 'not_checked', 'reason': reason}}


def _endpoint_checks(spec, probes, deadline, skip=None):
    requests = [('tcp', port) for port in spec['ports']]
    requests.append(('http', spec.get('http')))
    checks = []
    for kind, argument in requests:
        if skip or argument is None:
            checks.append(_skipped(kind, skip or 'not_configured'))
        elif deadline is not None and deadline.remaining() <= 0:
            checks.append(_skipped(kind, 'deadline_exhausted'))
        else:
            checks.append(_check(kind, probes[kind], argument, deadline))
    return checks


def _result(checks, spec):
    required = checks if 'http' in spec else checks[:-1]
    ready = all(item['passed'] is True for item in required)
    service = checks[0]
    reason = 'ready' if ready else service['details'].get('stop_reason', 'not_ready')
    result = {'ready': ready, 'checks': checks, 'stop_reason': reason}
    if not ready:
        failed = next((item for item in required if item['passed'] is not True), service)
        result['error'] = failed['details'].get('error') or f"{failed['kind'].upper()} readiness check did not pass."
    return result


def _default_probes(service, deadline):
    details = service['details']
    processes = _descendants(details['pid'], deadline)
    return {'tcp': lambda port: _tcp(port, processes, deadline, service_details=details),
            'http': lambda item: _http(item, processes, deadline, service_details=details)}


def check(spec, probes=None, *, deadline=None):
    observe = probes['service'] if probes else lambda item: _service(item, deadline)
    service = _check('service', observe, spec['service'], deadline)
    skip = None if service['passed'] else 'service_not_ready'
    if probes is None and not skip:
        try:
            probes = _default_probes(service, deadline)
        except _WaitExpired as error:
            service = {**service, 'passed': False,
                       'details': {**service['details'], 'error': str(error), 'stop_reason': 'exhausted'}}
            skip = 'deadline_exhausted'
    checks = [service, *_endpoint_checks(spec, probes, deadline, skip)]
    return _result(checks, spec)


def _measured(result, attempts, started, clock, reason=None):
    # Exhaustion may repackage the last observation after sleeping; it is not a new probe.
    observed_at = result['observed_at'] if 'observed_at' in result else time.time()
    measured = {**result, 'attempts': attempts, 'elapsed_s': max(0, clock() - started),
                'observed_at': observed_at}
    if reason:
        measured.update(ready=False, stop_reason=reason)
    if reason == 'exhausted':
        measured['error'] = 'Readiness wait deadline expired. Last observation: ' + result.get('error', 'not ready')
    return measured


def wait_for(spec, wait, probes=None, *, clock=None, sleep=None, on_progress=None):
    clock, sleep = clock or time.monotonic, sleep or time.sleep
    started = clock()
    deadline = _Deadline(wait['timeout_s'], clock, started)
    attempts = 0
    while True:
        attempts += 1
        result = check(spec, probes, deadline=deadline)
        if deadline.remaining() <= 0:
            return _measured(result, attempts, started, clock, 'exhausted')
        result = _measured(result, attempts, started, clock)
        if result['ready'] or result['stop_reason'] != 'not_ready':
            return result
        service = result['checks'][0]
        if not service['passed'] and not service['details'].get('retryable'):
            return result
        if on_progress:
            on_progress(result)
        remaining = deadline.remaining()
        if remaining <= 0:
            return _measured(result, attempts, started, clock, 'exhausted')
        sleep(min(wait['interval_s'], remaining))
        if deadline.remaining() <= 0:
            return _measured(result, attempts, started, clock, 'exhausted')


def _progress(result):
    service = result['checks'][0]['details']
    body = {'event': 'readiness_progress', 'attempts': result['attempts'],
            'elapsed_s': result['elapsed_s'], 'stop_reason': result['stop_reason'],
            'error': result.get('error'),
            'service': {key: service[key] for key in ('state', 'exit_code', 'oom_killed', 'error') if key in service}}
    print(json.dumps(body), file=sys.stderr, flush=True)


def _main():
    try:
        # command() sends only host-validated specifications; the remote has no Plumb package.
        spec = json.loads(sys.argv[1])
        if len(sys.argv) > 2:
            result = wait_for(spec, json.loads(sys.argv[2]), on_progress=_progress)
        else:
            started = time.monotonic()
            result = _measured(check(spec), 1, started, time.monotonic)
    except (ValueError, TypeError, IndexError) as error:
        result = {'ready': False, 'checks': [{'kind': 'spec', 'passed': False,
                                           'details': {'error': str(error)}}]}
    print(json.dumps(result), flush=True)
    raise SystemExit(0 if result['ready'] else 1)


if __name__ == '__main__':
    _main()
