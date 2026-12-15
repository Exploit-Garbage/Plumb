"""Docker reports published host ports as strings; ownership must not fall back to the wrong port."""

import json
import subprocess
import sys
from pathlib import Path

MODULE = Path(__file__).resolve().parents[1] / 'src' / 'plumb' / 'adapters' / 'lab_readiness.py'


def _load():
    import importlib.util
    spec = importlib.util.spec_from_file_location('lab_readiness_under_test', MODULE)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class _Connection:
    family = 2

    def getpeername(self):
        return ('127.0.0.1', 15000, '', '')


def test_published_normalizes_string_keys():
    module = _load()
    assert module._published({'published_ports': {'15000': [{'container_port': 5000}]}}) == {
        15000: [{'container_port': 5000}]}
    assert module._published({'published_ports': {15000: [{'container_port': 5000}]}}) == {
        15000: [{'container_port': 5000}]}
    assert module._published({}) == {}
    assert module._published({'published_ports': {'junk': 1}}) == {}


def test_ownership_maps_the_published_port_to_the_container_port(monkeypatch=None):
    module = _load()
    seen = {}

    def fake_listeners(pid, ports, ips, deadline=None):
        seen.update({'pid': pid, 'ports': tuple(ports), 'ips': tuple(ips)})
        return {'26534'}

    module._container_listeners = fake_listeners
    module._socket_inodes = lambda processes, deadline=None: {'26534'}
    details = {'container': 'web', 'pid': 4242, 'network_mode': 'bridge',
               'published_ports': {'15000': [{'container_port': 5000, 'host_ip': '127.0.0.1'}]},
               'container_ips': ['172.17.0.2']}
    passed, record = module._ownership(_Connection(), {4242}, service_details=details,
                                       requested_port=15000)
    assert seen['ports'] == (5000,), 'must look up the container-side port, not the host port'
    assert passed is True
    assert record['ownership_confirmed'] is True


def test_probe_runs_from_the_shipped_file():
    """The remote has no Plumb package, so the file must execute standalone."""
    spec = {'service': {'kind': 'docker', 'name': 'no-such-container'},
            'ports': [15000], 'http': {'url': 'http://127.0.0.1:15000/', 'status': 200}}
    result = subprocess.run([sys.executable, str(MODULE), json.dumps(spec)],
                            capture_output=True, text=True, timeout=60)
    body = json.loads(result.stdout)
    assert body['ready'] is False
    assert body['checks'][0]['kind'] == 'service'
