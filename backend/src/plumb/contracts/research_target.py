"""An explicit remote location is a target, never a grant of SSH authority."""

import re
from pathlib import PurePosixPath

from plumb.contracts.host_tools import grant_for
from plumb.contracts.lab import remote_path

_REMOTE = (r'(?:远程(?:主机|服务器|目录|路径)|云(?:服务器|主机)|(?<![A-Za-z0-9_])ECS(?![A-Za-z0-9_])'
           r'|\bremote\s+(?:host|server|machine|directory|path)\b)')
_MENTION = re.compile(_REMOTE, re.IGNORECASE)
_ABSOLUTE = re.compile(r'(?<![A-Za-z0-9_:/])/(?!/)')
_ABSOLUTE_PATH = re.compile(
    r'(?<![A-Za-z0-9_:/.\-~])(/(?!/)[^\s，。；：、！？“”‘’（）【】《》「」『』\'"`<>()\[\]{}]+)'
)
_LOCATION = re.compile(
    _REMOTE + r'\s*(?:(?:的|上|中|目录|路径|在|位于|为|是|at\b|on\b|directory\b|path\b|is\b|[:：,，])\s*)*'
    r'(?:`([^`]+)`|"([^"]+)"|\'([^\']+)\'|(/[^\s，。；、！？”“\'"`<>]*))', re.IGNORECASE)



# Structured operator inputs are authoritative when they match the configured node.
_SCOPE_REMOTE = re.compile(r"^(?P<host>[^:/@]+)\s*:\s*(?P<path>/[^?#]+?)\s*$", re.IGNORECASE)


def remote_scope_target(scope, node=None):
    """Return the remote path from an explicit ``<host>:/<path>`` authorization scope."""
    if not isinstance(scope, str):
        return None
    match = _SCOPE_REMOTE.fullmatch(scope.strip())
    if not match:
        return None
    if node and match.group('host').lower() != str(node.get('host', '')).lower():
        return None
    return match.group('path').rstrip('/')

def remote_location(text):
    """None means no explicit remote request; an empty path uses the configured product directory."""
    if not _MENTION.search(text):
        return None
    match = _LOCATION.search(text)
    if match is None:
        if _ABSOLUTE.search(text):
            raise ValueError('已识别远程研究请求，但目录位置不明确。请写明“远程目录: /绝对路径”；'
                             '不会用默认目录替代你提供的路径。')
        return ''
    return remote_path(next(value for value in match.groups() if value is not None).rstrip('.,;'))


def scoped_remote_path(text, product_dir):
    """Extract an explicit POSIX absolute path strictly scoped inside an authorized ``product_dir``.

    Used only when a dedicated authorized compute node already owns ``product_dir`` and no local
    ``read_roots`` were bound; strictly narrows the remote target path without expanding authority.
    """
    if not isinstance(text, str) or not isinstance(product_dir, str) or not product_dir.strip():
        return None
    try:
        base = PurePosixPath(remote_path(product_dir))
    except ValueError:
        return None
    if str(base) == '/':
        return None
    for match in _ABSOLUTE_PATH.finditer(text):
        raw = match.group(1).rstrip('.,;:：')
        if not raw or raw == '/':
            continue
        try:
            candidate = PurePosixPath(remote_path(raw))
        except ValueError:
            continue
        if candidate.is_relative_to(base):
            return str(candidate)
    return None


def require_remote_binding(store, task_id, text=None):
    task = store.load_task(task_id).record
    grant = grant_for(store, task_id)
    if task.lab_observation is not None:
        if (not grant or grant.get('lab_observation') != task.lab_observation
                or (grant.get('node') or {}).get('node_id') != task.lab_observation['node_id']):
            raise ValueError('The explicit lab observation contract is not bound to its authorized node.')
        return
    target = (grant or {}).get('resolved_goal', task.goal)
    location = remote_scope_target(task.scope, (grant or {}).get('node'))
    if location is None and text is None:
        location = remote_location(target)
    elif location is None:
        location = remote_location(text)
    if location is None:
        return
    if not grant or not grant.get('node') or not grant.get('remote_target'):
        raise ValueError('当前任务没有绑定远程研究目标和 ECS 授权。请配置 plumb.json 后用 /new 新建任务；'
                         '不会改查本地副本，也不会给旧任务自动追加授权。')
    if location and location != grant['remote_target']['path']:
        raise ValueError('远程研究目录与当前任务绑定的目标不同，请用 /new 新建任务。')


def target_ref(store, task_id):
    grant = grant_for(store, task_id)
    if policy := (grant or {}).get('lab_observation'):
        objects = ', '.join(item['id'] for item in policy['objects'])
        return f'SSH node {policy["node_id"]}, authorized observation objects: {objects}'
    remote = (grant or {}).get('remote_target')
    if remote:
        return f'SSH node {grant["node"]["node_id"]}, remote directory: {remote["path"] or "not specified"}'
    # Local read permission describes where tools may read, not what the user asked to research.
    return (grant or {}).get('resolved_goal', store.load_task(task_id).record.goal)
