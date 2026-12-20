"""Reject remote peers and browser requests outside the local operator origin."""

import os
from ipaddress import ip_address
from urllib.parse import urlsplit

from fastapi.responses import JSONResponse

from plumb.api.responses import error


def is_loopback(host: str | None) -> bool:
    if host == 'localhost':
        return True
    try:
        return ip_address(host or '').is_loopback
    except ValueError:
        return False


def _is_allowed_peer(peer: str | None) -> bool:
    if is_loopback(peer):
        return True
    # In containerized bridge networking (-p 127.0.0.1:8000:8000), the container observes the
    # private Docker bridge gateway IP as the TCP peer while Host/Origin remain strictly loopback.
    if os.environ.get('PLUMB_CONTAINER_BRIDGE') == '1':
        try:
            return ip_address(peer or '').is_private
        except ValueError:
            return False
    return False


def add_local_boundary(app, origins: list[str]) -> None:
    allowed = frozenset(origins)

    @app.middleware('http')
    async def local_operator(request, call_next):
        peer = request.client.host if request.client else None
        # ASGI's in-process transport has no network peer. It cannot be selected by an HTTP client.
        in_process = peer == 'testclient'
        if not in_process and not _is_allowed_peer(peer):
            return denied('Only local loopback connections are allowed.')
        if not in_process and not is_loopback(request.url.hostname):
            return denied('The control plane must use a loopback host.')
        origin = request.headers.get('origin')
        own_origin = str(request.base_url).rstrip('/')
        if origin and (origin not in allowed and origin != own_origin):
            return denied('This browser origin is not allowed.')
        if origin and not is_loopback(urlsplit(origin).hostname):
            return denied('The browser origin must be local.')
        browser = origin or request.headers.get('sec-fetch-site')
        mutates = request.method not in ('GET', 'HEAD', 'OPTIONS')
        mutates = mutates or (request.method == 'GET' and request.url.path.endswith('/plan'))
        if browser and mutates and request.headers.get('x-plumb-control') != '1':
            return denied('Browser control requests require the Plumb request header.')
        response = await call_next(request)
        response.headers['Cache-Control'] = 'no-store'
        response.headers['X-Content-Type-Options'] = 'nosniff'
        return response


def denied(message):
    return JSONResponse(status_code=403, content=error(message))
