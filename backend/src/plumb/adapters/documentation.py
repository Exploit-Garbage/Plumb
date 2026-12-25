"""Read public HTTPS documentation through the host without exposing shell networking."""

from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime, timezone
from email.message import Message
from html.parser import HTMLParser
import http.client
import ipaddress
from queue import Empty, SimpleQueue
import socket
import ssl
import threading
import time
from urllib.parse import quote, urljoin, urlsplit, urlunsplit

MAX_BYTES = 2 * 1024 * 1024
MAX_REDIRECTS = 5
SOCKET_TIMEOUT = 15
HTTP_DEADLINE_SECONDS = 30
_TEXT_TYPES = {'text/html', 'application/xhtml+xml', 'text/plain', 'text/markdown', 'application/json'}


class DocumentationError(ValueError):
    """The page could not be read within the public-documentation boundary."""

    def __init__(self, message, *, category='document_error', stage='validation',
                 exception_type=None, http_status=None, errno=None):
        super().__init__(message)
        self.diagnostics = {'category': category, 'stage': stage}
        self.diagnostics.update({key: value for key, value in
            (('exception_type', exception_type), ('http_status', http_status), ('errno', errno))
            if value is not None})

    def result(self):
        return {'status': 'failed', 'code': 'documentation_read_failed', 'error': str(self),
                'document_obtained': False, 'diagnostics': dict(self.diagnostics)}


@dataclass(frozen=True, slots=True)
class _Target:
    url: str
    host: str
    port: int
    path: str
    address: str


class DocumentationReader:
    def __init__(self, *, transport=None, resolve=None, now=None):
        self.transport = transport or _response
        self.resolve = resolve or socket.getaddrinfo
        self.now = now or (lambda: datetime.now(timezone.utc).isoformat())

    def read(self, url, *, cancelled=None):
        requested = url
        for redirects in range(MAX_REDIRECTS + 1):
            _check_cancelled(cancelled)
            target = _target(url, self.resolve)
            _check_cancelled(cancelled)
            stage = 'transport'
            try:
                with self.transport(target, cancelled=cancelled) as response:
                    stage = 'response_body'
                    result = _page(response, redirects, cancelled)
            except (OSError, http.client.HTTPException) as error:
                raise _transport_failure(error, stage) from None
            if 'redirect' in result:
                url = urljoin(target.url, result['redirect'])
                continue
            return {'status': 'succeeded', 'requested_url': requested, 'url': target.url,
                    'retrieved_at': self.now(), 'redirects': redirects, **result}


def _page(response, redirects, cancelled):
    if response.status in (301, 302, 303, 307, 308):
        location = response.getheader('Location')
        if not location or redirects == MAX_REDIRECTS:
            raise DocumentationError('Documentation redirect is missing or exceeds five hops.',
                                     category='redirect_error', stage='response_headers')
        return {'redirect': location}
    if response.status != 200:
        message = (f'Documentation HTTP request failed (status {response.status}); '
                   'no document was retrieved.')
        if response.status == 404:
            message += ' Locate a current official documentation page before trying another URL.'
        raise DocumentationError(message, category='http_status', stage='response_headers',
                                 http_status=response.status)
    return _document(response, cancelled)


def _transport_failure(error, stage):
    # Exception text can contain a URL, header or response bytes; keep only typed facts.
    if isinstance(error, ssl.SSLError):
        category, message = 'tls_error', 'Documentation TLS operation failed.'
    elif isinstance(error, TimeoutError):
        category, message = 'timeout', 'Documentation operation timed out.'
    elif isinstance(error, http.client.HTTPException):
        category, message = 'http_protocol_error', 'Documentation HTTP protocol failed.'
    elif isinstance(error, socket.gaierror) or stage == 'dns_resolution':
        category, message = 'dns_error', 'Documentation host resolution failed.'
    elif isinstance(error, ConnectionError) or stage == 'connection':
        category, message = 'connection_error', 'Documentation connection failed.'
    else:
        category, message = 'network_error', 'Documentation network operation failed.'
    return DocumentationError(message + ' No document was retrieved.', category=category,
        stage=stage, exception_type=type(error).__name__,
        errno=error.errno if isinstance(error, OSError) else None)


def _target(value, resolve):
    if not isinstance(value, str) or any(char.isspace() or ord(char) < 32 for char in value):
        raise DocumentationError('Documentation URL must be public HTTPS without credentials.')
    try:
        parts = urlsplit(value)
        host = (parts.hostname or '').encode('idna').decode('ascii')
        port = 443 if parts.port is None else parts.port
    except (ValueError, UnicodeError):
        raise DocumentationError('Documentation URL is invalid.') from None
    if (parts.scheme != 'https' or not host or parts.username is not None
            or parts.password is not None or '\\' in value or '%' in host or not 1 <= port <= 65535):
        raise DocumentationError('Documentation URL must be public HTTPS without credentials.')
    rows = _resolve(resolve, host, port)
    try:
        addresses = {ipaddress.ip_address(row[4][0]) for row in rows}
    except ValueError:
        raise DocumentationError('Documentation host could not be resolved.',
                                 category='dns_error', stage='dns_resolution') from None
    if not addresses or any(not address.is_global or address.is_multicast for address in addresses):
        raise DocumentationError('Documentation hosts must resolve only to public Internet addresses.',
                                 category='policy_rejected', stage='dns_resolution')
    address = min(addresses, key=lambda entry: (entry.version, int(entry)))
    authority = f'[{host}]' if ':' in host else host
    if port != 443:
        authority += f':{port}'
    page = quote(parts.path or '/', safe="/:@!$&'()*+,;=-._~%")
    query = quote(parts.query, safe="=&?/:@!$'()*+,;%-._~")
    url = urlunsplit(('https', authority, page, query, ''))
    path = urlunsplit(('', '', page, query, ''))
    return _Target(url, host, port, path, str(address))


def _resolve(resolve, host, port):
    results = SimpleQueue()
    def lookup():
        try:
            results.put((resolve(host, port, type=socket.SOCK_STREAM), None))
        except Exception as error:
            results.put((None, error))
    # getaddrinfo has no socket timeout; a stalled resolver must not hold a task indefinitely.
    threading.Thread(target=lookup, daemon=True).start()
    try:
        rows, error = results.get(timeout=SOCKET_TIMEOUT)
    except Empty:
        raise DocumentationError('Documentation host resolution timed out. No document was retrieved.',
                                 category='timeout', stage='dns_resolution') from None
    if error is not None:
        raise _transport_failure(error, 'dns_resolution') from None
    return rows


def _ssl_context():
    context = ssl.create_default_context()
    if context.get_ca_certs():
        return context
    candidates = []
    try:
        import certifi
        candidates.append(certifi.where())
    except Exception:
        pass
    candidates.extend((
        '/etc/ssl/cert.pem',
        '/private/etc/ssl/cert.pem',
        '/etc/ssl/certs/ca-certificates.crt',
        '/etc/pki/tls/certs/ca-bundle.crt',
        '/opt/homebrew/etc/openssl@3/cert.pem',
        '/usr/local/etc/openssl@3/cert.pem',
    ))
    for path in candidates:
        try:
            context.load_verify_locations(cafile=path)
            if context.get_ca_certs():
                return context
        except OSError:
            continue
    return context


class _PinnedHTTPS(http.client.HTTPSConnection):
    def __init__(self, target):
        super().__init__(target.host, target.port, timeout=SOCKET_TIMEOUT,
                         context=_ssl_context())
        self.address = target.address
        self.stage = 'connection'
        self._socket_lock, self._aborted = threading.Lock(), False
        self._active_socket = None

    def connect(self):
        # DNS was checked once. Connect to that address while verifying the original TLS name.
        family = socket.AF_INET6 if ':' in self.address else socket.AF_INET
        with self._socket_lock:
            if self._aborted:
                raise OSError('Documentation connection was interrupted.')
            connection = self.sock = socket.socket(family, socket.SOCK_STREAM)
            self._active_socket = connection
            connection.settimeout(self.timeout)
        try:
            connection.connect((self.address, self.port))
            self.stage = 'tls_handshake'
            with self._socket_lock:
                if self._aborted:
                    raise OSError('Documentation connection was interrupted.')
                self.sock = self._context.wrap_socket(connection, server_hostname=self.host,
                                                      do_handshake_on_connect=False)
                self._active_socket = self.sock
            self.sock.do_handshake()
            self.stage = 'request'
        except BaseException:
            connection.close()
            raise

    def abort(self):
        with self._socket_lock:
            self._aborted = True
            connection = self._active_socket
            if connection is not None:
                try:
                    connection.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass  # Connecting sockets may not yet have a peer to shut down.
                connection.close()


@contextmanager
def _response(target, *, cancelled=None):
    connection = _PinnedHTTPS(target)
    response = None
    finished, interruptions = threading.Event(), []
    watcher = threading.Thread(target=_watch_connection,
                               args=(connection, finished, interruptions, cancelled), daemon=True)
    watcher.start()
    try:
        connection.request('GET', target.path, headers={
            'Accept': 'text/html, text/plain, text/markdown, application/xhtml+xml, application/json',
            'Accept-Encoding': 'identity', 'User-Agent': 'Plumb documentation reader/1.0',
        })
        connection.stage = 'response_headers'
        response = connection.getresponse()
        connection.stage = 'response_body'
        yield response
    except (OSError, http.client.HTTPException) as error:
        raise _transport_failure(error, connection.stage) from None
    finally:
        finished.set()
        watcher.join(timeout=1)
        if response is not None:
            response.close()
        connection.close()
        if interruptions:
            raise interruptions[0]


def _watch_connection(connection, finished, interruptions, cancelled):
    deadline = time.monotonic() + HTTP_DEADLINE_SECONDS
    while not finished.wait(0.05):
        failure = None
        if cancelled and cancelled():
            failure = DocumentationError('Documentation request was cancelled.',
                                         category='cancelled', stage=connection.stage)
        elif time.monotonic() >= deadline:
            failure = DocumentationError('Documentation HTTP request exceeded its deadline.',
                                         category='timeout', stage=connection.stage)
        if failure:
            interruptions.append(failure)
            # Shutdown bypasses HTTPResponse's buffered reader lock and interrupts slow headers/body.
            connection.abort()
            return


def _document(response, cancelled):
    header = Message()
    header['Content-Type'] = response.getheader('Content-Type', '')
    content_type = header.get_content_type()
    if content_type not in _TEXT_TYPES:
        raise DocumentationError('Documentation content type is not supported; provide an HTML or text page.',
                                 category='unsupported_response', stage='response_headers')
    if response.getheader('Content-Encoding', 'identity').lower() != 'identity':
        raise DocumentationError('Documentation response uses unsupported content encoding.',
                                 category='unsupported_response', stage='response_headers')
    payload = _read_bytes(response, cancelled)
    declared = response.getheader('Content-Length', '')
    content_length = int(declared) if declared.isdecimal() else None
    truncated = len(payload) > MAX_BYTES or (content_length is not None and content_length > len(payload))
    payload = payload[:MAX_BYTES]
    encoding = header.get_content_charset() or 'utf-8'
    try:
        text = payload.decode(encoding, errors='replace')
    except LookupError:
        raise DocumentationError('Documentation response declares an unsupported character encoding.',
                                 category='unsupported_response', stage='response_body') from None
    limitations = ['Linked pages are not included in this receipt.']
    if truncated:
        limitations.append('Only a partial page was captured; the response limit is 2 MiB.')
    if '\ufffd' in text:
        limitations.append('Invalid characters were replaced while decoding the page.')
    title = ''
    if content_type in ('text/html', 'application/xhtml+xml'):
        limitations.append('HTML extraction omits scripts, styles and non-text content.')
        parser = _HTMLText()
        parser.feed(text)
        parser.close()
        title, text = parser.result()
    return {'title': title, 'text': text, 'content_type': content_type, 'encoding': encoding,
            'captured_bytes': len(payload), 'content_length': content_length,
            'truncated': truncated, 'limitations': limitations}


def _read_bytes(response, cancelled):
    content = bytearray()
    deadline = time.monotonic() + 30
    while len(content) <= MAX_BYTES:
        _check_cancelled(cancelled, stage='response_body')
        if time.monotonic() >= deadline:
            raise DocumentationError('Documentation response exceeded its read deadline.',
                                     category='timeout', stage='response_body')
        chunk = response.read1(min(65536, MAX_BYTES + 1 - len(content)))
        if not chunk:
            break
        content.extend(chunk)
    return bytes(content)


def _check_cancelled(cancelled, *, stage='validation'):
    if cancelled and cancelled():
        raise DocumentationError('Documentation request was cancelled.', category='cancelled', stage=stage)


class _HTMLText(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.title, self.parts = [], []
        self.in_title, self.ignored = False, 0

    def handle_starttag(self, tag, attrs):
        if tag in ('script', 'style', 'noscript', 'svg'):
            self.ignored += 1
        if tag == 'title':
            self.in_title = True
        if tag in ('p', 'div', 'br', 'li', 'pre', 'tr', 'h1', 'h2', 'h3', 'section'):
            self.parts.append('\n')

    def handle_endtag(self, tag):
        if tag in ('script', 'style', 'noscript', 'svg'):
            self.ignored = max(0, self.ignored - 1)
        if tag == 'title':
            self.in_title = False
        if tag in ('p', 'div', 'li', 'pre', 'tr', 'h1', 'h2', 'h3', 'section'):
            self.parts.append('\n')

    def handle_data(self, data):
        if self.ignored:
            return
        (self.title if self.in_title else self.parts).append(data)

    def result(self):
        title = ' '.join(''.join(self.title).split())
        text = '\n'.join(line.rstrip() for line in ''.join(self.parts).splitlines() if line.strip())
        return title, text
