"""HTTP security analysis constrained by an authorization pin."""

from __future__ import annotations

import http.client
import socket
import ssl
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Mapping

from config import HTTP_PORT, TLS_PORT

from core.net_deadline import SocketDeadline

from core.execution import (
    ExecutionAuthorizationError,
    current_authoritative_policy,
    pinned_execution_targets,
)

from models import AuthorizationCapability, AuthorizationDecision, ScopePolicy


MAX_RESPONSE_BYTES = 65536
MAX_HEADER_BYTES = 65536
MAX_REDIRECTS = 5
DEFAULT_TIMEOUT = 10
SECURITY_HEADERS = (
    "Strict-Transport-Security",
    "Content-Security-Policy",
    "X-Content-Type-Options",
    "X-Frame-Options",
    "Referrer-Policy",
    "Permissions-Policy",
    "Server",
    "X-Powered-By",
    "Allow",
    "Access-Control-Allow-Origin",
    "Access-Control-Allow-Credentials",
    "Cache-Control",
    "Set-Cookie",
)


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Stop urllib following redirects behind the analyzer's back.

    ``build_opener`` installs an ``HTTPRedirectHandler`` by default, which
    silently followed 3xx responses.  The collector therefore never observed a
    redirect, always reported ``redirect_count`` as 0 and reported the final
    response as if it belonged to the initial URL.  Returning ``None`` makes
    urllib raise ``HTTPError`` for the 3xx response so the analyzer's own
    redirect loop can record, validate and follow each hop.
    """

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _timed_connection(deadline, address, _timeout, source_address):
    connection = socket.create_connection(address, deadline.remaining(), source_address)
    try:
        deadline.track(connection)
    except BaseException:
        connection.close()
        raise
    return connection


class _DeadlineHTTPHandler(urllib.request.HTTPHandler):
    def __init__(self, deadline):
        super().__init__()
        self.deadline = deadline

    def http_open(self, request):
        def connection(*args, **kwargs):
            client = http.client.HTTPConnection(*args, **kwargs)
            client._create_connection = lambda *params: _timed_connection(self.deadline, *params)
            return client
        return self.do_open(connection, request)


class _PinnedHTTPSHandler(urllib.request.HTTPSHandler):
    """Use the numeric URL for routing and the requested name for TLS SNI."""

    def __init__(self, requested_host: str, deadline):
        super().__init__(context=_ssl_context())
        self.requested_host = requested_host
        self.deadline = deadline

    def https_open(self, request):
        requested_host = self.requested_host
        deadline = self.deadline

        class Connection(http.client.HTTPSConnection):
            def __init__(self, *args, **kwargs):
                super().__init__(*args, **kwargs)
                self._create_connection = lambda *params: _timed_connection(deadline, *params)

            def connect(self):
                http.client.HTTPConnection.connect(self)
                self.sock = self._context.wrap_socket(self.sock, server_hostname=requested_host)

        return self.do_open(Connection, request, context=self._context)


def _url_host(address: str) -> str:
    return f"[{address}]" if ":" in address else address


def _ssl_context() -> ssl.SSLContext:
    context = ssl.create_default_context()
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    return context


def _canonical_header_name(name: str) -> str:
    return name.strip().lower()


def _collect_headers(message: Any) -> dict[str, str]:
    """Collect response headers without silently dropping duplicates.

    ``dict(response.headers.items())`` keeps only the last value of a repeated
    header, which discarded all but one ``Set-Cookie`` line from the raw
    evidence.  Repeated values are joined here so the raw record stays
    complete; the structured ``cookies`` list remains authoritative for
    cookie analysis.
    """

    collected: dict[str, str] = {}

    for key, value in message.items():
        if key in collected:
            collected[key] = f"{collected[key]}, {value}"
        else:
            collected[key] = value

    return collected


def _collect_security_headers(message: Any) -> dict[str, str | None]:
    """Return every tracked header, preserving repeated values."""

    collected: dict[str, str | None] = {}

    for name in SECURITY_HEADERS:
        try:
            values = message.get_all(name)
        except AttributeError:
            values = None

        if values:
            collected[name] = ", ".join(str(value) for value in values)
        else:
            collected[name] = message.get(name)

    return collected


def _allow_header(message: Any) -> str | None:
    values = message.get_all("Allow")
    return ", ".join(values) if values else message.get("Allow")


def _parse_cookie(raw: str) -> dict[str, Any]:
    parts = [part.strip() for part in raw.split(";")]
    name_value = parts[0] if parts else ""
    name = name_value.split("=", 1)[0].strip() if name_value else ""
    attributes = {part.lower(): part for part in parts[1:]}

    def has_attribute(name: str) -> bool:
        return any(part.split("=", 1)[0].strip().lower() == name for part in parts[1:])

    samesite = None

    for part in parts[1:]:
        key, separator, value = part.partition("=")

        if key.strip().lower() == "samesite":
            samesite = value.strip() or None

    return {
        "name": name,
        "secure": has_attribute("secure"),
        "httponly": has_attribute("httponly"),
        "samesite": samesite,
        "raw": raw,
    }


def redact_http_cookie_values(evidence):
    """Keep cookie security metadata, withholding issued cookie values."""
    if not isinstance(evidence, Mapping):
        return evidence
    redacted = dict(evidence)
    for key in ("headers", "security_headers"):
        headers = evidence.get(key)
        if isinstance(headers, Mapping):
            redacted[key] = {
                name: "Value withheld" if name.lower() in {"set-cookie", "set-cookie2"} and value is not None else value
                for name, value in headers.items()
            }
    cookies = evidence.get("cookies")
    if isinstance(cookies, list):
        redacted["cookies"] = [
            {key: value for key, value in cookie.items() if key != "raw"} if isinstance(cookie, Mapping) else cookie
            for cookie in cookies
        ]
    return redacted


def _validate_destination(
    url: str,
    requested_host: str,
    pinned_ip: str,
    allowed_ports: tuple[int, ...],
    capability_ports: tuple[int, ...],
) -> str | None:
    try:
        parsed = urllib.parse.urlsplit(url)
        port = parsed.port
    except ValueError:
        return "Invalid redirect URL."

    if parsed.username is not None or parsed.password is not None:
        return "Redirect URL contains credentials."

    if parsed.scheme not in {"http", "https"}:
        return "Unsupported redirect scheme."

    host = parsed.hostname

    if not host:
        return "Redirect destination has no host."

    if host not in {requested_host, pinned_ip}:
        return "Redirect destination is outside the authorized target."


    if port is None:
        port = 443 if parsed.scheme == "https" else 80

    if port not in allowed_ports or port not in capability_ports:
        return "Redirect destination port is outside the authorized scope."

    return None


def analyze_http(
    decision: AuthorizationCapability | AuthorizationDecision | None,
    policy: ScopePolicy,
    *,
    port: int = HTTP_PORT,
    path: str = "/",
    timeout: int = DEFAULT_TIMEOUT,
    max_bytes: int = MAX_RESPONSE_BYTES,
    max_redirects: int = MAX_REDIRECTS,
):
    """Analyse HTTP security headers for one authorized target."""

    try:
        authoritative_policy = current_authoritative_policy()
        authorized_ports = (port, TLS_PORT) if port != TLS_PORT else (TLS_PORT,)

        addresses, requested_host = pinned_execution_targets(
            decision,
            authoritative_policy,
            module="http",
            ports=authorized_ports,
        )
    except ExecutionAuthorizationError:
        return {
            "success": False,
            "error": "A valid target authorization is required.",
        }

    if len(addresses) != 1:
        return {
            "success": False,
            "error": "HTTP analysis requires exactly one authorized address.",
        }

    with SocketDeadline(timeout) as deadline:
        return _collect_http(decision, authoritative_policy, port, path, max_bytes, max_redirects,
                             requested_host, addresses[0], deadline)


def _collect_http(decision, authoritative_policy, port, path, max_bytes, max_redirects, requested_host, pinned_ip, deadline):
    capability = getattr(decision, "capability", decision)
    capability_ports = getattr(capability, "ports", ())
    scheme = "https" if port in {443, TLS_PORT} else "http"
    display_host = _url_host(requested_host)
    display_url = f"{scheme}://{display_host}:{port}{path if path.startswith('/') else '/' + path}"
    current_url = display_url
    redirects: list[dict[str, Any]] = []
    visited: set[str] = {current_url}
    redirect_loop = False
    response = None
    error: str | None = None
    def connect_url(url: str) -> str:
        parsed = urllib.parse.urlsplit(url)
        request_port = parsed.port or (443 if parsed.scheme == "https" else 80)
        pinned_execution_targets(
            decision, current_authoritative_policy(), module="http", ports=(request_port,)
        )
        netloc = f"{_url_host(pinned_ip)}:{request_port}"
        return urllib.parse.urlunsplit((parsed.scheme, netloc, parsed.path or "/", parsed.query, ""))

    def host_header(url: str) -> str:
        parsed = urllib.parse.urlsplit(url)
        default_port = 443 if parsed.scheme == "https" else 80
        return display_host if parsed.port in {None, default_port} else f"{display_host}:{parsed.port}"

    opener = urllib.request.build_opener(
        urllib.request.ProxyHandler({}),
        _NoRedirectHandler,
        _DeadlineHTTPHandler(deadline),
        _PinnedHTTPSHandler(requested_host, deadline),
    )

    # Each GET owns a fresh set of response fields, even if validation or
    # opening the connection fails before any response arrives.
    last_request_url = None
    hop_response = {}
    for hop in range(max_redirects + 1):
        hop_response = {}
        destination_error = _validate_destination(
            current_url,
            requested_host,
            pinned_ip,
            tuple(authoritative_policy.allowed_ports),
            tuple(capability_ports or ()),
        )

        if destination_error:
            error = destination_error
            break

        try:
            request = urllib.request.Request(
                connect_url(current_url),
                method="GET",
                headers={
                    "Host": host_header(current_url),
                    "User-Agent": "WebRecon/1.0",
                    "Accept": "*/*",
                    "Connection": "close",
                },
            )

            try:
                last_request_url = current_url
                response = opener.open(request, timeout=deadline.remaining())
            except urllib.error.HTTPError as http_error:
                response = http_error

            deadline.remaining()
            if sum(len(name) + len(value) for name, value in response.headers.items()) > MAX_HEADER_BYTES:
                error = "HTTP response headers exceeded the configured limit."
                break
            status_code = getattr(response, "status", None) or getattr(response, "code", None)
            reason = getattr(response, "reason", None)
            headers = _collect_headers(response.headers)
            security_headers = _collect_security_headers(response.headers)
            cookies = [
                _parse_cookie(value)
                for value in (response.headers.get_all("Set-Cookie") or [])
            ]

            hop_response = {
                "response_url": current_url, "status_code": status_code, "reason": reason,
                "headers": headers, "security_headers": security_headers, "cookies": cookies,
                "server": security_headers["Server"],
                "powered_by": security_headers["X-Powered-By"],
            }
            body = response.read(max_bytes + 1)
            hop_response.update(response_bytes_read=len(body), truncated=len(body) > max_bytes)

            deadline.remaining()
            redirect_location = response.headers.get("Location")

            if status_code in {301, 302, 303, 307, 308} and redirect_location:
                next_url = urllib.parse.urljoin(current_url, redirect_location)
                redirects.append({
                    "source_url": current_url, "status_code": status_code,
                    "location": redirect_location, "url": next_url,
                })
                if next_url in visited:
                    redirect_loop = True
                    break
                if hop == max_redirects:
                    error = "HTTP redirect limit reached."
                    break
                visited.add(next_url)
                current_url = next_url
                continue

            break

        except Exception as exc:
            error = _safe_collection_error(exc, deadline)
            break
        finally:
            if response is not None:
                response.close()
                response = None
            deadline.release_socket()

    # OPTIONS probe for permitted methods.
    allowed_methods: list[str] | None = None
    options_status: int | None = None
    options_allow = None

    options_attempted = error is None and not redirect_loop
    if options_attempted:
        options_response = None
        try:
            options_request = urllib.request.Request(
                connect_url(current_url),
                method="OPTIONS",
                headers={
                    "Host": host_header(current_url),
                    "User-Agent": "WebRecon/1.0",
                    "Accept": "*/*",
                    "Connection": "close",
                },
            )

            try:
                options_response = opener.open(options_request, timeout=deadline.remaining())
            except urllib.error.HTTPError as http_error:
                options_response = http_error

            deadline.remaining()
            if sum(len(name) + len(value) for name, value in options_response.headers.items()) <= MAX_HEADER_BYTES:
                options_status = getattr(options_response, "status", None) or getattr(options_response, "code", None)
                options_allow = _allow_header(options_response.headers)
                if options_status is not None and 200 <= options_status < 300 and options_allow is not None:
                    allowed_methods = [method.strip(" \t") for method in options_allow.split(",") if method.strip(" \t")]
        except Exception:
            pass  # OPTIONS is supplementary evidence.
        finally:
            if options_response is not None:
                options_response.close()
            deadline.release_socket()

    return {
        "success": error is None,
        "error": error,
        "target": requested_host,
        "destination_ip": pinned_ip,
        "port": port,
        "scheme": scheme,
        "initial_url": display_url,
        "final_url": current_url,
        "last_request_url": last_request_url,
        **hop_response,
        "redirects": redirects,
        "redirect_count": len(redirects),
        "redirect_loop": redirect_loop,
        "options_attempted": options_attempted,
        "options_allow": options_allow,
        "allowed_methods": allowed_methods,
        "options_status": options_status,
        "collection_error": error,
    }


def _safe_collection_error(error, deadline) -> str:
    try:
        deadline.remaining()
    except TimeoutError:
        return "HTTP collection timed out."
    reason = error.reason if isinstance(error, urllib.error.URLError) else error
    if isinstance(reason, TimeoutError):
        return "HTTP collection timed out."
    if isinstance(reason, ExecutionAuthorizationError):
        return "HTTP target authorization expired or changed."
    if isinstance(reason, ConnectionRefusedError):
        return "The authorized HTTP endpoint refused the connection."
    if isinstance(reason, ssl.SSLError):
        return "Could not negotiate HTTPS with the authorized endpoint."
    if isinstance(reason, (http.client.HTTPException, ValueError)):
        return "The HTTP endpoint returned an invalid response or redirect."
    return "Could not collect a response from the authorized HTTP endpoint."
