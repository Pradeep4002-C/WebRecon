"""Request boundary for one trusted WebRecon workspace."""

from __future__ import annotations

import hmac
import ipaddress

from flask import jsonify, request
from werkzeug.exceptions import HTTPException

from config import REQUEST_BODY_LIMIT, REQUEST_QUERY_LIMIT, load_workspace_access, parse_web_origin

CONTENT_SECURITY_POLICY = (
    "default-src 'none'; script-src 'self'; script-src-attr 'none'; "
    "style-src 'self' 'unsafe-inline'; img-src 'self'; connect-src 'self'; "
    "base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
)
_SAFE_API_ERRORS = {
    400: "Invalid request.",
    404: "Resource not found.",
    405: "Method not allowed.",
    413: "Request body is too large.",
    414: "Request URL is too long.",
    415: "Unsupported request media type.",
    500: "The request could not be completed.",
}


def _api_error(status: int, message: str):
    response = jsonify(success=False, error=message)
    response.status_code = status
    return response


def _loopback(address: str | None) -> bool:
    try:
        ip = ipaddress.ip_address(address)
    except ValueError:
        return False
    mapped = getattr(ip, "ipv4_mapped", None)
    return (mapped or ip).is_loopback


def install_web_access(app) -> None:
    origin, key = load_workspace_access()
    app.config.update(MAX_CONTENT_LENGTH=REQUEST_BODY_LIMIT,
                      WEBRECON_WORKSPACE_ORIGIN=origin, WEBRECON_WORKSPACE_KEY=key)

    @app.before_request
    def enforce_workspace():
        try:
            request_origin = parse_web_origin(f"{request.scheme}://{request.host}")
        except ValueError:
            return _api_error(400, "Invalid request host.")
        origin = app.config["WEBRECON_WORKSPACE_ORIGIN"]
        if origin is None:
            host = request_origin[1]
            if (host != "localhost" and not _loopback(host)) or not _loopback(request.remote_addr):
                return _api_error(403, "The workspace is limited to local access.")
        elif request_origin != origin:
            return _api_error(403, "The request is outside the configured workspace origin.")

        if not (request.path.startswith("/api/") or request.path == "/"):
            return None

        origin_header = request.headers.get("Origin")
        fetch_site = request.headers.get("Sec-Fetch-Site")
        if origin_header is not None or fetch_site is not None:
            try:
                same_origin = origin_header is None or parse_web_origin(origin_header) == request_origin
            except ValueError:
                same_origin = False
            if not same_origin or fetch_site not in {None, "same-origin", "none"}:
                return _api_error(403, "Cross-origin workspace requests are denied.")

        # The dashboard opts in with a non-safelisted header. Native local
        # clients can continue using JSON when no browser context is present.
        if (request.method == "POST" and (origin_header is not None or fetch_site is not None)
            and request.headers.get("X-WebRecon-Request") != "1"):
            return _api_error(403, "Browser request verification is required.")
        if request.headers.get("Access-Control-Request-Method") is not None:
            return _api_error(403, "Cross-origin workspace requests are denied.")

        key = app.config["WEBRECON_WORKSPACE_KEY"]
        if key is not None:
            auth = request.authorization
            password = auth.password if auth is not None and auth.type == "basic" and auth.username == "operator" else None
            if not isinstance(password, str) or not password.isascii() or not hmac.compare_digest(password, key):
                response = _api_error(401, "Workspace credentials are required.")
                response.headers["WWW-Authenticate"] = 'Basic realm="WebRecon", charset="UTF-8"'
                return response

        if len(request.query_string) > REQUEST_QUERY_LIMIT:
            return _api_error(414, _SAFE_API_ERRORS[414])
        if request.content_length is not None and request.content_length > app.config["MAX_CONTENT_LENGTH"]:
            return _api_error(413, _SAFE_API_ERRORS[413])
        return None

    @app.after_request
    def secure_response(response):
        response.headers["Content-Security-Policy"] = CONTENT_SECURITY_POLICY
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "no-referrer"
        if request.path.startswith("/api/") or request.path == "/":
            response.headers["Cache-Control"] = "no-store"
        return response

    @app.errorhandler(HTTPException)
    def safe_api_exception(error):
        if not request.path.startswith("/api/"):
            return error
        response = error.get_response()
        response.set_data(app.json.dumps({"success": False, "error": _SAFE_API_ERRORS.get(error.code, "Request rejected.")}))
        response.mimetype = "application/json"
        return response
