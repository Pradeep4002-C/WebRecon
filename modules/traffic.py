"""Traffic capture helpers.

Security notes:
- Process cleanup is best-effort; unkillable children may not be reaped.
- socket.connect() and TShark launch remain check-to-use races.
"""

import subprocess
import time
import socket
import ssl
import http.client
import ipaddress
import math

from config import HTTP_PORT, TLS_PORT, WEB_PROBE_PORTS

import core.execution as _core_execution

from core.execution import (
    ExecutionAuthorizationError,
    capability_remaining_seconds,
    current_authoritative_policy,
    pinned_execution_targets,
)
from core.net_deadline import SocketDeadline
from core.policy_manager import get_policy_manager
from core.subprocess_utils import (
    build_subprocess_environment as _build_subprocess_environment_impl,
    resolve_executable as _resolve_executable_impl,
)


def resolve_executable(name: str):
    resolver = getattr(_core_execution, "resolve_executable", None)
    if callable(resolver):
        return resolver(name)
    return _resolve_executable_impl(name)


def build_subprocess_environment():
    builder = getattr(_core_execution, "build_subprocess_environment", None)
    if callable(builder):
        return builder()
    return _build_subprocess_environment_impl()


def _process_creation_options():
    factory = getattr(_core_execution, "_process_creation_options", None)
    if callable(factory):
        return factory()
    return _core_execution._process_creation_options()


def _bounded_communicate(process, **kwargs):
    collector = getattr(_core_execution, "_bounded_communicate", None)
    if callable(collector):
        return collector(process, **kwargs)
    return _core_execution._bounded_communicate(process, **kwargs)


def _subprocess_output_exceeds_limit(stdout, stderr):
    checker = getattr(
        _core_execution,
        "_subprocess_output_exceeds_limit",
        None,
    )
    if callable(checker):
        return checker(stdout, stderr)
    return False
from models import AuthorizationCapability, AuthorizationDecision, ScopePolicy


def _open_pinned_socket(
    capability: AuthorizationCapability | AuthorizationDecision | None,
    policy: ScopePolicy,
    pinned_ip: str,
    requested_host: str,
    port: int,
    timeout: float,
) -> socket.socket:
    """Open a socket only after validating its operation capability."""

    _validate_connection(
        capability,
        policy,
        pinned_ip,
        requested_host,
        port,
    )

    address = ipaddress.ip_address(pinned_ip)
    family = socket.AF_INET if address.version == 4 else socket.AF_INET6
    endpoint = (pinned_ip, port)
    if family == socket.AF_INET6:
        endpoint = (pinned_ip, port, 0, 0)

    connection = socket.socket(family, socket.SOCK_STREAM)
    try:
        connection.settimeout(timeout)
        connection.connect(endpoint)
    except Exception:
        try:
            connection.close()
        except Exception:
            pass
        raise
    return connection


class _PinnedHTTPConnection(http.client.HTTPConnection):
    def __init__(
        self,
        pinned_ip: str,
        requested_host: str,
        port: int,
        capability: AuthorizationCapability | AuthorizationDecision | None,
        policy: ScopePolicy,
        deadline: SocketDeadline,
    ) -> None:
        super().__init__(requested_host, port=port, timeout=3)
        self._pinned_ip = pinned_ip
        self._capability = capability
        self._policy = policy
        self._deadline = deadline

    def connect(self) -> None:
        self.sock = _open_pinned_socket(
            self._capability,
            self._policy,
            self._pinned_ip,
            self.host,
            self.port,
            self._deadline.remaining(),
        )

        self._deadline.track(self.sock)


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    def __init__(
        self,
        pinned_ip: str,
        requested_host: str,
        port: int,
        context: ssl.SSLContext,
        capability: AuthorizationCapability | AuthorizationDecision | None,
        policy: ScopePolicy,
        deadline: SocketDeadline,
    ) -> None:
        super().__init__(requested_host, port=port, timeout=3, context=context)
        self._pinned_ip = pinned_ip
        self._capability = capability
        self._policy = policy
        self._deadline = deadline

    def connect(self) -> None:
        connection = _open_pinned_socket(
            self._capability,
            self._policy,
            self._pinned_ip,
            self.host,
            self.port,
            self._deadline.remaining(),
        )
        try:
            self._deadline.track(connection)
            self.sock = self._context.wrap_socket(connection, server_hostname=self.host)
        except BaseException:
            connection.close()
            raise


def _send_http_request(
    capability: AuthorizationCapability | AuthorizationDecision | None,
    policy: ScopePolicy,
    pinned_ip: str,
    requested_host: str,
    port: int,
    *,
    secure: bool,
) -> None:
    # Validate before constructing a connection and again inside connect().
    _validate_connection(capability, policy, pinned_ip, requested_host, port)

    with SocketDeadline(3) as deadline:
        if secure:
            connection = _PinnedHTTPSConnection(
                pinned_ip, requested_host, port, ssl._create_unverified_context(), capability, policy, deadline
            )
        else:
            connection = _PinnedHTTPConnection(pinned_ip, requested_host, port, capability, policy, deadline)

        try:
            host = f"[{requested_host}]" if ":" in requested_host else requested_host
            default_port = 443 if secure else 80
            authority = host if port == default_port else f"{host}:{port}"
            connection.request("GET", "/", headers={"Host": authority})
            with connection.getresponse() as response:
                response.read(65536)
                deadline.remaining()
        finally:
            connection.close()


def _candidate_policies(policy: ScopePolicy) -> list[ScopePolicy]:
    """Return caller and authoritative policies, failing closed if unavailable."""

    candidates = [policy]
    authoritative = current_authoritative_policy()
    if authoritative is not policy:
        candidates.append(authoritative)
    return candidates


def _validate_connection(
    capability: AuthorizationCapability | AuthorizationDecision | None,
    policy: ScopePolicy,
    pinned_ip: str,
    requested_host: str,
    port: int,
) -> None:
    """Revalidate the exact socket endpoint immediately before connecting."""

    for candidate in _candidate_policies(policy):
        addresses, authorized_host = pinned_execution_targets(
            capability,
            candidate,
            module="traffic",
            ports=(port,),
        )
        if pinned_ip not in addresses or requested_host != authorized_host:
            raise ExecutionAuthorizationError(
                "Connection endpoint is not authorized."
            )


def _cleanup_process(process: object) -> bool:
    """Best-effort terminate and reap a child without masking an error.

    Returns True only when the process appears to have been reaped or was
    already clean. A False result means the handle should be retained for a
    later retry where possible.
    """

    if process is None:
        return True

    if getattr(process, "_webrecon_cleaned", False):
        return True

    running = True
    try:
        poll = getattr(process, "poll", None)
        running = not callable(poll) or poll() is None
    except Exception:
        # If status cannot be read, assume the child may still be running.
        running = True

    if running:
        try:
            terminate = getattr(process, "terminate", None)
            if callable(terminate):
                terminate()
        except Exception:
            pass

        wait = getattr(process, "wait", None)
        if callable(wait):
            try:
                wait(timeout=2)
            except subprocess.TimeoutExpired:
                try:
                    kill = getattr(process, "kill", None)
                    if callable(kill):
                        kill()
                except Exception:
                    pass
                try:
                    wait(timeout=2)
                except Exception:
                    pass
            except Exception:
                # A failed graceful wait should not prevent a kill/reap try.
                try:
                    kill = getattr(process, "kill", None)
                    if callable(kill):
                        kill()
                except Exception:
                    pass
                try:
                    wait(timeout=2)
                except Exception:
                    pass

    communicate = getattr(process, "communicate", None)
    if _core_execution._incremental_pipes(process):
        for stream in (process.stdout, process.stderr):
            stream.close()
    elif callable(communicate):
        try:
            communicate(timeout=0.1)
        except Exception:
            pass

    # Mark the process cleaned only when it appears to have exited. A failed
    # cleanup leaves the marker unset so callers can retry.
    cleaned = False
    try:
        poll = getattr(process, "poll", None)
        cleaned = not callable(poll) or poll() is not None
        if cleaned:
            setattr(process, "_webrecon_cleaned", True)
    except Exception:
        cleaned = False

    return cleaned


def _wait_with_authorization(
    process: object,
    capability: AuthorizationCapability | AuthorizationDecision | None,
    policy: ScopePolicy,
    seconds: float,
) -> str | None:
    """Wait while polling capability validity; return a failure reason."""

    deadline = time.monotonic() + max(0.0, seconds)
    while True:
        poll = getattr(process, "poll", None)
        if callable(poll) and poll() is not None:
            return None

        try:
            for candidate in _candidate_policies(policy):
                capability_remaining_seconds(capability, candidate)
        except ExecutionAuthorizationError:
            _cleanup_process(process)
            return "Target authorization expired during traffic capture."

        remaining_values = [
            capability_remaining_seconds(capability, candidate)
            for candidate in _candidate_policies(policy)
        ]
        remaining_capability = min(remaining_values) if remaining_values else 0.0
        remaining_wait = min(0.1, remaining_capability, deadline - time.monotonic())
        if remaining_wait <= 0:
            return None

        wait = getattr(process, "wait", None)
        if not callable(wait):
            time.sleep(remaining_wait)
            continue

        try:
            if _core_execution._incremental_pipes(process):
                _bounded_communicate(process, timeout=remaining_wait)
            else:
                wait(timeout=remaining_wait)
            return None
        except ExecutionAuthorizationError:
            _cleanup_process(process)
            return "Traffic capture output exceeded the configured limit."
        except subprocess.TimeoutExpired:
            continue


def capture_traffic(
    capability: AuthorizationCapability | AuthorizationDecision | None,
    policy: ScopePolicy,
    *,
    duration: int = 8,
):
    """Capture and generate traffic only for the current authorization pin."""

    if (
        type(duration) not in {int, float}
        or isinstance(duration, bool)
        or not math.isfinite(duration)
        or duration <= 0
    ):
        return {"success": False, "error": "Invalid capture duration."}

    try:
        addresses = None
        requested_host = None
        for candidate in _candidate_policies(policy):
            candidate_addresses, candidate_host = pinned_execution_targets(
                capability,
                candidate,
                module="traffic",
                ports=WEB_PROBE_PORTS,
            )
            if addresses is None:
                addresses = candidate_addresses
                requested_host = candidate_host
    except ExecutionAuthorizationError:
        return {
            "success": False,
            "error": "A valid target authorization is required.",
        }

    process = None

    try:
        try:
            remaining = None
            for candidate in _candidate_policies(policy):
                candidate_remaining = capability_remaining_seconds(
                    capability,
                    candidate,
                )
                if remaining is None or candidate_remaining < remaining:
                    remaining = candidate_remaining
        except ExecutionAuthorizationError:
            return {
                "success": False,
                "error": "A valid target authorization is required.",
            }

        capture_duration = min(float(duration), remaining)
        if capture_duration <= 0:
            return {
                "success": False,
                "error": "Target authorization has expired.",
            }

        tshark_path = resolve_executable("tshark")
        if tshark_path is None:
            return {"success": False, "error": "TShark is not installed."}

        target_filter = " or ".join(f"host {address}" for address in addresses)
        port_filter = " or ".join(f"port {port}" for port in WEB_PROBE_PORTS)
        command = [
            tshark_path,
            "-i", "any",
            "-p",
            "-f", f"({target_filter}) and tcp and ({port_filter})",
            "-a", f"duration:{capture_duration:.3f}",
            "-T", "fields",
            "-E", "separator=/t",
            "-e", "frame.number",
            "-e", "ip.src",
            "-e", "ipv6.src",
            "-e", "ip.dst",
            "-e", "ipv6.dst",
            "-e", "tcp.srcport",
            "-e", "tcp.dstport",
            "-e", "udp.srcport",
            "-e", "udp.dstport",
            "-e", "_ws.col.Protocol",
            "-e", "_ws.col.Info"
        ]

        # The capture process itself is network-facing. Revalidate after
        # constructing its address filter and immediately before spawning it.
        try:
            for candidate in _candidate_policies(policy):
                pinned_execution_targets(
                    capability,
                    candidate,
                    module="traffic",
                    ports=WEB_PROBE_PORTS,
                )
        except ExecutionAuthorizationError:
            return {
                "success": False,
                "error": "A valid target authorization is required.",
            }
        creation_options, _isolated_session = _process_creation_options()
        process = subprocess.Popen(
            command,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            shell=False,
            text=True,
            env=build_subprocess_environment(),
            **creation_options,
        )
        try:
            process._webrecon_isolated_session = _isolated_session
        except Exception:
            pass

        expiry_error = _wait_with_authorization(
            process,
            capability,
            policy,
            min(1.0, capture_duration),
        )
        if expiry_error:
            # _wait_with_authorization has already attempted cleanup. Retry here
            # if needed, but retain the handle when cleanup did not succeed.
            if _cleanup_process(process):
                process = None
            return {"success": False, "error": expiry_error}

        revoked = False
        for pinned_ip in addresses:
            if revoked:
                break

            for _ in range(2):
                if revoked:
                    break
                try:
                    # Validate directly before each outbound connection.
                    pinned_execution_targets(
                        capability,
                        policy,
                        module="traffic",
                        ports=(HTTP_PORT,),
                    )
                    _send_http_request(
                        capability,
                        policy,
                        pinned_ip,
                        requested_host,
                        HTTP_PORT,
                        secure=False,
                    )
                except ExecutionAuthorizationError:
                    revoked = True
                    break
                except (OSError, http.client.HTTPException):
                    pass

            if revoked:
                break

            for _ in range(2):
                if revoked:
                    break
                try:
                    pinned_execution_targets(
                        capability,
                        policy,
                        module="traffic",
                        ports=(TLS_PORT,),
                    )
                    _send_http_request(
                        capability,
                        policy,
                        pinned_ip,
                        requested_host,
                        TLS_PORT,
                        secure=True,
                    )
                except ExecutionAuthorizationError:
                    revoked = True
                    break
                except (OSError, ssl.SSLError, http.client.HTTPException):
                    pass

            if revoked:
                break

        if revoked:
            cleaned = _cleanup_process(process)
            if cleaned:
                process = None
            return {
                "success": False,
                "error": "Target authorization expired during traffic capture.",
            }

        # Continue supervising the child until it exits. Authorization expiry
        # or policy changes terminate it before capture can continue.
        expiry_error = _wait_with_authorization(
            process,
            capability,
            policy,
            capture_duration + 10,
        )
        if expiry_error:
            # _wait_with_authorization has already attempted cleanup. Retry here
            # if needed, but retain the handle when cleanup did not succeed.
            if _cleanup_process(process):
                process = None
            return {"success": False, "error": expiry_error}

        def _revocation_check() -> None:
            for candidate in _candidate_policies(policy):
                capability_remaining_seconds(capability, candidate)

        try:
            output, errors = _bounded_communicate(
                process,
                timeout=capture_duration + 10,
                revocation_check=_revocation_check,
            )
        except ExecutionAuthorizationError:
            cleaned = _cleanup_process(process)
            if cleaned:
                process = None
            return {
                "success": False,
                "error": "Traffic capture output exceeded the configured limit.",
            }
        except subprocess.TimeoutExpired:
            cleaned = _cleanup_process(process)
            if cleaned:
                process = None
            return {
                "success": False,
                "error": "Traffic capture timed out.",
            }
        except Exception:
            cleaned = _cleanup_process(process)
            if cleaned:
                process = None
            return {
                "success": False,
                "error": "Traffic capture failed.",
            }
        process_returncode = process.returncode
        process = None

        packets = []
        http_requests = []
        http_responses = []
        dns_queries = []
        dns_responses = []

        counts = {
            "DNS": 0,
            "TCP": 0,
            "HTTP": 0,
            "HTTPS": 0
        }

        for line in output.splitlines():

            fields = line.split("\t")

            if len(fields) < 11:
                continue

            (
                number,
                ipv4_src,
                ipv6_src,
                ipv4_dst,
                ipv6_dst,
                tcp_src,
                tcp_dst,
                udp_src,
                udp_dst,
                protocol,
                info
            ) = fields[:11]

            protocol = protocol.strip().upper()
            info = info.strip()

            source = ipv4_src or ipv6_src or "Unknown"
            destination = ipv4_dst or ipv6_dst or "Unknown"

            # Count TCP packets
            if tcp_src or tcp_dst:
                counts["TCP"] += 1

            # Count actual TLS packets
            if protocol.startswith("TLS") or protocol == "SSL":
                counts["HTTPS"] += 1

            # DNS analysis
            if protocol == "DNS":

                counts["DNS"] += 1

                if "Standard query response" in info:
                    dns_responses.append(info)

                elif "Standard query" in info:
                    dns_queries.append(info)

            # HTTP analysis
            if protocol == "HTTP":

                counts["HTTP"] += 1

                if info.startswith(
                    ("GET ", "POST ", "PUT ", "DELETE ", "HEAD ")
                ):
                    http_requests.append(info)

                elif "HTTP/" in info:
                    http_responses.append(info)

            packets.append({
                "number": number,
                "source": source,
                "destination": destination,
                "protocol": protocol,
                "info": info
            })

        packet_count = len(packets)
        success = process_returncode == 0

        return {
            "success": success,
            "packet_count": packet_count,
            "protocol_counts": counts,
            "http_requests": http_requests,
            "http_responses": http_responses,
            "dns_queries": dns_queries,
            "dns_responses": dns_responses,
            "packets": packets,
            "output": output,
            "error": None if success else errors.strip() or f"TShark exited with status {process_returncode}."
        }

    except subprocess.TimeoutExpired:
        return {
            "success": False,
            "error": "Traffic capture timed out."
        }

    except FileNotFoundError:

        return {
            "success": False,
            "error": "TShark is not installed."
        }
    finally:
        _cleanup_process(process)
