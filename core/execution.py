"""Fail-closed authorization checks for network-executing modules.

Security notes:
- Manager identity is process-local and can be spoofed by in-process code.
- Generation and fingerprint checks are enforced, but check-to-use races with
  socket.connect() and subprocess.Popen() remain OS-level limitations.
"""

from __future__ import annotations

import io
import math
import os
import selectors
import threading
import signal
import subprocess
import time
from collections.abc import Sequence

from core.authorization import pin_is_valid, policy_fingerprint
from core.policy_manager import (
    PolicyUnavailableError,
    get_policy_manager,
)
from core.subprocess_utils import (
    build_subprocess_environment,
    resolve_executable,
)
from models import (
    AuthorizationCapability,
    AuthorizationDecision,
    ScopePolicy,
    _is_issued_authorization_capability,
)

_MAX_SUBPROCESS_OUTPUT_BYTES = 1_000_000


def _subprocess_output_exceeds_limit(
    stdout: object,
    stderr: object,
) -> bool:
    total = 0

    for output in (stdout, stderr):
        if isinstance(output, (str, bytes, bytearray)):
            total += len(output)
        elif output is not None:
            total += len(str(output))

    return total > _MAX_SUBPROCESS_OUTPUT_BYTES


class _PipeOutput:
    """Read POSIX child pipes incrementally with one shared output budget."""

    def __init__(self, process, data):
        self.output = {"stdout": bytearray(), "stderr": bytearray()}
        self.encoding = {
            name: (getattr(process, name).encoding, getattr(process, name).errors)
            if isinstance(getattr(process, name), io.TextIOBase) else None
            for name in self.output
        }
        self.input = data.encode(process.stdin.encoding, process.stdin.errors) if isinstance(data, str) else data
        self.input_offset = 0

    def collect(self, process, timeout):
        deadline = None if timeout is None else time.monotonic() + timeout

        def remaining():
            if deadline is None:
                return None
            left = deadline - time.monotonic()
            if left <= 0:
                raise subprocess.TimeoutExpired(process.args, timeout)
            return left

        with selectors.DefaultSelector() as selector:
            for name in self.output:
                stream = getattr(process, name)
                if not stream.closed:
                    selector.register(stream, selectors.EVENT_READ, name)
            if process.stdin is not None and not process.stdin.closed:
                if self.input:
                    selector.register(process.stdin, selectors.EVENT_WRITE, "stdin")
                else:
                    process.stdin.close()

            while selector.get_map():
                for key, _ in selector.select(remaining()):
                    if key.data == "stdin":
                        try:
                            # PIPE_BUF-sized writes remain bounded after a writable notification.
                            size = os.write(key.fd, self.input[self.input_offset:self.input_offset + 512])
                        except BrokenPipeError:
                            size = len(self.input) - self.input_offset
                        self.input_offset += size
                        if self.input_offset < len(self.input):
                            continue
                    else:
                        chunk = os.read(key.fd, 65536)
                        if chunk:
                            size = sum(len(value) for value in self.output.values()) + len(chunk)
                            if size > _MAX_SUBPROCESS_OUTPUT_BYTES:
                                raise ExecutionAuthorizationError("Subprocess output exceeded the configured limit.")
                            self.output[key.data].extend(chunk)
                            continue
                    selector.unregister(key.fileobj)
                    key.fileobj.close()

        process.wait(timeout=remaining())
        return tuple(self._decode(name) for name in self.output)

    def _decode(self, name):
        data = bytes(self.output[name])
        encoding = self.encoding[name]
        return data.decode(*encoding).replace("\r\n", "\n").replace("\r", "\n") if encoding else data


def _incremental_pipes(process) -> bool:
    return os.name == "posix" and all(isinstance(getattr(process, name, None), io.IOBase)
                                     for name in ("stdout", "stderr"))


def _bounded_communicate(
    process: object,
    *,
    input: str | bytes | None = None,
    timeout: float | None = None,
    revocation_check: Callable[[], None] | None = None,
) -> tuple[object, object]:
    """Read within the supervision interval and retain partial pipe state."""
    if _incremental_pipes(process):
        output = getattr(process, "_webrecon_pipe_output", None)
        if output is None:
            output = process._webrecon_pipe_output = _PipeOutput(process, input)
        stdout, stderr = output.collect(process, timeout)
    else:
        try:
            stdout, stderr = process.communicate(input=input, timeout=timeout)
        except TypeError:
            stdout, stderr = process.communicate(timeout=timeout)
        if _subprocess_output_exceeds_limit(stdout, stderr):
            raise ExecutionAuthorizationError("Subprocess output exceeded the configured limit.")

    if revocation_check is not None:
        revocation_check()
    return stdout, stderr


def run_authorized_subprocess(
    capability_or_decision: AuthorizationCapability | AuthorizationDecision | None,
    policy: ScopePolicy,
    *,
    module: str,
    ports: tuple[int, ...],
    args: Sequence[str],
    timeout: float,
    input: str | bytes | None = None,
    allow_cidr: bool = False,
) -> subprocess.CompletedProcess:
    """Run an authorized command while supervising its capability lifetime.

    The command is started in a private process session on POSIX and a new
    process group on Windows where supported. Authorization is checked before
    spawn and during bounded communicate intervals. A failed authorization or
    timeout terminates and reaps this process before raising.
    """

    if (
        type(timeout) not in {int, float}
        or isinstance(timeout, bool)
        or not math.isfinite(timeout)
        or timeout <= 0
    ):
        raise ValueError("Subprocess timeout must be positive and finite.")

    if isinstance(args, (str, bytes)):
        raise ValueError("Subprocess arguments must be a sequence of text values.")

    command = list(args)
    if not command or any(not isinstance(argument, str) for argument in command):
        raise ValueError("Subprocess arguments must be non-empty text values.")

    # ``policy`` is retained for API compatibility. Every execution check uses
    # the manager snapshot below, so a caller cannot keep a stale policy alive.
    creation_options, isolated_session = _process_creation_options()
    process: subprocess.Popen | None = None
    communicate_input = input
    deadline = time.monotonic() + float(timeout)

    try:
        # This is deliberately immediately before Popen. It also validates
        # the operation's module and ports, not only target pin and TTL.
        authoritative_policy = current_authoritative_policy()
        pinned_execution_targets(
            capability_or_decision,
            authoritative_policy,
            module=module,
            ports=ports,
            allow_cidr=allow_cidr,
        )
        capability_remaining_seconds(
            capability_or_decision,
            authoritative_policy,
        )

        process = subprocess.Popen(
            command,
            stdin=subprocess.PIPE if input is not None else None,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            shell=False,
            text=True,
            env=build_subprocess_environment(),
            **creation_options,
        )

        def _revocation_check() -> None:
            current_policy = current_authoritative_policy()
            pinned_execution_targets(
                capability_or_decision,
                current_policy,
                module=module,
                ports=ports,
                allow_cidr=allow_cidr,
            )
            capability_remaining_seconds(
                capability_or_decision,
                current_policy,
            )

        while True:
            # Revalidate identity, expiration, policy fingerprint, module,
            # ports, and target scope while the child is still running.
            authoritative_policy = current_authoritative_policy()
            pinned_execution_targets(
                capability_or_decision,
                authoritative_policy,
                module=module,
                ports=ports,
                allow_cidr=allow_cidr,
            )
            capability_remaining_seconds(
                capability_or_decision,
                authoritative_policy,
            )

            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise subprocess.TimeoutExpired(command, timeout)

            if process.poll() is not None:
                stdout, stderr = _bounded_communicate(
                    process,
                    input=communicate_input,
                    timeout=remaining,
                    revocation_check=_revocation_check,
                )
                return subprocess.CompletedProcess(
                    command,
                    process.returncode,
                    stdout,
                    stderr,
                )

            try:
                stdout, stderr = _bounded_communicate(
                    process,
                    input=communicate_input,
                    timeout=min(_SUPERVISION_INTERVAL_SECONDS, remaining),
                    revocation_check=_revocation_check,
                )
                return subprocess.CompletedProcess(
                    command,
                    process.returncode,
                    stdout,
                    stderr,
                )
            except subprocess.TimeoutExpired:
                # The pipe reader retains partial output and pending stdin.
                communicate_input = None

    except ExecutionAuthorizationError:
        if process is not None:
            _terminate_and_reap_process(process, isolated_session)
        raise
    except subprocess.TimeoutExpired:
        if process is not None:
            _terminate_and_reap_process(process, isolated_session)
        raise
    except BaseException:
        if process is not None:
            _terminate_and_reap_process(process, isolated_session)
        raise


def pinned_execution_targets(
    capability_or_decision: AuthorizationCapability | AuthorizationDecision | None,
    policy: ScopePolicy,
    *,
    module: str,
    ports: tuple[int, ...],
    allow_cidr: bool = False,
) -> tuple[tuple[str, ...], str]:
    """Validate a decision immediately before network activity.

    Returned targets are literal IP addresses (or one authorized CIDR for
    Nmap). The second value is the original requested name, which callers may
    use only for protocol metadata such as HTTP Host or TLS SNI.
    """

    if isinstance(capability_or_decision, AuthorizationCapability):
        capability = capability_or_decision
    elif (
        isinstance(capability_or_decision, AuthorizationDecision)
        and capability_or_decision.allowed
        and capability_or_decision.capability is not None
    ):
        capability = capability_or_decision.capability
        if capability_or_decision.pinned != capability.pinned:
            raise ExecutionAuthorizationError("A valid authorization is required.")
    else:
        raise ExecutionAuthorizationError("A valid authorization is required.")

    if not _is_issued_authorization_capability(capability):
        raise ExecutionAuthorizationError("A valid authorization is required.")

    _capability_generation = getattr(capability, "policy_generation", None)
    if _capability_generation is None:
        _capability_generation = getattr(capability, "generation", None)
    if _capability_generation is not None:
        try:
            _manager_generation = get_policy_manager().current().generation
        except Exception as error:
            raise ExecutionAuthorizationError(
                "Authoritative policy is unavailable."
            ) from error
        if _manager_generation != _capability_generation:
            raise ExecutionAuthorizationError(
                "Authorization has expired or changed."
            )

    _capability_manager = _capability_manager_id(capability)
    if _capability_manager is None:
        raise ExecutionAuthorizationError("A valid authorization is required.")

    try:
        _execution_manager = get_policy_manager()
        _execution_manager_id = _manager_identity(_execution_manager)
    except Exception as error:
        raise ExecutionAuthorizationError(
            "Authoritative policy is unavailable."
        ) from error

    if _execution_manager_id != _capability_manager:
        raise ExecutionAuthorizationError(
            "Authorization has expired or changed."
        )

    if not isinstance(policy, ScopePolicy):
        raise ExecutionAuthorizationError("A valid authorization is required.")
    if not isinstance(module, str) or module not in policy.allowed_modules:
        raise ExecutionAuthorizationError("Operation is not authorized.")
    if module not in capability.modules:
        raise ExecutionAuthorizationError("Operation is not authorized.")
    if isinstance(ports, (str, bytes)):
        raise ExecutionAuthorizationError("Operation is not authorized.")
    try:
        requested_ports = tuple(ports)
    except TypeError as error:
        raise ExecutionAuthorizationError("Operation is not authorized.") from error
    if any(type(port) is not int for port in requested_ports):
        raise ExecutionAuthorizationError("Operation is not authorized.")
    if any(
        port not in policy.allowed_ports or port not in capability.ports
        for port in requested_ports
    ):
        raise ExecutionAuthorizationError("Operation is not authorized.")
    if any(
        module_name not in policy.allowed_modules
        for module_name in capability.modules
    ):
        raise ExecutionAuthorizationError("Operation is not authorized.")
    if capability.policy_fingerprint != policy_fingerprint(policy):
        raise ExecutionAuthorizationError("Authorization has expired or changed.")
    if not pin_is_valid(capability.pinned, policy):
        raise ExecutionAuthorizationError("Authorization has expired or changed.")

    pin = capability.pinned
    if pin.network is not None:
        if not allow_cidr:
            raise ExecutionAuthorizationError("This operation requires one host.")
        return (str(pin.network),), pin.requested.normalized

    if not pin.addresses:
        raise ExecutionAuthorizationError("Authorization pin has no addresses.")

    return pin.addresses, pin.requested.normalized


def capability_remaining_seconds(
    capability_or_decision: AuthorizationCapability | AuthorizationDecision | None,
    policy: ScopePolicy,
) -> float:
    """Return remaining capability lifetime after validating its pin."""

    if isinstance(capability_or_decision, AuthorizationCapability):
        capability = capability_or_decision
    elif (
        isinstance(capability_or_decision, AuthorizationDecision)
        and capability_or_decision.allowed
        and capability_or_decision.capability is not None
    ):
        capability = capability_or_decision.capability
        if capability_or_decision.pinned != capability.pinned:
            raise ExecutionAuthorizationError("A valid authorization is required.")
    else:
        raise ExecutionAuthorizationError("A valid authorization is required.")

    if not _is_issued_authorization_capability(capability):
        raise ExecutionAuthorizationError("A valid authorization is required.")

    _capability_generation = getattr(capability, "policy_generation", None)
    if _capability_generation is None:
        _capability_generation = getattr(capability, "generation", None)
    if _capability_generation is not None:
        try:
            _manager_generation = get_policy_manager().current().generation
        except Exception as error:
            raise ExecutionAuthorizationError(
                "Authoritative policy is unavailable."
            ) from error
        if _manager_generation != _capability_generation:
            raise ExecutionAuthorizationError(
                "Authorization has expired or changed."
            )

    _capability_manager = _capability_manager_id(capability)
    if _capability_manager is None:
        raise ExecutionAuthorizationError("A valid authorization is required.")

    try:
        _execution_manager = get_policy_manager()
        _execution_manager_id = _manager_identity(_execution_manager)
    except Exception as error:
        raise ExecutionAuthorizationError(
            "Authoritative policy is unavailable."
        ) from error

    if _execution_manager_id != _capability_manager:
        raise ExecutionAuthorizationError(
            "Authorization has expired or changed."
        )

    if not isinstance(policy, ScopePolicy):
        raise ExecutionAuthorizationError("A valid authorization is required.")
    if capability.policy_fingerprint != policy_fingerprint(policy):
        raise ExecutionAuthorizationError("Authorization has expired or changed.")
    if not pin_is_valid(capability.pinned, policy):
        raise ExecutionAuthorizationError("Authorization has expired or changed.")

    remaining = capability.expires_at - time.monotonic()
    if not math.isfinite(remaining) or remaining <= 0:
        raise ExecutionAuthorizationError("Authorization has expired or changed.")
    return remaining


_SUPERVISION_INTERVAL_SECONDS = 0.1


class ExecutionAuthorizationError(ValueError):
    """Raised when an execution authorization check fails."""


def current_authoritative_policy() -> ScopePolicy:
    """Return the current authoritative scope policy."""

    try:
        return get_policy_manager().current().policy
    except PolicyUnavailableError as error:
        raise ExecutionAuthorizationError("Authoritative policy is unavailable.") from error


def _capability_manager_id(capability: Any) -> str | None:
    for attribute in ("manager_id", "policy_manager_id", "policy_manager"):
        value = getattr(capability, attribute, None)

        if isinstance(value, str) and value:
            return value

    return None


def _manager_identity(manager: Any) -> str | None:
    for attribute in ("manager_id", "id", "identity", "instance_id"):
        value = getattr(manager, attribute, None)

        if isinstance(value, str) and value:
            return value

    return None


def _process_creation_options() -> tuple[dict[str, object], bool]:
    if os.name == "posix":
        return {"start_new_session": True}, True

    if os.name == "nt":
        creation_flags = getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)
        return {"creationflags": creation_flags}, bool(creation_flags)

    return {}, False


def _signal_supervised_process(process: object, signal_number: int, isolated_session: bool) -> None:
    process_id = getattr(process, "pid", None)

    if not isinstance(process_id, int):
        return

    if isolated_session and os.name == "posix":
        try:
            if os.getpgid(process_id) == process_id:
                os.killpg(process_id, signal_number)
                return
        except ProcessLookupError:
            return

    try:
        os.kill(process_id, signal_number)
    except ProcessLookupError:
        pass


def _terminate_and_reap_process(process: object, isolated_session: bool) -> None:
    """Terminate and reap a supervised process."""

    process_id = getattr(process, "pid", None)

    try:
        if isolated_session and os.name == "posix" and isinstance(process_id, int):
            try:
                if os.getpgid(process_id) == process_id:
                    os.killpg(process_id, signal.SIGTERM)
                else:
                    process.terminate()
            except ProcessLookupError:
                process.terminate()
        else:
            process.terminate()
    except Exception:
        pass

    try:
        process.wait(timeout=2.0)
    except Exception:
        try:
            if isolated_session and os.name == "posix" and isinstance(process_id, int):
                try:
                    if os.getpgid(process_id) == process_id:
                        os.killpg(process_id, signal.SIGKILL)
                    else:
                        process.kill()
                except ProcessLookupError:
                    process.kill()
            else:
                process.kill()
        except Exception:
            pass

        try:
            process.wait(timeout=2.0)
        except Exception:
            pass

    for stream_name in ("stdout", "stderr", "stdin"):
        stream = getattr(process, stream_name, None)

        if stream is not None:
            try:
                stream.close()
            except Exception:
                pass


def _signal_supervised_process(process: object, signal_number: int, isolated_session: bool) -> None:
    process_id = getattr(process, "pid", None)

    if not isinstance(process_id, int):
        return

    if isolated_session and os.name == "posix":
        try:
            if os.getpgid(process_id) == process_id:
                os.killpg(process_id, signal_number)
                return
        except ProcessLookupError:
            return

    try:
        os.kill(process_id, signal_number)
    except ProcessLookupError:
        pass


