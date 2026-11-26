"""Shared helpers for safe subprocess execution."""

from __future__ import annotations

import os
import shutil
from typing import Iterable


_TRUSTED_EXECUTABLE_DIRECTORIES = (
    "/usr/local/bin",
    "/usr/bin",
    "/bin",
    "/usr/sbin",
    "/sbin",
    "C:\\\\Windows\\\\System32",
    "C:\\\\Windows",
    "C:\\\\Program Files\\\\Wireshark",
)

_REQUIRED_ENVIRONMENT_KEYS = (
    "HOME",
    "LANG",
    "LC_ALL",
    "SYSTEMROOT",
    "WINDIR",
    "TEMP",
    "TMP",
)


def trusted_executable_directories() -> tuple[str, ...]:
    """Return the directories used for executable resolution."""

    return _TRUSTED_EXECUTABLE_DIRECTORIES


def resolve_executable(name: str) -> str | None:
    """Resolve an executable without trusting the caller's PATH."""

    if not isinstance(name, str) or not name:
        return None

    if os.path.basename(name) != name or name in {".", ".."}:
        return None

    trusted_path = os.pathsep.join(_TRUSTED_EXECUTABLE_DIRECTORIES)
    candidate = shutil.which(name, path=trusted_path)

    if candidate is None:
        return None

    real_candidate = os.path.realpath(candidate)
    real_directories = {
        os.path.realpath(directory)
        for directory in _TRUSTED_EXECUTABLE_DIRECTORIES
        if os.path.isdir(directory)
    }

    if not any(
        real_candidate == directory
        or real_candidate.startswith(directory + os.sep)
        for directory in real_directories
    ):
        return None

    if not os.path.isfile(real_candidate) or not os.access(
        real_candidate, os.X_OK
    ):
        return None

    return real_candidate


def build_subprocess_environment() -> dict[str, str]:
    """Build a controlled environment for subprocess execution."""

    environment: dict[str, str] = {}

    for key in _REQUIRED_ENVIRONMENT_KEYS:
        value = os.environ.get(key)
        if value is not None:
            environment[key] = value

    environment["PATH"] = os.pathsep.join(_TRUSTED_EXECUTABLE_DIRECTORIES)
    return environment


def validate_executable_path(path: str) -> bool:
    """Validate that a path is a usable executable in a trusted directory."""

    return resolve_executable(os.path.basename(path)) == os.path.realpath(path)
