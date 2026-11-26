"""Assessment view-model and identity persistence.

``build_assessment`` is a pure function that combines the three module
results into the single structure consumed by both the dashboard API and the
PDF report. ``AssessmentStore`` gives each assessment one stable identity:
an ``as_of`` timestamp and a ``findings_id`` that are generated once and
returned unchanged until the underlying assessment changes.
"""

from __future__ import annotations

import copy
import hashlib
import json
import threading
from datetime import datetime, timezone
from typing import Any, Callable, Mapping

from modules.analysis import (
    CORE_MODULE_NAMES,
    MODULE_NAMES,
    analyze,
    module_error,
    module_state,
)
from modules.findings import (
    ENGINE_VERSION,
    SEVERITY_NOTE,
    SEVERITY_SCALE,
    STATUS_DEFINITIONS,
    compute_findings_id,
    evaluate,
)


META_FIELDS = ("started_at", "completed_at", "duration_seconds")
IDENTITY_FIELDS = (
    "assessment_id",
    "target",
    "target_kind",
    "hostname_addresses",
    "created_at",
    "updated_at",
    "completed_at",
)


def _utc(value: datetime) -> datetime:
    if value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc)

    return value.astimezone(timezone.utc)


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _iso(value: datetime) -> str:
    return _utc(value).replace(microsecond=0).strftime("%Y-%m-%dT%H:%M:%SZ")


def _sanitize_meta(meta: Any) -> dict[str, dict[str, Any]]:
    """Keep only the known timing fields, with simple scalar values."""

    cleaned: dict[str, dict[str, Any]] = {name: {} for name in MODULE_NAMES}

    if not isinstance(meta, Mapping):
        return cleaned

    for name in MODULE_NAMES:
        entry = meta.get(name)

        if not isinstance(entry, Mapping):
            continue

        for field in META_FIELDS:
            value = entry.get(field)

            if isinstance(value, bool):
                continue

            if isinstance(value, (str, int, float)):
                cleaned[name][field] = value

    return cleaned


def build_assessment(
    scan: Any,
    traffic: Any,
    tls: Any,
    meta: Any = None,
    *,
    as_of: datetime,
    http: Any = None,
    assessment_id: str | None = None,
    target: str | None = None,
    target_kind: str | None = None,
    hostname_addresses: tuple[str, ...] | None = None,
    created_at: str | None = None,
    updated_at: str | None = None,
    completed_at: str | None = None,
) -> dict[str, Any]:
    """Build the full assessment view-model as of a fixed instant.

    The identity fields are optional so the pure engine remains usable without
    an application-level assessment context.  When an ``assessment_id`` is
    supplied, the returned view-model also carries the target provenance and
    lifecycle timestamps used by the history API.
    """

    results = {"scan": scan, "traffic": traffic, "tls": tls, "http": http}
    clean_meta = _sanitize_meta(meta)
    analysis = analyze(scan, traffic, tls, as_of, http=http)
    evaluation = evaluate(analysis)

    modules: dict[str, dict[str, Any]] = {}

    for name in MODULE_NAMES:
        state = module_state(name, results[name])
        modules[name] = {
            "state": state,
            "error": module_error(state, results[name]),
            "started_at": None,
            "completed_at": None,
            "duration_seconds": None,
        }
        modules[name].update(clean_meta[name])

    complete = all(
        modules[name]["state"] == "completed"
        for name in CORE_MODULE_NAMES
    )

    assessment = {
        "engine_version": ENGINE_VERSION,
        "as_of": _iso(as_of),
        "findings_id": compute_findings_id(evaluation),
        "complete": complete,
        "modules": modules,
        "analysis": analysis,
        "findings": evaluation["findings"],
        "observations": evaluation["observations"],
        "checks": evaluation["checks"],
        "coverage_gaps": evaluation["coverage_gaps"],
        "summary": evaluation["summary"],
        "severity_scale": [dict(item) for item in SEVERITY_SCALE],
        "severity_note": SEVERITY_NOTE,
        "status_definitions": copy.deepcopy(STATUS_DEFINITIONS),
    }

    if assessment_id is not None:
        assessment.update({
            "assessment_id": assessment_id,
            "target": target,
            "target_kind": target_kind,
            "created_at": created_at,
            "updated_at": updated_at,
            "completed_at": completed_at,
            "status": "complete" if complete else "partial",
        })
        if hostname_addresses is not None:
            assessment["hostname_addresses"] = list(hostname_addresses)

    return assessment


def _input_key(
    scan: Any,
    traffic: Any,
    tls: Any,
    meta: Any,
    identity: Any = None,
    http: Any = None,
) -> str:
    """Fingerprint the underlying assessment inputs.

    Includes the sanitised timing metadata, so re-running a module counts as
    a new assessment even if its output happens to be identical.  The optional
    identity is part of the key so a new assessment id can never reuse a
    cached snapshot from an earlier target.
    """

    payload = [scan, traffic, tls, _sanitize_meta(meta), identity, http]
    encoded = json.dumps(
        payload, sort_keys=True, separators=(",", ":"), default=repr
    ).encode("utf-8")

    return hashlib.sha256(encoded).hexdigest()


class AssessmentStore:
    """Holds the current assessment snapshot in process memory.

    The snapshot is computed, and its ``as_of`` timestamp generated, only when
    the underlying results or their timing metadata change. Repeated calls
    with unchanged inputs return an equal snapshot, so the dashboard and the
    PDF always share one assessment identity. The application persists the
    snapshot after every collector result and can restore the latest one after
    a restart.
    """

    def __init__(self, clock: Callable[[], datetime] | None = None) -> None:
        self._clock = clock or _utc_now
        self._lock = threading.Lock()
        self._key: str | None = None
        self._snapshot: dict[str, Any] | None = None

    def snapshot(
        self,
        scan: Any,
        traffic: Any,
        tls: Any,
        meta: Any = None,
        *,
        http: Any = None,
        identity: Mapping[str, Any] | None = None,
    ) -> dict[str, Any]:
        clean_identity = (
            {field: identity.get(field) for field in IDENTITY_FIELDS}
            if isinstance(identity, Mapping)
            else None
        )
        key = _input_key(scan, traffic, tls, meta, clean_identity, http=http)

        with self._lock:
            if self._snapshot is None or key != self._key:
                self._snapshot = build_assessment(
                    scan,
                    traffic,
                    tls,
                    meta,
                    as_of=self._clock(),
                    http=http,
                    **(clean_identity or {}),
                )
                self._key = key

            return copy.deepcopy(self._snapshot)

    def restore(
        self,
        scan: Any,
        traffic: Any,
        tls: Any,
        meta: Any,
        identity: Mapping[str, Any] | None,
        snapshot: Mapping[str, Any],
        *,
        http: Any = None,
    ) -> None:
        """Seed the cache with a previously persisted snapshot.

        Restoring keeps the stored ``as_of`` and findings identity instead of
        generating a new timestamp when the application restarts.
        """

        if not isinstance(snapshot, Mapping):
            raise TypeError("snapshot must be a mapping.")

        clean_identity = (
            {field: identity.get(field) for field in IDENTITY_FIELDS}
            if isinstance(identity, Mapping)
            else None
        )
        key = _input_key(scan, traffic, tls, meta, clean_identity, http=http)

        with self._lock:
            self._key = key
            self._snapshot = copy.deepcopy(dict(snapshot))

    def reset(self) -> None:
        with self._lock:
            self._key = None
            self._snapshot = None
