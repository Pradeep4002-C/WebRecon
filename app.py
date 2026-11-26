"""Flask routes for the local WebRecon assessment tool."""

from __future__ import annotations

import copy
import json
import re
from datetime import datetime, timezone
from io import BytesIO
from typing import Any, Mapping
from threading import BoundedSemaphore, Lock, RLock
from uuid import uuid4

from flask import (
    Flask,
    jsonify,
    render_template,
    request,
    send_file,
    send_from_directory,
)

from config import HTTP_PORT, SCAN_PORTS, TLS_PORT, WEB_PROBE_PORTS, WEBRECON_PORT, load_scope_policy
from core.authorization import authorize_target
from core.policy_manager import PolicyUnavailableError, get_policy_manager
from core.targets import TargetValidationError, parse_target
from core.web_access import install_web_access
from models import MAX_RESOLVED_ADDRESSES_LIMIT, TargetSpec, canonicalize_ip
from modules.analysis import CORE_MODULE_NAMES, MODULE_NAMES, http_evidence_view, module_state, traffic_evidence_view
from modules.assessment import AssessmentStore
from modules.scanner import scan_target
from modules.storage import AssessmentConflict, AssessmentRepository, StorageError, record_revision as _record_revision
from modules.tls_analyzer import analyze_tls
from modules.http_analyzer import analyze_http, redact_http_cookie_values
from modules.traffic import capture_traffic


app = Flask(__name__)
install_web_access(app)
policy_manager = get_policy_manager()

ASSESSMENT_ID_RE = re.compile(r"^WRA-[0-9a-f]{32}$")
ASSESSMENT_REVISION_RE = re.compile(r"^[0-9a-f]{64}$")

assessment_data = {"scan": None, "traffic": None, "tls": None, "http": None}
assessment_meta = {name: {} for name in assessment_data}
current_assessment = {
    "id": None,
    "target": None,
    "target_kind": None,
    "hostname_addresses": None,
    "created_at": None,
    "updated_at": None,
    "completed_at": None,
}

_assessment_lock = RLock()
_collector_lock = Lock()
_collector_admission = BoundedSemaphore(8)
_report_lock = Lock()
assessment_repository = AssessmentRepository()


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _utc_text(value: datetime) -> str:
    return (
        value.astimezone(timezone.utc)
        .replace(microsecond=0)
        .strftime("%Y-%m-%dT%H:%M:%SZ")
    )


assessment_store = AssessmentStore(
    clock=lambda: _utc_now().replace(microsecond=0)
)


def _new_assessment_id() -> str:
    return "WRA-" + uuid4().hex


def _normalize_collector_result(name: str, result: object) -> object:
    """Reject a success claim that does not contain the expected payload."""

    if not isinstance(result, dict) or result.get("success") is not True:
        return result

    if name == "scan":
        valid = isinstance(result.get("output"), str)
        if result.get("scan_format") == "nmap_xml":
            data = result.get("scan_data")
            valid = valid and isinstance(data, dict) and data.get("parsed") is True and all(
                isinstance(data.get(field), list) for field in ("hosts", "ports", "execution_groups", "scanned_ports")
            )
    elif name == "traffic":
        packet_count = result.get("packet_count")
        valid = (
            isinstance(packet_count, int)
            and not isinstance(packet_count, bool)
            and packet_count >= 0
            and isinstance(result.get("packets"), list)
        )
    elif name == "tls":
        valid = (
            isinstance(result.get("certificate"), dict)
            and isinstance(result.get("connection"), dict)
            and isinstance(result.get("protocol_tests"), list)
        )
    elif name == "http":
        valid = (
            isinstance(result.get("final_url"), str)
            and (
                result.get("security_headers") is None
                or isinstance(result.get("security_headers"), Mapping)
            )
            and (
                result.get("headers") is None
                or isinstance(result.get("headers"), Mapping)
            )
        )
    else:
        valid = False

    if valid:
        return result

    return {
        "success": False,
        "error": "The module returned an invalid result.",
    }


def _normalized_results_locked() -> dict[str, object]:
    return {
        name: _normalize_collector_result(name, assessment_data[name])
        for name in MODULE_NAMES
    }


def _identity_locked() -> dict[str, object] | None:
    if current_assessment["id"] is None:
        return None

    return {
        "assessment_id": current_assessment["id"],
        "target": current_assessment["target"],
        "target_kind": current_assessment["target_kind"],
        "hostname_addresses": current_assessment["hostname_addresses"],
        "created_at": current_assessment["created_at"],
        "updated_at": current_assessment["updated_at"],
        "completed_at": current_assessment["completed_at"],
    }


def _meta_locked() -> dict[str, dict[str, object]]:
    cleaned: dict[str, dict[str, object]] = {}

    for name in MODULE_NAMES:
        values = assessment_meta.get(name)
        cleaned[name] = dict(values) if isinstance(values, dict) else {}

    return cleaned


def _current_snapshot_locked() -> dict[str, object]:
    results = _normalized_results_locked()

    return assessment_store.snapshot(
        results["scan"],
        results["traffic"],
        results["tls"],
        _meta_locked(),
        http=results["http"],
        identity=_identity_locked(),
    )


def _current_assessment_capture():
    """Capture one assessment's evidence, metadata and identity atomically.

    A report must never combine one assessment's identity with another's
    evidence.  Reading the module results, the timing metadata and the
    snapshot under a single lock acquisition means a collector that replaces
    the assessment can only do so before or after the capture, never between
    its parts.
    """

    with _assessment_lock:
        record = _refresh_current_locked()
        results = _normalized_results_locked()

        return (
            results["scan"],
            results["traffic"],
            results["tls"],
            results["http"],
            _meta_locked(),
            _current_snapshot_locked(),
            _record_revision(record) if record is not None else None,
        )


def _persist_locked(snapshot: dict[str, object], *, expected_current) -> None:
    """Publish the completed revision only if its base record is still current."""

    assessment_id = current_assessment["id"]

    if assessment_id is None:
        raise StorageError("Cannot persist an assessment without an ID.")

    results = _normalized_results_locked()
    modules = {
        name: {
            "state": snapshot["modules"][name]["state"],
            "error": snapshot["modules"][name]["error"],
            "result": copy.deepcopy(results[name]),
            "meta": copy.deepcopy(assessment_meta[name]),
            "updated_at": (
                assessment_meta[name].get("completed_at")
                or current_assessment["updated_at"]
            ),
        }
        for name in MODULE_NAMES
    }

    record = {
        "id": assessment_id,
        "target": current_assessment["target"],
        "target_kind": current_assessment["target_kind"],
        "status": "complete" if snapshot["complete"] else "partial",
        "complete": bool(snapshot["complete"]),
        "created_at": current_assessment["created_at"],
        "updated_at": current_assessment["updated_at"],
        "completed_at": current_assessment["completed_at"],
        "as_of": snapshot["as_of"],
        "engine_version": snapshot["engine_version"],
        "findings_id": snapshot["findings_id"],
        "summary": snapshot["summary"],
        "view_model": snapshot,
        "modules": modules,
    }

    assessment_repository.save(record, expected_current=expected_current)


def _begin_assessment_locked(
    target: TargetSpec, hostname_addresses: tuple[str, ...] | None, *, started_at: datetime
) -> None:
    now = _utc_text(started_at)

    current_assessment.update({
        "id": _new_assessment_id(),
        "target": target.normalized,
        "target_kind": target.kind,
        "hostname_addresses": hostname_addresses,
        "created_at": now,
        "updated_at": now,
        "completed_at": None,
    })

    for name in MODULE_NAMES:
        assessment_data[name] = None
        assessment_meta[name] = {}

    assessment_store.reset()


def _load_record_locked(record: dict[str, object]) -> None:
    """Restore one stored assessment without ever applying partial state.

    Everything is validated into local copies first.  A corrupt or
    inconsistent record therefore leaves the previous in-memory assessment
    untouched instead of mixing one target's identity with another target's
    collector results.
    """

    for field in ("id", "target", "target_kind", "created_at", "updated_at"):
        value = record.get(field)

        if not isinstance(value, str) or not value:
            raise StorageError("Stored assessment identity is invalid.")

    try:
        target = parse_target(record["target"])
    except TargetValidationError as error:
        raise StorageError("Stored assessment target is invalid.") from error
    if (
        not ASSESSMENT_ID_RE.fullmatch(record["id"])
        or target.normalized != record["target"] or target.kind != record["target_kind"]
    ):
        raise StorageError("Stored assessment identity is inconsistent.")

    completed_at = record.get("completed_at")

    if completed_at is not None and not isinstance(completed_at, str):
        raise StorageError("Stored assessment identity is invalid.")

    modules = record.get("modules")

    if not isinstance(modules, dict):
        raise StorageError("Stored assessment modules are invalid.")

    data: dict[str, object] = {}
    meta: dict[str, dict[str, object]] = {}

    for name in MODULE_NAMES:
        module = modules.get(name)

        if not isinstance(module, dict):
            raise StorageError("Stored assessment modules are invalid.")

        module_meta = module.get("meta")
        data[name] = copy.deepcopy(module.get("result"))
        meta[name] = (
            copy.deepcopy(module_meta)
            if isinstance(module_meta, dict)
            else {}
        )

    view = record.get("view_model")

    if not isinstance(view, dict):
        raise StorageError("Stored assessment view-model is invalid.")

    if (
        view.get("assessment_id") != record["id"]
        or view.get("target") != record["target"]
        or view.get("target_kind") != record["target_kind"]
    ):
        raise StorageError("Stored assessment identity is inconsistent.")

    hostname_addresses = view.get("hostname_addresses")
    if "hostname_addresses" in view:
        if (
            record["target_kind"] != "hostname"
            or not isinstance(hostname_addresses, list)
            or not 1 <= len(hostname_addresses) <= MAX_RESOLVED_ADDRESSES_LIMIT
        ):
            raise StorageError("Stored hostname address set is invalid.")
        try:
            normalized = sorted({str(canonicalize_ip(address)) for address in hostname_addresses})
        except (TypeError, ValueError) as error:
            raise StorageError("Stored hostname address set is invalid.") from error
        if hostname_addresses != normalized:
            raise StorageError("Stored hostname address set is not canonical.")
        hostname_addresses = tuple(normalized)

    view_modules = view.get("modules")

    if not isinstance(view_modules, dict):
        raise StorageError("Stored assessment view-model is invalid.")

    results = {
        name: _normalize_collector_result(name, data[name])
        for name in MODULE_NAMES
    }

    for name in MODULE_NAMES:
        module_view = view_modules.get(name)

        if not isinstance(module_view, dict):
            raise StorageError("Stored assessment view-model is invalid.")

        if module_view.get("state") != module_state(name, results[name]):
            raise StorageError("Stored assessment module state is inconsistent.")

    complete = all(
        view_modules[name]["state"] == "completed"
        for name in CORE_MODULE_NAMES
    )

    if bool(view.get("complete")) != complete:
        raise StorageError("Stored assessment completeness is inconsistent.")

    if view.get("status") != ("complete" if complete else "partial"):
        raise StorageError("Stored assessment status is inconsistent.")

    identity = {
        "id": record["id"],
        "target": record["target"],
        "target_kind": record["target_kind"],
        "hostname_addresses": hostname_addresses,
        "created_at": record["created_at"],
        "updated_at": record["updated_at"],
        "completed_at": completed_at,
    }

    # Validation is complete; apply the record atomically from here on.
    current_assessment.update(identity)
    assessment_data.update(data)
    assessment_meta.clear()
    assessment_meta.update(meta)

    assessment_store.restore(
        results["scan"],
        results["traffic"],
        results["tls"],
        meta,
        _identity_locked(),
        view,
        http=results["http"],
    )


def _clear_current_locked() -> None:
    current_assessment.update(dict.fromkeys(current_assessment))
    assessment_data.update(dict.fromkeys(MODULE_NAMES))
    assessment_meta.clear()
    assessment_meta.update({name: {} for name in MODULE_NAMES})
    assessment_store.reset()


def _refresh_current_locked():
    """Reconcile the process cache with the latest committed SQLite record."""
    try:
        record = assessment_repository.latest_record()
        if record is None:
            _clear_current_locked()
        else:
            _load_record_locked(record)
        return record
    except StorageError:
        _clear_current_locked()
        raise


def _restore_latest_assessment() -> None:
    """Warm the cache without making startup state authoritative."""
    try:
        with _assessment_lock:
            _refresh_current_locked()
    except StorageError:
        app.logger.warning("The current assessment could not be restored at startup.", exc_info=True)


def _record_module_result(
    name: str,
    result: object,
    started_at: datetime,
    *,
    assessment_id: str | None,
    expected_current,
    new_target: TargetSpec | None = None,
    hostname_addresses: tuple[str, ...] | None = None,
) -> tuple[object, str]:
    """Store one collector result with the timing of this execution."""

    if name == "http":
        result = redact_http_cookie_values(result)
    result = _normalize_collector_result(name, result)
    completed_at = _utc_now()
    meta = {
        "started_at": _utc_text(started_at),
        "completed_at": _utc_text(completed_at),
        "duration_seconds": round(
            max(0.0, (completed_at - started_at).total_seconds()), 3
        ),
    }

    with _assessment_lock:
        previous = _refresh_current_locked()
        if previous != expected_current or (
            new_target is None and current_assessment["id"] != assessment_id
        ):
            raise AssessmentConflict("The current assessment changed during collection.")

        try:
            if new_target is not None:
                _begin_assessment_locked(new_target, hostname_addresses, started_at=started_at)
            assessment_data[name] = result
            assessment_meta[name] = meta
            current_assessment["updated_at"] = _utc_text(completed_at)
            results = _normalized_results_locked()
            complete = all(
                module_state(module, results[module]) == "completed"
                for module in CORE_MODULE_NAMES
            )
            current_assessment["completed_at"] = _utc_text(completed_at) if complete else None
            snapshot = _current_snapshot_locked()
            _persist_locked(snapshot, expected_current=previous)
        except Exception:
            if previous is None:
                _clear_current_locked()
            else:
                _load_record_locked(previous)
            raise

        return result, current_assessment["id"]


def _run_collector(
    name: str,
    label: str,
    collector,
    *,
    assessment_id: str | None,
    expected_current,
    new_target: TargetSpec | None,
    hostname_addresses: tuple[str, ...] | None,
):
    """Run a collector, recording failures instead of leaving stale results."""

    started_at = _utc_now()

    try:
        result = collector()
    except Exception:
        app.logger.exception("%s collector failed", label)
        result = {"success": False, "error": f"{label} failed unexpectedly."}

    if result is None:
        # The collector executed but produced no result.  Recording None would
        # be indistinguishable from a module that never ran, so classify it as
        # an explicit failure instead.
        app.logger.error("%s collector returned no result", label)
        result = {"success": False, "error": f"{label} returned no result."}

    return _record_module_result(
        name,
        result,
        started_at,
        assessment_id=assessment_id,
        expected_current=expected_current,
        new_target=new_target,
        hostname_addresses=hostname_addresses,
    )


def _request_json() -> tuple[dict | None, tuple[str, int] | None]:
    """Require an explicit JSON object on POST, including from native clients."""
    if not request.is_json:
        if not request.get_data():
            return None, ("A target is required." if request.endpoint != "download_report" else "Invalid request.", 400)
        return None, ("Request body must use JSON.", 415)
    def unique_object(pairs):
        data = dict(pairs)
        if len(data) != len(pairs):
            raise ValueError("Duplicate request field.")
        return data

    try:
        data = json.loads(request.get_data(), object_pairs_hook=unique_object)
    except (ValueError, RecursionError):
        data = None
    if not isinstance(data, dict):
        return None, ("Invalid request.", 400)

    return data, None


def _request_target(
    data: object,
) -> tuple[TargetSpec | None, tuple[str, int] | None]:
    """Parse the target a collector request names explicitly.

    There is deliberately no default: a request without a target is a client
    error, never an implicit localhost run.
    """

    if not isinstance(data, dict):
        return None, ("Invalid request.", 400)

    target_value = data.get("target")

    if target_value is None or (
        isinstance(target_value, str) and not target_value.strip()
    ):
        return None, ("A target is required.", 400)

    if not isinstance(target_value, str) or any(ord(char) < 32 or ord(char) == 127 for char in target_value):
        return None, ("Invalid target.", 400)

    try:
        return parse_target(target_value), None
    except (TargetValidationError, TypeError, ValueError):
        return None, ("Invalid target configuration.", 400)


def _bind_assessment(
    module: str,
    data: dict[str, object],
    target: TargetSpec,
) -> tuple[dict[str, object] | None, tuple[str, int] | None]:
    """Choose the assessment a collector request belongs to.

    ``scan`` starts a new assessment for its target.  The other collectors
    attach to the active assessment only when the target matches; they never
    fall back to localhost and never silently replace an active assessment for
    a different target.  An ``assessment_id`` is optional, but when supplied it
    must identify the current assessment and agree with ``target``.
    """

    requested_id = data.get("assessment_id")

    if requested_id is not None:
        if not isinstance(requested_id, str) or not ASSESSMENT_ID_RE.fullmatch(
            requested_id
        ):
            return None, ("Invalid assessment ID.", 400)

    with _assessment_lock:
        current_id = current_assessment["id"]
        current_target = current_assessment["target"]

    # A stale or unknown assessment id is rejected before anything can be
    # written, so an existing assessment is never overwritten by a mislabelled
    # request.
    if requested_id is not None and requested_id != current_id:
        try:
            exists = assessment_repository.exists(requested_id)
        except StorageError:
            return None, ("Assessment storage is unavailable.", 503)

        if exists:
            return None, (
                "Assessment is no longer the current assessment.",
                409,
            )

        return None, ("Assessment not found.", 404)

    if requested_id is not None:
        if target.normalized != current_target:
            return None, (
                "Assessment target does not match the requested target.",
                409,
            )

        return {
            "mode": "current",
            "target": target,
            "assessment_id": current_id,
        }, None

    if module == "scan":
        return {"mode": "new", "target": target}, None

    if current_id is not None:
        if target.normalized != current_target:
            return None, (
                "Active assessment target does not match the requested "
                "target.",
                409,
            )

        return {
            "mode": "current",
            "target": target,
            "assessment_id": current_id,
        }, None

    return {"mode": "new", "target": target}, None


def _authorized_operation(
    data: dict[str, object],
    *,
    module: str,
    ports: tuple[int, ...],
    target: TargetSpec,
):
    """Create an operation-scoped authorization without exposing internals."""

    try:
        # Each operation explicitly publishes a complete new snapshot.  This
        # is not file watching: it is the application's deliberate reload
        # boundary and atomically revokes capabilities issued for older
        # fingerprints.
        policy = policy_manager.reload(load_scope_policy).policy
    except (TypeError, ValueError, PolicyUnavailableError):
        return None, None, ("Invalid target configuration.", 400)

    # The workspace request boundary runs first. This field is an optional
    # caller veto; the server's own scope policy grants operation capability.
    decision = authorize_target(
        target,
        policy,
        authorized=data.get("authorized", True),
        requested_ports=ports,
        requested_modules=(module,),
    )

    if not decision.allowed or decision.pinned is None:
        return None, None, ("Target is not authorized for this operation.", 403)

    return decision, policy, None


def _run_assessment_collector(
    module: str,
    label: str,
    ports: tuple[int, ...],
    collector,
):
    """Coordinate collectors across workers sharing this SQLite database."""
    if not _collector_admission.acquire(blocking=False):
        return jsonify({"success": False, "error": "Too many collector requests are waiting."}), 429
    try:
        with _collector_lock:
            return _collect_and_publish(module, label, ports, collector)
    except AssessmentConflict:
        return jsonify({"success": False, "error": "The current assessment changed during collection."}), 409
    except StorageError:
        app.logger.warning("Assessment operation could not be persisted.", exc_info=True)
        return jsonify({"success": False, "error": "Assessment storage or collector coordination is unavailable."}), 503
    finally:
        _collector_admission.release()


def _collect_and_publish(module, label, ports, collector):
    data, request_error = _request_json()

    if request_error:
        message, status = request_error
        return jsonify({"success": False, "error": message}), status

    if data.keys() - {"target", "assessment_id", "authorized"}:
        return jsonify({"success": False, "error": "Unknown collector request field."}), 400

    target, target_error = _request_target(data)

    if target_error:
        message, status = target_error
        return jsonify({"success": False, "error": message}), status

    if target is None:
        app.logger.error("Collector request resolved without a target.")
        return jsonify({
            "success": False,
            "error": "Could not resolve the assessment target.",
        }), 500

    # Authorisation comes before assessment binding: an out-of-policy
    # target is refused with 403 even when an unrelated assessment is open.
    decision, policy, authorization_error = _authorized_operation(
        data,
        module=module,
        ports=ports,
        target=target,
    )

    if authorization_error:
        message, status = authorization_error
        return jsonify({"success": False, "error": message}), status

    if target.kind == "cidr" and module != "scan":
        return jsonify({
            "success": False,
            "error": "Only network discovery supports CIDR targets. Use a single host for this collector.",
        }), 400

    with assessment_repository.coordinate_collectors():
        hostname_addresses = decision.pinned.addresses if target.kind == "hostname" else None
        with _assessment_lock:
            previous = _refresh_current_locked()
            resolved, resolution_error = _bind_assessment(module, data, target)

            if resolution_error:
                message, status = resolution_error
                return jsonify({"success": False, "error": message}), status

            new_target = target if resolved["mode"] == "new" else None
            if new_target is None and hostname_addresses is not None:
                stored_addresses = current_assessment["hostname_addresses"]
                if stored_addresses != hostname_addresses:
                    message = (
                        "This assessment has no stored hostname address set."
                        if stored_addresses is None
                        else "The hostname's authorized address set changed."
                    )
                    return jsonify({
                        "success": False,
                        "error": f"{message} Start a new assessment to continue.",
                    }), 409

        result, assessment_id = _run_collector(
            module, label, lambda: collector(decision, policy),
            assessment_id=resolved.get("assessment_id"),
            expected_current=previous,
            new_target=new_target,
            hostname_addresses=hostname_addresses,
        )

        # Include the assessment binding so a client can keep every collector
        # request on one explicit assessment instead of guessing it.
        payload = dict(result) if isinstance(result, dict) else {
            "success": False,
            "error": "The module returned an invalid result.",
        }
        payload["assessment_id"] = assessment_id
        payload["target"] = target.normalized

        return jsonify(payload)


@app.route("/")
def home():
    return render_template("index.html")


@app.route("/favicon.ico")
def favicon():
    """Serve the browser's automatic icon request instead of a 404."""

    return send_from_directory(
        app.static_folder,
        "favicon.ico",
        mimetype="image/vnd.microsoft.icon",
    )


@app.route("/api/scan", methods=["POST"])
def run_scan():
    return _run_assessment_collector(
        "scan",
        "Nmap scan",
        SCAN_PORTS,
        lambda decision, policy: scan_target(decision.capability, policy),
    )


@app.route("/api/traffic", methods=["POST"])
def run_traffic_capture():
    return _run_assessment_collector(
        "traffic",
        "Traffic capture",
        WEB_PROBE_PORTS,
        lambda decision, policy: capture_traffic(
            decision.capability,
            policy,
            duration=10,
        ),
    )


@app.route("/api/tls", methods=["POST"])
def run_tls_analysis():
    return _run_assessment_collector(
        "tls",
        "TLS analysis",
        (TLS_PORT,),
        lambda decision, policy: analyze_tls(
            decision.capability,
            policy,
            port=TLS_PORT,
        ),
    )


@app.route("/api/http", methods=["POST"])
def run_http_analysis():
    return _run_assessment_collector(
        "http",
        "HTTP security analysis",
        WEB_PROBE_PORTS,
        lambda decision, policy: analyze_http(
            decision,
            policy,
            port=HTTP_PORT,
        ),
    )


@app.route("/api/assessment", methods=["GET"])
def get_assessment():
    """Return the newest committed view, or the empty view before the first commit."""

    try:
        details = request.args.get("details") == "1"
        with _assessment_lock:
            record = _refresh_current_locked()
            snapshot = _current_snapshot_locked() if record is None or not details else None
            traffic_result = assessment_data["traffic"]
        if snapshot is not None:
            response = _assessment_json(_public_evidence_view(snapshot, traffic_result))
            if record is not None:
                response.headers["X-Assessment-Revision"] = _record_revision(record)
            return response
        return _assessment_record_json(record)
    except StorageError:
        return _assessment_json({"success": False, "error": "Current assessment storage is unavailable."}), 503
    except Exception:
        app.logger.exception("Assessment view-model generation failed")
        return _assessment_json({
            "success": False,
            "error": "Could not build the assessment.",
        }), 500


def _pagination() -> tuple[int, int] | None:
    limit_text = request.args.get("limit", "20")
    offset_text = request.args.get("offset", "0")

    try:
        limit = int(limit_text)
        offset = int(offset_text)
    except (TypeError, ValueError):
        return None

    if limit < 1 or limit > 100 or offset < 0:
        return None

    return limit, offset


@app.route("/api/assessments", methods=["GET"])
def list_assessments():
    """Return assessment history summaries, newest first."""

    pagination = _pagination()

    if pagination is None:
        return jsonify({
            "success": False,
            "error": "Invalid pagination. Use limit=1-100 and offset>=0.",
        }), 400

    limit, offset = pagination

    try:
        items, total = assessment_repository.list_page(limit, offset)
    except StorageError:
        app.logger.exception("Assessment history could not be read")
        return jsonify({
            "success": False,
            "error": "Assessment history is unavailable.",
        }), 503

    return _assessment_json({
        "assessments": items,
        "pagination": {
            "limit": limit,
            "offset": offset,
            "total": total,
            "has_more": offset + len(items) < total,
        },
    })


def _assessment_json(data):
    response = jsonify(data)
    response.headers["Cache-Control"] = "no-store"
    return response


def _public_evidence_view(view, traffic_result):
    analysis = view.get("analysis")
    if not isinstance(analysis, dict):
        return view
    public = dict(analysis)
    if isinstance(analysis.get("http"), Mapping):
        public["http"] = redact_http_cookie_values(http_evidence_view(analysis["http"]))
    if isinstance(analysis.get("traffic"), Mapping):
        public["traffic"] = traffic_evidence_view(analysis["traffic"], traffic_result)
    return {**view, "analysis": public}


def _assessment_record_json(record):
    # The normalized analysis already contains the other evidence used by the
    # dashboard. Include only the stored details that its tables need as well.
    evidence = {}
    for name, fields in (("scan", ("output",)), ("traffic", ("packets", "output"))):
        module = record["modules"][name]
        result = module["result"]
        if module["state"] in {"completed", "partial"} and isinstance(result, dict):
            details = {field: result[field] for field in fields if field in result}
            if details:
                evidence[name] = details

    view = _public_evidence_view(record["view_model"], record["modules"]["traffic"]["result"])
    response = _assessment_json({**view, "evidence": evidence})
    response.headers["X-Assessment-Revision"] = _record_revision(record)
    return response


@app.route("/api/assessments/<assessment_id>", methods=["GET"])
def get_stored_assessment(assessment_id: str):
    """Return one complete stored assessment view-model."""

    if not ASSESSMENT_ID_RE.fullmatch(assessment_id):
        return jsonify({
            "success": False,
            "error": "Assessment not found.",
        }), 404

    try:
        record = assessment_repository.get_record(assessment_id)
    except StorageError:
        app.logger.exception("Stored assessment could not be read")
        return jsonify({
            "success": False,
            "error": "Assessment storage is unavailable.",
        }), 503

    if record is None:
        return jsonify({
            "success": False,
            "error": "Assessment not found.",
        }), 404

    if request.args.get("details") == "1":
        return _assessment_record_json(record)
    response = _assessment_json(_public_evidence_view(record["view_model"], record["modules"]["traffic"]["result"]))
    response.headers["X-Assessment-Revision"] = _record_revision(record)
    return response


@app.route("/api/report", methods=["GET", "POST"])
def download_report():
    """Generate a PDF for the current or a saved assessment.

    ``assessment_id`` may be supplied as a query parameter or in a JSON
    body.  When it is omitted, the report uses the current committed
    assessment.  Partial assessments are supported; their module states are
    shown rather than treated as complete.
    """

    if request.method == "HEAD":
        return "", 405, {"Allow": "GET, POST, OPTIONS"}
    if request.method == "POST":
        data, request_error = _request_json()

        if request_error:
            message, status = request_error
            return jsonify({"success": False, "error": message}), status
    else:
        data = {}

    identity_fields = {"assessment_id", "id"}
    if request.args.keys() - identity_fields or data.keys() - identity_fields:
        return jsonify({"success": False, "error": "Unknown report request field."}), 400
    ids = [value for _, value in request.args.items(multi=True)] + list(data.values())
    if len(ids) > 1:
        return jsonify({"success": False, "error": "Supply at most one assessment ID."}), 400
    assessment_id = ids[0] if ids else None
    if ids and (not isinstance(assessment_id, str) or not ASSESSMENT_ID_RE.fullmatch(assessment_id)):
        return jsonify({"success": False, "error": "Assessment not found."}), 404

    requested_revision = request.headers.get("X-Assessment-Revision")
    if requested_revision is not None and (assessment_id is None or not ASSESSMENT_REVISION_RE.fullmatch(requested_revision)):
        return jsonify({"success": False, "error": "Invalid assessment revision."}), 400

    meta = None
    assessment = None
    report_revision = None

    if assessment_id is not None:
        try:
            record = assessment_repository.get_record(assessment_id)
        except StorageError:
            app.logger.exception("Stored assessment could not be read")
            return jsonify({
                "success": False,
                "error": "Assessment storage is unavailable.",
            }), 503

        if record is None:
            return jsonify({
                "success": False,
                "error": "Assessment not found.",
            }), 404

        report_revision = _record_revision(record)
        if requested_revision is not None and requested_revision != report_revision:
            return jsonify({
                "success": False,
                "error": "This assessment changed. Refresh the displayed assessment before downloading.",
            }), 412

        assessment = record
        identity_id = record["id"]
        identity_target = record["target"]
        scan = record["modules"].get("scan", {}).get("result")
        traffic = record["modules"].get("traffic", {}).get("result")
        tls = record["modules"].get("tls", {}).get("result")
        http = record["modules"].get("http", {}).get("result")
        meta = None
    else:
        try:
            scan, traffic, tls, http, meta, assessment, report_revision = _current_assessment_capture()
            if report_revision is not None:
                assessment = {**assessment, "revision": report_revision}
        except StorageError:
            return jsonify({"success": False, "error": "Current assessment storage is unavailable."}), 503

        # The snapshot captured under the assessment lock is the report's only
        # identity source; reading the live assessment here could pair a newer
        # id with the evidence captured above.
        identity_id = (
            assessment.get("assessment_id")
            if isinstance(assessment, Mapping)
            else None
        )
        identity_target = (
            assessment.get("target")
            if isinstance(assessment, Mapping)
            else None
        )

        if (
            scan is None
            and traffic is None
            and tls is None
            and not (
                isinstance(assessment, Mapping)
                and assessment.get("assessment_id")
            )
        ):
            return jsonify({
                "success": False,
                "error": "No assessment data is available.",
            }), 400

    if not _report_lock.acquire(blocking=False):
        return jsonify({"success": False, "error": "A report is already being generated."}), 429
    stream = BytesIO()
    try:
        # Keep the network-execution routes usable when the optional PDF
        # rendering dependency is not installed in a test environment.
        from modules.report import (
            ReportBackendUnavailable,
            generate_report,
            safe_filename,
        )

        generate_report(
            assessment,
            scan_result=scan,
            traffic_result=traffic,
            tls_result=tls,
            http_result=http,
            meta=meta,
            assessment_id=assessment_id,
            output_stream=stream,
        )
        stream.seek(0)
        download_name = (
            "WebRecon_Report_"
            + safe_filename(assessment_id or "current")
            + ".pdf"
        )

        response = send_file(
            stream,
            as_attachment=True,
            download_name=download_name,
            mimetype="application/pdf",
        )

        # Tell the dashboard which assessment this PDF actually contains, so
        # the client never has to infer it from an earlier request-time value.
        if report_revision is not None:
            response.headers["X-Assessment-Revision"] = report_revision
        if isinstance(identity_id, str) and identity_id:
            response.headers["X-Assessment-Id"] = identity_id
        if (
            isinstance(identity_target, str)
            and identity_target
            and identity_target.isascii()
        ):
            response.headers["X-Assessment-Target"] = identity_target
        response.headers["X-Report-Filename"] = download_name

        return response
    except ReportBackendUnavailable:
        stream.close()
        app.logger.error(
            "PDF report generation is unavailable: the 'reportlab' package is "
            "not installed in the interpreter running WebRecon. Start the "
            "server with the project virtual environment, for example "
            "'.venv/bin/python app.py'."
        )
        return jsonify({
            "success": False,
            "error": (
                "PDF report generation is unavailable. Install reportlab in the project .venv."
            ),
        }), 503
    except Exception:
        stream.close()
        app.logger.exception("PDF report generation failed")
        return jsonify({"success": False, "error": "Could not generate report."}), 500
    finally:
        _report_lock.release()


# Restore the most recent persisted assessment once at application start.  The
# current-assessment route remains read-only and never creates or mutates rows.
_restore_latest_assessment()


if __name__ == "__main__":
    app.run(debug=False, host="127.0.0.1", port=WEBRECON_PORT)
