"""SQLite persistence for WebRecon assessments.

The assessment engine deliberately stays pure: this module is the only place
that reads or writes a database.  It stores the public assessment view-model
together with the raw collector results and timing metadata that produced it.
Raw results are kept for provenance and future re-analysis, but the history API
only exposes summaries and the view-model, never the raw collector output.

Design notes
------------
* Every operation opens a short-lived connection.  SQLite connections are not
  shared between threads; WAL mode plus a busy timeout allows concurrent
  readers and serialises writers.
* All values are passed as SQL parameters.  Table and column names are fixed.
* ``PRAGMA user_version`` is the schema version.  Version 0 creates the initial
  schema; a database from a newer, unknown version is refused rather than
  guessed at.
* The database file is created with restrictive permissions because it holds
  local assessment evidence, including captured packet metadata.
"""

from __future__ import annotations

import hashlib
import json
import os
import sqlite3
import threading
import time
from contextlib import closing, contextmanager

try:
    import fcntl
except ImportError:  # POSIX advisory locks are required for collector writes.
    fcntl = None
from pathlib import Path
from typing import Any, Mapping

from modules.analysis import module_state
from modules.findings import compute_findings_id

def record_revision(record: Mapping[str, Any]) -> str:
    encoded = json.dumps(record, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(encoded.encode("utf-8")).hexdigest()


SCHEMA_VERSION = 2

MODULE_NAMES = ("scan", "traffic", "tls", "http")
_MODULE_STATES = {"not_run", "completed", "partial", "failed"}
_UNCHECKED = object()

_SCHEMA = """
CREATE TABLE IF NOT EXISTS assessments (
    sequence INTEGER PRIMARY KEY AUTOINCREMENT,
    id TEXT NOT NULL UNIQUE,
    target TEXT NOT NULL,
    target_kind TEXT NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('partial', 'complete')),
    complete INTEGER NOT NULL CHECK (complete IN (0, 1)),
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    completed_at TEXT,
    as_of TEXT NOT NULL,
    engine_version TEXT NOT NULL,
    findings_id TEXT NOT NULL,
    summary_json TEXT NOT NULL,
    module_states_json TEXT NOT NULL,
    assessment_json TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_assessments_history
    ON assessments(sequence DESC);

CREATE TABLE IF NOT EXISTS assessment_modules (
    assessment_id TEXT NOT NULL
        REFERENCES assessments(id) ON DELETE CASCADE,
    module TEXT NOT NULL CHECK (module IN ('scan', 'traffic', 'tls', 'http')),
    state TEXT NOT NULL,
    error TEXT,
    result_json TEXT,
    meta_json TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    PRIMARY KEY (assessment_id, module)
);
"""


class StorageError(RuntimeError):
    """Raised when assessment storage cannot complete an operation."""


class AssessmentConflict(StorageError):
    """The expected current record changed during collection."""


def default_database_path() -> Path:
    """Return the configured database path or the default local location."""

    configured = os.getenv("WEBRECON_DB_PATH")

    if configured:
        return Path(configured).expanduser()

    return (
        Path(__file__).resolve().parent.parent
        / "data"
        / "assessments"
        / "assessments.sqlite3"
    )


def _dump(value: Any) -> str:
    try:
        return json.dumps(
            value,
            separators=(",", ":"),
            ensure_ascii=False,
        )
    except (TypeError, ValueError) as error:
        raise StorageError("Assessment data could not be serialised.") from error


def _load(value: str | None) -> Any:
    if value is None:
        return None

    try:
        return json.loads(value)
    except (TypeError, ValueError) as error:
        raise StorageError("Stored assessment data is invalid.") from error


class AssessmentRepository:
    """Persist and retrieve assessments in a local SQLite database."""

    def __init__(
        self,
        path: str | os.PathLike[str] | None = None,
        *,
        timeout: float = 5.0,
    ) -> None:
        self.path = (
            Path(path).expanduser()
            if path is not None
            else default_database_path()
        )
        self.path = self.path.resolve()
        self._timeout = max(0.01, float(timeout))
        self._init_lock = threading.Lock()
        self._initialized = False

    @contextmanager
    def coordinate_collectors(self):
        """Serialize collector writers across processes without a SQLite write lock."""
        if fcntl is None:
            raise StorageError("Cross-process collector coordination requires POSIX file locking.")
        self.initialize()
        try:
            descriptor = os.open(
                self.path.with_name(self.path.name + ".collector.lock"),
                os.O_CREAT | os.O_RDWR, 0o600,
            )
        except OSError as error:
            raise StorageError("Collector coordination is unavailable.") from error

        try:
            deadline = time.monotonic() + 60
            while True:
                try:
                    fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    break
                except BlockingIOError:
                    if time.monotonic() >= deadline:
                        raise StorageError("Another collector is still running.")
                    time.sleep(0.05)
                except OSError as error:
                    raise StorageError("Collector coordination is unavailable.") from error
            yield
        finally:
            os.close(descriptor)

    # ------------------------------------------------------------------
    # Connection and schema
    # ------------------------------------------------------------------

    def _connect(self) -> sqlite3.Connection:
        try:
            connection = sqlite3.connect(
                str(self.path),
                timeout=self._timeout,
            )
        except (sqlite3.Error, OSError) as error:
            raise StorageError("Assessment storage is unavailable.") from error

        connection.row_factory = sqlite3.Row

        try:
            connection.execute("PRAGMA foreign_keys = ON")
            connection.execute(f"PRAGMA busy_timeout = {int(self._timeout * 1000)}")
        except sqlite3.Error as error:
            connection.close()
            raise StorageError("Assessment storage is unavailable.") from error

        return connection

    def initialize(self) -> None:
        """Create the database and schema if they do not exist."""

        if self._initialized:
            return

        with self._init_lock:
            if self._initialized:
                return

            try:
                self.path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
            except OSError as error:
                raise StorageError("Assessment storage is unavailable.") from error

            try:
                with closing(self._connect()) as connection:
                    connection.execute("PRAGMA journal_mode = WAL")
                    connection.execute("BEGIN IMMEDIATE")
                    version = int(
                        connection.execute("PRAGMA user_version").fetchone()[0]
                    )

                    if version == 0:
                        self._execute_schema(connection, _SCHEMA)
                        connection.execute(
                            f"PRAGMA user_version = {SCHEMA_VERSION}"
                        )
                    elif version == 1:
                        self._execute_schema(connection,
                            """
                            CREATE TABLE assessment_modules_new (
                                assessment_id TEXT NOT NULL
                                    REFERENCES assessments(id) ON DELETE CASCADE,
                                module TEXT NOT NULL
                                    CHECK (module IN ('scan', 'traffic', 'tls', 'http')),
                                state TEXT NOT NULL,
                                error TEXT,
                                result_json TEXT,
                                meta_json TEXT NOT NULL,
                                updated_at TEXT NOT NULL,
                                PRIMARY KEY (assessment_id, module)
                            );
                            INSERT INTO assessment_modules_new (
                                assessment_id, module, state, error,
                                result_json, meta_json, updated_at
                            )
                            SELECT assessment_id, module, state, error,
                                   result_json, meta_json, updated_at
                            FROM assessment_modules;
                            DROP TABLE assessment_modules;
                            ALTER TABLE assessment_modules_new
                                RENAME TO assessment_modules;
                            """
                        )
                        connection.execute(
                            f"PRAGMA user_version = {SCHEMA_VERSION}"
                        )
                    elif version != SCHEMA_VERSION:
                        raise StorageError(
                            "Assessment storage schema is not supported."
                        )

                    connection.commit()
            except StorageError:
                raise
            except sqlite3.Error as error:
                raise StorageError("Assessment storage is unavailable.") from error

            self._restrict_permissions()
            self._initialized = True

    @staticmethod
    def _execute_schema(connection: sqlite3.Connection, script: str) -> None:
        # The schema consists of fixed statements. executescript() would commit
        # the enclosing transaction before applying the migration.
        for statement in script.split(";"):
            if statement.strip():
                connection.execute(statement)

    def _restrict_permissions(self) -> None:
        """Best-effort permission tightening for the local evidence file."""

        try:
            os.chmod(self.path, 0o600)
        except OSError:
            pass

    # ------------------------------------------------------------------
    # Writes
    # ------------------------------------------------------------------

    def save(self, record: Mapping[str, Any], *, expected_current=_UNCHECKED) -> None:
        """Insert or update one assessment atomically.

        The assessment id is the identity boundary: an existing row is only
        updated when its target matches, so a stale or unrelated request can
        never rewrite another target's assessment.
        """

        self.initialize()

        if not isinstance(record, Mapping):
            raise StorageError("Assessment record is invalid.")

        view = record.get("view_model")
        modules = record.get("modules")

        if not isinstance(view, Mapping) or not isinstance(modules, Mapping):
            raise StorageError("Assessment record is invalid.")

        required = (
            "id",
            "target",
            "target_kind",
            "status",
            "complete",
            "created_at",
            "updated_at",
            "completed_at",
            "as_of",
            "engine_version",
            "findings_id",
            "summary",
        )

        for field in required:
            if field not in record:
                raise StorageError("Assessment record is incomplete.")

        assessment_id = record["id"]

        if not isinstance(assessment_id, str) or not assessment_id:
            raise StorageError("Assessment id is invalid.")

        complete = record["complete"]
        if type(complete) is not bool:
            raise StorageError("Assessment completeness is invalid.")

        self._validate_record(record, modules)
        summary_json = _dump(record["summary"])
        module_states_json = _dump({
            name: modules[name]["state"] for name in MODULE_NAMES
        })
        assessment_json = _dump(view)
        connection: sqlite3.Connection | None = None

        try:
            connection = self._connect()
            connection.execute("BEGIN IMMEDIATE")
            if expected_current is not _UNCHECKED:
                existing = self._read_record(connection)
                if existing != expected_current:
                    raise AssessmentConflict("The current assessment changed during collection.")
            cursor = connection.execute(
                """
                INSERT INTO assessments (
                    id, target, target_kind, status, complete,
                    created_at, updated_at, completed_at, as_of,
                    engine_version, findings_id, summary_json,
                    module_states_json, assessment_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(id) DO UPDATE SET
                    status = excluded.status,
                    complete = excluded.complete,
                    updated_at = excluded.updated_at,
                    completed_at = excluded.completed_at,
                    as_of = excluded.as_of,
                    engine_version = excluded.engine_version,
                    findings_id = excluded.findings_id,
                    summary_json = excluded.summary_json,
                    module_states_json = excluded.module_states_json,
                    assessment_json = excluded.assessment_json
                WHERE assessments.target = excluded.target
                  AND assessments.target_kind = excluded.target_kind
                  AND assessments.created_at = excluded.created_at
                  AND json_extract(assessments.assessment_json, '$.hostname_addresses')
                      IS json_extract(excluded.assessment_json, '$.hostname_addresses')
                """,
                (
                    assessment_id,
                    record["target"],
                    record["target_kind"],
                    record["status"],
                    int(complete),
                    record["created_at"],
                    record["updated_at"],
                    record["completed_at"],
                    record["as_of"],
                    record["engine_version"],
                    record["findings_id"],
                    summary_json,
                    module_states_json,
                    assessment_json,
                ),
            )

            if cursor.rowcount != 1:
                raise StorageError("Assessment identity conflict.")

            for name in MODULE_NAMES:
                module = modules.get(name)

                if not isinstance(module, Mapping):
                    raise StorageError("Assessment module record is invalid.")

                connection.execute(
                    """
                    INSERT INTO assessment_modules (
                        assessment_id, module, state, error,
                        result_json, meta_json, updated_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(assessment_id, module) DO UPDATE SET
                        state = excluded.state,
                        error = excluded.error,
                        result_json = excluded.result_json,
                        meta_json = excluded.meta_json,
                        updated_at = excluded.updated_at
                    """,
                    (
                        assessment_id,
                        name,
                        str(module.get("state", "not_run")),
                        module.get("error"),
                        (
                            None
                            if module.get("result") is None
                            else _dump(module["result"])
                        ),
                        _dump(module.get("meta") or {}),
                        module.get("updated_at") or record["updated_at"],
                    ),
                )

            connection.commit()
        except StorageError:
            if connection is not None:
                try:
                    connection.rollback()
                except Exception:
                    pass
            raise
        except sqlite3.Error as error:
            if connection is not None:
                try:
                    connection.rollback()
                except Exception:
                    pass
            raise StorageError("Assessment could not be stored.") from error
        finally:
            if connection is not None:
                connection.close()

    # ------------------------------------------------------------------
    # Reads
    # ------------------------------------------------------------------

    def exists(self, assessment_id: str) -> bool:
        """Return whether an assessment id is stored."""

        self.initialize()

        try:
            with closing(self._connect()) as connection:
                row = connection.execute(
                    "SELECT 1 FROM assessments WHERE id = ? LIMIT 1",
                    (assessment_id,),
                ).fetchone()
        except sqlite3.Error as error:
            raise StorageError("Assessment storage is unavailable.") from error

        return row is not None

    def get_view(self, assessment_id: str) -> dict[str, Any] | None:
        """Return the stored public view-model for one assessment."""

        record = self.get_record(assessment_id)
        return record["view_model"] if record is not None else None

    def get_record(self, assessment_id: str) -> dict[str, Any] | None:
        """Return a validated stored view and raw inputs from one snapshot."""
        return self._get_record(assessment_id)

    def latest_record(self) -> dict[str, Any] | None:
        """Read the newest committed assessment by creation sequence."""
        return self._get_record()

    def _get_record(self, assessment_id: str | None = None) -> dict[str, Any] | None:
        self.initialize()
        try:
            with closing(self._connect()) as connection:
                connection.execute("BEGIN")
                return self._read_record(connection, assessment_id)
        except sqlite3.Error as error:
            raise StorageError("Assessment storage is unavailable.") from error

    def _read_record(
        self, connection: sqlite3.Connection, assessment_id: str | None = None
    ) -> dict[str, Any] | None:
        if assessment_id is None:
            row = connection.execute("SELECT * FROM assessments ORDER BY sequence DESC LIMIT 1").fetchone()
        else:
            row = connection.execute("SELECT * FROM assessments WHERE id = ?", (assessment_id,)).fetchone()
        if row is None:
            return None
        module_rows = connection.execute(
            """SELECT module, state, error, result_json, meta_json, updated_at
               FROM assessment_modules WHERE assessment_id = ?""",
            (row["id"],),
        ).fetchall()
        view = _load(row["assessment_json"])
        if not isinstance(view, dict) or not isinstance(view.get("modules"), dict):
            raise StorageError("Stored assessment view is invalid.")

        modules = {
            item["module"]: {
                "state": item["state"],
                "error": item["error"],
                "result": _load(item["result_json"]),
                "meta": _load(item["meta_json"]),
                "updated_at": item["updated_at"],
            }
            for item in module_rows
        }
        states = _load(row["module_states_json"])
        if not isinstance(states, dict):
            raise StorageError("Stored assessment module index is invalid.")

        # Version 1 records predate HTTP. Only that known absence is legal.
        if "http" not in modules and "http" not in view["modules"] and "http" not in states:
            modules["http"] = {"state": "not_run", "error": None, "result": None, "meta": {}, "updated_at": None}
            view["modules"]["http"] = {
                "state": "not_run", "error": None, "started_at": None,
                "completed_at": None, "duration_seconds": None,
            }
            states["http"] = "not_run"

        record = {
            "id": row["id"], "target": row["target"], "target_kind": row["target_kind"],
            "status": row["status"], "complete": bool(row["complete"]),
            "created_at": row["created_at"], "updated_at": row["updated_at"],
            "completed_at": row["completed_at"], "as_of": row["as_of"],
            "engine_version": row["engine_version"], "findings_id": row["findings_id"],
            "summary": _load(row["summary_json"]), "module_states": states,
            "view_model": view, "modules": modules,
        }
        self._validate_record(record, modules)
        if states != {name: modules[name]["state"] for name in MODULE_NAMES}:
            raise StorageError("Stored assessment module index is inconsistent.")
        return record

    @staticmethod
    def _validate_record(record, modules):
        view = record["view_model"]
        if type(view.get("complete")) is not bool or not isinstance(record["summary"], Mapping):
            raise StorageError("Assessment view has invalid completion or summary data.")
        view_modules = view.get("modules")
        if (
            not isinstance(view_modules, Mapping)
            or set(modules) != set(MODULE_NAMES)
            or set(view_modules) != set(MODULE_NAMES)
        ):
            raise StorageError("Assessment module records are incomplete.")
        for field in (
            "id", "target", "target_kind", "status", "complete", "created_at", "updated_at",
            "completed_at", "as_of", "engine_version", "findings_id", "summary",
        ):
            view_key = "assessment_id" if field == "id" else field
            if view.get(view_key) != record[field]:
                raise StorageError("Assessment view does not match its record.")
        if not all(isinstance(view.get(key), list)
                   for key in ("findings", "observations", "checks", "coverage_gaps")):
            raise StorageError("Stored assessment judgments are incomplete.")
        try:
            expected = compute_findings_id(view, engine_version=record["engine_version"])
        except (KeyError, TypeError, ValueError) as error:
            raise StorageError("Stored assessment judgments are invalid.") from error
        if expected != record["findings_id"]:
            raise StorageError("Stored assessment judgments do not match their recorded identity.")
        for name in MODULE_NAMES:
            module = modules[name]
            module_view = view_modules[name]
            if (
                not isinstance(module, Mapping) or not isinstance(module_view, Mapping)
                or not isinstance(module.get("meta"), Mapping)
                or not isinstance(module.get("state"), str)
                or module["state"] not in _MODULE_STATES
                or module["state"] != module_view.get("state")
                or module.get("error") != module_view.get("error")
                or module_state(name, module.get("result")) != module["state"]
            ):
                raise StorageError("Assessment module record is inconsistent.")
        complete = all(modules[name]["state"] == "completed" for name in ("scan", "traffic", "tls"))
        if complete != record["complete"] or record["status"] != ("complete" if complete else "partial"):
            raise StorageError("Assessment completion does not match module states.")

    def list_page(
        self,
        limit: int,
        offset: int,
    ) -> tuple[list[dict[str, Any]], int]:
        """Return one page of history summaries and the total count."""

        if (
            type(limit) is not int
            or limit < 1
            or limit > 100
            or type(offset) is not int
            or offset < 0
        ):
            raise ValueError("Invalid pagination.")

        self.initialize()

        try:
            with closing(self._connect()) as connection:
                connection.execute("BEGIN")
                total = int(
                    connection.execute(
                        "SELECT COUNT(*) FROM assessments"
                    ).fetchone()[0]
                )
                rows = connection.execute(
                    """
                    SELECT id, target, target_kind, status, complete,
                           created_at, updated_at, completed_at, as_of,
                           engine_version, findings_id, summary_json,
                           module_states_json
                    FROM assessments
                    ORDER BY sequence DESC
                    LIMIT ? OFFSET ?
                    """,
                    (limit, offset),
                ).fetchall()
                states_by_id = {}
                for row in rows:
                    states = _load(row["module_states_json"])
                    if isinstance(states, dict) and set(states) == set(MODULE_NAMES) - {"http"}:
                        # Only detail reconstruction can distinguish a v1 row
                        # from a damaged modern index. Use the same read transaction.
                        states = self._read_record(connection, row["id"])["module_states"]
                    states_by_id[row["id"]] = states

        except sqlite3.Error as error:
            raise StorageError("Assessment storage is unavailable.") from error

        items = [
            {
                "assessment_id": row["id"],
                "target": row["target"],
                "target_kind": row["target_kind"],
                "status": row["status"],
                "complete": bool(row["complete"]),
                "created_at": row["created_at"],
                "updated_at": row["updated_at"],
                "completed_at": row["completed_at"],
                "as_of": row["as_of"],
                "engine_version": row["engine_version"],
                "findings_id": row["findings_id"],
                "modules": states_by_id[row["id"]],
                "summary": _load(row["summary_json"]) or {},
            }
            for row in rows
        ]

        return items, total

