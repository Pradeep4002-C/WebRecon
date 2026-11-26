"""Tests for the SQLite assessment repository."""

from __future__ import annotations

import sqlite3
import stat
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from modules.assessment import build_assessment
from modules.storage import (
    AssessmentRepository,
    StorageError,
)
from tests.fixtures import AS_OF, real_scan, real_tls, real_traffic


CREATED_AT = "2026-11-20T10:00:00Z"
UPDATED_AT = "2026-11-20T10:00:30Z"
COMPLETED_AT = "2026-11-20T10:00:30Z"

META = {
    "scan": {
        "started_at": "2026-11-20T10:00:00Z",
        "completed_at": "2026-11-20T10:00:13Z",
        "duration_seconds": 13.0,
    },
    "traffic": {
        "started_at": "2026-11-20T10:00:14Z",
        "completed_at": "2026-11-20T10:00:24Z",
        "duration_seconds": 10.0,
    },
    "tls": {
        "started_at": "2026-11-20T10:00:25Z",
        "completed_at": "2026-11-20T10:00:30Z",
        "duration_seconds": 5.0,
    },
}


def make_record(
    assessment_id: str,
    target: str = "127.0.0.1",
    *,
    partial: bool = False,
    created_at: str = CREATED_AT,
    updated_at: str = UPDATED_AT,
) -> dict:
    """Build a repository record using the real assessment fixtures."""

    if partial:
        scan, traffic, tls = real_scan(), None, None
        completed_at = None
    else:
        scan, traffic, tls = real_scan(), real_traffic(), real_tls()
        completed_at = COMPLETED_AT

    view = build_assessment(
        scan,
        traffic,
        tls,
        META,
        http=None,
        as_of=AS_OF,
        assessment_id=assessment_id,
        target=target,
        target_kind="ipv4",
        created_at=created_at,
        updated_at=updated_at,
        completed_at=completed_at,
    )

    modules = {}

    for name, result in (
        ("scan", scan),
        ("traffic", traffic),
        ("tls", tls),
        ("http", None),
    ):
        modules[name] = {
            "state": view["modules"][name]["state"],
            "error": view["modules"][name]["error"],
            "result": result,
            "meta": META[name] if result is not None else {},
            "updated_at": (
                META[name]["completed_at"] if result is not None else None
            ),
        }

    return {
        "id": assessment_id,
        "target": target,
        "target_kind": "ipv4",
        "status": "complete" if view["complete"] else "partial",
        "complete": view["complete"],
        "created_at": created_at,
        "updated_at": updated_at,
        "completed_at": completed_at,
        "as_of": view["as_of"],
        "engine_version": view["engine_version"],
        "findings_id": view["findings_id"],
        "summary": view["summary"],
        "view_model": view,
        "modules": modules,
    }


class AssessmentRepositoryTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.path = Path(self.directory.name) / "assessments.sqlite3"
        self.repository = AssessmentRepository(self.path)
        self.repository.initialize()

    def tearDown(self):
        self.directory.cleanup()

    def test_database_is_created_with_restrictive_permissions(self):
        self.assertTrue(self.path.exists())
        self.assertEqual(
            stat.S_IMODE(self.path.stat().st_mode),
            0o600,
        )

    def test_complete_assessment_round_trip(self):
        record = make_record("WRA-" + "a" * 32)

        self.repository.save(record)

        self.assertEqual(
            self.repository.get_view(record["id"]),
            record["view_model"],
        )

        stored = self.repository.get_record(record["id"])

        self.assertIsNotNone(stored)
        self.assertEqual(stored["target"], "127.0.0.1")
        self.assertEqual(stored["status"], "complete")
        self.assertTrue(stored["complete"])
        self.assertEqual(stored["created_at"], CREATED_AT)
        self.assertEqual(stored["completed_at"], COMPLETED_AT)
        self.assertEqual(stored["modules"]["scan"]["result"], real_scan())
        self.assertEqual(stored["modules"]["traffic"]["result"], real_traffic())
        self.assertEqual(stored["modules"]["tls"]["result"], real_tls())

    def test_partial_assessment_round_trip(self):
        record = make_record("WRA-" + "b" * 32, partial=True)

        self.repository.save(record)
        stored = self.repository.get_record(record["id"])

        self.assertFalse(stored["complete"])
        self.assertEqual(stored["status"], "partial")
        self.assertIsNone(stored["completed_at"])
        self.assertEqual(stored["modules"]["scan"]["state"], "completed")
        self.assertEqual(stored["modules"]["traffic"]["state"], "not_run")
        self.assertEqual(stored["modules"]["tls"]["state"], "not_run")
        self.assertIsNone(stored["modules"]["traffic"]["result"])

    def test_repeated_save_does_not_create_duplicate_rows(self):
        record = make_record("WRA-" + "c" * 32)

        self.repository.save(record)
        self.repository.save(record)

        items, total = self.repository.list_page(20, 0)

        self.assertEqual(total, 1)
        self.assertEqual(len(items), 1)

    def test_update_preserves_created_at_and_target(self):
        assessment_id = "WRA-" + "d" * 32
        partial = make_record(assessment_id, partial=True)
        complete = make_record(
            assessment_id,
            updated_at="2026-11-20T10:05:00Z",
        )

        self.repository.save(partial)
        self.repository.save(complete)
        stored = self.repository.get_record(assessment_id)

        with self.assertRaises(StorageError):
            self.repository.save(make_record(assessment_id, created_at="2026-11-20T10:04:00Z"))
        self.assertEqual(self.repository.get_record(assessment_id), stored)
        self.assertEqual(stored["created_at"], CREATED_AT)
        self.assertEqual(stored["target"], "127.0.0.1")
        self.assertEqual(stored["updated_at"], "2026-11-20T10:05:00Z")
        self.assertTrue(stored["complete"])

    def test_identity_conflict_cannot_rewrite_another_target(self):
        assessment_id = "WRA-" + "e" * 32
        original = make_record(assessment_id, target="127.0.0.1")
        conflicting = make_record(assessment_id, target="127.0.0.2")

        self.repository.save(original)

        with self.assertRaises(StorageError):
            self.repository.save(conflicting)

        stored = self.repository.get_record(assessment_id)

        self.assertEqual(stored["target"], "127.0.0.1")
        self.assertEqual(
            stored["view_model"]["target"],
            "127.0.0.1",
        )

    def test_mismatched_view_identity_is_rejected(self):
        record = make_record("WRA-" + "f" * 32)
        record["view_model"] = dict(record["view_model"])
        record["view_model"]["assessment_id"] = "WRA-" + "0" * 32

        with self.assertRaises(StorageError):
            self.repository.save(record)

        self.assertFalse(self.repository.exists(record["id"]))

    def test_mismatched_view_target_is_rejected(self):
        record = make_record("WRA-" + "9" * 32, target="127.0.0.1")
        record["view_model"] = dict(record["view_model"])
        record["view_model"]["target"] = "127.0.0.2"

        with self.assertRaises(StorageError):
            self.repository.save(record)

        self.assertFalse(self.repository.exists(record["id"]))

    def test_list_page_is_newest_first_and_paginated(self):
        identifiers = [
            "WRA-" + character * 32 for character in ("1", "2", "3")
        ]

        for index, assessment_id in enumerate(identifiers, start=1):
            self.repository.save(
                make_record(
                    assessment_id,
                    target=f"127.0.0.{index}",
                )
            )

        first_page, total = self.repository.list_page(2, 0)
        second_page, _ = self.repository.list_page(2, 2)

        self.assertEqual(total, 3)
        self.assertEqual(
            [item["assessment_id"] for item in first_page],
            [identifiers[2], identifiers[1]],
        )
        self.assertEqual(
            [item["assessment_id"] for item in second_page],
            [identifiers[0]],
        )
        self.assertEqual(first_page[0]["target"], "127.0.0.3")
        self.assertNotIn("output", first_page[0])
        self.assertEqual(
            first_page[0]["summary"]["finding_count"],
            1,
        )

    def test_latest_record_returns_the_newest_assessment(self):
        first = "WRA-" + "4" * 32
        second = "WRA-" + "5" * 32

        self.repository.save(make_record(first))
        self.repository.save(make_record(second))

        latest = self.repository.latest_record()

        self.assertEqual(latest["id"], second)

    def test_unknown_assessment_is_not_found(self):
        unknown = "WRA-" + "6" * 32

        self.assertFalse(self.repository.exists(unknown))
        self.assertIsNone(self.repository.get_view(unknown))
        self.assertIsNone(self.repository.get_record(unknown))

    def test_invalid_stored_json_is_reported_safely(self):
        record = make_record("WRA-" + "7" * 32)
        self.repository.save(record)

        with sqlite3.connect(self.path) as connection:
            connection.execute(
                "UPDATE assessments SET assessment_json = ? WHERE id = ?",
                ("not-json", record["id"]),
            )

        with self.assertRaises(StorageError):
            self.repository.get_view(record["id"])

    def test_concurrent_saves_are_isolated(self):
        targets = [f"127.0.0.{index}" for index in range(1, 5)]

        def save(index, target):
            self.repository.save(
                make_record(
                    "WRA-" + format(index, "x") * 32,
                    target=target,
                )
            )

        with ThreadPoolExecutor(max_workers=4) as pool:
            list(pool.map(lambda pair: save(*pair), enumerate(targets)))

        items, total = self.repository.list_page(20, 0)

        self.assertEqual(total, 4)
        self.assertEqual({item["target"] for item in items}, set(targets))
        self.assertEqual(
            len({item["assessment_id"] for item in items}),
            4,
        )

    def test_unusable_storage_path_is_reported_safely(self):
        blocker = Path(self.directory.name) / "blocker"
        blocker.write_text("not a directory", encoding="utf-8")
        repository = AssessmentRepository(blocker / "assessments.sqlite3")

        with self.assertRaises(StorageError):
            repository.initialize()

    def test_newer_schema_version_is_refused(self):
        with sqlite3.connect(self.path) as connection:
            connection.execute("PRAGMA user_version = 99")

        newer = AssessmentRepository(self.path)

        with self.assertRaises(StorageError):
            newer.initialize()

    def test_target_text_is_parameterised(self):
        target = "127.0.0.1' OR 1=1 --"
        record = make_record("WRA-" + "8" * 32, target=target)

        self.repository.save(record)
        items, total = self.repository.list_page(20, 0)

        self.assertEqual(total, 1)
        self.assertEqual(items[0]["target"], target)


if __name__ == "__main__":
    unittest.main()
