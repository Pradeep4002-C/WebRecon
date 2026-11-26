"""Tests for modules.assessment: the shared view-model and its identity.

Refinement D: one ``as_of`` timestamp and one ``findings_id`` are generated
per completed assessment and returned unchanged until the underlying
assessment changes.
"""

from __future__ import annotations

import json
import threading
import time
import unittest
from datetime import datetime, timedelta, timezone

from modules.analysis import analyze
from modules.assessment import AssessmentStore, build_assessment
from modules.findings import (
    ENGINE_VERSION,
    SEVERITY_NOTE,
    SEVERITY_SCALE,
    STATUS_DEFINITIONS,
    compute_findings_id,
    evaluate,
)
from tests.fixtures import (
    AS_OF,
    clone,
    real_inputs,
    real_scan,
    real_tls,
    real_traffic,
)


T0 = datetime(2026, 11, 20, 10, 0, 0, tzinfo=timezone.utc)

META = {
    "scan": {
        "started_at": "2026-11-20T10:00:00Z",
        "completed_at": "2026-11-20T10:00:13Z",
        "duration_seconds": 13.2,
    },
    "tls": {
        "started_at": "2026-11-20T10:00:14Z",
        "completed_at": "2026-11-20T10:00:15Z",
        "duration_seconds": 1.1,
    },
    "traffic": {
        "started_at": "2026-11-20T10:00:16Z",
        "completed_at": "2026-11-20T10:00:26Z",
        "duration_seconds": 10.0,
    },
}


class FakeClock:
    """A clock that advances one minute every time it is read."""

    def __init__(self, start=T0):
        self.now = start
        self.reads = 0

    def __call__(self):
        self.reads += 1
        value = self.now
        self.now = self.now + timedelta(minutes=1)

        return value


class BuildAssessmentTests(unittest.TestCase):
    def setUp(self):
        self.scan, self.traffic, self.tls = real_inputs()
        self.assessment = build_assessment(
            self.scan, self.traffic, self.tls, META, as_of=AS_OF
        )

    def test_top_level_shape(self):
        self.assertEqual(
            set(self.assessment),
            {
                "engine_version", "as_of", "findings_id", "complete",
                "modules", "analysis", "findings", "observations", "checks",
                "coverage_gaps", "summary", "severity_scale",
                "severity_note", "status_definitions",
            },
        )

    def test_identity_fields(self):
        self.assertEqual(self.assessment["engine_version"], ENGINE_VERSION)
        self.assertEqual(self.assessment["as_of"], "2026-11-20T10:00:00Z")
        self.assertRegex(self.assessment["findings_id"], r"^WRF-[0-9A-F]{12}$")

    def test_findings_id_is_the_engines_fingerprint(self):
        evaluation = evaluate(analyze(*real_inputs(), AS_OF))

        self.assertEqual(
            self.assessment["findings_id"], compute_findings_id(evaluation)
        )

    def test_findings_and_observations_are_exactly_the_engines(self):
        evaluation = evaluate(analyze(*real_inputs(), AS_OF))

        for key in (
            "findings", "observations", "checks", "coverage_gaps", "summary",
        ):
            with self.subTest(key):
                self.assertEqual(self.assessment[key], evaluation[key])

    def test_severity_scale_and_status_definitions_come_from_the_engine(self):
        self.assertEqual(
            self.assessment["severity_scale"], [dict(i) for i in SEVERITY_SCALE]
        )
        self.assertEqual(
            self.assessment["status_definitions"], STATUS_DEFINITIONS
        )
        self.assertEqual(self.assessment["severity_note"], SEVERITY_NOTE)

    def test_the_severity_note_denies_a_score(self):
        self.assertIn("not a CVSS score", SEVERITY_NOTE)
        self.assertIn("no overall risk score or grade", SEVERITY_NOTE)

    def test_no_risk_score_or_grade_field_exists(self):
        text = json.dumps(self.assessment).lower()

        for key in ('"score"', '"grade"', '"risk_score"', '"rating"'):
            self.assertNotIn(key, text)

    def test_module_state_and_timings(self):
        modules = self.assessment["modules"]

        self.assertEqual(set(modules), {"scan", "traffic", "tls", "http"})
        self.assertEqual(modules["scan"]["state"], "completed")
        self.assertEqual(modules["scan"]["duration_seconds"], 13.2)
        self.assertEqual(
            modules["traffic"]["started_at"], "2026-11-20T10:00:16Z"
        )
        self.assertIsNone(modules["scan"]["error"])
        self.assertTrue(self.assessment["complete"])

    def test_complete_requires_every_module_to_have_completed(self):
        cases = {
            "scan not run": (None, self.traffic, self.tls),
            "tls failed": (self.scan, self.traffic, {"success": False}),
            "traffic partial": (
                self.scan,
                {"success": False, "packet_count": 3},
                self.tls,
            ),
        }

        for name, (scan, traffic, tls) in cases.items():
            with self.subTest(name):
                result = build_assessment(scan, traffic, tls, as_of=AS_OF)

                self.assertFalse(result["complete"])

    def test_failed_module_reports_its_error(self):
        result = build_assessment(
            self.scan, self.traffic,
            {"success": False, "error": "OpenSSL is not installed."},
            as_of=AS_OF,
        )

        self.assertEqual(result["modules"]["tls"]["state"], "failed")
        self.assertEqual(
            result["modules"]["tls"]["error"], "OpenSSL is not installed."
        )

    def test_missing_meta_gives_null_timings(self):
        result = build_assessment(
            self.scan, self.traffic, self.tls, as_of=AS_OF
        )

        for name in ("scan", "traffic", "tls"):
            self.assertEqual(
                (
                    result["modules"][name]["started_at"],
                    result["modules"][name]["completed_at"],
                    result["modules"][name]["duration_seconds"],
                ),
                (None, None, None),
            )

    def test_meta_is_sanitised(self):
        meta = {
            "scan": {
                "started_at": "x",
                "duration_seconds": True,
                "completed_at": {"nested": 1},
                "evil": "<script>",
            },
            "unknown_module": {"started_at": "y"},
            "tls": "not a mapping",
        }
        result = build_assessment(
            self.scan, self.traffic, self.tls, meta, as_of=AS_OF
        )
        scan = result["modules"]["scan"]

        self.assertEqual(scan["started_at"], "x")
        self.assertIsNone(scan["duration_seconds"])
        self.assertIsNone(scan["completed_at"])
        self.assertNotIn("evil", scan)
        self.assertNotIn("unknown_module", result["modules"])
        self.assertIsNone(result["modules"]["tls"]["started_at"])

    def test_meta_of_the_wrong_type_is_ignored(self):
        for meta in ("text", 5, ["a"], None):
            with self.subTest(meta=meta):
                result = build_assessment(
                    self.scan, self.traffic, self.tls, meta, as_of=AS_OF
                )

                self.assertIsNone(result["modules"]["scan"]["started_at"])

    def test_as_of_drives_time_dependent_findings(self):
        later = datetime(2028, 1, 1, tzinfo=timezone.utc)
        result = build_assessment(
            self.scan, self.traffic, self.tls, as_of=later
        )

        self.assertEqual(result["as_of"], "2028-01-01T00:00:00Z")
        self.assertIn(
            "WR-TLS-04", [item["id"] for item in result["findings"]]
        )

    def test_as_of_is_formatted_in_utc_without_microseconds(self):
        ist = timezone(timedelta(hours=5, minutes=30))
        moment = datetime(2026, 11, 20, 15, 30, 5, 987654, tzinfo=ist)
        result = build_assessment(
            self.scan, self.traffic, self.tls, as_of=moment
        )

        self.assertEqual(result["as_of"], "2026-11-20T10:00:05Z")

    def test_naive_as_of_is_treated_as_utc(self):
        result = build_assessment(
            self.scan, self.traffic, self.tls, as_of=datetime(2026, 11, 20, 10)
        )

        self.assertEqual(result["as_of"], "2026-11-20T10:00:00Z")

    def test_is_pure_and_does_not_mutate_inputs(self):
        scan, traffic, tls = real_inputs()
        before = (clone(scan), clone(traffic), clone(tls), clone(META))
        meta = clone(META)

        first = build_assessment(scan, traffic, tls, meta, as_of=AS_OF)
        second = build_assessment(scan, traffic, tls, meta, as_of=AS_OF)

        self.assertEqual((scan, traffic, tls, meta), before)
        self.assertEqual(first, second)

    def test_the_view_model_is_json_serialisable(self):
        json.dumps(self.assessment)

    def test_nothing_run(self):
        result = build_assessment(None, None, None, as_of=AS_OF)

        self.assertFalse(result["complete"])
        self.assertEqual(result["findings"], [])
        self.assertEqual(result["summary"]["finding_count"], 0)
        self.assertEqual(
            {m["state"] for m in result["modules"].values()}, {"not_run"}
        )

    def test_returned_constants_are_copies(self):
        self.assessment["severity_scale"][0]["label"] = "tampered"
        self.assessment["status_definitions"]["passed"]["label"] = "tampered"
        fresh = build_assessment(*real_inputs(), as_of=AS_OF)

        self.assertEqual(fresh["severity_scale"][0]["label"], "High")
        self.assertEqual(
            fresh["status_definitions"]["passed"]["label"],
            "No issue detected",
        )
        self.assertEqual(SEVERITY_SCALE[0]["label"], "High")
        self.assertEqual(STATUS_DEFINITIONS["passed"]["label"],
                         "No issue detected")


class AssessmentIdentityTests(unittest.TestCase):
    """Refinement D."""

    def setUp(self):
        self.clock = FakeClock()
        self.store = AssessmentStore(clock=self.clock)
        self.scan, self.traffic, self.tls = real_inputs()

    def snapshot(self, **overrides):
        values = {
            "scan": self.scan, "traffic": self.traffic, "tls": self.tls,
            "meta": META,
        }
        values.update(overrides)

        return self.store.snapshot(
            values["scan"], values["traffic"], values["tls"], values["meta"]
        )

    def test_repeated_requests_return_the_same_identity(self):
        first = self.snapshot()
        second = self.snapshot()
        third = self.snapshot()

        self.assertEqual(first["as_of"], "2026-11-20T10:00:00Z")
        self.assertEqual(first["as_of"], second["as_of"])
        self.assertEqual(first["as_of"], third["as_of"])
        self.assertEqual(first["findings_id"], second["findings_id"])
        self.assertEqual(first, second)
        self.assertEqual(first, third)

    def test_the_clock_is_read_once_per_assessment(self):
        for _ in range(5):
            self.snapshot()

        self.assertEqual(self.clock.reads, 1)

    def test_identity_survives_the_passage_of_time(self):
        first = self.snapshot()
        self.clock.now += timedelta(days=400)
        later = self.snapshot()

        self.assertEqual(first["as_of"], later["as_of"])
        # The certificate expired 'in the meantime', but the assessment was
        # taken at as_of, so it is not re-evaluated against the later clock.
        self.assertEqual(first["findings"], later["findings"])
        self.assertNotIn("WR-TLS-04", [f["id"] for f in later["findings"]])

    def test_a_changed_module_result_starts_a_new_assessment(self):
        first = self.snapshot()
        changed = clone(self.tls)
        changed["certificate"]["certificate_authority"] = "TRUE"
        second = self.snapshot(tls=changed)

        self.assertNotEqual(first["as_of"], second["as_of"])
        self.assertEqual(second["as_of"], "2026-11-20T10:01:00Z")
        self.assertNotEqual(first["findings_id"], second["findings_id"])
        self.assertEqual(self.clock.reads, 2)

    def test_each_changed_input_is_detected(self):
        self.snapshot()
        scan = clone(self.scan)
        scan["output"] = scan["output"] + "\n"
        traffic = clone(self.traffic)
        traffic["packet_count"] = 55

        for name, overrides in (
            ("scan", {"scan": scan}),
            ("traffic", {"traffic": traffic}),
            ("tls", {"tls": None}),
        ):
            with self.subTest(name):
                reads = self.clock.reads
                self.snapshot(**overrides)

                self.assertEqual(self.clock.reads, reads + 1)

    def test_rerunning_with_identical_output_is_a_new_assessment(self):
        first = self.snapshot()
        rerun_meta = clone(META)
        rerun_meta["scan"]["started_at"] = "2026-11-20T10:30:00Z"
        second = self.snapshot(meta=rerun_meta)

        self.assertNotEqual(first["as_of"], second["as_of"])
        # Same evidence, so the same findings content: the fingerprint
        # identifies content, as_of identifies the run.
        self.assertEqual(first["findings_id"], second["findings_id"])

    def test_returning_to_earlier_inputs_is_treated_as_a_new_assessment(self):
        first = self.snapshot()
        self.snapshot(tls=None)
        third = self.snapshot()

        self.assertNotEqual(first["as_of"], third["as_of"])

    def test_mutating_a_returned_snapshot_does_not_affect_the_store(self):
        first = self.snapshot()
        first["findings"].append({"id": "tampered"})
        first["as_of"] = "tampered"
        first["modules"]["scan"]["state"] = "tampered"
        second = self.snapshot()

        self.assertEqual(second["as_of"], "2026-11-20T10:00:00Z")
        self.assertNotIn("tampered", json.dumps(second))

    def test_reset_forgets_the_assessment(self):
        first = self.snapshot()
        self.store.reset()
        second = self.snapshot()

        self.assertNotEqual(first["as_of"], second["as_of"])

    def test_mutating_the_stored_raw_results_is_detected(self):
        first = self.snapshot()
        self.traffic["packet_count"] = 9999
        second = self.snapshot()

        self.assertNotEqual(first["as_of"], second["as_of"])

    def test_an_empty_store_still_gives_an_identity(self):
        result = self.store.snapshot(None, None, None)

        self.assertEqual(result["as_of"], "2026-11-20T10:00:00Z")
        self.assertRegex(result["findings_id"], r"^WRF-[0-9A-F]{12}$")
        self.assertFalse(result["complete"])

    def test_the_default_clock_produces_a_utc_timestamp(self):
        store = AssessmentStore()
        result = store.snapshot(*real_inputs())

        self.assertRegex(result["as_of"], r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$")
        self.assertEqual(result, store.snapshot(*real_inputs()))

    def test_concurrent_requests_share_one_identity(self):
        # A slow clock keeps the "no snapshot yet" window open, so without
        # the store's lock several threads would each generate their own.
        class SlowClock(FakeClock):
            def __call__(self):
                time.sleep(0.05)

                return super().__call__()

        self.clock = SlowClock()
        self.store = AssessmentStore(clock=self.clock)
        results = []
        barrier = threading.Barrier(8)

        def worker():
            barrier.wait()
            results.append(self.snapshot())

        threads = [threading.Thread(target=worker) for _ in range(8)]

        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()

        self.assertEqual(len(results), 8)
        self.assertEqual(len({item["as_of"] for item in results}), 1)
        self.assertEqual(len({item["findings_id"] for item in results}), 1)
        self.assertEqual(self.clock.reads, 1)

    def test_unserialisable_results_do_not_break_identity(self):
        class Odd:
            pass

        scan = {"success": True, "output": "x", "extra": Odd()}
        first = self.store.snapshot(scan, None, None)
        second = self.store.snapshot(scan, None, None)

        self.assertEqual(first["as_of"], second["as_of"])


class DashboardPdfSharedViewModelTests(unittest.TestCase):
    """What both consumers will read must be one object, not two."""

    def test_identical_inputs_give_identical_view_models(self):
        a = build_assessment(*real_inputs(), META, as_of=AS_OF)
        b = build_assessment(*real_inputs(), META, as_of=AS_OF)

        self.assertEqual(a, b)

    def test_a_store_snapshot_equals_a_direct_build_at_the_same_instant(self):
        store = AssessmentStore(clock=lambda: AS_OF)
        snapshot = store.snapshot(*real_inputs(), META)
        direct = build_assessment(*real_inputs(), META, as_of=AS_OF)

        self.assertEqual(snapshot, direct)


if __name__ == "__main__":
    unittest.main()
