"""Phase 5 tests for shared SQLite truth, process coordination and rollback."""

import json
import os
from pathlib import Path
import selectors
import sqlite3
import subprocess
import sys
import tempfile
import unittest
import urllib.request
from contextlib import closing
from unittest.mock import patch

from tests.fixtures import real_scan
from tests.phase8_lab import REVISION, pdf_text
from tests.test_storage import make_record

import app as web_app
from modules.storage import AssessmentConflict, AssessmentRepository, StorageError


_WORKER = r"""
import json
from pathlib import Path
import sys
import time

import app
from tests.fixtures import real_traffic

control = Path(sys.argv[1])

def traffic(*args, **kwargs):
    if (control / "pause").exists():
        (control / "entered").touch()
        deadline = time.monotonic() + 15
        while not (control / "continue").exists():
            if time.monotonic() > deadline:
                raise RuntimeError("test did not release collector")
            time.sleep(0.01)
    return real_traffic()

def scan(decision, policy):
    target = decision.pinned.requested.normalized
    return {"success": True, "output": f"Nmap scan report for {target}\nHost is up.\n"}

app.scan_target = scan
app.capture_traffic = traffic
app.analyze_http = lambda *a, **kw: {"success": True, "final_url": "http://127.0.0.1:8000/"}
if len(sys.argv) > 2:
    from wsgiref.simple_server import make_server
    with make_server("127.0.0.1", 0, app.app) as server:
        print(server.server_port, flush=True)
        server.serve_forever()
    raise SystemExit
client = app.app.test_client()
print("ready", flush=True)
for line in sys.stdin:
    method, url, payload = json.loads(line)
    print("request", flush=True)
    with client.open(url, method=method, json=payload) as response:
        print(json.dumps([response.status_code, response.get_json(),
                          response.headers.get("X-Assessment-Id")]), flush=True)
"""


def seed_v1_assessment(repository, assessment_id):
    repository.save(make_record(assessment_id))
    record = repository.get_record(assessment_id)
    del record["view_model"]["modules"]["http"]
    del record["view_model"]["analysis"]["http"]
    del record["module_states"]["http"]
    with closing(repository._connect()) as connection:
        connection.executescript("""
            ALTER TABLE assessment_modules RENAME TO modules_v2;
            CREATE TABLE assessment_modules (
                assessment_id TEXT NOT NULL REFERENCES assessments(id) ON DELETE CASCADE,
                module TEXT NOT NULL CHECK (module IN ('scan', 'traffic', 'tls')),
                state TEXT NOT NULL, error TEXT, result_json TEXT,
                meta_json TEXT NOT NULL, updated_at TEXT NOT NULL,
                PRIMARY KEY (assessment_id, module)
            );
            INSERT INTO assessment_modules SELECT * FROM modules_v2 WHERE module != 'http';
            DROP TABLE modules_v2;
        """)
        connection.execute("UPDATE assessments SET assessment_json = ?, module_states_json = ?",
                           (json.dumps(record["view_model"]), json.dumps(record["module_states"])))
        connection.execute("PRAGMA user_version = 1")
        connection.commit()
    return record


class Phase5ReliabilityTests(unittest.TestCase):
    def setUp(self):
        self.directory = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.repo = AssessmentRepository(self.directory / "evidence.sqlite3", timeout=0.15)

    def worker(self):
        worker = subprocess.Popen(
            [sys.executable, "-u", "-c", _WORKER, str(self.directory)],
            env={**os.environ, "WEBRECON_DB_PATH": str(self.repo.path)},
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, bufsize=0,
        )
        self.addCleanup(self.close_worker, worker)
        self.assertEqual(self.line(worker), "ready")
        return worker

    def line(self, worker):
        # The child emits one line for each turn of the handshake. select
        # guards against a hung process and all requests have explicit bounds.
        with selectors.DefaultSelector() as selector:
            selector.register(worker.stdout, selectors.EVENT_READ)
            if not selector.select(timeout=20):
                self.fail("Worker did not respond.")
        line = worker.stdout.readline()
        self.assertTrue(line, f"Worker exited with {worker.poll()}")
        return line.decode().rstrip()

    @staticmethod
    def close_worker(worker):
        worker.stdin.close()
        try:
            worker.wait(timeout=2)
        except subprocess.TimeoutExpired:
            worker.kill()
            worker.wait(timeout=5)
        finally:
            worker.stdout.close()

    def begin(self, worker, method, url, payload=None):
        worker.stdin.write((json.dumps([method, url, payload]) + "\n").encode())
        self.assertEqual(self.line(worker), "request")

    def finish(self, worker):
        return json.loads(self.line(worker))

    def request(self, worker, method, url, payload=None):
        self.begin(worker, method, url, payload)
        return self.finish(worker)

    def start(self, worker, target="127.0.0.1"):
        code, data, _ = self.request(worker, "POST", "/api/scan", {"target": target})
        self.assertEqual(code, 200, data)
        self.assertTrue(data["success"])
        return data["assessment_id"]

    def pause_traffic(self, worker, assessment_id):
        import time

        (self.directory / "pause").touch()
        self.addCleanup((self.directory / "continue").touch)
        self.begin(worker, "POST", "/api/traffic", {"target": "127.0.0.1", "assessment_id": assessment_id})
        deadline = time.monotonic() + 10
        while not (self.directory / "entered").exists():
            self.assertLess(time.monotonic(), deadline, "Collector failed to reach the fixture.")
            time.sleep(0.01)

    def test_workers_share_current_and_queue_collectors_without_blocking_reads(self):
        a, b, reader = self.worker(), self.worker(), self.worker()
        first = self.start(a)
        self.assertEqual(self.request(b, "GET", "/api/assessment")[1]["assessment_id"], first)
        self.pause_traffic(a, first)
        self.begin(b, "POST", "/api/http", {"target": "127.0.0.1", "assessment_id": first})

        status, pending, _ = self.request(reader, "GET", "/api/assessment")
        self.assertEqual(status, 200)
        self.assertEqual(pending["assessment_id"], first)
        self.assertEqual(pending["modules"]["traffic"]["state"], "not_run")
        self.assertEqual(pending["modules"]["http"]["state"], "not_run")
        # A SQLite writer can acquire its transaction while network work is paused.
        with closing(self.repo._connect()) as connection:
            connection.execute("BEGIN IMMEDIATE")
            connection.rollback()

        (self.directory / "continue").touch()
        for worker in (a, b):
            status, result, _ = self.finish(worker)
            self.assertEqual(status, 200, result)
            self.assertEqual(result["assessment_id"], first)
        merged = self.request(reader, "GET", "/api/assessment")[1]
        for module in ("traffic", "http"):
            self.assertEqual(merged["modules"][module]["state"], "completed")

        second = self.start(b, "127.0.0.2")
        self.assertNotEqual(second, first)
        self.assertEqual(self.request(a, "GET", "/api/assessment")[1]["assessment_id"], second)
        self.assertEqual(self.request(a, "POST", "/api/traffic", {
            "target": "127.0.0.1", "assessment_id": first,
        })[0], 409)
        if self.pdf_supported():
            self.assertEqual(self.request(a, "GET", "/api/report")[::2], [200, second])
            self.assertEqual(self.request(a, "GET", f"/api/report?assessment_id={first}")[::2], [200, first])
        self.assertEqual(self.repo.get_record(first)["view_model"], merged)

    @staticmethod
    def pdf_supported():
        from modules.report import PDF_BACKEND_AVAILABLE
        return PDF_BACKEND_AVAILABLE

    def test_two_wsgi_processes_serve_one_current_view_over_http(self):
        def server():
            process = subprocess.Popen(
                [sys.executable, "-u", "-c", _WORKER, str(self.directory), "http"],
                env={**os.environ, "WEBRECON_DB_PATH": str(self.repo.path)},
                stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, bufsize=0,
            )

            def shutdown():
                process.terminate()
                process.wait(timeout=5)
                process.stdout.close()

            self.addCleanup(shutdown)
            return f"http://127.0.0.1:{self.line(process)}"

        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))

        def request(server_url, endpoint, target=None):
            body = json.dumps({"target": target}).encode() if target else None
            http_request = urllib.request.Request(
                server_url + endpoint, data=body, headers={"Content-Type": "application/json"}
            )
            with opener.open(http_request, timeout=10) as response:
                return json.load(response)

        a, b = server(), server()
        first = request(a, "/api/scan", "127.0.0.1")
        self.assertEqual(request(b, "/api/assessment")["assessment_id"], first["assessment_id"])
        second = request(b, "/api/scan", "127.0.0.2")
        self.assertNotEqual(first["assessment_id"], second["assessment_id"])
        self.assertEqual(request(a, "/api/assessment")["assessment_id"], second["assessment_id"])

    def test_late_result_rejected_after_external_replacement(self):
        a = self.worker()
        first = self.start(a)
        self.pause_traffic(a, first)
        before = self.repo.get_record(first)
        replacement = make_record("WRA-" + "f" * 32, target="127.0.0.2", partial=True)
        self.repo.save(replacement, expected_current=before)
        (self.directory / "continue").touch()
        status, response, _ = self.finish(a)
        self.assertEqual(status, 409)
        self.assertFalse(response["success"])
        self.assertEqual(self.repo.get_record(first), before)
        newest = self.repo.latest_record()
        self.assertEqual(newest["id"], replacement["id"])
        self.assertEqual(newest["modules"]["traffic"]["state"], "not_run")

    def test_crashed_collector_leaves_committed_current_and_releases_coordination(self):
        a, b = self.worker(), self.worker()
        first = self.start(a)
        self.pause_traffic(a, first)
        a.kill()
        a.wait(timeout=5)
        self.assertEqual(self.request(b, "GET", "/api/assessment")[1]["assessment_id"], first)
        self.assertNotEqual(self.start(b, "127.0.0.2"), first)
        self.assertEqual(self.repo.get_record(first)["modules"]["traffic"]["state"], "not_run")

    def test_transaction_rolls_back_if_a_later_module_write_fails(self):
        previous = make_record("WRA-" + "a" * 32, partial=True)
        self.repo.save(previous)
        stored = self.repo.get_record(previous["id"])
        with closing(self.repo._connect()) as connection:
            connection.execute("""CREATE TRIGGER fail_http BEFORE UPDATE ON assessment_modules
                WHEN NEW.module = 'http'
                BEGIN SELECT RAISE(ABORT, 'fixture abort'); END""")
        with self.assertRaises(StorageError):
            self.repo.save(make_record(previous["id"]), expected_current=stored)
        self.assertEqual(self.repo.latest_record(), stored)

    def test_cas_refuses_same_id_update_from_a_stale_revision(self):
        assessment_id = "WRA-" + "a" * 32
        self.repo.save(make_record(assessment_id, partial=True))
        base = self.repo.get_record(assessment_id)
        other = AssessmentRepository(self.repo.path)
        other.save(make_record(assessment_id), expected_current=base)
        committed = other.latest_record()
        with self.assertRaises(AssessmentConflict):
            self.repo.save(make_record(assessment_id, partial=True), expected_current=base)
        self.assertEqual(self.repo.latest_record(), committed)

    def test_busy_database_returns_503_without_successful_publication(self):
        self.repo.initialize()
        with closing(self.repo._connect()) as connection, patch.object(
            web_app, "assessment_repository", self.repo
        ), patch.object(web_app, "scan_target", return_value=real_scan()):
            connection.execute("BEGIN IMMEDIATE")
            client = web_app.app.test_client()
            blocked = client.post("/api/scan", json={"target": "127.0.0.1"})
            self.assertEqual(blocked.status_code, 503)
            self.assertNotIn("assessment_id", blocked.get_json())
            connection.rollback()
            self.assertIsNone(self.repo.latest_record())
            self.assertEqual(client.post("/api/scan", json={"target": "127.0.0.1"}).status_code, 200)

    def test_foreign_key_and_corrupt_module_payload_are_enforced(self):
        assessment_id = "WRA-" + "a" * 32
        self.repo.save(make_record(assessment_id))
        with closing(self.repo._connect()) as connection:
            with self.assertRaises(sqlite3.IntegrityError):
                connection.execute("UPDATE assessment_modules SET assessment_id = 'orphan'")
            connection.rollback()
            connection.execute("DELETE FROM assessment_modules WHERE module = 'http'")
            connection.commit()
        with self.assertRaises(StorageError):
            self.repo.latest_record()
        self.repo.save(make_record(assessment_id))
        for column, bad in (("state", "nonsense"), ("result_json", "{"), ("meta_json", "[]")):
            original = self.repo.get_record(assessment_id)["modules"]["scan"]
            with closing(self.repo._connect()) as connection:
                key = {"state": "state", "result_json": "result", "meta_json": "meta"}[column]
                old = original[key] if key == "state" else json.dumps(original[key])
                connection.execute(f"UPDATE assessment_modules SET {column} = ? WHERE module = 'scan'", (bad,))
                connection.commit()
                with self.assertRaises(StorageError):
                    self.repo.get_record(assessment_id)
                connection.execute(f"UPDATE assessment_modules SET {column} = ? WHERE module = 'scan'", (old,))
                connection.commit()

    def test_version_one_migration_keeps_history_and_adds_legacy_http_view(self):
        assessment_id = "WRA-" + "a" * 32
        record = seed_v1_assessment(self.repo, assessment_id)
        migrated = AssessmentRepository(self.repo.path)
        restored = migrated.latest_record()
        self.assertEqual(restored["id"], assessment_id)
        self.assertEqual(restored["view_model"]["findings"], record["view_model"]["findings"])
        self.assertEqual(restored["modules"]["http"]["state"], "not_run")
        with patch.object(web_app, "assessment_repository", migrated), web_app.app.test_client() as client:
            listed = client.get("/api/assessments").get_json()["assessments"][0]["modules"]
            for path in ("/api/assessment", "/api/assessments/" + assessment_id):
                response = client.get(path + "?details=1")
                detail = response.get_json()["modules"]
                self.assertEqual(listed, {name: module["state"] for name, module in detail.items()})
            section = pdf_text(client, assessment_id, response.headers[REVISION]).split("6. HTTP Security Analysis", 1)[1]
            self.assertRegex(section, r"Module state\s+Not run")
            self.assertRegex(section, r"Allowed methods\s+Not run")
        self.addCleanup(web_app._clear_current_locked)
        with closing(migrated._connect()) as connection:
            self.assertEqual(connection.execute("PRAGMA user_version").fetchone()[0], 2)
            self.assertEqual(connection.execute("PRAGMA foreign_key_check").fetchall(), [])
        self.assertEqual(AssessmentRepository(self.repo.path).latest_record(), restored)
