"""Opt-in Chromium verification of the workspace security boundary."""

from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import sys
import tempfile
from threading import Thread
from unittest.mock import patch
from urllib.request import Request, urlopen

from tests.phase6_browser import browser, process, startup_line, wait


def serve(seed):
    from werkzeug.serving import make_server

    from tests.test_phase6_dashboard import fixture_scan, send_collector, web_app
    from tests.test_phase7_security import TARGET, fixture_http

    with patch.multiple(web_app, scan_target=fixture_scan, analyze_http=fixture_http):
        with make_server("127.0.0.1", 0, web_app.app, threaded=True) as server:
            assessment_id = None
            if seed:
                with web_app.app.test_client() as client:
                    assessment_id = send_collector(client, "scan", TARGET)["assessment_id"]
            print(json.dumps({"port": server.server_port, "id": assessment_id}), flush=True)
            server.serve_forever()


@contextmanager
def separate_origin():
    class PlainPage(BaseHTTPRequestHandler):
        def do_GET(self):
            body = b"<!doctype html><title>Separate local test origin</title>"
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    with ThreadingHTTPServer(("127.0.0.1", 0), PlainPage) as http:
        thread = Thread(target=http.serve_forever)
        thread.start()
        try:
            yield f"http://127.0.0.1:{http.server_port}/"
        finally:
            http.shutdown()
            thread.join(timeout=5)


def exercise():
    with tempfile.TemporaryDirectory() as folder:
        settings = {**os.environ, "WEBRECON_DB_PATH": str(Path(folder) / "security.sqlite3")}
        server = [sys.executable, "-m", "tests.phase7_browser"]
        with process([*server, "--seed"], env=settings) as child, browser(Path(folder)) as driver:
            boot = json.loads(startup_line(child, r"^(\{.*\})$"))
            base = f"http://127.0.0.1:{boot['port']}/"
            assessment_id = boot["id"]

            def js(script, *args):
                return driver("POST", "/execute/sync", {"script": script, "args": args})

            driver("POST", "/url", {"url": base + "#http"})
            wait(lambda: js("return document.querySelector('#assessmentContext').innerText.includes(arguments[0])",
                            assessment_id))
            js("document.querySelector('#view-http [data-run=http]').click()")
            wait(lambda: js("return document.querySelector('#view-http').innerText.includes('Value withheld')"))
            assert js("return document.querySelector('#view-http').innerText.includes('<b data-webrecon-fixture=')")
            assert js("return document.querySelector('#view-http [data-webrecon-fixture]') === null")
            with urlopen(base + "api/assessment?details=1", timeout=5) as response:
                revision = response.headers["X-Assessment-Revision"]
                assert "script-src-attr 'none'" in response.headers["Content-Security-Policy"]
                assert response.headers["X-Content-Type-Options"] == "nosniff"
            print("PASS same-origin collector, CSP and inert current evidence")

            with separate_origin() as other:
                driver("POST", "/url", {"url": other})
                result = driver("POST", "/execute/async", {"script": """
                    const done = arguments[arguments.length - 1];
                    fetch(arguments[0], {method: 'POST', mode: 'cors',
                        headers: {'Content-Type': 'application/json', 'X-WebRecon-Request': '1'},
                        body: JSON.stringify({target: '127.0.0.1'})
                    }).then(response => done(response.status), () => done('blocked'));
                """, "args": [base + "api/http"]})
            assert result == "blocked", result
            with urlopen(base + "api/assessment?details=1", timeout=5) as response:
                assert response.headers["X-Assessment-Revision"] == revision
            print("PASS cross-origin browser preflight blocked without changing SQLite state")

            request = Request(base + "api/scan", data=b'{"target":"127.0.0.2"}',
                              headers={"Content-Type": "application/json"}, method="POST")
            with urlopen(request, timeout=5) as response:
                later_id = json.load(response)["assessment_id"]

        with process([*server, "--restore"], env=settings) as child, browser(Path(folder)) as driver:
            boot = json.loads(startup_line(child, r"^(\{.*\})$"))
            driver("POST", "/url", {"url": f"http://127.0.0.1:{boot['port']}/#history"})

            def js(script, *args):
                return driver("POST", "/execute/sync", {"script": script, "args": args})

            wait(lambda: js("return document.querySelector('#assessmentContext').innerText.includes(arguments[0])", later_id))
            selector = f'[data-history-select="{assessment_id}"]'
            wait(lambda: js("return !!document.querySelector(arguments[0])", selector))
            js("document.querySelector(arguments[0]).click(); location.hash = '#http'", selector)
            wait(lambda: js("return document.querySelector('#view-http').innerText.includes('<b data-webrecon-fixture=')"))
            assert js("return document.querySelector('#view-http [data-webrecon-fixture]') === null")
            assert js("return document.querySelector('#assessmentContext').innerText.includes('Read only')")
            print("PASS persisted evidence remains inert in History after Flask and Chromium restart")


if __name__ == "__main__":
    if len(sys.argv) > 1:
        serve(sys.argv[1] == "--seed")
    else:
        exercise()
