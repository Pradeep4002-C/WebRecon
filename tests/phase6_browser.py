"""Opt-in Chromium smoke checks for the Phase 6 dashboard.

Run with python -m tests.phase6_browser. Requires Chromium and ChromeDriver.
The application and browser are served on loopback using a temporary database.
"""

from contextlib import contextmanager
import json
import os
from pathlib import Path
import re
import selectors
import shutil
import subprocess
import sys
import tempfile
import time
from urllib.request import Request, urlopen


def serve(directory, seed):
    from werkzeug.serving import make_server

    from tests.test_phase6_dashboard import (
        install_fixture_collectors, report, sample_assessment, send_collector, web_app,
    )

    report.REPORT_DIR = directory
    with install_fixture_collectors(), make_server("127.0.0.1", 0, web_app.app, threaded=True) as server:
        ids = []
        if seed:
            with web_app.app.test_client() as client:
                ids.append(sample_assessment(client))
                ids.append(send_collector(client, "scan", "127.0.0.2")["assessment_id"])
        print(json.dumps({"port": server.server_port, "ids": ids}), flush=True)
        server.serve_forever()


@contextmanager
def process(args, *, env=None):
    child = subprocess.Popen(args, env=env, stdout=subprocess.PIPE)
    try:
        yield child
    finally:
        child.terminate()
        child.wait(timeout=10)
        child.stdout.close()


def startup_line(child, pattern):
    deadline = time.monotonic() + 15
    output = ""
    with selectors.DefaultSelector() as selector:
        selector.register(child.stdout, selectors.EVENT_READ)
        while selector.select(max(0, deadline - time.monotonic())):
            chunk = os.read(child.stdout.fileno(), 4096)
            if not chunk:
                break
            output += chunk.decode(errors="replace")
            match = re.search(pattern, output, re.MULTILINE)
            if match:
                return match.group(1)
    raise RuntimeError(f"Process failed to start: {child.args}\n{output}")


@contextmanager
def browser(directory):
    with process(["chromedriver", "--port=0"]) as driver:
        port = startup_line(driver, r"started successfully on port (\d+)")

        def request(method, route, body=None):
            payload = None if body is None else json.dumps(body).encode()
            url = f"http://127.0.0.1:{port}{route}"
            with urlopen(Request(url, payload, {"Content-Type": "application/json"}, method=method), timeout=15) as response:
                return json.load(response)["value"]

        chromium = shutil.which("chromium")
        assert chromium, "Chromium is required"
        options = {
            "binary": chromium,
            "args": ["--headless", "--no-sandbox", "--disable-dev-shm-usage", "--disable-background-networking"],
            "prefs": {"download.default_directory": str(directory), "download.prompt_for_download": False},
        }
        session = request("POST", "/session", {"capabilities": {
            "alwaysMatch": {"browserName": "chrome", "goog:chromeOptions": options}
        }})["sessionId"]
        path = f"/session/{session}"
        try:
            yield lambda method, route, body=None: request(method, path + route, body)
        finally:
            request("DELETE", path)


def wait(check):
    deadline = time.monotonic() + 12
    while time.monotonic() < deadline:
        if check():
            return
        time.sleep(0.04)
    raise AssertionError("Browser condition timed out")


def smoke():
    with tempfile.TemporaryDirectory() as folder:
        directory = Path(folder)
        env = {**os.environ, "WEBRECON_DB_PATH": str(directory / "browser.sqlite3")}
        server = [sys.executable, "-m", "tests.phase6_browser", "--server", folder]
        with process([*server, "--seed"], env=env) as child, browser(directory) as driver:
            boot = json.loads(startup_line(child, r"^(\{.*\})$"))
            first, second = boot["ids"]
            base = f"http://127.0.0.1:{boot['port']}/"

            def js(script, *args):
                return driver("POST", "/execute/sync", {"script": script, "args": args})

            def text(selector):
                return js("return document.querySelector(arguments[0])?.innerText", selector) or ""

            def click(selector):
                js("document.querySelector(arguments[0]).click()", selector)

            driver("POST", "/url", {"url": base + "#http"})
            wait(lambda: second in text("#assessmentContext"))
            assert "HTTP analysis has not run" in text("#view-http")
            click('#view-http [data-run="http"]')
            wait(lambda: "Fixture B HTTP refused" in text("#view-http"))
            assert "Collector running" not in text("#view-http")
            driver("POST", "/refresh", {})
            wait(lambda: "Fixture B HTTP refused" in text("#view-http"))
            assert second in text("#assessmentContext")
            print("PASS current load, committed collector failure and browser refresh")

            js("location.hash = '#history'")
            first_button = f'[data-history-select="{first}"]'
            second_button = f'[data-history-select="{second}"]'
            wait(lambda: js("return !!document.querySelector(arguments[0])", first_button))
            js("""
                const first = arguments[0];
                const fetchReal = window.fetch;
                window.fetchOriginal = fetchReal;
                window.fetch = async (...args) => {
                    const response = await fetchReal(...args);
                    if (!args[0].includes(first)) return response;
                    return new Promise(resolve => { window.releaseFirst = () => resolve(response); });
                };
            """, f"/api/assessments/{first}?details=1")
            click(first_button)
            click(second_button)
            wait(lambda: second in text("#assessmentContext") and "Read only" in text("#assessmentContext"))
            wait(lambda: js("return !!window.releaseFirst"))
            js("window.releaseFirst()")
            js("location.hash = '#http'")
            wait(lambda: "Fixture B HTTP refused" in text("#view-http"))
            assert second in text("#assessmentContext")
            assert first not in text("#assessmentContext")
            assert js("return document.querySelector('#view-http [data-run=http]').disabled")
            print("PASS delayed historical detail, active selection isolation and read-only actions")

            js("location.hash = '#history'; window.fetch = window.fetchOriginal")
            wait(lambda: js("return !!document.querySelector(arguments[0])", first_button))
            click(first_button)
            wait(lambda: "::1" in text("#assessmentContext"))
            js("location.hash = '#traffic'")
            wait(lambda: "Fixture capture interrupted" in text("#view-traffic"))
            assert "phase6-packet" in text("#view-traffic")
            assert "Partial assessment" in text("#statusPill")
            assert js("return document.querySelector('#view-traffic [data-run=traffic]').disabled")
            js("location.hash = '#reports'")
            wait(lambda: js("return document.querySelector('#view-reports [data-run=report]').offsetParent !== null"))
            click('#view-reports [data-run="report"]')
            wait(lambda: "Report downloaded" in text("#view-reports"))
            download = directory / f"WebRecon_Report_{first}.pdf"
            wait(download.exists)
            assert download.read_bytes().startswith(b"%PDF-")
            print("PASS historical partial evidence and assessment-bound PDF download")

        with process(server + ["--restore"], env=env) as child, browser(directory) as driver:
            boot = json.loads(startup_line(child, r"^(\{.*\})$"))
            driver("POST", "/url", {"url": f"http://127.0.0.1:{boot['port']}/#http"})
            def restored():
                return driver("POST", "/execute/sync", {"script": """
                    return document.querySelector("#assessmentContext").innerText.includes(arguments[0])
                        && document.querySelector("#view-http").innerText.includes("Fixture B HTTP refused");
                """, "args": [second]})
            wait(restored)
            print("PASS fresh Flask process and fresh Chromium session restore the committed failure")


if __name__ == "__main__":
    if len(sys.argv) > 1 and sys.argv[1] == "--server":
        serve(Path(sys.argv[2]), seed=sys.argv[3] == "--seed")
    else:
        smoke()
