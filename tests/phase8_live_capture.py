"""Complete the Phase 8 capture checks from an ordinary Kali login terminal."""

from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
import json
import os
from pathlib import Path
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import time
from unittest.mock import patch


def execution_status():
    try:
        lines = Path("/proc/self/status").read_text().splitlines()
    except OSError:
        return {}
    return {key: value.strip() for key, value in (line.split(":", 1) for line in lines)}


def require(condition, message):
    if not condition:
        raise AssertionError(message)


def wait_for(check, message, timeout=25):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        value = check()
        if value:
            return value
        time.sleep(0.05)
    raise AssertionError(message)


def capture_processes():
    result = subprocess.run(["ps", "-u", str(os.getuid()), "-o", "pid=,comm="],
                            capture_output=True, text=True, check=True, timeout=5)
    return {int(pid) for pid, name in (row.split(maxsplit=1) for row in result.stdout.splitlines())
            if name in {"dumpcap", "tshark"}}


def capture_files():
    files = set()
    for directory in {Path(tempfile.gettempdir()), Path("/tmp")}:
        for path in directory.glob("wireshark_*.pcapng"):
            try:
                if path.stat().st_uid == os.getuid():
                    files.add(path)
            except FileNotFoundError:
                pass
    return files


@contextmanager
def distractors(http, target, other_address):
    """Send two harmless loopback connections while the production capture is active."""
    http.request_received.clear()
    with socket.socket() as listener, ThreadPoolExecutor(max_workers=1) as pool:
        listener.bind((target, 0))
        listener.listen()
        listener.settimeout(3)
        outside_port = listener.getsockname()[1]

        def send():
            require(http.request_received.wait(8), "The in-scope traffic probe did not reach the fixture")
            with socket.create_connection((target, outside_port), timeout=2), listener.accept()[0]:
                pass
            # The lab reserves this same web port without listening on the
            # other loopback address. The refused connection produces TCP traffic.
            try:
                with socket.create_connection((other_address, http.server_port), timeout=2,
                                              source_address=(other_address, 0)):
                    raise AssertionError("The out-of-scope fixture port unexpectedly accepted a connection")
            except ConnectionRefusedError:
                pass

        pending = pool.submit(send)
        yield outside_port
        pending.result(timeout=11)


def verify_capture(view, record, target, assessment_id, ports, excluded_port=None):
    require((view["target"], view["assessment_id"]) == (target, assessment_id), "Capture changed assessment identity")
    module = view["modules"]["traffic"]
    raw_module = record["modules"]["traffic"]
    raw = raw_module["result"]
    require(module["state"] == raw_module["state"] == "completed", f"Traffic did not complete: {module.get('error')}")
    require(raw["success"] and raw["error"] is None, "Successful capture reported an error")
    require(module["error"] is None and module["started_at"] and module["completed_at"]
            and module["duration_seconds"] > 0, "Capture timestamps or diagnostics were inconsistent")
    packets = view["evidence"]["traffic"]["packets"]
    count = len(packets)
    require(count > 0 and packets == raw["packets"], "API packet details differ from SQLite")
    require(count == raw["packet_count"] == view["analysis"]["traffic"]["packet_count"],
            "API, SQLite, and analysis packet counts differ")

    rows = raw["output"].splitlines()
    require(len(rows) == count, "TShark output and parsed packet counts differ")
    for row, packet in zip(rows, packets):
        fields = row.split("\t", 10)
        require(len(fields) == 11, "Unexpected TShark field layout")
        number, source4, source6, destination4, destination6, source_port, destination_port = fields[:7]
        require(number == packet["number"] and (source4 or source6) == target == (destination4 or destination6)
                and packet["source"] == packet["destination"] == target, "Captured address escaped the target pin")
        on_wire = {source_port, destination_port}
        require(on_wire & ports and excluded_port not in on_wire, "Captured port escaped the web-port scope")
    return count


def verify_pdf(text, assessment_id, target, count):
    section = text.split("4. Network Traffic Analysis", 1)[1].split("5. TLS Security Assessment", 1)[0]
    require(assessment_id in text and target in section, "PDF lost the capture identity or conversation")
    require(re.search(rf"(?m)^\s*Packet count\s+{count}\s*$", section), "PDF traffic count differs from SQLite")


def verify_restart(database, first_id, second_id, expected):
    # The guard is only in the fresh read process. Original collection used
    # the real implementations and a read-side collector invocation fails.
    script = """
import json, sys
from unittest.mock import patch
from app import app

def unexpected(*args, **kwargs):
    raise SystemExit("A restored read tried to run a collector")

with patch.multiple("app", scan_target=unexpected, analyze_http=unexpected,
                    analyze_tls=unexpected, capture_traffic=unexpected), app.test_client() as client:
    responses = [client.get("/api/assessments/" + value + "?details=1") for value in sys.argv[1:]]
    responses.append(client.get("/api/assessment?details=1"))
    assert all(response.status_code == 200 for response in responses)
    print(json.dumps([(response.get_json(), response.headers["X-Assessment-Revision"]) for response in responses]))
"""
    env = {**os.environ, "WEBRECON_DB_PATH": str(database)}
    for key in ("WEBRECON_WORKSPACE_ORIGIN", "WEBRECON_WORKSPACE_KEY"):
        env.pop(key, None)
    output = subprocess.run([sys.executable, "-c", script, first_id, second_id], check=True,
                            capture_output=True, text=True, timeout=20, env=env)
    require(json.loads(output.stdout) == [*expected, expected[1]], "Fresh Flask changed the views or revisions")


def exercise(directory, checks):
    from werkzeug.serving import make_server

    from tests.phase6_browser import browser
    from tests.phase8_lab import CURRENT, EMPTY, IPV4, IPV6, REVISION, lab, pdf_text, post, serving, web_app

    with lab(directory, ipv6=True) as (repository, http, https, _):
        client = web_app.app.test_client()
        rejected = client.post("/api/traffic", json={"target": IPV4, "interface": "lo"})
        require(rejected.status_code == 400, "The API accepted a client-selected interface")
        rejected = client.post("/api/traffic", json={"target": IPV4}, headers={"Origin": "https://fixture.invalid"})
        require(rejected.status_code == 403, "The browser boundary accepted a foreign origin")

        first = post(client, "scan", IPV4)
        first_id = first["assessment_id"]
        for module in ("http", "tls"):
            result = post(client, module, IPV4, first_id)
            require(result["success"] and result["assessment_id"] == first_id and result["target"] == IPV4,
                    f"{module} failed or changed the IPv4 assessment: {result.get('error')}")
        require(first["success"], f"Nmap failed: {first.get('error')}")

        server = make_server(IPV4, 0, web_app.app, threaded=True)
        with serving(server), browser(directory) as driver:
            base = f"http://{IPV4}:{server.server_port}"

            def js(source, *args):
                return driver("POST", "/execute/sync", {"script": source, "args": args})

            def click(selector):
                js("document.querySelector(arguments[0]).click()", selector)

            def shows(selector, text):
                return js("return document.querySelector(arguments[0])?.innerText.includes(arguments[1])",
                          selector, text)

            def open_view(view):
                driver("POST", "/url", {"url": base + "/#" + view})

            def shows_capture(target, count):
                return js("""
                    const packet = document.querySelector('#view-traffic [data-row="packets"]');
                    return document.querySelector('#navCountTraffic').textContent === arguments[1]
                        && packet?.cells[1].textContent === arguments[0]
                        && packet?.cells[2].textContent === arguments[0];
                """, target, str(count))

            def current_capture():
                with client.get(CURRENT) as response:
                    require("script-src 'self'" in response.headers["Content-Security-Policy"], "API response lost its CSP")
                    view = response.get_json()
                    if view["modules"]["traffic"]["state"] != "not_run":
                        return view, response.headers[REVISION]
                    return None

            open_view("traffic")
            wait_for(lambda: shows("#assessmentContext", first_id), "Chromium did not load the first assessment")
            with distractors(http, IPV4, EMPTY) as excluded:
                click('#view-traffic [data-run="traffic"]')
                first_view, first_revision = wait_for(current_capture, "Chromium traffic capture never committed")
            ports = {str(http.server_port), str(https.server_port)}
            first_count = verify_capture(first_view, repository.get_record(first_id), IPV4, first_id, ports, str(excluded))
            checks["ipv4_packets"] = first_count
            require(first_view["complete"] and all(module["state"] == "completed"
                                                   for module in first_view["modules"].values()),
                    "The four real collectors did not complete under one assessment")
            checks["all_core_assessment"] = first_id
            checks["scope_exclusion"] = {"status": "PASS", "web_ports": sorted(map(int, ports)),
                                         "excluded_port": excluded, "excluded_address": EMPTY}
            driver("POST", "/refresh", {})
            wait_for(lambda: shows_capture(IPV4, first_count), "Chromium refresh lost the committed capture")

            second = post(client, "scan", IPV6)
            second_id = second["assessment_id"]
            require(second["success"], f"IPv6 Nmap failed: {second.get('error')}")
            post(client, "traffic", IPV6, second_id)
            second_view, second_revision = current_capture()
            second_count = verify_capture(second_view, repository.get_record(second_id), IPV6, second_id, ports)
            checks["ipv6_packets"] = second_count
            verify_pdf(pdf_text(client, second_id, second_revision), second_id, IPV6, second_count)

            open_view("history")
            selection = f'[data-history-select="{first_id}"]'
            wait_for(lambda: js("return !!document.querySelector(arguments[0])", selection), "History omitted the IPv4 assessment")
            click(selection)
            wait_for(lambda: shows("#assessmentContext", first_id) and shows("#assessmentContext", "Read only"),
                     "Chromium did not switch to historical IPv4 evidence")
            js("location.hash = '#traffic'")
            wait_for(lambda: shows_capture(IPV4, first_count), "History did not show the retained capture")
            require(not shows("#view-traffic", IPV6), "The IPv6 capture appeared in IPv4 History")

            js("location.hash = '#reports'")
            wait_for(lambda: js("return document.querySelector('#view-reports').classList.contains('active')"),
                     "Chromium did not open Reports")
            click('#view-reports [data-run="report"]')
            download = directory / f"WebRecon_Report_{first_id}.pdf"
            wait_for(download.exists, "Chromium did not download the historical report")
            text = subprocess.run(["pdftotext", "-layout", str(download), "-"], check=True,
                                  capture_output=True, text=True, timeout=10).stdout
            verify_pdf(text, first_id, IPV4, first_count)
            checks["chromium_history_pdf"] = "PASS"

        require(client.get(f"/api/assessments/{first_id}?details=1").get_json() == first_view,
                "Creating the IPv6 capture changed historical IPv4 evidence")
        database = repository.path

    verify_restart(database, first_id, second_id, [[first_view, first_revision], [second_view, second_revision]])
    checks["sqlite_api_restart_history_pdf"] = "PASS"


def main():
    checks = {}
    process_info = execution_status()
    no_new_privs = process_info.get("NoNewPrivs", "unknown")
    network_caps = int(process_info.get("CapEff", "0"), 16) & ((1 << 12) | (1 << 13))
    status = "FAIL"
    error = None
    if no_new_privs != "0":
        status = "AWAITING EXTERNAL LIVE-RUN RESULT"
        error = "Use the ordinary Kali login terminal with NoNewPrivs: 0."
    elif os.getuid() == 0 or os.geteuid() == 0 or network_caps:
        error = "Run this check as the ordinary Kali workspace user without effective packet-capture capabilities."
    else:
        checks["ordinary_user"] = "PASS"
        baseline = None
        try:
            tools = ("nmap", "openssl", "tshark", "dumpcap", "chromium", "chromedriver", "pdftotext", "ps")
            missing = [tool for tool in tools if shutil.which(tool) is None]
            require(not missing, f"Missing tools: {', '.join(missing)}")
            baseline = capture_processes(), capture_files()
            with tempfile.TemporaryDirectory(prefix="webrecon-phase8-live-") as folder:
                with patch.dict(os.environ, {"WEBRECON_DB_PATH": str(Path(folder) / "startup.sqlite3")}):
                    exercise(Path(folder), checks)
            status = "PASS"
        except Exception as exc:
            error = str(exc)
        finally:
            if baseline is not None:
                try:
                    remaining = capture_processes() - baseline[0]
                    leftovers = capture_files() - baseline[1]
                    if remaining or leftovers:
                        status = "FAIL"
                        error = f"{error + '; ' if error else ''}capture resources remained: {remaining}, {leftovers}"
                    else:
                        checks["capture_cleanup"] = "PASS"
                except Exception as exc:
                    status = "FAIL"
                    error = f"{error + '; ' if error else ''}cleanup check failed: {exc}"
    print(f"Phase 8 live capture: {status}" + (f" — {error}" if error else ""))
    print("PHASE8_LIVE_RESULT " + json.dumps({"status": status, "no_new_privs": no_new_privs,
                                             "checks": checks, "error": error}, sort_keys=True))
    return 0 if status == "PASS" else 2 if status == "AWAITING EXTERNAL LIVE-RUN RESULT" else 1


if __name__ == "__main__":
    sys.exit(main())
