"""Chromium coverage for the assessment workspace using isolated Flask and SQLite."""
import argparse
from base64 import b64decode
from pathlib import Path
import tempfile
from threading import Event
from unittest.mock import patch

from werkzeug.serving import make_server

from modules.storage import AssessmentRepository
from tests.fixtures import real_scan, real_tls, real_traffic
from tests.phase6_browser import browser, wait
from tests.phase8_lab import CURRENT, IPV4, REVISION, serving, web_app
from tests.test_phase6_dashboard import fixture_scan, fixture_traffic, send_collector


MARKER = '<b data-phase10="evidence">fixture</b>'
LONG_VALUE = "long-evidence-" * 80


def exercise(screenshots):
    with tempfile.TemporaryDirectory() as folder:
        directory = Path(folder)
        repo = AssessmentRepository(directory / "phase10.sqlite3")
        entered, release = Event(), Event()
        requests = []

        def scan(decision, policy):
            if decision.pinned.requested.normalized != IPV4:
                return fixture_scan(decision, policy)
            result = real_scan()
            result["output"] = result["output"].replace("Werkzeug httpd 3.1.9", "Werkzeug 3.1.9 " + MARKER)
            return result

        def tls(*_args, **_kwargs):
            result = real_tls()
            result["certificate"]["subject"] = "CN = lab.local " + MARKER
            result["certificate"]["subject_alt_name"] = "DNS:" + LONG_VALUE + ".local"
            return result

        def http(decision, *_args, **_kwargs):
            if decision.pinned.requested.normalized == "::1":
                requests.append("http")
                entered.set()
                assert release.wait(10), "HTTP fixture was not released"
                return {"success": False, "error": "Fixture endpoint declined the connection."}
            initial = f"http://{IPV4}:8000/"
            intermediate = f"https://{IPV4}:8443/"
            final = f"https://{IPV4}:8443/assessment"
            return {
                "success": True, "status_code": 200, "reason": "OK", "initial_url": initial, "final_url": final,
                "response_url": final, "response_bytes_read": 42, "truncated": False, "options_attempted": True,
                "options_status": 503, "redirects": [
                    {"source_url": initial, "url": intermediate, "location": intermediate, "status_code": 301},
                    {"source_url": intermediate, "url": final, "location": "/assessment", "status_code": 302},
                ],
                "security_headers": {"Content-Security-Policy": None, "X-Frame-Options": "SAMEORIGIN",
                                     "Server": "Fixture/1.7 " + MARKER + LONG_VALUE}
            }

        def traffic(decision, policy, **kwargs):
            return real_traffic() if decision.pinned.requested.normalized == IPV4 else fixture_traffic(decision, policy, **kwargs)

        with patch.multiple(web_app, assessment_repository=repo, scan_target=scan, capture_traffic=traffic,
                            analyze_tls=tls, analyze_http=http), browser(directory) as driver:
            with serving(make_server(IPV4, 0, web_app.app, threaded=True)) as server:
                base = f"http://{IPV4}:{server.server_port}/"
                client = web_app.app.test_client()

                def js(script, *args):
                    return driver("POST", "/execute/sync", {"script": script, "args": args})

                def get_text(selector):
                    return js("return document.querySelector(arguments[0])?.innerText || ''", selector)

                def click(selector):
                    js("document.querySelector(arguments[0]).click()", selector)

                def route(name):
                    js("location.hash = arguments[0]", name)
                    wait(lambda: js("return document.querySelector('#view-' + arguments[0]).classList.contains('active')", name))
                    assert js("return document.querySelector('#nav a[aria-current]').dataset.view") == name

                def screenshot(name):
                    if screenshots:
                        data = driver("GET", "/screenshot")
                        (screenshots / (name + ".png")).write_bytes(b64decode(data))

                def fits():
                    return js("return document.documentElement.scrollWidth <= window.innerWidth")

                driver("POST", "/goog/cdp/execute", {"cmd": "Page.addScriptToEvaluateOnNewDocument", "params": {
                    "source": """
                        window.webReconScriptErrors = [];
                        window.addEventListener('error', event => webReconScriptErrors.push(event.message));
                        window.addEventListener('unhandledrejection', event => webReconScriptErrors.push(String(event.reason)));
                    """
                }})
                driver("POST", "/window/rect", {"width": 1440, "height": 1000})
                driver("POST", "/url", {"url": base})
                wait(lambda: "No assessment has been run yet" in get_text("#view-overview"))
                assert js("return document.querySelector('#exportBtn').disabled")
                screenshot("01-empty-overview")
                route("discovery")
                assert "Network discovery has not run" in get_text("#view-discovery")
                screenshot("02-network-not-run")
                print("PASS startup, empty workspace and not-run network view")

                ids = {}
                for target in (IPV4, "::1"):
                    assessment_id = send_collector(client, "scan", target)["assessment_id"]
                    ids[target] = assessment_id
                    capture = send_collector(client, "traffic", target, assessment_id)
                    assert capture["success"] == (target == IPV4), capture.get("error")
                    if target == IPV4:
                        for module in ("tls", "http"):
                            receipt = send_collector(client, module, target, assessment_id)
                            assert receipt["success"], receipt.get("error")
                driver("POST", "/refresh", {})
                route("overview")
                wait(lambda: ids["::1"] in get_text("#assessmentContext"))
                assert "::1" in get_text("#assessmentContext")
                assert "Partial assessment" in get_text("#statusPill")
                assert "Partial" in get_text(".collector-list") and "Not run" in get_text(".collector-list")
                js("document.querySelector('#target').value = '127.0.0.9'")
                assert "127.0.0.9" not in get_text("#assessmentContext")
                screenshot("03-partial-overview")
                route("discovery")
                assert "The completed scan listed no ports" in get_text("#view-discovery")
                screenshot("04-network-empty-success")
                route("traffic")
                assert "Partial capture" in get_text("#view-traffic") and "phase6-packet" in get_text("#view-traffic")
                screenshot("05-partial-traffic")
                print("PASS committed identity, independent draft, partial capture and successful-empty scan")

                js("document.querySelector('#target').value = '::1'")
                route("http")
                click("#view-http [data-run=http]")
                try:
                    assert entered.wait(5)
                    wait(lambda: "Collector running" in get_text("#view-http"))
                    assert js("return ['#target', '#runAllBtn', '#exportBtn', '#view-http [data-run=http]'].every(s => document.querySelector(s).disabled)")
                    assert "Committed evidence" in get_text("#assessmentContext")
                    screenshot("06-http-running")
                finally:
                    release.set()
                wait(lambda: "Fixture endpoint declined the connection." in get_text("#view-http"))
                assert "HTTP analysis failed" in get_text("#view-http") and len(requests) == 1
                screenshot("07-http-failed")
                print("PASS running status, disabled conflicts and committed HTTP failure")

                route("history")
                key = ids[IPV4]
                selector = f'[data-history-select="{key}"]'
                wait(lambda: js("return Boolean(document.querySelector(arguments[0]))", selector))
                screenshot("08-history-list")
                click(selector)
                wait(lambda: "Read only" in get_text("#assessmentContext") and key in get_text("#assessmentContext"))
                wait(lambda: not js("return document.querySelector('#exportBtn').disabled"))
                revision = client.get(f"/api/assessments/{key}?details=1").headers[REVISION]
                click("#assessmentContext .revision summary")
                assert revision in get_text("#assessmentContext")
                assert js("return document.querySelector('#commandBar').hidden")
                screenshot("09-history-selected")
                click("#assessmentContext .revision summary")
                print("PASS historical selection exposes exact revision and read-only context")

                route("overview")
                assert "Assessment complete" in get_text("#statusPill") and "4 / 4 completed" in get_text("#view-overview")
                assert int(js("return document.querySelector('.sev-row.sev-info meter').value")) > 0
                screenshot("10-complete-overview")
                route("discovery")
                assert MARKER in get_text("#view-discovery") and "8443/tcp" in get_text("#view-discovery")
                screenshot("11-network")
                route("http")
                assert js("""
                    const hops = [...document.querySelectorAll('.hop-chain > li')];
                    return hops.map(hop => hop.querySelector('.redirect-code').textContent.trim());
                """) == ["301", "302", "200"]
                assert js("""
                    const hops = [...document.querySelectorAll('.hop-chain > li')];
                    return hops.every((hop, i) => !i ||
                        hops[i - 1].getBoundingClientRect().bottom <= hop.getBoundingClientRect().top);
                """)
                assert "42 bytes" in get_text(".response-facts")
                assert "Unavailable" in get_text("#view-http") and MARKER in get_text("#view-http")
                screenshot("12-http")
                js("document.querySelector('.hop-chain').scrollIntoView()")
                screenshot("12-http-chain")
                route("tls")
                assert "SHA-256 fingerprint" in get_text("#view-tls") and LONG_VALUE in get_text("#view-tls")
                assert "TLSv1.3" in get_text("#view-tls") and MARKER in get_text("#view-tls")
                screenshot("13-tls")
                route("traffic")
                assert "54" in get_text("#view-traffic") and IPV4 in get_text("#view-traffic .packet-table")
                screenshot("14-traffic")
                assert not js("return document.querySelector('[data-phase10]')")
                print("PASS four evidence views, recorded severity counts, and literal untrusted evidence")

                route("findings")
                click("#view-findings [data-sev=info]")
                assert js("""
                    return document.querySelector('[data-sev=info]').getAttribute('aria-pressed') === 'true'
                        && Array.from(document.querySelectorAll('#view-findings .tabpane.on .finding:not(.hidden)'))
                            .every(item => item.dataset.sev === 'info');
                """)
                click("#view-findings [data-toggle-all]")
                assert js("return !!document.querySelector('#view-findings .finding.sev-info[open]')")
                assert "Evidence" in get_text("#view-findings")
                screenshot("15-findings-filtered")
                click("#view-findings [data-clear-filters]")
                screenshot("16-findings")
                assert not js("return document.querySelector('[data-phase10]')")
                print("PASS severity filtering and expandable findings evidence")

                current_revision = client.get(CURRENT).headers[REVISION]
                assert current_revision != revision
                js("""
                    const original = window.fetch;
                    window.fetch = (url, options) => {
                        if (url.startsWith('/api/report')) window.reportRequest = [url, options.headers['X-Assessment-Revision']];
                        return original(url, options);
                    };
                """)
                click("#exportBtn")
                download = directory / f"WebRecon_Report_{key}.pdf"
                wait(download.exists)
                assert download.read_bytes().startswith(b"%PDF-")
                assert js("return window.reportRequest") == [f"/api/report?assessment_id={key}", revision]
                click("[data-run=current]")
                wait(lambda: ids["::1"] in get_text("#assessmentContext"))
                assert not js("return document.querySelector('#commandBar').hidden")
                print("PASS toolbar PDF binds to the displayed History ID/revision and current view restores")

                click(".skip")
                assert js("return document.activeElement.id") == "main"
                for width, height in ((1024, 800), (760, 900), (390, 844)):
                    driver("POST", "/window/rect", {"width": width, "height": height})
                    for view in ("overview", "discovery", "http", "tls", "traffic", "findings", "history", "reports"):
                        route(view)
                        assert fits(), f"Viewport overflow on {view} at {width}px"
                    route("history")
                    wait(lambda: js("return Boolean(document.querySelector(arguments[0]))", selector))
                    click(selector)
                    wait(lambda: revision[:10] in get_text("#assessmentContext"))
                    route("tls")
                    assert LONG_VALUE in get_text("#view-tls") and fits()
                    screenshot(f"17-tls-{width}")
                    route("http")
                    assert fits()
                    js("document.querySelector('.hop-chain').scrollIntoView()")
                    screenshot(f"17-http-chain-{width}")
                    if width == 760:
                        click("#menuBtn")
                        assert js("return document.querySelector('#menuBtn').getAttribute('aria-expanded')") == "true"
                        assert js("return document.querySelector('#sidebar').contains(document.activeElement)")
                        screenshot("18-narrow-navigation")
                        js("document.dispatchEvent(new KeyboardEvent('keydown', {key: 'Escape'}))")
                        assert js("return document.activeElement.id") == "menuBtn"
                print("PASS keyboard skip and drawer focus, long evidence, and 1024/760/390px layouts")

                driver("POST", "/window/rect", {"width": 1440, "height": 1000})
                route("findings")
                js("""
                    const original = window.fetch;
                    window.fetch = (url, options) => url.startsWith('/api/assessments/')
                        ? Promise.resolve(new Response('{"error":"Fixture assessment unavailable."}', {status: 503}))
                        : original(url, options);
                """)
                click("#view-findings [data-run=assessment]")
                wait(lambda: "Fixture assessment unavailable." in get_text("#view-findings"))
                assert "Assessment unavailable" in get_text("#statusPill")
                assert js("return document.querySelector('#exportBtn').disabled")
                screenshot("19-assessment-unavailable")
                print("PASS unavailable assessment hides findings and disables export")
                assert js("return window.webReconScriptErrors") == []
                print("PASS no uncaught dashboard script errors")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--screenshots", type=Path)
    options = parser.parse_args()
    if options.screenshots:
        options.screenshots.mkdir(parents=True, exist_ok=True)
    exercise(options.screenshots)
