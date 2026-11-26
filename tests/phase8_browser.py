"""Opt-in Chromium checks backed by the Phase 8 loopback lab."""

import json
from pathlib import Path
import subprocess
import tempfile
from urllib.request import urlopen

from werkzeug.serving import make_server

from tests.phase6_browser import browser, wait
from tests.phase8_lab import CURRENT, EMPTY, IPV4, MARKER, lab, post, serving, web_app


def exercise():
    with tempfile.TemporaryDirectory() as folder:
        directory = Path(folder)
        with lab(directory) as (_, http, _, _):
            client = web_app.app.test_client()
            scan = post(client, "scan", IPV4)
            assert scan["success"], scan.get("error")
            first_id = scan["assessment_id"]
            flask = make_server(IPV4, 0, web_app.app, threaded=True)
            with serving(flask), browser(directory) as driver:
                base = f"http://{IPV4}:{flask.server_port}"
                driver("POST", "/url", {"url": base + "/#http"})

                def js(script, *args):
                    return driver("POST", "/execute/sync", {"script": script, "args": args})

                def contains(selector, value):
                    return js("return document.querySelector(arguments[0]).innerText.includes(arguments[1])",
                              selector, value)

                wait(lambda: contains("#assessmentContext", first_id))
                http.pause = True
                try:
                    js("document.querySelector('#view-http [data-run=http]').click()")
                    assert http.entered.wait(5), "The real HTTP fixture never received the collector request"
                    assert contains("#view-http", "Collector running")
                    with urlopen(base + CURRENT, timeout=3) as response:
                        pending = json.load(response)
                        assert "script-src 'self'" in response.headers["Content-Security-Policy"]
                    assert pending["assessment_id"] == first_id
                    assert pending["modules"]["scan"]["state"] == "completed"
                    assert pending["modules"]["http"]["state"] == "not_run"
                finally:
                    http.release.set()
                wait(lambda: contains("#view-http", MARKER))
                assert js("return document.querySelector('#view-http .kv b') === null")
                print("PASS live browser HTTP collection, inert evidence, and a committed read during collection")

                driver("POST", "/refresh", {})
                wait(lambda: contains("#view-http", MARKER))
                js("location.hash='#discovery'")
                wait(lambda: js("return document.querySelector('#view-discovery').classList.contains('active')"))
                js("""
                    document.querySelector('#target').value = arguments[0];
                    document.querySelector('#view-discovery [data-run=scan]').click();
                """, EMPTY)
                wait(lambda: contains("#assessmentContext", EMPTY))
                wait(lambda: js("return document.querySelector('#navCountDiscovery').textContent") == "0")
                assert not contains("#assessmentContext", first_id)
                js("location.hash='#http'")
                wait(lambda: js("return document.querySelector('#view-http').classList.contains('active')"))
                js("document.querySelector('#view-http [data-run=http]').click()")
                wait(lambda: contains("#view-http", "HTTP analysis failed"))
                assert contains("#statusPill", "Partial assessment")
                print("PASS reload, a real empty scan, and a real refused HTTP collector in Chromium")

                js("location.hash='#history'")
                row = f'[data-history-select="{first_id}"]'
                wait(lambda: js("return !!document.querySelector(arguments[0])", row))
                js("document.querySelector(arguments[0]).click(); location.hash='#http'", row)
                wait(lambda: contains("#view-http", MARKER))
                assert contains("#assessmentContext", "Read only")
                assert not contains("#assessmentContext", EMPTY)
                js("location.hash='#findings'")
                wait(lambda: contains("#view-findings", "Content-Security-Policy header is missing"))

                js("location.hash='#reports'")
                wait(lambda: js("return document.querySelector('#view-reports').classList.contains('active')"))
                js("document.querySelector('#view-reports [data-run=report]').click()")
                wait(lambda: contains("#view-reports", "Report downloaded"))
                download = directory / f"WebRecon_Report_{first_id}.pdf"
                wait(download.exists)
                pdf = subprocess.run(["pdftotext", "-layout", str(download), "-"], check=True,
                                     capture_output=True, text=True, timeout=10).stdout
                section = pdf.split("6. HTTP Security Analysis", 1)[1].split("7. Security Findings", 1)[0]
                assert first_id in pdf and MARKER in section
                print("PASS historical rendering and revision-bound PDF from real retained evidence")


if __name__ == "__main__":
    exercise()
