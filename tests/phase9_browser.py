"""Check the evidence labels in Chromium against committed HTTP transport fixtures."""
from pathlib import Path
import tempfile
from unittest.mock import patch

from werkzeug.serving import make_server

from modules.storage import AssessmentRepository
from tests.phase6_browser import browser, wait
from tests.phase8_lab import IPV4, post, serving, web_app
from tests.test_http import FakeResponse
from tests.test_phase5_reliability import seed_v1_assessment


def exercise():
    with tempfile.TemporaryDirectory() as folder:
        directory = Path(folder)
        repository = AssessmentRepository(directory / "browser.sqlite3")
        legacy_id = "WRA-" + "a" * 32
        seed_v1_assessment(repository, legacy_id)
        repository = AssessmentRepository(repository.path)
        with patch.object(web_app, "assessment_repository", repository), browser(directory) as driver:
            server = make_server(IPV4, 0, web_app.app, threaded=True)
            with serving(server):
                url = f"http://{IPV4}:{server.server_port}/#http"
                client = web_app.app.test_client()

                def collect(*responses):
                    with patch("modules.http_analyzer.urllib.request.build_opener") as opener:
                        opener.return_value.open.side_effect = responses
                        receipt = post(client, "http", IPV4)
                    driver("POST", "/url", {"url": url})
                    driver("POST", "/refresh", {})
                    return receipt

                def panel():
                    return driver("POST", "/execute/sync", {
                        "script": "return document.querySelector('#view-http')?.innerText || ''", "args": []})

                def methods_note():
                    return driver("POST", "/execute/sync", {"script": """
                        const stats = Array.from(document.querySelectorAll('#view-http .stat'));
                        const methods = stats.find(card => card.querySelector('.label').textContent.trim() === 'Methods');
                        return methods?.querySelector('.note')?.textContent;
                    """, "args": []})

                driver("POST", "/url", {"url": url.replace("#http", "#history")})
                row = f'[data-history-id="{legacy_id}"]'

                def history_modules():
                    return driver("POST", "/execute/sync", {
                        "script": "return Array.from(document.querySelectorAll(arguments[0] + ' [data-module]'), m => [m.dataset.module, m.dataset.state])",
                        "args": [row]})

                wait(lambda: ["http", "not_run"] in history_modules())
                listed = dict(history_modules())
                driver("POST", "/execute/sync", {"script": "document.querySelector(arguments[0]).click()",
                                                 "args": [row + " button"]})
                wait(lambda: driver("POST", "/execute/sync", {
                    "script": "return document.querySelector('#assessmentContext').innerText.includes('Read only')",
                    "args": []}))
                assert dict(history_modules()) == listed and len(listed) == 4
                print("PASS migrated History row and selected detail agree")

                for response, label in ((FakeResponse(204, {"Allow": "GET, HEAD"}), "GET, HEAD"),
                                        (FakeResponse(204), "Absent from response"),
                                        (FakeResponse(503, {"Allow": "GET"}), "Unavailable"),
                                        (TimeoutError(), "Unavailable")):
                    receipt = collect(FakeResponse(200), response)
                    assert receipt["success"], receipt.get("error")
                    wait(lambda: methods_note() == label)
                    print("PASS OPTIONS " + label)
                collect(FakeResponse(302, {"Location": "/"}))
                wait(lambda: methods_note() == "Not run")
                print("PASS skipped OPTIONS")
                collect(FakeResponse(302, {"Location": "/next", "Server": "prior-hop"}), ConnectionRefusedError())
                wait(lambda: "HTTP analysis failed" in panel() and "/next" in panel())
                assert "302" not in panel() and "prior-hop" not in panel()
                driver("POST", "/execute/sync", {"script":
                    "document.querySelector('#view-http details.collapse summary').click()", "args": []})
                assert "302" in panel() and "/next" in panel()
                assert "prior-hop" not in panel()
                assert driver("POST", "/execute/sync", {"script":
                    "return document.querySelector('#view-http .hop-final') === null", "args": []})
                print("PASS refused redirect keeps prior status in the recorded hop only")


if __name__ == "__main__":
    exercise()
