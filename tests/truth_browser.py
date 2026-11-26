"""Compare real loopback evidence with historical API, Chromium and PDF."""
from hashlib import sha256
from pathlib import Path
import re
import socket
import ssl
import subprocess
from tempfile import TemporaryDirectory
from unittest.mock import patch
from xml.etree import ElementTree

from werkzeug.serving import make_server

from tests.fixtures import real_traffic
from tests.phase6_browser import browser, wait
from tests.phase8_lab import CURRENT, EMPTY, IPV4, MARKER, REVISION, lab, post, serving, web_app
from tests.test_phase8_integration import http_section
from tests.test_truth_integrity import extract


def exercise():
    with TemporaryDirectory() as folder:
        directory = Path(folder)
        with lab(directory) as (repo, http, tls, _):
            client = web_app.app.test_client()
            scan = post(client, "scan", IPV4)
            assert scan["success"], scan.get("error")
            assessment = scan["assessment_id"]
            start = client.get(CURRENT)
            assert start.headers[REVISION]
            # Keep one literal long header on the real redirect/TLS/traffic assessment.
            http.banner = MARKER + " " + "q" * 365 + " & END"
            website = post(client, "http", IPV4, assessment)
            certificate = post(client, "tls", IPV4, assessment)
            assert website["success"] and certificate["success"], (website.get("error"), certificate.get("error"))

            # Deterministic saved packet evidence for browser/PDF parity.
            with patch.object(web_app, "capture_traffic", return_value=real_traffic()):
                capture = post(client, "traffic", IPV4, assessment)
            saved = client.get(CURRENT)
            revision = saved.headers[REVISION]
            api = saved.get_json()
            assert revision != start.headers[REVISION]
            assert client.get(f"/api/report?assessment_id={assessment}", headers={REVISION: start.headers[REVISION]}).status_code == 412
            raw = repo.get_record(assessment)["modules"]
            evidence = api["analysis"]
            scan_xml = ElementTree.fromstring(raw["scan"]["result"]["output"])
            host = scan_xml.find("host/address").get("addr")
            assert host == IPV4
            port = next(item for item in scan_xml.findall("host/ports/port")
                        if int(item.get("portid")) == http.server_port)
            assert port.find("state").get("state") == "open"
            endpoint = next(p for p in evidence["scan"]["open_ports"] if p["port"] == http.server_port)
            assert (endpoint["protocol"], endpoint["host_address"], endpoint["service"]) == (
                port.get("protocol"), host, port.find("service").get("name"))
            assert endpoint["version"] == port.find("service").get("version")

            context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE
            with context.wrap_socket(socket.create_connection((IPV4, tls.server_port), timeout=3)) as peer:
                peer_der = peer.getpeercert(binary_form=True)
                fingerprint = sha256(peer_der).hexdigest()
                protocol, cipher = peer.version(), peer.cipher()[0]
            peer_text = subprocess.run(
                ["openssl", "x509", "-inform", "DER", "-noout", "-subject", "-issuer",
                 "-serial", "-dates", "-text"], input=peer_der, check=True, capture_output=True, timeout=5,
            ).stdout.decode()
            cert = evidence["tls"]["certificate"]
            connection = evidence["tls"]["connection"]
            assert fingerprint == cert["sha256_fingerprint"].replace(":", "").lower()
            assert fingerprint == raw["tls"]["result"]["certificate"]["sha256_fingerprint"].replace(":", "").lower()
            assert (protocol, cipher, cert["identity"]) == (connection["protocol"], connection["cipher"], "match")
            for label, key in (("subject", "subject"), ("issuer", "issuer"), ("serial", "serial_number"),
                               ("notBefore", "valid_from"), ("notAfter", "valid_until")):
                assert re.search(rf"(?m)^{label}\s*=\s*(.+)$", peer_text).group(1).strip() == cert[key], key
            assert f"IP Address:{IPV4}" in peer_text and cert["subject_alt_names"] == [{"type": "IP", "value": IPV4}]
            assert f"Public Key Algorithm: {cert['public_key_algorithm']}" in peer_text
            assert f"Public-Key: ({cert['public_key_bits']} bit)" in peer_text
            assert f"Signature Algorithm: {cert['signature_algorithm']}" in peer_text

            response = evidence["http"]
            hop, = response["redirects"]
            assert hop["status_code"] == 302 and hop["source_url"] == website["initial_url"]
            assert response["response_url"] == website["final_url"] == hop["url"]
            assert response["status_code"] == 200 and response["server"] == raw["http"]["result"]["server"] == http.banner
            assert response["allowed_methods"] == ["GET", "OPTIONS"]
            assert evidence["traffic"]["packet_count"] == capture["packet_count"] == len(api["evidence"]["traffic"]["packets"])
            assert api["evidence"]["traffic"]["packets"] == raw["traffic"]["result"]["packets"]
            finding = next(item for item in api["findings"] if item["id"] == "WR-HTTP-03")
            assert finding["severity"] == "medium" and finding["module"] == "http"
            assert any(item["value"] == response["final_url"] for item in finding["evidence"])
            print("PASS loopback XML, HTTP hops and independent TLS peer match committed API and SQLite", flush=True)

            second = post(client, "scan", EMPTY)["assessment_id"]
            assert not post(client, "http", EMPTY, second)["success"]
            historical = client.get(f"/api/assessments/{assessment}?details=1")
            assert historical.get_json() == api and historical.headers[REVISION] == revision

            with serving(make_server(IPV4, 0, web_app.app, threaded=True)) as server, browser(directory) as driver:
                def js(script, *args):
                    return driver("POST", "/execute/sync", {"script": script, "args": args})

                def label(selector):
                    return js("return document.querySelector(arguments[0])?.innerText || ''", selector)

                def route(name):
                    js("location.hash = arguments[0]", name)
                    selector = f"#view-{name}"
                    wait(lambda: js("return document.querySelector(arguments[0]).classList.contains('active')", selector))
                    assert second not in label(selector)
                    return label(selector)

                driver("POST", "/url", {"url": f"http://{IPV4}:{server.server_port}/#history"})
                wait(lambda: second in label("#assessmentContext"))
                row = f'[data-history-select="{assessment}"]'
                wait(lambda: js("return !!document.querySelector(arguments[0])", row))
                # Hold B's actual response body until A's historical detail has rendered.
                js("""
                    const original = window.fetch;
                    window.fetch = async (...args) => {
                        const response = await original(...args);
                        if (args[0] === '/api/assessment?details=1') {
                            window.fetch = original;
                            const data = await response.json();
                            response.json = () => new Promise(resolve => {
                                window.releaseCurrent = () => resolve(data);
                            });
                        }
                        return response;
                    };
                    document.querySelector('[data-run=assessment]').click();
                """)
                wait(lambda: js("return typeof window.releaseCurrent === 'function'"))
                js("document.querySelector(arguments[0]).click()", row)
                wait(lambda: not js("return document.querySelector('#exportBtn').disabled") and assessment in label("#assessmentContext"))
                js("window.releaseCurrent(); return new Promise(resolve => setTimeout(resolve, 0))")
                assert assessment in label("#assessmentContext") and second not in label("#assessmentContext")
                js("document.querySelector('.revision summary').click()")
                assert revision in label("#assessmentContext") and "Read only" in label("#assessmentContext")
                assert js("return document.querySelector('#commandBar').hidden")

                assert str(evidence["scan"]["open_port_count"]) in route("overview")
                route("discovery")
                displayed_ports = js("return Array.from(document.querySelectorAll('[data-row=ports]'), row => row.innerText)")
                display_port = next(row for row in displayed_ports if f'{endpoint["port"]}/{endpoint["protocol"]}' in row)
                assert endpoint["service"] in display_port and endpoint["host_address"] in display_port
                if endpoint["version"]:
                    assert endpoint["version"] in display_port
                http_text = route("http")
                assert all(value in http_text for value in (hop["source_url"], hop["url"], http.banner, "GET, OPTIONS", "302", "200"))
                tls_text = route("tls")
                assert all(str(value) in tls_text for value in (
                    cert["sha256_fingerprint"], cert["serial_number"], cert["subject"], cert["issuer"],
                    cert["signature_algorithm"], cert["public_key_bits"], protocol, cipher, "Matches target",
                ))
                packet = api["evidence"]["traffic"]["packets"][0]
                traffic_text = route("traffic")
                assert all(str(value) in traffic_text for value in (capture["packet_count"], packet["source"], packet["info"]))
                route("findings")
                js("""
                    const match = [...document.querySelectorAll('#view-findings details.finding')]
                        .find(node => node.querySelector('.rule')?.textContent === arguments[0]);
                    match.open = true;
                """, finding["id"])
                finding_text = label("#view-findings")
                for value in (finding["title"], "Medium", "HTTP Security", finding["recommendation"], response["final_url"]):
                    assert value in finding_text, value
                print("PASS Chromium historical Overview, network, HTTP, TLS, Traffic and Findings match API revision", flush=True)

                js("""
                    const fetchActual = window.fetch;
                    window.fetch = (url, options) => {
                        if (url.startsWith('/api/report')) window.reportRequest = [url, options.headers['X-Assessment-Revision']];
                        return fetchActual(url, options);
                    };
                    document.querySelector('#exportBtn').click();
                """)
                path = directory / f"WebRecon_Report_{assessment}.pdf"
                wait(path.exists)
                assert js("return window.reportRequest") == [f"/api/report?assessment_id={assessment}", revision]
                text = extract(path.read_bytes())
                compact = re.sub(r"\s+", "", text)
                assert assessment in text and second not in text and EMPTY not in text
                assert f"{endpoint['port']}/{endpoint['protocol']}" in text and endpoint["service"] in text
                assert revision in "".join(text.split("\f")[0].split())
                assert "".join(http.banner.split()) in "".join(http_section(text).split())
                assert MARKER in http_section(text) and response["response_url"] in http_section(text)
                assert cert["sha256_fingerprint"] in compact and protocol in text and cipher in compact
                assert all(str(cert[key]) in text for key in (
                    "serial_number", "valid_from", "valid_until", "public_key_algorithm", "public_key_bits", "signature_algorithm",
                ))
                assert re.search(rf"Packet count\s+{capture['packet_count']}\b", text)
                assert re.search(rf"Medium\s+{api['summary']['severity_counts']['medium']}\b", text)
                assert finding["title"] in text and "Coverage Gaps and Limitations" in text
                assert finding["recommendation"] in " ".join(text.split())
                js("document.querySelector('[data-run=current]').click()")
                wait(lambda: second in label("#assessmentContext"))
                assert assessment not in label("#assessmentContext") and "HTTP analysis failed" in route("http")
                print("PASS Chromium historical PDF matches exact API revision and returning current restores B", flush=True)


if __name__ == "__main__":
    exercise()
