# WebRecon — Web-Based Security Reconnaissance & Assessment Platform

WebRecon is a local Flask dashboard for assessing systems you own or have explicit permission to test. It was developed as a computer science course project. Network discovery, HTTP responses, TLS handshakes and packet captures can be collected at different moments. WebRecon keeps those observations together so a reviewer can trace a finding to the target and evidence that produced it.

## Assessment workflow

1. Enter the authorized target and confirm the scope. For the local demonstration below, use `127.0.0.1`.
2. Select **Run assessment**. The dashboard shows each collector’s status as results arrive.
3. Open **Network Surface**, **HTTP Security**, **TLS & Certificates**, or **Traffic Analysis** to examine the evidence. Open **Security Findings** to inspect a rule and its supporting observations.
4. Select a saved assessment in **History** to review it read-only. **Export PDF** downloads a ReportLab report bound to the displayed assessment ID and revision.

![WebRecon architecture showing the Flask application, collectors, evidence record, findings engine, SQLite and reporting views](docs/report-assets/webrecon-architecture.png)

Each assessment has one target and a server-issued ID. A collector update creates a committed revision. SQLite records the module results and findings together before the dashboard presents them. Stale writes and delayed browser responses are checked against the expected state. The selected revision connects the dashboard, historical record and PDF. [Assessment contract](docs/assessment-contract.md)

| Component | Evidence it supplies |
| --- | --- |
| Nmap | TCP port states and service information from validated XML. Version information is shown when available. |
| HTTP | Response URL, status, redirect hops, headers and available method evidence. The analyzer checks redirected destinations against the authorized scope. |
| OpenSSL | TLS negotiation and the certificate presented by the connected peer, including fingerprint, validity and available identity evidence. |
| TShark / dumpcap | A bounded sample of traffic visible to the capture interface for the assessment destination and ports. |
| Findings engine | Rule outcomes with evidence, observations and coverage gaps. Missing evidence can leave a check inconclusive. High, Medium, Low and Info are internal classifications. |

## Requirements and installation

The verified environment is Kali Linux with Python 3.14, Flask, SQLite, ReportLab, Nmap, OpenSSL and TShark. The dashboard uses HTML, CSS and JavaScript. Node.js and Chromium are needed for the frontend tests only.

On Kali, install any missing system prerequisites through the package manager:

```bash
sudo apt install python3-venv nmap openssl tshark
```

From the root of your checkout, create a virtual environment under your ordinary login account:

```bash
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements.txt
.venv/bin/python -m pip check
```

### Capture permissions

Flask runs as your ordinary user. TShark uses the system’s dumpcap helper to open capture sockets. On Kali, the administrator can enable non-root capture through the distribution’s Wireshark package configuration and grant the operator membership in the capture group. A new login is required for new group membership to take effect. Capture membership grants access to network traffic and should be limited to authorized operators.

To inspect the current login without changing any permissions:

```bash
id
grep NoNewPrivs /proc/$$/status
getcap "$(command -v dumpcap)"
tshark -D
```

With file-capability-based capture, use a normal Kali login with `NoNewPrivs: 0`. Interface enumeration alone does not verify packet capture. Use the dedicated live test below to verify it. A failed capture remains visible as a failed or partial result.

## Run a local demonstration

Use three terminals in the repository root. Both fixture servers bind to loopback and serve the contents of `target/www/`.

**Terminal 1 — HTTP fixture on port 8000**

```bash
.venv/bin/python target/server.py
```

**Terminal 2 — HTTPS fixture on port 8443**

For a fresh checkout, generate a local self-signed certificate and private key once. The command creates a new directory and stops if it already exists, protecting an existing pair. Keep the private key on your machine.

```bash
(umask 077 && mkdir certs/local && openssl req -x509 -newkey rsa:2048 -nodes \
  -days 30 -config certs/server-ext.cnf \
  -keyout certs/local/server.key -out certs/local/server.crt)
```

```bash
.venv/bin/python target/https_server.py
```

The fixture reads the pair from `certs/local/` when that directory exists. Existing workspaces with a matching `certs/server.crt` and `certs/server.key` can continue using that pair when the local directory is absent. The tracked public certificate is also used by a regression test. A self-signed demo certificate can produce a trust finding.

**Terminal 3 — WebRecon**

```bash
WEBRECON_ALLOWED_NETWORKS=127.0.0.1/32,::1/128 .venv/bin/python app.py
```

Open [the local dashboard](http://127.0.0.1:5000/). The environment setting restricts this demonstration to loopback. Normal startup is `.venv/bin/python app.py`. Direct startup binds to loopback port 5000 with Flask debugging disabled. Stop each process with Ctrl+C.

## Storage and authorization

The default SQLite path is `data/assessments/assessments.sqlite3` relative to the source tree. Set `WEBRECON_DB_PATH` to select a different database. Keep local databases, exports and packet captures private. They can identify hosts and retain service or certificate details.

The server validates targets and applies network, module and port policy. Hostname requests preserve the authorized numeric destination and the requested host identity. An empty target is rejected. The default workspace trusts local clients and permits certain private address ranges. Scope settings constrain what the software can contact. Permission to assess a system must come from its owner. [Workspace security contract](docs/security-contract.md)

## Verification

The full regression run needs loopback IPv4 and IPv6 sockets, the collector tools, Node.js (tested with 24), Chromium, matching ChromeDriver and Poppler utilities. On Kali the additional packages are `nodejs`, `chromium`, `chromium-driver` and `poppler-utils`. Use a disposable checkout for verification because tests can write local PDFs. Choose a temporary database to isolate test startup from saved assessments.

```bash
export WEBRECON_DB_PATH="$(mktemp -d)/assessment.sqlite3"
.venv/bin/python -m unittest discover -v
node --test --test-isolation=none --test-reporter=tap tests/js/*.test.js
(for suite in truth_browser phase6_browser phase7_browser phase8_browser phase9_browser phase10_browser; do
  .venv/bin/python -m "tests.$suite" || exit 1
done)
```

From a capture-enabled ordinary-user terminal, the separate loopback capture check is:

```bash
.venv/bin/python -m tests.phase8_live_capture
```

The runner reports a distinct outcome when the environment prevents capture. Retain that outcome separately from successful fixture-based regression results.

## Project structure

| Path | Purpose |
| --- | --- |
| `app.py`, `config.py`, `models.py` | Flask entry point, configuration and assessment types |
| `core/` | Target parsing, authorization, DNS pinning and bounded execution |
| `modules/` | Collectors, evidence analysis, findings, SQLite storage and PDF generation |
| `templates/`, `static/` | Dashboard HTML, styles, JavaScript and assets |
| `target/`, `certs/` | Loopback example services, public fixture certificate and certificate configuration |
| `tests/`, `tests/js/` | Python regression tests, browser runners and JavaScript tests |
| `docs/` | Assessment and security contracts and architecture diagrams |

## Limitations and future scope

Collection depends on service reachability and local capture permissions. A complete assessment describes one collection state. It does not establish coverage of every vulnerability. Historical views reproduce saved assessments. A single workspace shares its current assessment among admitted clients. Production hosting, separate user workspaces and cross-assessment trend analysis remain future work.
