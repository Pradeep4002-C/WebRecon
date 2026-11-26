<h1 align="center">WebRecon</h1>

<p align="center"><strong>Web-Based Security Reconnaissance &amp; Assessment Platform</strong></p>

<p align="center">
  Discover services, inspect HTTP and TLS, and review findings from a single dashboard.
  Reopen the same evidence in History or export it as a PDF.
</p>

<p align="center">
  <img src="https://img.shields.io/badge/Python-3776AB?style=flat-square&amp;logo=python&amp;logoColor=white" alt="Python">
  <img src="https://img.shields.io/badge/Flask-253343?style=flat-square&amp;logo=flask&amp;logoColor=white" alt="Flask">
  <img src="https://img.shields.io/badge/Nmap-23598C?style=flat-square" alt="Nmap">
  <img src="https://img.shields.io/badge/OpenSSL-9C1C29?style=flat-square&amp;logo=openssl&amp;logoColor=white" alt="OpenSSL">
  <img src="https://img.shields.io/badge/TShark-1679A7?style=flat-square&amp;logo=wireshark&amp;logoColor=white" alt="TShark">
  <img src="https://img.shields.io/badge/SQLite-004A64?style=flat-square&amp;logo=sqlite&amp;logoColor=white" alt="SQLite">
</p>

<p align="center">
  <a href="#dashboard-preview">Dashboard</a> ·
  <a href="#architecture">Architecture</a> ·
  <a href="#screenshot-gallery">Screenshots</a> ·
  <a href="#quick-start">Quick start</a> ·
  <a href="#verification">Verification</a>
</p>

## Dashboard preview

![WebRecon overview showing network discovery, HTTP status, TLS validity, and evidence coverage for a loopback demo](docs/images/webrecon-overview.png)

*Captured from a fresh local demo against `127.0.0.1`. Network, HTTP, and TLS collectors ran against the bundled services. Traffic capture was left unrun.*

## Why WebRecon

A port scan, an HTTP response, and a TLS handshake each answer a different question. WebRecon keeps those observations together so you can trace a finding to the evidence that produced it and reopen the same assessment later.

| Module | What you can review |
| --- | --- |
| **Nmap** | TCP port states and reported service or version details from validated XML |
| **HTTP analyzer** | Response status, headers, redirect hops, and available method evidence |
| **OpenSSL** | The peer certificate, TLS negotiation, and available identity and trust evidence |
| **TShark / dumpcap** | Bounded traffic from the authorized destination and ports, as seen by the capture interface |
| **Findings engine** | Rule outcomes, supporting evidence, observations, and coverage gaps |
| **SQLite / ReportLab** | Committed assessment history and PDF exports for the selected revision |

## Architecture

**One authorized target → One assessment → One committed revision → One consistent body of evidence**

```mermaid
flowchart LR
    browser["Browser dashboard"] --> app["Flask · scope and target validation"]
    app --> collectors["Collectors<br/>Nmap · HTTP · OpenSSL · TShark"]
    collectors --> engine["Evidence and findings"]
    engine --> store[("SQLite<br/>Committed assessment")]
    store --> review["Dashboard · History · PDF"]
```

[Architecture diagram as PNG](docs/report-assets/webrecon-architecture.png) · [Detailed assessment workflow](docs/report-assets/webrecon-workflow.png)

### How an assessment works

| Stage | What happens |
| --- | --- |
| **Target and validate** | The operator selects an authorized target. WebRecon checks network, module, and port policy, and pins the authorized address while retaining the hostname identity. |
| **Collect and normalize** | Collectors return network, HTTP, TLS, or traffic evidence and its collection state. |
| **Evaluate and commit** | Rules evaluate the available evidence. SQLite commits the assessment and module results together. |
| **Review and report** | The dashboard shows the committed revision. History reopens the saved assessment read-only, and PDF export checks the selected revision. |

### Findings and evidence integrity

A check can confirm a finding, pass on sufficient evidence, or remain inconclusive. Observations provide context without severity. Coverage gaps show what the available evidence could not establish.

The target, assessment ID, and committed revision identify the saved evidence. SQLite is the authoritative store. Stale writes and delayed browser responses are checked against the expected state so an older result cannot silently replace the selected assessment. [Assessment contract](docs/assessment-contract.md)

## Screenshot gallery

| Network surface | HTTP security |
| --- | --- |
| [![Open ports and reported services on the loopback target](docs/images/webrecon-network.png)](docs/images/webrecon-network.png) | [![HTTP response status and request details for the local fixture](docs/images/webrecon-http.png)](docs/images/webrecon-http.png) |

| TLS and certificates | Security findings |
| --- | --- |
| [![TLS handshake and the disposable localhost certificate](docs/images/webrecon-tls.png)](docs/images/webrecon-tls.png) | [![Findings with severity, observations, and coverage gaps](docs/images/webrecon-findings.png)](docs/images/webrecon-findings.png) |

[View the assessment history screenshot](docs/images/webrecon-history.png). Click a preview to open it at full size.

## Quick start

WebRecon was verified on Kali Linux with Python 3.14. Install Nmap, OpenSSL, and TShark before running collectors.

<details>
<summary>Kali / Debian system packages</summary>

```bash
sudo apt install python3-venv nmap openssl tshark
```

</details>

```bash
git clone https://github.com/Pradeep4002-C/WebRecon.git
cd WebRecon
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements.txt
.venv/bin/python app.py
```

Open [127.0.0.1:5000](http://127.0.0.1:5000/). Direct startup binds to loopback with Flask debugging disabled. Enter a target you have permission to assess and select **Run assessment**. Open **Security Findings** to review evidence, **History** to select a saved assessment, or **Export PDF** to download the selected revision.

<details>
<summary>Run the local HTTP and HTTPS demo targets</summary>

Run each service in its own terminal from the repository root. They serve only `target/www/` on loopback.

**HTTP on port 8000**

```bash
.venv/bin/python target/server.py
```

**HTTPS on port 8443**

Generate a disposable localhost certificate once, then start the fixture. The command stops if `certs/local/` already exists. The generated pair stays in that ignored directory.

```bash
(umask 077 && mkdir certs/local && openssl req -x509 -newkey rsa:2048 -nodes \
  -days 30 -config certs/server-ext.cnf \
  -keyout certs/local/server.key -out certs/local/server.crt)
```

```bash
.venv/bin/python target/https_server.py
```

A self-signed certificate can produce a trust finding. Start WebRecon with a loopback-only scope and enter `127.0.0.1` in the dashboard.

```bash
WEBRECON_ALLOWED_NETWORKS=127.0.0.1/32,::1/128 .venv/bin/python app.py
```

</details>

### Packet capture permissions

Run WebRecon as an ordinary user. TShark analyzes traffic and relies on the system’s dumpcap helper to open capture sockets. On Kali, have an administrator enable non-root capture through the distribution’s Wireshark configuration and grant capture-group access only to authorized operators. Log in again after a group change. For file-capability-based setups, a normal login should show `NoNewPrivs: 0`.

<details>
<summary>Inspect capture permissions and verify loopback capture</summary>

```bash
id
grep NoNewPrivs /proc/$$/status
getcap "$(command -v dumpcap)"
tshark -D
.venv/bin/python -m tests.phase8_live_capture
```

Interface listing confirms discovery only. The last command checks live capture in an isolated loopback lab. Unavailable capture remains visible in the assessment result.

</details>

## Technology stack

| Layer | Tools |
| --- | --- |
| Dashboard | HTML, CSS, and JavaScript |
| Backend | Python and Flask |
| Collection | Nmap, Python HTTP analyzer, OpenSSL, TShark and dumpcap |
| Persistence and export | SQLite and ReportLab |
| Verification | Python `unittest`, Node.js, Chromium / ChromeDriver, and mutation controls |

## Verification

Recorded baseline for application commit [`9c34f4b`](https://github.com/Pradeep4002-C/WebRecon/commit/9c34f4bc79febbf458f55997966286de6c985618). The dedicated live-capture check depends on host permissions.

| Python tests passed | JavaScript tests passed | Chromium scenarios passed | Mutations detected |
| ---: | ---: | ---: | ---: |
| 693 | 45 | 29 | 8 / 8 |

<details>
<summary>Verification commands</summary>

Use a disposable checkout with loopback IPv4 and IPv6, the collector tools, Node.js (tested with 24), matching Chromium and ChromeDriver, and Poppler utilities.

```bash
export WEBRECON_DB_PATH="$(mktemp -d)/assessment.sqlite3"
.venv/bin/python -m pip check
.venv/bin/python -m unittest discover -v
node --test --test-isolation=none --test-reporter=tap tests/js/*.test.js
(for suite in truth_browser phase6_browser phase7_browser phase8_browser phase9_browser phase10_browser; do
  .venv/bin/python -m "tests.$suite" || exit 1
done)
```

</details>

## Project structure

```text
WebRecon/
├── app.py               Flask entry point
├── config.py            Workspace and scope configuration
├── core/                Target validation, authorization, and pinned execution
├── modules/             Collectors, findings, SQLite, and PDF reporting
├── templates/           Dashboard markup
├── static/              Styles, JavaScript, and assets
├── target/              Loopback HTTP and HTTPS fixtures
├── tests/               Python, JavaScript, and Chromium checks
└── docs/                Contracts, diagrams, and demo images
```

## Authorized use and limitations

Use WebRecon only on systems you own or have explicit permission to assess. The workspace rejects empty targets, pins authorized destinations, and applies port and redirect limits. The default SQLite path is `data/assessments/assessments.sqlite3`. Set `WEBRECON_DB_PATH` to isolate a workspace. Keep databases, captures, and exported evidence private. [Workspace security contract](docs/security-contract.md)

Results depend on what the target exposes and what the capture interface can see. Severity is an internal classification. Coverage is limited to the implemented checks, and a workspace shares its current assessment among admitted clients.

Future work includes production packaging, additional protocol collectors, historical comparison, and separate user workspaces.

## License

WebRecon is licensed under the [MIT License](LICENSE).
