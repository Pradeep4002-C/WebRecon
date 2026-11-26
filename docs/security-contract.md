# WebRecon workspace security

## Threat model and trust

WebRecon serves one SQLite workspace per database. Trusted workspace clients
share the current assessment, history, and reports. Assessment IDs and
revision digests bind operations and evidence. They carry no access privileges.

The default service listens on 127.0.0.1. The app also checks that the direct
peer and request host are loopback (or the host is `localhost`). Local access
without a credential assumes a trusted workstation. On a shared workstation,
set `WEBRECON_WORKSPACE_KEY` to a randomly generated printable ASCII value of
at least 32 characters. The HTTP Basic username is `operator`. The key is
operator configuration shared by WSGI workers and never sent in HTML, JavaScript,
or a cookie. A separate workspace requires its own application instance,
database, and access boundary.

For an explicitly exposed workspace, `WEBRECON_WORKSPACE_ORIGIN` must be an
exact HTTPS origin and requires the key. The WSGI environment must correctly
supply the real scheme and host. The app ignores forwarded identity headers.
Local mode is for direct use on a trusted workstation. An operator must avoid
relaying a local-mode service to untrusted users. Network exposure and proxy
configuration are deployment work.

| Threat actor or input | Boundary |
| --- | --- |
| Untrusted HTTP client | Host and direct peer restriction in local mode, or exact HTTPS origin and a workspace credential in exposed mode |
| Cross-site browser context | Exact Origin comparison, Fetch Metadata policy, browser POST marker, and JSON media type |
| Untrusted target input | Strict normalization, server-side network/port/module policy, pinned numeric destinations, and capability checks |
| Assessed server | Authorized redirect validation, bounded transport and subprocess output, escaped evidence rendering, and cookie value redaction |
| Local file access attempts | Workspace admission, validated report identifiers, in-memory downloads, static-directory confinement, and operator-controlled data paths |
| Stale or concurrent clients | Explicit ID and target binding, SQLite compare-and-set and write transactions, collector coordination, and revision-bound reports |

## Request and evidence handling

- Browser POSTs with Origin or Fetch Metadata require
  `X-WebRecon-Request: 1`. The marker is a non-safelisted request header.
  Foreign, opaque, and same-site cross-origin contexts are rejected, including
  preflights. Native workspace clients may send JSON without browser headers.
  The app emits no CORS permissions. CSRF checks apply independently of CORS.
- Requests are limited to 16 KiB of body and 2 KiB of query data. Collector and
  report POSTs require JSON objects. Duplicate JSON fields, unsupported
  operation fields, and ambiguous report IDs are rejected. An admitted
  collector still requires a capability issued under the server's scope
  policy. The optional `authorized: false` field is a caller veto.
- HTTP connections use the authorized numeric pin, while HTTP Host and HTTPS
  SNI preserve the requested identity. Redirects are examined one at a time
  against the pin and authorized ports, with an overall deadline and redirect
  budget. Environment proxies are disabled. HTTP evidence collection uses a
  separate live TLS assessment for peer trust conclusions. The HTTP collector
  reads up to 64 KiB plus a truncation sentinel and budgets header evidence.
  TShark web probes use bounded reads and a deadline per request.
- Nmap, OpenSSL, and TShark are chosen from fixed executable names in trusted
  system directories. The subprocesses receive argument arrays and a controlled
  environment. The normalized target cannot supply CLI options. POSIX pipe
  readers cap combined stdout and stderr at 1,000,000 bytes while the process
  runs. Collection also checks capability validity, deadlines, and exit status.
- The dashboard escapes evidence before building HTML. Target URLs are
  displayed as text. Reports escape evidence in ReportLab markup and use
  plaintext for raw text sections. New HTTP results retain cookie names and
  security attributes while withholding issued values. Legacy cookie values
  stay in existing database rows and are withheld from dashboard API responses
  and generated reports.
- An API report downloads an in-memory PDF. The download name comes from a
  validated assessment ID or the constant current name. The API does not route
  request parameters to local paths. Revision checks apply to the exact stored
  evidence selected for rendering. Existing local PDF files remain under the
  operator's file permissions.
- Each worker admits at most eight collector requests and renders one PDF at a
  time. Existing shared-database coordination serializes collector commits
  across workers. Workstation users and operators are trusted with the ability
  to start assessments. Per-IP throttling and proxy limits are deployment work.

## Headers, diagnostics, and privileges

The app sends a script-restricting CSP with `frame-ancestors 'none'`, clickjacking
and MIME-sniffing protections, and a no-referrer policy. The existing dashboard
uses inline styles for presentation and numeric widths. Workspace responses use
`Cache-Control: no-store`. The app issues no session cookies and direct execution
starts with the debugger disabled. HSTS belongs at an HTTPS deployment boundary.

Expected errors use stable API messages. Internal exceptions and stack traces
belong in server logs. Protect access to those logs and avoid logging
Authorization headers in deployment components. Assessment targets and evidence
may themselves be sensitive and are visible to the trusted workspace.

Run Flask, Nmap TCP-connect scans, and OpenSSL as an ordinary user. TShark relies
on the host's packet-capture permissions, normally provided by its `dumpcap`
helper. If those permissions are unavailable, capture fails. Host capability
and group provisioning, proxy rate limits, secure remote deployment, and HSTS
are **DEFERRED — Phase 11 deployment configuration**.

## Original audit classification

| Area | Original state |
| --- | --- |
| Application request admission, Host policy, browser Origin checks | VULNERABLE |
| Debug default, request size and media type validation | VULNERABLE |
| HTTP total response deadline, traffic probe read limit, live subprocess output bounds | VULNERABLE |
| Dashboard interpolation in several evidence statistics | VULNERABLE |
| Persistent report files, permissive report selectors, and exported cookie values | VULNERABLE |
| Target grammar and option positions, authorized scope and DNS continuity, redirect pin and port checks | ALREADY PROTECTED |
| Executable selection, shell exclusion, subprocess supervision and cleanup | ALREADY PROTECTED |
| Parameterized SQL, transactional persistence, current ID and revision commitments | ALREADY PROTECTED |
| ReportLab paragraph escaping and Flask static directory confinement | ALREADY PROTECTED |
| Cookie signing/lifetimes and per-account ACLs | NOT APPLICABLE to the shared single-workspace design |
| Host packet-capture privilege configuration and external throttling | DEFERRED — Phase 11 |
