# Assessment identity and dashboard state

WebRecon's invariant is:

> **One assessment id = one target = one consistent set of evidence.**

This document describes the behaviour the API, storage layer and dashboard
implement today. It is the reference for the collector routes, the history
routes, the PDF report and the frontend request sequencing.

The [workspace security contract](security-contract.md) covers request admission,
browser origin checks, runtime limits, and the shared-workspace trust model.

## 1. When an assessment id is generated

An id is minted by `_new_assessment_id()` as `WRA-` followed by 32 lowercase
hex characters (a UUID4). It is generated **only** by
`_begin_assessment_locked()`, which runs when a collector request resolves to
`mode == "new"`:

- any `POST /api/scan` request that is not bound to the current assessment
  (a scan carrying the current id and target updates that assessment; see §7);
- any `POST /api/traffic`, `/api/tls` or `/api/http` request when no assessment
  is current in the shared database.

Every other path reuses the existing id; no route accepts a client-supplied id
as a new identity.

## 2. Collector request contract

All four collector routes take a JSON object:

```json
{ "target": "127.0.0.1", "assessment_id": "WRA-...", "authorized": true }
```

| Field | Required | Meaning |
|---|---|---|
| `target` | **yes** | Hostname, IP address or CIDR range to assess. Trimmed and parsed; there is no default. |
| `assessment_id` | no | The assessment the caller believes is current. When omitted, a non-scan collector binds to the active assessment only if the target matches; a scan without an id starts a new assessment (§7). |
| `authorized` | no | `false` aborts before DNS or networking with 403. Workspace admission and the server's scope policy apply independently. |

Resolution order is fixed: **JSON body → target parse → authorization →
assessment binding → collector run → record → persist**. Authorization errors
therefore never create or modify an assessment.

## 3. Response contract

Every collector response keeps its existing module payload and adds:

```json
{ "assessment_id": "WRA-...", "target": "<normalized target>", ... }
```

`target` is the normalized form that was bound (for example `127.0.0.1`,
`example.com`, `192.168.1.0/24`). Clients must treat `assessment_id` as the
authoritative identity for the results they just received.

A rejected request (§6) returns only `{ "success": false, "error": ... }` with
the error status; it carries no identity because no assessment was touched.

## 4. When an id must be supplied

- A client that already holds an assessment id **must** send it with every
  non-scan collector request. The dashboard does this as soon as it learns an
  id.
- A client that does not know the id may omit it; the request then joins the
  active assessment only when `target` matches it exactly.
- `/api/report?assessment_id=...` (or `?id=...`, or a POST body field) selects
  a stored assessment. Omitting it reports the current assessment.

## 5. When an id may be reused

An id may be reused by any collector request **while it is the current
assessment and the target matches**. Reuse updates that assessment's evidence
in place; it never creates a second record.

## 6. When an id must be rejected

| Condition | Status | Message |
|---|---|---|
| Not a string or not `^WRA-[0-9a-f]{32}$` | 400 | `Invalid assessment ID.` |
| Well-formed but not the current assessment and exists in storage | 409 | `Assessment is no longer the current assessment.` |
| Well-formed but unknown to storage | 404 | `Assessment not found.` |
| Current id but a different target | 409 | `Assessment target does not match the requested target.` |
| No id, active assessment, different target, non-scan collector | 409 | `Active assessment target does not match the requested target.` |
| Storage unavailable while checking the id | 503 | `Assessment storage is unavailable.` |

A rejected request writes nothing: no collector runs, no row is created or
updated, and the active assessment keeps its identity.

## 7. How scan requests create or replace assessments

`POST /api/scan` **always** starts a new assessment for its target, even when
one is active and even when the same target is scanned again. Previously
stored assessments are untouched and remain retrievable from history. This is
the only explicit way to switch targets during an active assessment.

Exception: `scan` with an `assessment_id` equal to the current id and a
matching target updates that assessment instead of replacing it. Any other
supplied id is rejected per the table above, so a scan can never be aimed at
another assessment's record.

## 8. How other collectors attach

`traffic`, `tls` and `http` attach to the current assessment when the target
matches, and start one only when no assessment is active. They never replace
an active assessment and never adopt evidence for a target they were not
authorized for.

### Hostname address continuity

A new hostname assessment records the authorized address set as
`hostname_addresses` in the current and stored assessment view. Each later
collector request still resolves and authorizes the hostname under the
current policy. It may attach only if its authorized set exactly equals the
stored set, including when the request omits the ID and binds by target.

Addresses use the authorization layer's canonical form. Order, duplicates,
and IPv4-mapped IPv6 spelling do not change identity. Added or removed
addresses return 409 even when the sets overlap. Scope denials still return
403 before binding. Collectors retain their existing support for single or
multiple addresses.

The stored view restores the set across restarts. Older hostname records
without a saved set remain readable and exportable. A collector request
that would attach to such a record returns 409. Start an unbound scan to
create a new assessment with an authorized set.

## 8a. What `complete` means

`complete` (and therefore `status: "complete"`) refers to the three **core**
modules — scan, traffic and TLS. HTTP is an extension collector: it can fail
while the assessment is still `complete`, and its failure stays visible in
`modules.http.state`, in the coverage gaps and in the dashboard, which counts
all four modules (`3/4` in that case). Clients that need "all four ran" must
check the module states rather than `complete`.

An executed collector that throws or returns no result is recorded as failed.
A success payload that fails validation is recorded as a failure. Nmap, TLS,
and HTTP failures stay failed. A traffic failure with a positive packet count
is partial and retains the surviving evidence. Collector execution responses
carry the bound ID and target, including failures. A module that never
executed stays `not_run`. Other modules' evidence is preserved.

### Network discovery and collector scope

Target normalization accepts numeric IPv4 and IPv6 addresses, DNS names, and
canonical CIDRs. IPv4-mapped IPv6 addresses normalize to IPv4. Authorization
resolves a DNS name and pins the complete canonical set. Nmap uses the
authorized numeric addresses or the authorized range with name resolution
disabled. A dual-stack set is scanned in separate IPv4 and IPv6 invocations.
Only the IPv6 invocation uses `-6`. Both invocations must succeed within
the shared scan timeout.

Only network discovery supports CIDRs. Traffic, HTTP, and TLS return 400
for an authorized CIDR before binding or dispatch. TShark supports multiple
pinned addresses and captures TCP traffic matching those addresses and the
web-probe ports. HTTP and TLS require a single authorized address. HTTP
uses the requested target in the Host header and in TLS SNI when applicable.
Its network connections, including redirects and OPTIONS, stay on the pin.
TLS uses the requested name for SNI and certificate identity checking.

The shared defaults in `config.py` are TCP 5000, 8000 and 8443 for Nmap,
8000 for HTTP, and 8443 for TLS. HTTP can follow an authorized redirect to
the configured TLS port. TShark captures on the two web-probe ports. The
policy allowlist restricts operations and does not widen their port lists.
Ports 80 and 443 identify the default ports of the HTTP and HTTPS URL schemes.

New scans use Nmap XML. Success requires a zero exit status, completed run
metadata, and address and port evidence consistent with the authorized
command. A completed scan with no open ports is valid evidence. A timeout,
subprocess failure, or malformed output is a failed scan. Failed scans may
retain raw output for diagnosis. Findings use the validated structured data
and the dashboard and PDF present the same evidence. Older records retain
their stored Nmap text and previously computed summaries.

### TLS evidence

The TLS collector connects to the single authorized numeric destination. A DNS
target supplies SNI and the identity used for verification. An IP target is
checked against IP SANs. OpenSSL supplies DNS SAN, wildcard, and common-name
fallback behavior. The primary handshake supplies the peer leaf, protocol, and
cipher. A separate local parse of that leaf supplies certificate metadata and
the identity match. OpenSSL peer verification against its trust store is
reported separately from handshake and identity status. Collection can succeed
with a verified mismatch, untrusted issuer, or invalid validity dates because
the peer actually presented that evidence.

An incomplete handshake or unavailable leaf produces a failed collector result.
Only successful version-specific negotiations establish TLS 1.2 or 1.3 support.
A protocol-version alert is a rejection for that attempt. Timeouts and other
failed attempts are inconclusive. Validity reflects the collection timestamp.
TLS session transcripts are discarded. The stored summary and parsed leaf
evidence are used on reload and in reports without reconnecting to the target.
Older records retain their original provenance and recorded findings. A new
analysis does not use a locally sourced certificate to assert a target finding.

## 9. How historical assessments are retrieved

- `GET /api/assessments?limit=1-100&offset=0` — newest first, summaries only.
- `GET /api/assessments/<id>` — one stored view-model, including findings.
- `GET /api/report?assessment_id=<id>` — PDF for that stored assessment.
- `GET /api/report` — PDF for the current assessment.

Historical detail returns an `X-Assessment-Revision` digest covering the view and all four raw
module records. A report requested with a superseded revision returns 412. ID-only callers receive the latest
committed revision at the start of the report read. The database retains
one record per assessment ID. The API renders each PDF into its own transient stream.

These routes are read-only. They never change the active assessment, never
write history, and return 404 for unknown or malformed ids. A historical
assessment always reports its own target, findings and module states.

PDF responses describe the assessment they actually contain through
`X-Assessment-Id`, `X-Assessment-Target` and `X-Report-Filename` headers.
`X-Assessment-Id` and `X-Assessment-Target` are taken from the assessment data
used to render the PDF: the snapshot captured atomically for a current report,
or the stored record for a historical report. A scan that replaces the
assessment while a current PDF is being generated therefore cannot change the
identity the client records.

`X-Report-Filename` is the name of the file this response delivers (the name
the browser saves), derived from the report request: `WebRecon_Report_current.pdf`
when no id was supplied, or `WebRecon_Report_<id>.pdf` for a requested
assessment. It may differ from the temporary file used to render the PDF on
disk, and it is not part of the assessment's stored identity.

## 10. Dashboard contract

The dashboard requests `GET /api/assessment?details=1` in current mode and
`GET /api/assessments/<id>?details=1` for a historical selection. Both return
the same view for the same committed revision. A successful read of a
committed assessment carries `X-Assessment-Revision`, an opaque digest of
the stored record used for the response. An empty current view has no
assessment ID or revision. The base endpoints keep their existing JSON shape.

| API fields | Dashboard meaning |
|---|---|
| `assessment_id`, `target`, `target_kind` | Identity and canonical target. The editable collector input is a separate draft. |
| `hostname_addresses` | Optional authorized pin set, labeled separately from the requested hostname. |
| `created_at`, `updated_at`, `completed_at`, `as_of` | Persisted lifecycle and analysis times. Collector times come from `modules`. |
| `modules.<name>.state` and `error` | `not_run` records no execution, `completed` records successful collection, `failed` records a failed execution, and `partial` records surviving evidence with a failure. |
| `complete`, `status` | Core collector completion. The dashboard displays its count across all four modules separately. |
| `analysis`, `evidence` | Committed analysis supplies structured Nmap, HTTP, TLS and TShark summaries. The optional `evidence` field carries saved Nmap output and saved traffic packet rows and output where available. |
| `findings`, `observations`, `checks`, `coverage_gaps`, `findings_id` | Backend rule output and provenance. The dashboard formats the recorded severity and counts findings from this same view. |

Running is a browser request state. A collector response acknowledges the
persisted operation and identifies its target. The dashboard rereads the
current view after an acknowledgement, including committed failures and
partial captures. A completed parsed scan can have zero open ports.
Older records can lack optional evidence and pin metadata. The dashboard
renders available fields and labels missing evidence as unavailable. SQLite
restoration supplies the `not_run` state for the HTTP collector in records
that predate it.

History selection changes the assessment displayed across all evidence,
findings and report views. Its list row uses the displayed revision while
selected. This mode is read-only, including when the user
selects the row that is currently newest. Returning to current or reloading
the browser restores the newest committed assessment. A collector already
dispatched before a view change may still commit. Returning to current
waits for that request to settle before reading.

## 11. Request sequencing and errors

A request token includes a sequence and, where it carries assessment
evidence, a view generation. Selecting or leaving history advances the view
generation, including repeated selections of the same ID. The controller
checks the token after asynchronous reads and validates historical detail
against the requested ID. History pagination has its own request sequence.
Duplicate collector dispatch is suppressed while a collection is active,
and a full run stops if its opening scan's binding is lost.

HTTP `404` or `409` from a collector prompts a current read and surfaces the
rejection. A `503` or transport failure during a collector request surfaces
an action error and preserves the last verified snapshot. If an assessment
read fails or returns an invalid response, the view becomes unavailable
and hides its evidence until a fresh read succeeds. The dashboard uses
uncached reads at startup, refresh, selection and collector reconciliation.

Both dashboard report modes submit the displayed ID and revision to
`/api/report`. A matching response can finish after another assessment
becomes current in SQLite. A superseded revision yields `412`. The
controller also discards a pending download when the displayed assessment
or revision changes. Completed downloads remain in a session list labeled
with their own assessment ID and target.

## 12. State ownership, concurrency and restart

SQLite owns the current assessment. The current record is the newest
committed assessment by creation sequence. Updating an older record does
not promote it. In-memory state is a process-local working copy. Current
reads and collector preparation reload from SQLite. A missing database
record produces the empty view. A corrupt newest record or inaccessible
database produces HTTP 503. The application does not silently present a
stale cache or promote older history in those cases.

One local process mutex protects authorization issuance and execution. A
POSIX advisory lock beside the database serializes collectors across
workers sharing that database. Readers do not acquire the collector lock.
Collector operations run outside SQLite write transactions. The current
record stays visible to readers until a new revision commits. A new scan
publishes its ID and first result together, including a collector failure
whose evidence was persisted. A process that exits during collection
releases its advisory lock. There is no persisted running state.

A short SQLite transaction checks the current ID and base revision again
before writing the assessment and module records together. A changed
revision returns HTTP 409. A failed write or unavailable coordination
returns HTTP 503 without publishing a successful collector response.
Successful commits may contain complete, partial, or failed module states.
Assessment completeness remains defined by the three core collectors.

Current and historical reports read one committed revision. Historical
selection retains its revision check. Startup and read-time restoration
validate stored identity, module associations, and completeness. They use
the stored findings, timing, and raw evidence. Schema upgrades preserve
existing rows. Version 1 history can lack an HTTP module because it predates
that collector.

Cross-process coordination requires a shared local SQLite file on a POSIX
filesystem that supports advisory locks and SQLite WAL. Workers should use
consistent scope configuration. A shared database
has one current assessment for all clients. Separate database files have
separate assessment state.

## 13. Backward compatibility

- `assessment_id` stays optional for same-target requests, so existing clients
  that only send `target` keep working.
- Responses are additive; existing collectors' payload keys are unchanged.
- `/api/report` still accepts the legacy `id` alias and POST bodies.
- A missing target returns 400. Phase 5 also returns 503 when collector
  evidence cannot be committed.

## 14. What is out of scope

Per-user or per-session assessment isolation and multi-user authorization, streaming/cancelled collectors mid-flight, and the Phase 10 UI
redesign.
