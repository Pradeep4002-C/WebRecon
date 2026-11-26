"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const { dashboard, deferred, response, settle } = require("./dashboard_harness");

const A = "WRA-" + "a".repeat(32), B = "WRA-" + "b".repeat(32), C = "WRA-" + "c".repeat(32);
const currentUrl = "/api/assessment?details=1";
const detailUrl = (id) => `/api/assessments/${id}?details=1`;
const moduleState = (state = "not_run", error = null) => ({ state, error, completed_at: state === "not_run" ? null : "2026-11-20T10:00:00Z" });

function snapshot(id = A, target = "a.test", overrides = {}) {
    return {
        assessment_id: id, target, complete: false,
        created_at: "2026-11-19T10:00:00Z", updated_at: "2026-11-20T10:00:00Z",
        modules: { scan: moduleState(), traffic: moduleState(), tls: moduleState(), http: moduleState() },
        findings: [], analysis: {}, ...overrides
    };
}

function success(view, revision = "rev-" + view.assessment_id) {
    return response(view, { headers: view.assessment_id ? { "X-Assessment-Revision": revision } : {} });
}

function makeDashboard(opts = {}) {
    return dashboard({ ...opts, appSource: process.env.WEBRECON_MUTANT ? fs.readFileSync(process.env.WEBRECON_MUTANT, "utf8") : opts.appSource });
}

async function answer(d, url, result) {
    const request = d.pending.shift();
    assert.equal(request?.url, url);
    request.resolve(result);
    await settle();
    return request;
}

async function start(view = snapshot()) {
    const d = makeDashboard();
    await answer(d, currentUrl, success(view));
    return d;
}

function keyModules(...states) {
    return Object.fromEntries(["scan", "traffic", "tls", "http"].map((key, index) => [key, moduleState(...(states[index] || []))]));
}

test("loads committed empty current state and leaves targets and findings unassigned", async () => {
    const view = snapshot(undefined, undefined, { assessment_id: undefined, target: undefined });
    const d = await start(view);
    assert.match(d.html("overview"), /No assessment has been run yet/);
    assert.match(d.html("discovery"), /Network discovery has not run/);
    assert.match(d.html("findings"), /No assessment/);
    assert.equal(d.get("#navCountFindings").textContent, "");
    assert.equal(d.get("#runAllBtn").disabled, false);
    d.action("report");
    assert.equal(d.pending.length, 0);
});

test("the committed snapshot renders failed, partial, empty success and not-run together", async () => {
    const d = await start(snapshot(A, "a.test", {
        modules: keyModules(["completed"], ["partial", "Fixture capture stopped"], [], ["failed", "Fixture HTTP refused"]),
        analysis: {
            scan: { parsed: true, hosts: [], ports: [], open_port_count: 0 },
            traffic: { packet_count: 2, protocol_counts: { TCP: 2 }, top_conversations: [] }
        },
        evidence: { traffic: { packets: [{ number: 1, source: "::1", destination: "::1", protocol: "TCP", info: "packet-one" }] } }
    }));
    assert.match(d.get("#assessmentContext").innerHTML, /Partial assessment/);
    assert.match(d.html("overview"), /1 \/ 4 completed/);
    assert.match(d.html("discovery"), /The completed scan listed no ports/);
    assert.match(d.html("traffic"), /Fixture capture stopped/);
    assert.match(d.html("traffic"), /packet-one/);
    assert.match(d.html("http"), /HTTP analysis failed/);
    assert.match(d.html("http"), /Fixture HTTP refused/);
    assert.match(d.html("tls"), /TLS analysis has not run/);
    assert.equal(d.get("#navCountDiscovery").textContent, "0");
    assert.equal(d.get("#navCountTraffic").textContent, "2");
});

test("backend core completeness and a failed extension remain visible together", async () => {
    const d = await start(snapshot(A, "a.test", {
        complete: true,
        modules: keyModules(["completed"], ["completed"], ["completed"], ["failed", "HTTP extension failed"]),
        analysis: { traffic: { packet_count: 0 } }, evidence: { traffic: { packets: [] } }
    }));
    assert.match(d.get("#assessmentContext").innerHTML, /Assessment complete/);
    assert.match(d.html("overview"), /3 \/ 4 completed/);
    assert.match(d.html("http"), /HTTP extension failed/);
    assert.match(d.html("traffic"), /No packets captured/);
    assert.match(d.html("traffic"), /No packets listed/);
    assert.equal(d.get("#navCountTraffic").textContent, "0");
});

test("run receipt selects the committed snapshot without rendering receipt evidence", async () => {
    const d = await start();
    d.get("#target").value = "B.Test";
    d.action("scan");
    d.action("scan");
    assert.equal(d.pending.length, 1);
    assert.match(d.html("discovery"), /Collector running/);
    const request = await answer(d, "/api/scan", response({ assessment_id: B, target: "b.test", success: false, error: "receipt-only" }));
    assert.deepEqual(JSON.parse(request.options.body), { target: "B.Test" });
    assert.doesNotMatch(d.html("discovery"), /receipt-only/);
    await answer(d, currentUrl, success(snapshot(B, "b.test", { modules: keyModules(["failed", "committed scan error"]) })));
    assert.match(d.html("discovery"), /committed scan error/);
    assert.match(d.get("#assessmentContext").innerHTML, /b\.test/);
    assert.equal(d.get("#target").value, "b.test");
});

for (const key of ["traffic", "tls", "http"]) {
    test(`${key} sends the displayed ID and target and drops its response after a history switch`, async () => {
        const d = await start();
        d.action(key);
        const collector = d.pending.shift();
        assert.equal(collector.url, "/api/" + key);
        assert.deepEqual(JSON.parse(collector.options.body), { target: "a.test", assessment_id: A });
        d.select(B);
        await answer(d, detailUrl(B), success(snapshot(B, "b.test")));
        collector.resolve(response({ assessment_id: A, target: "a.test", success: true }));
        await settle();
        assert.equal(d.pending.length, 0);
        assert.match(d.get("#assessmentContext").innerHTML, /b\.test/);
        assert.doesNotMatch(d.get("#assessmentContext").innerHTML, /a\.test/);
        assert.doesNotMatch(d.html("overview"), /Running/);
    });
}

test("an obsolete scan receipt never adopts a new identity over history", async () => {
    const d = await start();
    d.action("scan");
    const scan = d.pending.shift();
    d.select(C);
    await answer(d, detailUrl(C), success(snapshot(C, "c.test")));
    scan.resolve(response({ assessment_id: B, target: "b.test", success: true }));
    await settle();
    assert.match(d.get("#assessmentContext").innerHTML, /c\.test/);
    assert.equal(d.pending.length, 0);
});

test("rapid A → B → A → C selection survives reversed and repeated responses", async () => {
    const finding = (title, severity) => ({ title, severity, module: "http", evidence: [{ label: "Header", value: title }] });
    const d = await start(snapshot(B, "current.test", { findings: [finding("Current B", "low")] }));
    for (const id of [A, B, A, C]) d.select(id);
    const [a1, b, a2, c] = d.pending.splice(0);
    assert.deepEqual([a1.url, b.url, a2.url, c.url], [A, B, A, C].map(detailUrl));
    assert.doesNotMatch(d.html("findings"), /Current B/);
    c.resolve(success(snapshot(C, "c.test", { findings: [finding("Finding C", "HIGH")] })));
    await settle();
    a2.resolve(success(snapshot(A, "a2.test")));
    b.reject(new Error("stale failure"));
    a1.resolve(success(snapshot(A, "a1.test")));
    await settle();
    assert.match(d.html("findings"), /Finding C/);
    assert.match(d.html("findings"), /High · 1/);
    assert.match(d.html("findings"), /HTTP Security/);
    assert.doesNotMatch(d.html("findings"), /Current B|stale failure/);
    assert.match(d.get("#assessmentContext").innerHTML, /Historical assessment · Read only/);
    for (const key of ["scan", "traffic", "tls", "http", "all"]) d.action(key);
    assert.equal(d.pending.length, 0);
    assert.equal(d.get("#runAllBtn").disabled, true);
    d.action("current");
    await answer(d, currentUrl, success(snapshot(B, "current.test")));
    assert.match(d.get("#assessmentContext").innerHTML, /current\.test/);
    assert.equal(d.get("#runAllBtn").disabled, false);
});

test("history detail refuses a valid snapshot for the wrong ID and keeps current evidence hidden", async () => {
    const d = await start();
    d.select(B);
    await answer(d, detailUrl(B), success(snapshot(A, "a.test")));
    assert.match(d.html("history"), /Could not load assessment/);
    assert.doesNotMatch(d.html("overview"), /a\.test/);
});

test("a current refresh cannot overwrite a later historical selection or leave loading active", async () => {
    const d = await start();
    d.action("assessment");
    const stale = d.pending.shift();
    d.select(B);
    await answer(d, detailUrl(B), success(snapshot(B, "b.test")));
    stale.resolve(success(snapshot(A, "wrong.test")));
    await settle();
    assert.match(d.get("#assessmentContext").innerHTML, /b\.test/);
    assert.doesNotMatch(d.html("overview"), /wrong\.test|Loading assessment/);
});

test("returning to current waits for the dispatched collector before restoring the latest revision", async () => {
    const d = await start();
    d.action("tls");
    const collector = d.pending.shift();
    d.select(B);
    await answer(d, detailUrl(B), success(snapshot(B, "b.test")));
    d.action("current");
    assert.equal(d.pending.length, 0);
    collector.resolve(response({ assessment_id: A, target: "a.test", success: false }));
    await settle();
    await answer(d, currentUrl, success(snapshot(A, "a.test", { modules: keyModules([], [], ["failed", "persisted failure"]) })));
    assert.match(d.html("tls"), /persisted failure/);
    assert.match(d.get("#assessmentContext").innerHTML, /a\.test/);
});

for (const code of [400, 403, 404, 409, 500, 503]) {
    test(`HTTP ${code} settles the request without inventing a committed collector result`, async () => {
        const d = await start(snapshot(A, "a.test", { modules: keyModules([], [], [], ["failed", "Stored HTTP failure"]) }));
        d.action("http");
        await answer(d, "/api/http", response({ error: "controlled rejection", success: true, assessment_id: B }, { status: code }));
        if ([404, 409].includes(code)) {
            await answer(d, currentUrl, success(snapshot(B, "b.test")));
            assert.match(d.get("#assessmentContext").innerHTML, /b\.test/);
            assert.doesNotMatch(d.html("http"), /Stored HTTP failure/);
        } else {
            assert.match(d.html("http"), /Stored HTTP failure/);
        }
        assert.match(d.get("#assessmentContext").innerHTML, new RegExp(`HTTP ${code}: controlled rejection`));
        assert.doesNotMatch(d.html("http"), /Collector running/);
    });
}

for (const [name, fail] of [
    ["network rejection", (request) => request.reject(new TypeError("connection dropped"))],
    ["abort", (request) => request.reject(Object.assign(new Error("request aborted"), { name: "AbortError" }))],
    ["malformed JSON", (request) => request.resolve(response(new SyntaxError("invalid JSON")))],
    ["HTML error", (request) => request.resolve(response(new SyntaxError("HTML"), { status: 502 }))],
    ["wrong collector identity", (request) => request.resolve(response({ assessment_id: B, target: "b.test", success: true }))]
]) {
    test(`${name} preserves the last committed evidence and settles loading`, async () => {
        const d = await start(snapshot(A, "a.test", { modules: keyModules([], [], ["failed", "Stored peer failure"]) }));
        d.action("tls");
        assert.match(d.html("tls"), /Collector running/);
        fail(d.pending.shift());
        await settle();
        assert.match(d.html("tls"), /Stored peer failure/);
        assert.doesNotMatch(d.html("tls"), /Collector running/);
        assert.match(d.get("#assessmentContext").innerHTML, /role="status"/);
        assert.equal(d.get("#runAllBtn").disabled, false);
    });
}

test("a corrupt or malformed snapshot clears previously displayed evidence and blocks requests", async () => {
    const d = await start(snapshot(A, "a.test", { findings: [{ title: "Previous finding" }] }));
    d.action("assessment");
    await answer(d, currentUrl, response({ error: "Current assessment storage is unavailable." }, { status: 503 }));
    assert.doesNotMatch(d.html("findings"), /Previous finding/);
    assert.match(d.html("findings"), /HTTP 503/);
    assert.match(d.html("discovery"), /Assessment evidence unavailable/);
    assert.doesNotMatch(d.html("discovery"), /has not run/);
    d.action("assessment");
    await answer(d, currentUrl, response({}));
    assert.match(d.html("findings"), /Invalid assessment snapshot/);
    d.action("scan");
    d.action("report");
    assert.equal(d.pending.length, 0);
});

test("a committed receipt followed by an unavailable read clears the previous revision", async () => {
    const d = await start();
    d.action("http");
    await answer(d, "/api/http", response({ assessment_id: A, target: "a.test", success: true }));
    await answer(d, currentUrl, response({ error: "storage unavailable" }, { status: 503 }));
    assert.match(d.html("http"), /Assessment evidence unavailable/);
    assert.doesNotMatch(d.html("overview"), /a\.test/);
});

test("legacy optional evidence is unavailable and never reported as zero or live", async () => {
    const modules = keyModules(["completed"], ["completed"], ["completed"]);
    delete modules.http;
    const d = await start(snapshot(A, "::1", { modules, complete: true,
        analysis: { scan: { parsed: false, open_port_count: 0 }, tls: { certificate: { subject: "Legacy leaf" }, certificate_source: "certs/server.crt" } }
    }));
    assert.match(d.get("#assessmentContext").innerHTML, /Assessment complete/);
    assert.match(d.html("discovery"), /Structured scan evidence unavailable/);
    assert.equal(d.get("#navCountDiscovery").textContent, "");
    assert.match(d.html("tls"), /Historical source \(certs\/server\.crt\)/);
    assert.doesNotMatch(d.html("tls"), /Leaf presented by the target|Expires soon/);
    assert.match(d.html("http"), /Assessment evidence unavailable/);
    assert.match(d.html("traffic"), /Capture evidence unavailable/);
});

test("history list sequencing and list refresh are independent of selected evidence", async () => {
    const d = await start();
    d.click("[data-history-refresh]");
    const old = d.pending.shift();
    d.click("[data-history-refresh]");
    const recent = d.pending.shift();
    d.select(B);
    await answer(d, detailUrl(B), success(snapshot(B, "selected.test")));
    const list = (target) => response({ assessments: [{ assessment_id: A, target }], pagination: { total: 1 } });
    recent.resolve(list("new-list.test"));
    old.resolve(list("old-list.test"));
    await settle();
    assert.match(d.html("history"), /new-list\.test/);
    assert.doesNotMatch(d.html("history"), /old-list\.test/);
    assert.match(d.get("#assessmentContext").innerHTML, /selected\.test/);
});

test("the selected history row shows the same revision as its dashboard when the page is older", async () => {
    const d = await start();
    d.click("[data-history-refresh]");
    const list = d.pending.shift();
    d.select(A);
    await answer(d, detailUrl(A), success(snapshot(A, "a.test", { modules: keyModules(["failed", "new failure"]) })));
    list.resolve(response({ assessments: [{ assessment_id: A, target: "a.test", modules: { scan: "completed" },
        summary: { finding_count: 99 } }], pagination: { total: 1 } }));
    await settle();
    assert.match(d.html("history"), /data-module="scan" data-state="failed"/);
    assert.doesNotMatch(d.html("history"), /data-module="scan" data-state="completed"|<td>99<\/td>/);
    assert.match(d.html("discovery"), /new failure/);
});

function pdf(id, target, revision, blob = {}) {
    return response(null, { blob, headers: {
        "X-Assessment-Id": id, "X-Assessment-Target": target, "X-Assessment-Revision": revision,
        "X-Report-Filename": `WebRecon_Report_${id}.pdf`, "Content-Type": "application/pdf"
    } });
}

test("current and historical reports send their displayed ID and revision", async () => {
    const d = await start();
    d.action("report");
    d.action("report");
    assert.equal(d.pending.length, 1);
    let request = await answer(d, `/api/report?assessment_id=${A}`, pdf(A, "a.test", "rev-" + A));
    assert.equal(request.options.headers["X-Assessment-Revision"], "rev-" + A);
    assert.deepEqual(d.downloads, [`WebRecon_Report_${A}.pdf`]);

    d.select(B);
    await answer(d, detailUrl(B), success(snapshot(B, "b.test")));
    d.action("report");
    request = await answer(d, `/api/report?assessment_id=${B}`, pdf(B, "b.test", "rev-" + B));
    assert.equal(request.options.headers["X-Assessment-Revision"], "rev-" + B);
    assert.deepEqual(d.downloads, [`WebRecon_Report_${A}.pdf`, `WebRecon_Report_${B}.pdf`]);
    assert.match(d.html("reports"), /b\.test/);
    assert.match(d.html("reports"), /Historical assessment/);
});

test("a report from another identity or revision and a 412 never download or look successful", async () => {
    const d = await start();
    for (const wrong of [
        pdf(B, "b.test", "rev-" + A),
        pdf(A, "a.test", "different-revision"),
        response({ error: "assessment changed" }, { status: 412 }),
        response(new SyntaxError("HTML"), { headers: { "Content-Type": "text/html" } })
    ]) {
        d.action("report");
        await answer(d, `/api/report?assessment_id=${A}`, wrong);
        assert.deepEqual(d.downloads, []);
        assert.match(d.html("reports"), /Report generation failed/);
    }
});

test("a pending PDF body is discarded after the view changes", async () => {
    const d = await start();
    d.action("report");
    const body = deferred();
    await answer(d, `/api/report?assessment_id=${A}`, pdf(A, "a.test", "rev-" + A, body.promise));
    d.select(B);
    await answer(d, detailUrl(B), success(snapshot(B, "b.test")));
    body.resolve({});
    await settle();
    assert.deepEqual(d.downloads, []);
    assert.doesNotMatch(d.html("reports"), /Generating report|Report downloaded/);
});

test("the full run uses the opening scan's canonical binding and stops after replacement", async () => {
    const d = await start();
    d.get("#target").value = "B.TEST";
    d.action("all");
    await answer(d, "/api/scan", response({ assessment_id: B, target: "b.test", success: true }));
    await answer(d, currentUrl, success(snapshot(B, "b.test")));
    let sent = await answer(d, "/api/traffic", response({ assessment_id: B, target: "b.test", success: false }));
    assert.deepEqual(JSON.parse(sent.options.body), { assessment_id: B, target: "b.test" });
    await answer(d, currentUrl, success(snapshot(B, "b.test", { modules: keyModules(["completed"], ["failed"]) }), "second"));
    sent = await answer(d, "/api/tls", response({ assessment_id: B, target: "b.test", success: true }));
    assert.deepEqual(JSON.parse(sent.options.body), { assessment_id: B, target: "b.test" });
    await answer(d, currentUrl, success(snapshot(C, "c.test")));
    assert.match(d.get("#assessmentContext").innerHTML, /c\.test/);
    assert.equal(d.pending.length, 0);
    assert.equal(d.get("#runAllBtn").disabled, false);
});

test("matches structured Nmap and TLS evidence and labels negotiated versus inconclusive attempts", async () => {
    const d = await start(snapshot(A, "a.test", {
        modules: keyModules(["completed"], [], ["completed"]),
        analysis: {
            scan: { parsed: true, open_port_count: 1, hosts: [{ address: "::1", up: true }],
                ports: [{ host_address: "::1", port: 8443, protocol: "tcp", state: "open", service: "http", tunnel: "ssl",
                    product: "Fixture HTTP", version: "1.2", extra_info: "controlled" }] },
            tls: { certificate_source: "live", certificate: { subject: "Fixture TLS", issuer: "Fixture CA", identity: "match",
                subject_alt_names: [{ type: "DNS", value: "a.test" }], public_key_algorithm: "RSA", public_key_bits: 2048 },
                connection: { host: "a.test", destination_ip: "::1", connected: true, protocol: "TLSv1.3", cipher: "TEST_CIPHER",
                    peer_verification: "untrusted" },
                protocols: [{ version: "TLS 1.3", state: "supported", protocol: "TLSv1.3" }, { version: "TLS 1.2", reason: "timeout" }] }
        }
    }));
    for (const value of ["::1", "8443/tcp", "ssl/http", "Fixture HTTP · 1.2 · controlled"]) {
        assert.ok(d.html("discovery").includes(value), value);
    }
    for (const value of ["Fixture TLS", "Fixture CA", "Matches target", "DNS: a.test", "RSA · 2048 bits",
        "TEST_CIPHER", "untrusted", "Network destination", "Negotiated", "Inconclusive"]) {
        assert.ok(d.html("tls").includes(value), value);
    }
    assert.doesNotMatch(d.html("tls"), /Version rejected/);
});

test("unexpected evidence text remains inert in summary fields and filter options", async () => {
    const marker = '<b data-webrecon-fixture="count">fixture</b>';
    const d = await start(snapshot(A, "a.test", {
        modules: keyModules([], ["completed"], [], ["completed"]),
        findings: [{ title: "Fixture finding", severity: "info", status: marker }],
        analysis: {
            traffic: { packet_count: marker, protocol_counts: { TCP: marker }, conversation_count: marker,
                top_conversations: [{ source: "127.0.0.1", destination: "127.0.0.2" }] },
            http: { status_code: marker }
        }
    }));
    for (const view of ["traffic", "http", "findings"]) {
        assert.match(d.html(view), /&lt;b data-webrecon-fixture/);
        assert.doesNotMatch(d.html(view), /<b data-webrecon-fixture/);
    }
});
