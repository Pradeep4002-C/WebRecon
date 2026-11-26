"use strict";

const assert = require("node:assert/strict");
const fs = require("node:fs");
const { dashboard, response, settle } = require("./dashboard_harness");

async function verify() {
    const { current, historical, history } = JSON.parse(fs.readFileSync(0, "utf8"));
    const view = dashboard({ hash: "#history" });
    const answer = async (path, data, revision) => {
        const request = view.pending.shift();
        assert.equal(request.url, path);
        request.resolve(response(data, { headers: revision ? { "X-Assessment-Revision": revision } : {} }));
        await settle();
    };
    await answer("/api/assessments?limit=10&offset=0", history);
    await answer("/api/assessment?details=1", current.body, current.revision);
    const context = () => view.get("#assessmentContext").innerHTML;
    assert.ok(context().includes(current.body.assessment_id));
    assert.ok(context().includes(current.revision));
    assert.match(context(), /Current assessment/);
    assert.match(view.html("discovery"), /Fixture-B/);
    assert.match(view.html("http"), /Fixture B HTTP refused/);

    const first = historical.body.assessment_id;
    view.select(first);
    await answer(`/api/assessments/${first}?details=1`, historical.body, historical.revision);
    assert.ok(context().includes(first));
    assert.ok(!context().includes(current.body.assessment_id));
    assert.ok(context().includes(historical.revision));
    assert.match(context(), /Historical assessment · Read only/);
    assert.match(context(), /Partial assessment/);
    assert.match(view.html("discovery"), /The completed scan listed no ports/);
    assert.match(view.html("traffic"), /Fixture capture interrupted/);
    assert.match(view.html("traffic"), /phase6-packet/);
    assert.match(view.html("tls"), /Leaf presented by the target/);
    assert.match(view.html("http"), /https:\/\/\[::1\]:8443\/phase6-a/);
    assert.match(view.html("http"), /max-age=3600/);
    assert.match(view.html("http"), /Absent from response/);
    assert.doesNotMatch(view.html("http"), /Fixture B HTTP refused/);
    assert.doesNotMatch(view.html("discovery"), /Fixture-B/);
    assert.equal(view.get("#navCountFindings").textContent, String(historical.body.findings.length));

    for (const finding of historical.body.findings) {
        const severity = finding.severity[0].toUpperCase() + finding.severity.slice(1);
        assert.ok(view.html("findings").includes(finding.title), finding.title);
        assert.ok(view.html("findings").includes(severity), severity);
    }
    view.action("report");
    const request = view.pending.shift();
    assert.equal(request.url, `/api/report?assessment_id=${first}`);
    assert.equal(request.options.headers["X-Assessment-Revision"], historical.revision);
}

verify().catch((error) => {
    process.stderr.write(error.stack + "\n");
    process.exitCode = 1;
});
