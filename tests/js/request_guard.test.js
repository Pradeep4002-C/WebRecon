"use strict";

/* Deterministic tests for the dashboard request sequencing rules.
 *
 * Every scenario is driven by explicit resolve points rather than timers, so
 * the ordering under test is exact and the suite cannot flake.
 */

const test = require("node:test");
const assert = require("node:assert/strict");

const { createGuard } = require("../../static/js/request-guard.js");

function deferred() {
    let resolve;
    const promise = new Promise((settle) => { resolve = settle; });
    return { promise, resolve };
}

/* Minimal stand-in for the dashboard: applying a response sets the identity
 * the response carries, exactly like adoptAssessment() does. */
function applyResponse(guard, view, token, identity) {
    if (!guard.isCurrent(token)) return false;
    view.id = identity;
    return true;
}

test("a late response from an earlier run never replaces the newer assessment", async () => {
    const guard = createGuard();
    const view = { id: null };
    const first = deferred();
    const second = deferred();

    const runA = guard.start("scan");
    const runB = guard.start("scan");

    const responseA = first.promise.then((id) => applyResponse(guard, view, runA, id));
    const responseB = second.promise.then((id) => applyResponse(guard, view, runB, id));

    // Assessment B completes first and becomes current.
    second.resolve("WRA-b");
    assert.equal(await responseB, true);
    assert.equal(view.id, "WRA-b");

    // Assessment A responds late and must be ignored.
    first.resolve("WRA-a");
    assert.equal(await responseA, false);
    assert.equal(view.id, "WRA-b");
});

test("only the newest of three overlapping runs is applied", () => {
    const guard = createGuard();
    const view = { id: null };
    const tokens = [1, 2, 3].map(() => guard.start("scan"));

    assert.equal(applyResponse(guard, view, tokens[2], "WRA-c"), true);
    assert.equal(applyResponse(guard, view, tokens[1], "WRA-b"), false);
    assert.equal(applyResponse(guard, view, tokens[0], "WRA-a"), false);
    assert.equal(view.id, "WRA-c");
});

test("in-flight evidence is dropped once a new assessment becomes current", () => {
    const guard = createGuard();
    const view = { id: "WRA-a" };

    const traffic = guard.start("traffic");

    // A scan replaces the assessment while traffic is still running.
    view.id = "WRA-b";
    guard.advance();

    assert.equal(guard.isCurrent(traffic), false);

    // A request started after the replacement is still current.
    const laterTraffic = guard.start("traffic");
    assert.equal(guard.isCurrent(laterTraffic), true);
});

test("collector tokens may ignore identity so the caller can reject the adoption", () => {
    const guard = createGuard();
    const view = { id: "WRA-a" };
    const traffic = guard.start("traffic");

    view.id = "WRA-b";
    guard.advance();

    // The sequence is still the newest for its key, so the collector path can
    // inspect the response and refuse to adopt another assessment's evidence.
    assert.equal(guard.isCurrent(traffic, { identity: false }), true);
    assert.equal(guard.isCurrent(traffic), false);
});

test("sequences are independent per request key", () => {
    const guard = createGuard();
    const scan = guard.start("scan");
    const traffic = guard.start("traffic");

    assert.equal(guard.isCurrent(scan, { identity: false }), true);
    assert.equal(guard.isCurrent(traffic, { identity: false }), true);

    guard.start("scan");

    assert.equal(guard.isCurrent(scan, { identity: false }), false);
    assert.equal(guard.isCurrent(traffic, { identity: false }), true);
});

test("advance invalidates earlier tokens but not later ones", () => {
    const guard = createGuard();
    const before = guard.start("assessment");
    guard.advance();
    const after = guard.start("assessment");

    assert.equal(guard.isCurrent(before), false);
    assert.equal(guard.isCurrent(after), true);
    assert.equal(guard.snapshot().epoch, 1);
});

test("invalid tokens and keys are rejected", () => {
    const guard = createGuard();
    const token = guard.start("report");

    assert.equal(guard.isCurrent(null), false);
    assert.equal(guard.isCurrent({ key: "report", seq: 0, epoch: 0 }), false);
    assert.equal(guard.isCurrent({ seq: token.seq, epoch: token.epoch }), false);
    assert.throws(() => guard.start(""), TypeError);
    assert.throws(() => guard.start(undefined), TypeError);
});

test("snapshot reports the current epoch and counters", () => {
    const guard = createGuard();
    guard.start("scan");
    guard.start("scan");
    guard.start("traffic");
    guard.advance();

    assert.deepEqual(guard.snapshot(), {
        epoch: 1,
        sequences: { scan: 2, traffic: 1 }
    });
});

/* ------------------------------------------------------------------
 * Collector error handling
 *
 * The dashboard applies a collector failure only while its request still
 * belongs to the active assessment epoch.  The scenarios below mirror the
 * catch blocks of runTraffic(), runTls() and runHttp().
 * ------------------------------------------------------------------ */

function collectorCard() {
    return { status: "idle", error: null, result: null };
}

/* Mirrors the guard check in the three collector catch blocks. */
function applyCollectorError(guard, token, card, error) {
    if (!guard.isCurrent(token)) return false;
    card.status = "error";
    card.error = error.error;
    return true;
}

test("an older assessment's collector error cannot reach the new assessment's card", () => {
    for (const key of ["traffic", "tls", "http"]) {
        const guard = createGuard();
        const card = collectorCard();
        const token = guard.start(key);

        // A replacement scan adopts assessment B while the collector runs.
        guard.advance();

        const applied = applyCollectorError(guard, token, card, {
            // Backend collector errors may carry no assessment_id.
            success: false,
            error: `${key} failed for the earlier assessment`
        });

        assert.equal(applied, false, `${key}: stale error must be rejected`);
        assert.equal(card.status, "idle", `${key}: card status must stay unchanged`);
        assert.equal(card.error, null, `${key}: card error must stay unchanged`);
    }
});

test("a collector failure for the active assessment is still displayed", () => {
    for (const key of ["traffic", "tls", "http"]) {
        const guard = createGuard();
        const card = collectorCard();
        const token = guard.start(key);

        const applied = applyCollectorError(guard, token, card, {
            success: false,
            error: `${key} failed`
        });

        assert.equal(applied, true, `${key}: current error must be applied`);
        assert.equal(card.status, "error", key);
        assert.equal(card.error, `${key} failed`, key);
    }
});

test("an older request's error cannot overwrite a newer collector result", () => {
    const guard = createGuard();
    const card = collectorCard();
    const older = guard.start("traffic");
    const newer = guard.start("traffic");

    // The newer request completes first and owns the card.
    assert.equal(guard.isCurrent(newer), true);
    card.status = "done";
    card.result = { packet_count: 12 };

    const applied = applyCollectorError(guard, older, card, {
        success: false,
        error: "stale failure"
    });

    assert.equal(applied, false);
    assert.equal(card.status, "done");
    assert.deepEqual(card.result, { packet_count: 12 });
    assert.equal(guard.isCurrent(older), false);
});
