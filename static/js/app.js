// WebRecon dashboard. Assessment evidence comes from one committed API view.

(() => {
"use strict";

// ---------- tiny helpers ----------
const $ = (sel, root = document) => root.querySelector(sel);
const $$ = (sel, root = document) => Array.from(root.querySelectorAll(sel));

const esc = (v) => String(v ?? "").replace(/[&<>"']/g, (c) => ({
    "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#039;"
})[c]);

const icon = (name, cls = "") => `<svg class="icon ${cls}" aria-hidden="true"><use href="#i-${name}"/></svg>`;
const fmtTime = (ts) => ts ? new Date(ts).toLocaleString() : "—";
const clock = (ts) => new Date(ts).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", second: "2-digit" });
const human = (s) => String(s ?? "").replace(/[_-]+/g, " ").replace(/^\w/, (c) => c.toUpperCase())
    .replace(/\b(https?|tls|ssl|dns|tcp|udp|ip)\b/gi, (m) => m.toUpperCase());
const has = (v) => v !== undefined && v !== null && v !== "";
const show = (v, fallback = "Not available") => has(v) ? esc(v) : `<span class="muted">${fallback}</span>`;

const SEVERITIES = ["high", "medium", "low", "info"];
const severityKey = (value) => {
    const key = String(value || "").toLowerCase();
    return key === "informational" ? "info" : key;
};
const MODULES = {
    scan:    { label: "Network Discovery", engine: "NMAP",    icon: "radar",    view: "discovery" },
    traffic: { label: "Traffic Analysis",  engine: "TSHARK",  icon: "activity", view: "traffic" },
    tls:     { label: "TLS Assessment",   engine: "OPENSSL", icon: "lock",     view: "tls" },
    http:    { label: "HTTP Security",    engine: "HTTP",     icon: "shield",   view: "http" }
};

// ---------- state ----------
const state = {
    assessment: { status: "idle", data: null, revision: null, error: null },
    history: { status: "idle", items: [], total: 0, limit: 10, offset: 0, error: null, selectedId: null },
    report: { status: "idle" },
    collection: null,
    fullRun: null,
    log: [],
    reports: []
};
const ui = { findTab: "findings", sev: new Set(), status: "", q: { ports: "", packets: "", findings: "" } };

const targetInput = () => $("#target").value.trim();
const historical = () => state.history.selectedId !== null;
const assess = () => state.assessment.data;
const canCollect = () => !historical() && state.assessment.status === "ready";
const collectorsBusy = () => Boolean(state.collection || state.fullRun);
const canRefresh = () => state.assessment.status !== "loading" && (historical() || !collectorsBusy());

// Separate keys sequence list/detail requests, and a view change advances
// the shared epoch even if the user returns to the same assessment ID.
const requests = window.WebReconRequests?.createGuard();
if (!requests) {
    $("#statusPill").textContent = "Dashboard unavailable. Reload to restore request sequencing.";
    $("#runAllBtn").disabled = true;
    return;
}
const beginRequest = (key) => requests.start(key);
const isLatestRequest = (token) => requests.isCurrent(token, { identity: false });
const isCurrentRequest = (token) => requests.isCurrent(token);

function toast(text, kind = "info") {
    const box = $("#toasts");
    if (!box) return;
    const el = document.createElement("div");
    el.className = `toast ${kind}`;
    el.setAttribute("role", kind === "bad" ? "alert" : "status");
    el.innerHTML = `${icon(kind === "bad" ? "x" : kind === "ok" ? "check" : "info", "sm")}<span>${esc(text)}</span>`;
    box.appendChild(el);
    while (box.children.length > 3) box.firstChild.remove();
    setTimeout(() => { el.classList.add("out"); setTimeout(() => el.remove(), 250); }, 4500);
}

// Activity log + feedback toast. During a full run only failures toast, to avoid noise.
function log(kind, text) {
    state.log.unshift({ kind, text, at: Date.now() });
    state.log = state.log.slice(0, 12);
    if (kind === "bad" || (kind === "ok" && !state.fullRun)) toast(text, kind);
}

// ---------- reusable components ----------
function badge(text, kind = "neutral", pulse = false) {
    return `<span class="badge ${kind}${pulse ? " pulse" : ""}"><span class="dot"></span>${esc(text)}</span>`;
}

function moduleBadge(status) {
    return ({
        idle: badge("Not run", "neutral"),
        loading: badge("Running", "info", true),
        done: badge("Completed", "ok"),
        partial: badge("Partial", "warn"),
        unknown: badge("Unavailable", "neutral"),
        error: badge("Failed", "bad")
    })[status];
}

function stateBlock({ kind = "empty", ico = "info", title, text, actions = "", compact = false }) {
    const inner = kind === "loading" ? `<div class="spin"></div>` : icon(ico, "lg");
    return `
        <div class="state ${kind}${compact ? " compact" : ""}">
            <div class="ico">${inner}</div>
            <h4>${esc(title)}</h4>
            <p>${esc(text)}</p>
            ${actions ? `<div class="actions">${actions}</div>` : ""}
        </div>`;
}

function runButton(key, label, { primary = false, sm = false } = {}) {
    const loading = stepStatus(key) === "loading";
    const cls = `btn${primary ? " primary" : ""}${sm ? " sm" : ""}`;
    return `<button class="${cls}" data-run="${key}" ${!canCollect() || collectorsBusy() ? "disabled" : ""}>
        ${loading ? `<span class="spin"></span>Running…` : `${icon("play", "sm")}${esc(label)}`}
    </button>`;
}

function card(title, ico, body, { sub = "", flush = false } = {}) {
    return `
        <div class="card">
            <div class="card-head">${icon(ico)}<h3>${esc(title)}</h3>${sub ? `<span class="sub">${sub}</span>` : ""}</div>
            <div class="card-body${flush ? " flush" : ""}">${body}</div>
        </div>`;
}

function stat(label, value, note = "", { ico = "", small = false } = {}) {
    return `
        <div class="card stat">
            <div class="label">${ico ? icon(ico, "sm") : ""}${esc(label)}</div>
            <div class="value${small ? " sm" : ""}">${value}</div>
            ${note ? `<div class="note">${note}</div>` : ""}
        </div>`;
}

function pageHead(title, text, actions = "", meta = "") {
    return `<div class="page-head"><div><h1>${esc(title)}</h1><p>${esc(text)}</p>${meta}</div><div class="page-actions">${actions}</div></div>`;
}

// Module status + last run + target, shown under each collector page title.
function moduleMeta(key) {
    const module = committedModule(key);
    const bits = [moduleBadge(stepStatus(key))];
    if (module?.completed_at) bits.push(`<span class="meta-item">${icon("clock", "sm")}Last run ${esc(fmtTime(module.completed_at))}</span>`);
    return `<div class="page-meta">${bits.join("")}</div>`;
}

function bars(rows, total) {
    return `<div class="bars">${rows.map(([name, value]) => {
        const share = Number.isFinite(total) && total > 0 && value <= total ? Math.round((value / total) * 100) : null;
        return `<div class="bar-row"><span class="name">${esc(name)}</span>
            ${share === null ? "<span></span>" : `<meter max="100" value="${share}" aria-label="${esc(name)} share of captured packets"></meter>`}
            <span class="val">${esc(value)}${share === null ? "" : ` · ${share}%`}</span></div>`;
    }).join("")}</div>`;
}

function expiryInfo(cert) {
    const days = cert.days_remaining;
    if (cert.validity_state === "expired") return { badge: badge("Expired", "bad"), text: "Expired at the recorded validity check." };
    if (cert.validity_state === "not_yet_valid") return { badge: badge("Not yet valid", "warn"), text: "The validity period had not started." };
    if (cert.validity_state !== "valid") return { badge: badge("Unavailable", "neutral"), text: "Validity could not be established." };
    const soon = typeof cert.seconds_remaining === "number" && cert.seconds_remaining <= 30 * 86400;
    return { badge: badge(soon ? "Expires soon" : "Within validity period", soon ? "warn" : "ok"),
        text: has(days) ? `${days} day(s) remaining at the recorded validity check.` : "" };
}

const fmtEvidence = (e) => {
    if (!has(e)) return "";
    if (typeof e === "string") return e;
    if (Array.isArray(e)) return e.map((x) => typeof x === "string" ? x : JSON.stringify(x)).join("\n");
    return JSON.stringify(e, null, 2);
};

// ---------- derived summaries ----------
const asList = (value) => Array.isArray(value) ? value.filter((item) => item != null) : [];
const committedAnalysis = (key) => assess()?.analysis?.[key];
const committedModule = (key) => assess()?.modules?.[key];
const recordedEvidence = (key) => assess()?.evidence?.[key];
const isLoading = (key) => state.collection?.key === key && isCurrentRequest(state.collection.token);

function moduleProblem(key, title, ico) {
    const status = stepStatus(key);
    if (status === "loading") return stateBlock({ kind: "loading", title: "Collector running…", text: title });
    if (status === "error") return stateBlock({ kind: "error", ico: "x", title: title + " failed",
        text: committedModule(key)?.error || "No further diagnostics were recorded.",
        actions: runButton(key, "Retry", { sm: true }) });
    if (status === "unknown") return stateBlock({ ico, title: "Assessment evidence unavailable",
        text: state.assessment.error || "Load an assessment to view its collector results." });
    if (status === "idle") return stateBlock({ ico, title: title + " has not run",
        text: "No result is recorded for this assessment." });
    return "";
}

function sevCounts() {
    const a = assess();
    const counts = Object.fromEntries(SEVERITIES.map((s) => [s, 0]));
    if (a) asList(a.findings).forEach((f) => {
        const s = severityKey(f.severity);
        if (SEVERITIES.includes(s)) counts[s] += 1;
    });
    return counts;
}

function overallStatus() {
    if (state.assessment.status === "loading" && !assess()) return { label: "Loading assessment", kind: "info" };
    if (state.assessment.status === "error") return { label: "Assessment unavailable", kind: "warn" };
    if (Object.keys(MODULES).some(isLoading)) return { label: "In progress", kind: "info" };
    const assessment = assess();
    if (!assessment?.assessment_id) return { label: "Not started", kind: "neutral" };
    return assessment.complete
        ? { label: "Assessment complete", kind: "ok" }
        : { label: "Partial assessment", kind: "warn" };
}

function completedCount() {
    return Object.keys(MODULES).filter((key) => committedModule(key)?.state === "completed").length;
}

// ==========================================================
// VIEWS
// ==========================================================

// ---------- Overview ----------
const PIPELINE = [
    { key: "scan",     label: "Network discovery", engine: "Nmap",          icon: "radar",    view: "discovery" },
    { key: "traffic",  label: "Traffic analysis",  engine: "TShark",        icon: "activity", view: "traffic" },
    { key: "tls",      label: "TLS assessment",   engine: "OpenSSL",       icon: "lock",     view: "tls" },
    { key: "http",     label: "HTTP security",    engine: "HTTP",          icon: "shield",   view: "http" },
    { key: "findings", label: "Findings engine",  engine: "Rules + checks", icon: "alert",   view: "findings" }
];
const STEP_TEXT = { idle: "Not run", loading: "Running", done: "Completed", partial: "Partial", error: "Failed", unknown: "Unavailable" };

function stepStatus(key) {
    if (key === "findings") {
        if (state.assessment.status === "loading") return "loading";
        if (state.assessment.status === "error") return "error";
        return assess()?.assessment_id ? "done" : "idle";
    }
    if (isLoading(key)) return "loading";
    return ({ completed: "done", failed: "error", partial: "partial", not_run: "idle" })[committedModule(key)?.state] || "unknown";
}

const DISPLAY_ORDER = ["scan", "http", "tls", "traffic"];

function collectorList() {
    const rows = PIPELINE.filter(({ key }) => key !== "findings")
        .sort((a, b) => DISPLAY_ORDER.indexOf(a.key) - DISPLAY_ORDER.indexOf(b.key)).map((p) => {
        const status = stepStatus(p.key);
        const module = committedModule(p.key);
        const detail = status === "loading" ? "Collector running…"
            : ["error", "partial"].includes(status) && module?.error ? module.error
            : module?.completed_at ? fmtTime(module.completed_at) : "";
        return `<li class="collector-row">
            <a href="#${p.view}" class="collector-link"><span class="entity-icon">${icon(p.icon)}</span>
                <span><strong>${p.label}</strong><small>${p.engine}</small></span></a>
            <div class="collector-state">${moduleBadge(status)}${detail ? `<small>${esc(detail)}</small>` : ""}</div>
            ${runButton(p.key, "Run", { sm: true })}
        </li>`;
    });
    return `<ul class="collector-list">${rows.join("")}</ul>`;
}

function severityPanel() {
    const recorded = Boolean(assess()?.assessment_id);
    const counts = sevCounts();
    const total = Object.values(counts).reduce((sum, count) => sum + count, 0);
    const rows = SEVERITIES.map((severity) => `
        <div class="sev-row sev-${severity}">
            <span class="sev-name"><i></i>${human(severity)}</span>
            <meter max="${total || 1}" value="${counts[severity]}" aria-label="${human(severity)} findings"></meter>
            <strong>${recorded ? counts[severity] : "—"}</strong>
        </div>`).join("");
    const note = !recorded ? "Counts are available after an assessment is committed."
        : total ? "Counts from the displayed assessment." : "No findings were recorded by the checks that ran.";
    return `<div class="sev-rows">${rows}</div><p class="panel-note">${note}</p>
        <a class="text-action" href="#findings">Review findings ${icon("chev", "sm")}</a>`;
}

function renderOverview() {
    const status = overallStatus();
    const a = assess();
    const id = a?.assessment_id;
    const network = committedAnalysis("scan");
    const traffic = committedAnalysis("traffic");
    const http = committedAnalysis("http");
    const findings = asList(a?.findings);
    const openPorts = committedModule("scan")?.state === "completed" && network?.parsed === true
        ? network.open_port_count : null;
    const packets = ["completed", "partial"].includes(committedModule("traffic")?.state) ? traffic?.packet_count : null;
    const httpCode = committedModule("http")?.state === "completed" ? http?.status_code : null;
    const tlsView = committedAnalysis("tls");
    const certificate = committedModule("tls")?.state === "completed" ? tlsView?.certificate : null;
    const certState = new Map([
        ["valid", "Within validity period"], ["expired", "Expired"], ["not_yet_valid", "Not yet valid"]
    ]).get(certificate?.validity_state);
    const hostCount = openPorts !== null && Array.isArray(network?.hosts) ? network.hosts.length : null;
    // A completed collector shows what it found; any other state names itself.
    const note = (key, detail) => !id ? "Awaiting assessment"
        : stepStatus(key) === "done" ? esc(detail || "") : STEP_TEXT[stepStatus(key)];
    const message = state.assessment.status === "error" ? state.assessment.error
        : status.kind === "info" ? "The workspace shows committed evidence as it becomes available."
        : !id ? "Enter an authorized target to start an assessment."
        : "";
    const headline = !id && state.assessment.status === "ready" ? "No assessment has been run yet" : status.label;
    const activity = state.log.length
        ? `<ul class="activity">${state.log.map((e) =>
            `<li><span class="dot ${esc(e.kind)}"></span><span>${esc(e.text)}</span><time>${clock(e.at)}</time></li>`).join("")}</ul>`
        : stateBlock({ ico: "clock", compact: true, title: "No activity yet", text: "Actions from this browser session will appear here." });
    const recordedFindings = findings.length
        ? `<ul class="finding-preview">${findings.slice(0, 4).map((finding) => {
            const severity = severityKey(finding.severity);
            return `<li>${badge(human(finding.severity || "Unavailable"), SEVERITIES.includes(severity) ? `sev-${severity}` : "neutral")}
                <strong>${esc(finding.title)}</strong><small>${esc(human(finding.module))}</small></li>`;
        }).join("")}</ul>`
        : stateBlock({ ico: "alert", compact: true, title: id ? "No findings recorded" : "No findings to display",
            text: id ? "Review checks for their recorded outcomes." : "Findings appear after an assessment is committed." });
    const sidebar = historical() ? "" : card("Session activity", "clock", activity, { flush: true });
    const preview = card("Recorded findings", "alert", recordedFindings, { flush: true,
        sub: findings.length > 4 ? `Showing 4 of ${findings.length}` : "" });
    $("#view-overview").innerHTML = `
        ${pageHead("Assessment overview", "Network, web, certificate and traffic evidence for the displayed assessment.")}
        ${message ? `<div class="overview-status ${status.kind}">
            <span class="entity-icon">${icon(status.kind === "ok" ? "check" : "info")}</span>
            <div><strong>${esc(headline)}</strong>${id ? `<span class="overview-target mono">${esc(a.target)}</span>` : ""}
                ${message ? `<p>${esc(message)}</p>` : ""}</div>
        </div>` : ""}
        <div class="grid metrics mt">
            ${stat("Open ports", show(openPorts, "—"), note("scan", hostCount === null ? "" : `${hostCount} host${hostCount === 1 ? "" : "s"} reported`), { ico: "radar" })}
            ${stat("HTTP status", show(httpCode, "—"), note("http", http?.reason), { ico: "shield" })}
            ${stat("TLS validity", show(certState, "—"), note("tls", certState ? "At the recorded validity check" : "Validity unavailable"), { ico: "lock" })}
            ${stat("Captured packets", show(packets, "—"), note("traffic", has(traffic?.conversation_count) ? `${traffic.conversation_count} conversation(s)` : ""), { ico: "activity" })}
            ${stat("Security findings", id ? String(findings.length) : "—", id ? "From recorded checks" : "Awaiting assessment", { ico: "alert" })}
        </div>
        <div class="grid overview-grid mt">
            ${card("Collector status", "activity", collectorList(), { flush: true, sub: id ? `${completedCount()} / 4 completed` : "" })}
            ${card("Findings by severity", "alert", severityPanel())}
        </div>
        <div class="grid overview-grid mt">${preview}${sidebar}</div>`;
}

// ---------- Network Discovery ----------
function renderDiscovery() {
    const scan = committedAnalysis("scan");
    const raw = recordedEvidence("scan")?.output;
    const head = pageHead("Network surface", "Hosts, ports and service versions identified by Nmap.",
        runButton("scan", "Run scan", { primary: true }), moduleMeta("scan"));
    const problem = moduleProblem("scan", "Network discovery", "radar");
    let body;
    if (problem) {
        body = card("Scan results", "radar", problem);
    } else if (scan?.parsed !== true || !Array.isArray(scan.hosts) || !Array.isArray(scan.ports)) {
        body = card("Scan results", "radar", stateBlock({ ico: "radar", title: "Structured scan evidence unavailable",
            text: "The stored scan has no usable host and port summary." }));
    } else {
        const hosts = scan.hosts.filter(Boolean).map((host) => ({
            hostname: host.name, ip: host.address,
            status: host.up === true ? "up" : host.up === false ? "down" : null
        }));
        const ports = scan.ports.filter(Boolean);
        const portCounts = new Map();
        for (const port of ports) portCounts.set(port.host_address, (portCounts.get(port.host_address) || 0) + 1);
        const hostRows = hosts.map((h) => `
            <tr><td class="mono">${show(h.ip)}</td><td>${show(h.hostname, "—")}</td>
            <td>${h.status === "up" ? badge("Up", "ok") : h.status === "down" ? badge("Down", "bad") : badge("Unknown", "neutral")}</td>
            <td>${portCounts.get(h.ip) || 0}</td></tr>`).join("");
        const portRows = ports.map((p) => {
            const details = [p.product, p.version, p.extra_info].filter(Boolean).join(" · ");
            const service = [p.tunnel, p.service].filter(has).join("/");
            return `
            <tr data-row="ports" data-s="${esc(`${p.host_address} ${p.port} ${p.protocol} ${p.state} ${service} ${details}`.toLowerCase())}">
            <td class="mono port-cell">${show([p.port, p.protocol].filter(has).join("/"))}</td>
            <td>${badge(p.state || "Unavailable", p.state === "open" ? "ok" : String(p.state).startsWith("filtered") ? "warn" : "neutral")}</td>
            <td class="svc">${show(service)}${p.tentative && p.service !== "unknown" ? " (tentative)" : ""}</td><td>${show(details, "—")}</td><td class="mono host-cell">${show(p.host_address)}</td></tr>`;
        }).join("");

        body = `
            <div class="grid g-3">
                ${stat("Hosts reported", String(hosts.length), "In Nmap output", { ico: "server" })}
                ${stat("Open ports", show(scan.open_port_count), "State: open", { ico: "radar" })}
                ${stat("Scanned", show(assess()?.target), "", { ico: "target", small: true })}
            </div>
            <div class="mt">${card("Hosts", "server", hosts.length
                ? `<div class="table-wrap" tabindex="0" role="region" aria-label="Evidence table"><table><thead><tr><th>IP address</th><th>Hostname</th><th>Status</th><th>Ports listed</th></tr></thead><tbody>${hostRows}</tbody></table></div>`
                : stateBlock({ ico: "info", compact: true, title: "No host report found", text: "Nmap completed without reporting a host." }), { flush: true })}</div>
            <div class="mt card">
                <div class="card-head">${icon("radar")}<h3>Ports and services</h3></div>
                ${ports.length ? `
                <div class="toolbar"><label class="search">${icon("search", "sm")}<input aria-label="Filter ports and services" data-filter="ports" placeholder="Filter ports, services, versions…" value="${esc(ui.q.ports)}"></label></div>
                <div class="table-wrap" tabindex="0" role="region" aria-label="Evidence table"><table><thead><tr><th>Port</th><th>State</th><th>Service</th><th>Version</th><th>Host</th></tr></thead><tbody>${portRows}</tbody></table></div>`
                : stateBlock({ ico: "info", compact: true, title: "No ports listed in this output",
                    text: "The completed scan listed no ports." })}
            </div>`;
    }
    const rawCard = raw && !problem
        ? `<div class="mt card"><details class="collapse"><summary>${icon("chev", "sm")}Raw Nmap output</summary><pre class="raw">${esc(raw)}</pre></details></div>`
        : "";
    $("#view-discovery").innerHTML = head + body + rawCard;
}

// ---------- Traffic Analysis ----------
function renderTraffic() {
    const head = pageHead("Traffic analysis", "Bounded TShark capture for the authorized target and configured web-probe ports.",
        runButton("traffic", "Capture traffic", { primary: true }), moduleMeta("traffic"));
    const problem = moduleProblem("traffic", "Traffic capture", "activity");
    const d = committedAnalysis("traffic");
    const evidence = recordedEvidence("traffic");
    let body;

    if (problem) {
        body = card("Capture results", "activity", problem);
    } else if (!d) {
        body = stateBlock({ ico: "activity", title: "Capture evidence unavailable", text: "No capture summary was saved." });
    } else {
        const counts = d.protocol_counts || {};
        const rows = Object.entries(counts).filter(([, n]) => Number.isFinite(n) && n > 0).sort((a, b) => b[1] - a[1]);
        const total = d.packet_count;
        const packets = asList(evidence?.packets);
        const convs = asList(d.top_conversations);
        const dnsQ = asList(d.dns?.queries).map((item) => item.raw);
        const dnsR = asList(d.dns?.responses).map((item) => item.raw);
        const httpQ = asList(d.http?.requests).map((item) => item.raw);
        const httpR = asList(d.http?.responses).map((item) => item.raw);

        const dnsBody = (dnsQ.length + dnsR.length) === 0
            ? `<div class="notice warn">${icon("info")}<div><strong>DNS data unavailable, not zero.</strong>
                The capture filter is TCP-only, so DNS traffic is normally not captured. An empty DNS panel does not mean there was no DNS activity, and says nothing about DNS security.</div></div>`
            : `<div class="grid g-2"><div><h5 class="evidence-subtitle">Queries (${dnsQ.length})</h5>${listBlock(dnsQ)}</div>
               <div><h5 class="evidence-subtitle">Responses (${dnsR.length})</h5>${listBlock(dnsR)}</div></div>`;

        const httpBody = !d.http || (httpQ.length + httpR.length === 0 &&
            (!Number.isInteger(d.http.request_count) || !Number.isInteger(d.http.response_count))) ? stateBlock({ ico: "info", title: "HTTP observations unavailable", text: "HTTP request or response counts were unavailable." })
            : (httpQ.length + httpR.length) === 0
            ? `<div class="notice">${icon("info")}<div>No plaintext HTTP requests or responses were observed in this capture. Encrypted HTTPS content is not visible here.</div></div>`
            : `<div class="grid g-2"><div><h5 class="evidence-subtitle">Requests (${show(d.http.request_count, "unavailable")})</h5>${listBlock(httpQ)}</div>
               <div><h5 class="evidence-subtitle">Responses (${show(d.http.response_count, "unavailable")})</h5>${listBlock(httpR)}</div></div>`;

        const pktRows = packets.slice(0, 200).map((p) => `
            <tr data-row="packets" data-s="${esc(`${p.number} ${p.source} ${p.destination} ${p.protocol} ${p.info}`.toLowerCase())}">
            <td class="mono">${esc(p.number)}</td><td class="mono">${esc(p.source)}</td><td class="mono">${esc(p.destination)}</td>
            <td>${esc(p.protocol)}</td><td class="wrap">${esc(p.info)}</td></tr>`).join("");

        const partial = stepStatus("traffic") === "partial"
            ? `<div class="notice warn capture-partial">${icon("info")}<div><strong>Partial capture</strong>
                <p>${esc(committedModule("traffic")?.error || "Some capture evidence was retained.")}</p></div></div>`
            : "";
        body = `${partial}
            ${total === 0 && stepStatus("traffic") === "done"
                ? `<div class="notice">${icon("info")}<div><strong>No packets captured.</strong> The capture completed within the configured TCP scope.</div></div>` : ""}

            <div class="grid g-4 mt">
                ${stat("Total packets", show(total, "Not reported"), "From the committed capture", { ico: "activity" })}
                ${stat("TCP packets", show(counts.TCP, "Not reported"), "Protocol counter", { ico: "link" })}
                ${stat("HTTP observations", d.http ? String(httpQ.length + httpR.length) : "—", "Plaintext only", { ico: "server" })}
                ${stat("DNS observations", (dnsQ.length + dnsR.length) ? String(dnsQ.length + dnsR.length) : `<span class="metric-unavailable">Unavailable</span>`, "TCP-only capture filter", { ico: "radar" })}
            </div>
            <div class="grid g-2 mt">
                ${card("Observed protocols", "activity", rows.length
                    ? bars(rows, total) + `<p class="panel-note">Protocol counters can overlap (for example TCP includes HTTP), so each bar is a share of total packets, not a slice of a whole.</p>`
                    : stateBlock({ ico: "info", compact: true, title: "No protocol counts reported", text: "The capture returned no per-protocol counters." }))}
                ${card("Top conversations", "link", convs.length
                    ? `<div class="table-wrap" tabindex="0" role="region" aria-label="Top conversations"><table><thead><tr><th scope="col">Source</th><th scope="col">Destination</th><th scope="col">Packets</th><th scope="col">Protocols</th></tr></thead><tbody>${convs.slice(0, 8).map((c) =>
                        `<tr><td class="mono wrap">${esc(c.source)}</td><td class="mono wrap">${esc(c.destination)}</td><td>${show(c.packets)}</td><td>${esc(asList(c.protocols).join(", "))}</td></tr>`).join("")}</tbody></table></div>`
                    : stateBlock({ ico: "info", compact: true, title: "No conversations available", text: "No conversation details are available for this capture." }),
                    { flush: convs.length > 0, sub: has(d.conversation_count) ? `${esc(d.conversation_count)} recorded` : "" })}
            </div>
            <div class="mt card">
                <div class="card-head">${icon("activity")}<h3>Captured packets</h3><span class="sub">${packets.length > 200 ? "Showing first 200 of " + packets.length : packets.length ? packets.length + " listed" : ""}</span></div>
                ${packets.length ? `
                <div class="toolbar"><label class="search">${icon("search", "sm")}<input aria-label="Filter packets" data-filter="packets" placeholder="Filter packets…" value="${esc(ui.q.packets)}"></label></div>
                <div class="table-wrap packet-table" tabindex="0" role="region" aria-label="Captured packet table"><table><thead><tr><th>No.</th><th>Source</th><th>Destination</th><th>Protocol</th><th>Info</th></tr></thead><tbody>${pktRows}</tbody></table></div>`
                : stateBlock({ ico: "info", compact: true,
                    title: Array.isArray(evidence?.packets) ? "No packets listed" : "Packet records unavailable",
                    text: Array.isArray(evidence?.packets) ? "The capture returned an empty packet list." : "No packet list was saved." })}
            </div>
            <div class="grid g-2 mt">
                ${card("DNS observations", "radar", dnsBody)}
                ${card("Plaintext HTTP observations", "server", httpBody)}
            </div>
            ${has(evidence?.output) ? `<div class="mt card"><details class="collapse"><summary>${icon("chev", "sm")}Raw capture output</summary><pre class="raw">${esc(evidence.output)}</pre></details></div>` : ""}`;
    }
    $("#view-traffic").innerHTML = head + body;
}

function listBlock(items) {
    return `<div class="evidence-list">${items.map((i) =>
        `<div class="mono">${esc(typeof i === "string" ? i : JSON.stringify(i))}</div>`).join("")}</div>`;
}

// ---------- TLS Assessment ----------
function renderTls() {
    const tls = committedAnalysis("tls");
    const head = pageHead("TLS & certificates", "Peer certificate and negotiated TLS parameters.",
        runButton("tls", "Analyze TLS", { primary: true }), moduleMeta("tls"));
    const problem = moduleProblem("tls", "TLS analysis", "lock");
    let body;
    if (problem) {
        body = problem;
        if (stepStatus("tls") === "error" && (tls?.connection || tls?.failure_reason)) body += tlsConnectionCard(tls);
    } else if (!tls?.certificate) {
        body = stateBlock({ ico: "lock", title: "Certificate summary unavailable",
            text: "No certificate details were saved for this result." });
        if (tls?.connection) body += tlsConnectionCard(tls);
    } else {
        const cert = tls.certificate;
        const exp = expiryInfo(cert);
        const live = tls.certificate_source === "live";
        const keyInfo = [cert.public_key_algorithm, has(cert.public_key_bits) ? `${cert.public_key_bits} bits` : null]
            .filter(Boolean).join(" · ");
        const identity = ({ match: "Matches target", mismatch: "Does not match target", unknown: "Undetermined" })[cert.identity];
        const altNames = asList(cert.subject_alt_names).map(({ type, value }) => `${type}: ${value}`).join(", ");
        body = `<div class="grid g-2">${card("Certificate", "file", tlsValues([
            ["Source", live ? "Leaf presented by the target" : tls.certificate_source ? `Historical source (${tls.certificate_source})` : null],
            ["Target identity", identity], ["Subject", cert.subject, true], ["Issuer", cert.issuer, true],
            ["Subject alternative names", altNames, true], ["Serial number", cert.serial_number, true]
        ]), { flush: true })}${tlsConnectionCard(tls)}</div>`;
        body += `<div class="grid g-2 mt">${card("Validity", "clock", tlsValues([
            ["Valid from", cert.valid_from_iso || cert.valid_from], ["Valid until", cert.valid_until_iso || cert.valid_until],
            ["Validity", [human(cert.validity_state), exp.text].filter(has).join(" · ")],
            ["CA flag", cert.ca], ["Self-signed leaf", cert.self_signed]
        ]), { flush: true })}${card("Cryptography", "lock", tlsValues([
            ["Public key", keyInfo, true], ["Signature algorithm", cert.signature_algorithm, true],
            ["SHA-256 fingerprint", cert.sha256_fingerprint, true]
        ]), { flush: true })}</div>`;
        const tests = asList(tls.protocols);
        if (tests.length) body += `<div class="mt">${card("Protocol attempts", "lock",
            `<div class="table-wrap" tabindex="0" role="region" aria-label="Protocol attempts"><table><thead><tr><th>Version</th><th>Result</th><th>Protocol</th><th>Cipher suite</th><th>Reason</th></tr></thead><tbody>${tests.map((test) => {
                const result = test.state === "supported" ? "Negotiated"
                    : test.reason === "protocol_rejected" ? "Version rejected"
                    : test.state === "not_offered" ? "Not negotiated" : "Inconclusive";
                const kind = test.state === "supported" ? "ok" : result === "Inconclusive" ? "warn" : "neutral";
                return `<tr><td class="mono">${show(test.version)}</td><td>${badge(result, kind)}</td>
                    <td class="mono">${show(test.state === "supported" ? test.protocol : null, "—")}</td>
                    <td class="mono wrap">${show(test.state === "supported" ? test.cipher : null, "—")}</td>
                    <td>${show(test.reason?.replaceAll("_", " "), "—")}</td></tr>`;
            }).join("")}</tbody></table></div>`, { flush: true })}</div>`;
    }
    $("#view-tls").innerHTML = head + body;
}

function tlsValues(rows) {
    return `<div class="kv">${rows.map(([label, value, technical]) =>
        `<div class="k">${esc(label)}</div><div class="v${technical ? " mono" : ""}${/fingerprint|serial/i.test(label) ? " long-value" : ""}">${technical ? evidenceValue(value, label) : show(value)}</div>`).join("")}</div>`;
}

function evidenceValue(value, label) {
    if (typeof value === "string" && value.length > 240) {
        return `<div class="evidence-value" tabindex="0" role="region" aria-label="${esc(label)}">${esc(value)}</div>`;
    }
    return show(value);
}

function tlsConnectionCard(tls) {
    const connection = tls.connection || {};
    return card("TLS connection", "link", tlsValues([
        ["Recorded host", connection.host, true], ["Network destination", connection.destination_ip || connection.connected_ip, true],
        ["Port", connection.port], ["Collected at", tls.collected_at],
        ["Handshake", connection.connected === true ? "Completed" : connection.connected === false ? "Did not complete" : null],
        ["Protocol", connection.protocol, true], ["Cipher suite", connection.cipher, true],
        ["OpenSSL peer verification", connection.peer_verification], ["Verification detail", connection.verification_detail],
        ["Failure reason", tls.failure_reason?.replaceAll("_", " ")]
    ]), { flush: true });
}

// ---------- HTTP Security ----------
function renderHttp() {
    const head = pageHead("HTTP security", "Response headers, redirects, cookies and server disclosure from the HTTP module.",
        runButton("http", "Analyze HTTP", { primary: true }), moduleMeta("http"));
    const problem = moduleProblem("http", "HTTP analysis", "shield");
    const d = committedAnalysis("http");
    let body;
    if (problem) {
        body = card("HTTP results", "shield", problem);
        if (stepStatus("http") === "error" && d) body += `<div class="mt">${card("HTTP request", "link", tlsValues([
            ["Initial URL", d.initial_url, true], ["Last URL", d.final_url, true],
            ["Last requested URL", d.last_request_url, true],
            ["Response URL", d.response_url, true], ["Status", d.status_code], ["Collection error", d.collection_error]
        ]), { flush: true })}</div>${asList(d.redirects).length
            ? `<details class="collapse mt"><summary>${icon("chev", "sm")}Inspect recorded redirects</summary>${httpRedirects(d)}</details>` : ""}`;
    } else if (!d) {
        body = stateBlock({ ico: "shield", title: "HTTP evidence unavailable", text: "HTTP request or response counts were unavailable." });
    } else {
        const headers = d.headers || {};
        const cookies = asList(d.cookies);
        const methods = asList(d.allowed_methods);

        // Every tracked header is returned by the collector: a null value means
        // the header was checked and is absent from the response, which is
        // different from a collection that did not run or failed.
        const headerEntries = Object.entries(headers);
        const presentHeaders = headerEntries.filter(([, v]) => v != null).length;
        const headerRows = headerEntries.length
            ? headerEntries.map(([k, v]) => `<tr><td class="mono">${esc(k)}</td><td class="wrap mono">${v === null ? `<span class="muted">Absent from response</span>` : v === "" ? "(empty)" : evidenceValue(v, k)}</td></tr>`).join("")
            : `<tr><td colspan="2" class="muted">No header checks were returned for this response.</td></tr>`;

        const cookieRows = cookies.length
            ? cookies.map((c) => `<tr><td class="mono">${esc(c.name || "unnamed")}</td>
                <td>${typeof c.secure === "boolean" ? badge(c.secure ? "Yes" : "No", c.secure ? "ok" : "bad") : show(null)}</td>
                <td>${typeof c.httponly === "boolean" ? badge(c.httponly ? "Yes" : "No", c.httponly ? "ok" : "bad") : show(null)}</td>
                <td>${c.samesite === null ? badge("Missing", "warn") : show(c.samesite)}</td></tr>`).join("")
            : `<tr><td colspan="4" class="muted">${Array.isArray(d.cookies) ? "No Set-Cookie headers were observed." : "Cookie evidence unavailable."}</td></tr>`;


        body = `
            <div class="grid g-4">
                ${stat("Status", show(d.status_code, "—"), esc(d.reason || ""), { ico: "shield" })}
                ${stat("Redirects", show(d.redirect_count), d.redirect_loop ? "Loop detected" : "Observed chain", { ico: "link" })}
                ${stat("Cookies", Array.isArray(d.cookies) ? String(cookies.length) : "—", "Set-Cookie headers", { ico: "lock" })}
                ${stat("Methods", methods.length ? String(methods.length) : "—", esc(d.allowed_methods_text ?? "Unavailable"), { ico: "activity" })}
            </div>
            <div class="grid http-evidence mt">
                ${card("Request and response URLs", "link", tlsValues([
                    ["Initial request", d.initial_url, true], ["Final request", d.final_url, true],
                    ["Response URL", d.response_url, true]
                ]), { flush: true })}
                ${card("Response details", "shield", `<dl class="response-facts">
                    <div><dt>Server</dt><dd class="mono">${evidenceValue(d.server, "Server")}</dd></div>
                    <div><dt>X-Powered-By</dt><dd class="mono">${evidenceValue(d.powered_by, "X-Powered-By")}</dd></div>
                    <div><dt>OPTIONS status</dt><dd class="mono">${show(d.options_status)}</dd></div>
                    <div><dt>Response size</dt><dd>${has(d.response_bytes_read) ? esc(d.response_bytes_read) + " bytes" + (d.truncated ? " (truncated)" : "") : "Not reported"}</dd></div>
                    ${has(d.collection_error) ? `<div><dt>Collection error</dt><dd>${esc(d.collection_error)}</dd></div>` : ""}
                </dl>`, { flush: true })}
            </div>
            <div class="mt">${httpRedirects(d)}</div>
            <div class="grid g-2 mt">
                ${card("Security headers", "shield", `<div class="table-wrap" tabindex="0" role="region" aria-label="Evidence table"><table><thead><tr><th>Header</th><th>Value</th></tr></thead><tbody>${headerRows}</tbody></table></div>`, { flush: true, sub: headerEntries.length ? `${presentHeaders} of ${headerEntries.length} present` : "" })}
                ${card("Cookie security", "lock", `<div class="table-wrap" tabindex="0" role="region" aria-label="Evidence table"><table><thead><tr><th>Cookie</th><th>Secure</th><th>HttpOnly</th><th>SameSite</th></tr></thead><tbody>${cookieRows}</tbody></table></div>`, { flush: true })}
            </div>
            ${d.redirect_loop ? `<div class="notice warn mt">${icon("info")}<div><strong>Redirect loop detected.</strong> The HTTP collector stopped following redirects.</div></div>` : ""}`;
    }
    $("#view-http").innerHTML = head + body;
}

function httpRedirects(summary) {
    const redirects = asList(summary.redirects);
    // Only hops present in the evidence are drawn; nothing is inferred between them.
    const url = (value) => `<span class="mono hop-url">${show(value)}</span>`;
    const stopped = has(summary.collection_error) || summary.redirect_loop === true;
    const last = has(summary.response_url)
        ? `<li class="hop hop-final"><div class="hop-node"><span class="hop-label">${stopped ? "Last response" : "Final response"}</span>${url(summary.response_url)}
            ${has(summary.status_code) ? `<span class="redirect-code mono">${esc(summary.status_code)}</span>` : ""}</div></li>` : "";
    const content = redirects.length ? `<ol class="hop-chain">${redirects.map((hop) => `
        <li class="hop"><div class="hop-node"><span class="hop-label">Response URL</span>${url(hop.source_url)}</div>
            <div class="hop-edge"><span class="redirect-code mono">${show(hop.status_code, "—")}</span>
                <span class="hop-location"><span>Location</span><span class="mono">${show(hop.location)}</span></span></div>
            <div class="hop-node"><span class="hop-label">Destination</span>${url(hop.url)}</div></li>`).join("")}${last}</ol>`
        : `<p class="muted">${Array.isArray(summary.redirects) ? "No redirects were observed." : "Redirect evidence unavailable."}</p>`;
    return card("Redirect chain", "link", content);
}

// ---------- Assessment History ----------
function renderHistory() {
    const h = state.history;
    const selectedView = historical() ? assess() : null;
    const head = pageHead("Assessment history", "Open a saved assessment to review its evidence or export its report.", `<button class="btn" data-history-refresh ${h.status === "loading" ? "disabled" : ""}>${h.status === "loading" ? '<span class="spin"></span>Loading…' : "Refresh"}</button>`);

    const rows = h.status === "loading" ? stateBlock({ kind: "loading", title: "Loading history…", text: "Reading stored assessments." })
        : h.items.length
        ? `<div class="table-wrap" tabindex="0" role="region" aria-label="Evidence table"><table><thead><tr><th>Created</th><th>Target</th><th>Status</th><th>Modules</th><th>Findings</th><th></th></tr></thead><tbody>${h.items.map((item) => {
            // Selection and pagination are separate reads. Use the displayed
            // revision for the selected row even if the list payload is older.
            const selected = item.assessment_id === selectedView?.assessment_id;
            const view = selected ? selectedView : item;
            const complete = selected ? view.complete : view.status === "complete";
            const modules = Object.entries(view.modules || {}).map(([key, value]) =>
                [key, (selected ? value?.state : value) ?? "unavailable"]);
            const count = selected ? asList(view.findings).length : view.summary?.finding_count;
            return `<tr data-history-id="${esc(view.assessment_id)}"${selected ? ' class="selected"' : ""}>
                <td>${esc(fmtTime(view.created_at))}</td>
                <td><strong class="mono history-target">${esc(view.target || "—")}</strong><small class="mono history-id">${esc(view.assessment_id)}</small></td>
                <td>${badge(complete ? "Complete" : "Partial", complete ? "ok" : "warn")}</td>
                <td class="history-states">${modules.map(([key, value]) =>
                    `<span class="mod mod-${esc(String(value).replace(/[^a-z_]/g, ""))}" data-module="${esc(key)}" data-state="${esc(value)}">${esc(({ scan: "Network", http: "HTTP", tls: "TLS", traffic: "Traffic" })[key] || human(key))} · ${esc(human(value))}</span>`).join(" ")}</td>
                <td>${esc(count ?? "—")}</td>
                <td><button class="btn sm" data-history-select="${esc(view.assessment_id)}" aria-pressed="${h.selectedId === view.assessment_id}">Load</button></td>
            </tr>`;
        }).join("")}</tbody></table></div>`
        : stateBlock({ ico: "clock", title: h.status === "error" ? "History unavailable" : "No assessments yet", text: h.status === "error" ? h.error : "Run an assessment to create persistent history.", actions: h.status === "error" ? `<button class="btn sm" data-history-refresh>Retry</button>` : "" });

    const pagination = h.status === "ready" && (h.items.length || h.offset > 0)
        ? `<div class="toolbar"><span class="muted">${h.items.length ? `Showing ${h.offset + 1}–${Math.min(h.offset + h.items.length, h.total)} of ${h.total}` : "No assessments on this page"}</span>
            <span class="toolbar-spacer"></span>
            <button class="btn sm" data-history-page="prev" ${h.offset <= 0 ? "disabled" : ""}>Previous</button>
            <button class="btn sm" data-history-page="next" ${h.offset + h.items.length >= h.total ? "disabled" : ""}>Next</button></div>`
        : "";

    const a = selectedView;
    const selected = historical() && state.assessment.status === "error"
        ? stateBlock({ kind: "error", title: "Could not load assessment", text: state.assessment.error,
            actions: `<button class="btn sm" data-run="assessment">Retry</button>` })
        : a ? `<div class="card mt"><div class="card-head">${icon("shield")}<h3>Selected assessment</h3><span class="sub mono">${esc(a.assessment_id)}</span></div>
            <div class="card-body">
                <div class="kv">
                    <div class="k">Target</div><div class="v">${show(a.target)}</div>
                    <div class="k">Status</div><div class="v">${badge(a.complete ? "Complete" : "Partial", a.complete ? "ok" : "warn")}</div>
                    <div class="k">Created</div><div class="v">${show(a.created_at)}</div>
                    <div class="k">Updated</div><div class="v">${show(a.updated_at)}</div>
                    <div class="k">Completed</div><div class="v">${show(a.completed_at)}</div>
                    <div class="k">Findings</div><div class="v">${asList(a.findings).length}</div>
                </div>
                <div class="page-actions mt">
                    <button class="btn sm" data-goto="overview">View dashboard</button>
                    <button class="btn primary sm" data-run="report" ${!canReport() ? "disabled" : ""}>${icon("download", "sm")}Generate PDF</button>
                </div>
            </div></div>`
        : historical() ? stateBlock({ kind: "loading", compact: true, title: "Loading assessment…", text: "Retrieving historical results." })
        : "";

    $("#view-history").innerHTML = head + `<div class="grid history-grid"><div>${card("Assessments", "clock", rows, { flush: h.items.length > 0 })}${pagination}</div><div>${selected || stateBlock({ ico: "clock", compact: true, title: "Select an assessment", text: "Choose Load to inspect its complete results and generate a report." })}</div></div>`;
}

// ---------- Security Findings ----------
function itemHtml(f, { withSeverity }) {
    const sev = severityKey(f.severity);
    const title = f.title || f.name || f.summary || "Untitled";
    const rule = f.rule_id || f.id || f.rule || "";
    const status = f.status || f.check_status || "";
    const evidence = fmtEvidence(f.evidence);
    const target = f.target || f.affected_target || f.affected || "";
    const fix = f.remediation || f.recommendation || "";
    const desc = f.description || f.detail || f.details || "";
    const sevClass = withSeverity && SEVERITIES.includes(sev) ? `sev-${sev}` : "obs";
    const hay = `${title} ${rule} ${desc} ${target} ${status} ${evidence}`.toLowerCase();
    const sec = (h, v, pre) => has(v) && v !== "" ? `<div><h5>${h}</h5>${pre ? `<pre>${esc(v)}</pre>` : `<p>${esc(v)}</p>`}</div>` : "";
    const evidenceRows = asList(f.evidence);
    const evidencePanel = evidenceRows.length && evidenceRows.every((row) => typeof row.label === "string" && "value" in row)
        ? `<div><h5>Evidence</h5><dl class="finding-evidence">${evidenceRows.map(({ label, value }) =>
            `<dt>${esc(label)}</dt><dd class="mono">${evidenceValue(fmtEvidence(value), label)}</dd>`).join("")}</dl></div>`
        : sec("Evidence", evidence, true);

    return `
        <details class="finding ${sevClass}" data-item="findings" data-s="${esc(hay)}" data-sev="${withSeverity ? esc(sev) : ""}" data-status="${esc(String(status).toLowerCase())}">
            <summary>
                ${withSeverity ? badge(has(sev) ? human(sev) : "Severity unavailable", SEVERITIES.includes(sev) ? `sev-${sev}` : "neutral") : badge("Observation", "neutral")}
                <span class="title">${esc(title)}${f.module ? `<small>${esc(MODULES[f.module]?.label || human(f.module))}</small>` : ""}</span>
                ${rule ? `<span class="rule">${esc(rule)}</span>` : ""}
                ${status ? badge(human(status), statusKind(status)) : ""}
                <span class="chev">${icon("chev", "sm")}</span>
            </summary>
            <div class="finding-body">
                ${sec("Description", desc)}${evidencePanel}${sec("Affected target", target)}${sec("Remediation guidance", fix)}
                ${!(desc || evidence || target || fix) ? `<p class="muted">No further detail was supplied for this item.</p>` : ""}
            </div>
        </details>`;
}

const severityRank = (f) => { const i = SEVERITIES.indexOf(severityKey(f.severity)); return i < 0 ? SEVERITIES.length : i; };
const bySeverity = (list) => [...list].sort((a, b) => severityRank(a) - severityRank(b));

function statusKind(s) {
    const v = String(s).toLowerCase();
    if (v === "passed" || v === "pass") return "ok";
    if (v === "confirmed" || v === "failed") return "bad";
    if (v === "inconclusive") return "warn";
    return "neutral";
}

function renderFindings() {
    const as = state.assessment;
    const head = pageHead("Security findings", "Findings, observations and check results from the findings engine.",
        `<button class="btn" data-run="assessment" ${!canRefresh() ? "disabled" : ""}>${as.status === "loading" ? '<span class="spin"></span>Loading…' : "Refresh"}</button>`);
    let body;

    if (as.status === "idle" || (as.status === "loading" && !assess())) {
        body = card("Findings", "alert", stateBlock({ kind: "loading", title: "Loading assessment…", text: "Requesting committed findings." }));
    } else if (as.status === "error") {
        body = card("Findings", "alert", stateBlock({ kind: "error", ico: "x", title: "Could not load findings", text: as.error,
            actions: `<button class="btn sm" data-run="assessment">Retry</button>` }));
    } else if (!assess()?.assessment_id) {
        body = card("Findings", "alert", stateBlock({ ico: "info", title: "No assessment", text: "Findings appear once an assessment is committed." }));
    } else {
        const a = as.data;
        const findings = asList(a.findings), obs = asList(a.observations), checks = asList(a.checks), gaps = asList(a.coverage_gaps);
        const counts = sevCounts();
        const statuses = Array.from(new Set(findings.map((f) => String(f.status || f.check_status || "").toLowerCase()).filter(Boolean)));

        const chips = SEVERITIES.map((s) =>
            `<button class="chip${ui.sev.has(s) ? " on" : ""}" data-sev="${s}" aria-pressed="${ui.sev.has(s)}">${human(s)} · ${counts[s]}</button>`).join("");

        const findingsPane = findings.length ? `
            <div class="toolbar">
                <label class="search">${icon("search", "sm")}<input aria-label="Search findings" data-filter="findings" placeholder="Search title, rule ID, evidence…" value="${esc(ui.q.findings)}"></label>
                ${chips}
                <span class="toolbar-spacer"></span>
                <button class="btn ghost sm" data-clear-filters>Clear filters</button>
                <button class="btn ghost sm" data-toggle-all>Expand all</button>
                ${statuses.length ? `<select class="select" aria-label="Filter by check status" data-filter-status><option value="">All check statuses</option>${statuses.map((s) => `<option value="${esc(s)}"${ui.status === s ? " selected" : ""}>${esc(human(s))}</option>`).join("")}</select>` : ""}
            </div>
            <div class="card-body">${bySeverity(findings).map((f) => itemHtml(f, { withSeverity: true })).join("")}
                <p class="muted hidden" id="noMatch" style="padding:12px 0">No findings match the current filters.</p></div>`
            : `<div class="card-body">${stateBlock({ ico: "info", compact: true, title: "No findings were recorded",
                text: "This reflects only the checks that ran. See the Checks and Coverage gaps tabs for what was and was not tested." })}</div>`;

        const obsPane = obs.length
            ? `<div class="card-body"><p class="muted" style="font-size:12px;margin-bottom:12px">Observations are factual notes without a severity rating.</p>${obs.map((o) => itemHtml(o, { withSeverity: false })).join("")}</div>`
            : `<div class="card-body">${stateBlock({ ico: "info", compact: true, title: "No observations", text: "The engine produced no observations for this assessment." })}</div>`;

        const checksPane = checks.length
            ? `<div class="table-wrap" tabindex="0" role="region" aria-label="Evidence table"><table><thead><tr><th>Rule</th><th>Check</th><th>Status</th><th>Detail</th></tr></thead><tbody>${checks.map((c) => `
                <tr><td class="mono">${esc(c.rule_id || c.id || "—")}</td><td>${esc(c.title || c.name || "—")}</td>
                <td>${badge(human(c.status || "unknown"), statusKind(c.status))}</td>
                <td class="wrap">${esc(c.detail || c.description || fmtEvidence(c.evidence) || c.reason || "")}</td></tr>`).join("")}</tbody></table></div>`
            : `<div class="card-body">${stateBlock({ ico: "info", compact: true, title: "No check results", text: "No check records were returned." })}</div>`;

        const gapsPane = gaps.length
            ? `<div class="card-body"><p class="muted" style="font-size:12px;margin-bottom:12px">Areas the assessment did not cover. These are not passed checks.</p>
                ${gaps.map((g) => `<div class="notice" style="margin-bottom:8px">${icon("info")}<div>${esc(typeof g === "string" ? g : (g.title || g.name || g.description || JSON.stringify(g)))}</div></div>`).join("")}</div>`
            : `<div class="card-body">${stateBlock({ ico: "info", compact: true, title: "No coverage gaps reported", text: "The engine did not list any gaps." })}</div>`;

        const tab = ui.findTab;
        body = `
            <div class="grid g-4">
                ${stat("Findings", String(findings.length), "With severity", { ico: "alert" })}
                ${stat("Observations", String(obs.length), "No severity", { ico: "info" })}
                ${stat("Checks", String(checks.length), "Rule evaluations", { ico: "shield" })}
                ${stat("Coverage gaps", String(gaps.length), "Not tested", { ico: "radar" })}
            </div>
            ${a.severity_note ? `<div class="notice mt">${icon("info")}<div>${esc(a.severity_note)}</div></div>` : ""}
            <div class="card mt">
                <div class="tabs" role="group" aria-label="Finding views">
                    ${[["findings", "Findings", findings.length], ["observations", "Observations", obs.length], ["checks", "Checks", checks.length], ["gaps", "Coverage gaps", gaps.length]]
                        .map(([k, l, n]) => `<button class="tab${tab === k ? " on" : ""}" data-tab="${k}" type="button" aria-pressed="${tab === k}">${l}<span class="count">${n}</span></button>`).join("")}
                </div>
                <div class="tabpane${tab === "findings" ? " on" : ""}">${findingsPane}</div>
                <div class="tabpane${tab === "observations" ? " on" : ""}">${obsPane}</div>
                <div class="tabpane${tab === "checks" ? " on" : ""}">${checksPane}</div>
                <div class="tabpane${tab === "gaps" ? " on" : ""}">${gapsPane}</div>
            </div>`;
    }
    $("#view-findings").innerHTML = head + body;
}

// ---------- Reports ----------
function readinessCard() {
    const rows = PIPELINE.map((p) => {
        const st = stepStatus(p.key);
        return `<div class="ready-row"><span class="ready-ico">${icon(p.icon, "sm")}</span>
            <div><b>${p.label}</b><small>${p.engine}</small></div>${moduleBadge(st)}</div>`;
    }).join("");
    return card("Report readiness", "check", `<div class="ready">${rows}</div>`,
        { sub: assess()?.assessment_id ? `${completedCount()}/4 collectors completed` : "" });
}

function renderReports() {
    const r = state.report, a = assess();
    const head = pageHead("Reports", "Generate and download the PDF assessment report.",
        `<button class="btn primary" data-run="report" ${!canReport() ? "disabled" : ""}>${r.status === "loading" ? '<span class="spin"></span>Generating…' : `${icon("download", "sm")}Generate PDF report`}</button>`);

    const statusPanel = r.status === "idle"
        ? stateBlock({ ico: "file", compact: true, title: "No report generated in this session", text: "Generate a PDF from the displayed assessment revision." })
        : r.status === "loading" ? stateBlock({ kind: "loading", compact: true, title: "Generating report…", text: "Building the PDF. The download starts automatically." })
        : r.status === "error" ? stateBlock({ kind: "error", ico: "x", compact: true, title: "Report generation failed", text: r.error })
        : stateBlock({ ico: "download", compact: true, title: "Report downloaded", text: `${r.file || "WebRecon_Security_Report.pdf"} · ${fmtTime(r.at)}` });

    const sessionRows = state.reports.length
        ? `<div class="table-wrap" tabindex="0" role="region" aria-label="Evidence table"><table><thead><tr><th>Generated</th><th>Assessment</th><th>Target</th><th>File</th><th>Status</th></tr></thead><tbody>${state.reports.map((x) => `
            <tr><td>${esc(fmtTime(x.at))}</td><td class="mono">${esc(x.id)}</td><td class="mono">${esc(x.target || "—")}</td><td class="mono">${esc(x.file)}</td><td>${x.ok ? badge("Downloaded", "ok") : badge("Failed", "bad")}</td></tr>`).join("")}</tbody></table></div>`
        : stateBlock({ ico: "clock", compact: true, title: "No downloads this session", text: "Select a saved assessment in History to download its report." });

    const identity = a?.assessment_id
        ? `<div class="kv"><div class="k">Assessment as of</div><div class="v">${show(a.as_of)}</div><div class="k">Findings ID</div><div class="v mono">${show(a.findings_id)}</div><div class="k">Engine version</div><div class="v">${show(a.engine_version)}</div><div class="k">Core modules completed</div><div class="v">${a.complete ? "Yes" : "No"}</div></div>`
        : stateBlock({ ico: "link", compact: true, title: "Assessment identity unavailable", text: "Load an assessment to view its report details." });

    $("#view-reports").innerHTML = head + `
        <div class="grid g-2">
            ${card("Report status", "file", statusPanel)}
            ${card(historical() ? "Historical assessment" : "Current assessment", "shield", identity, { flush: Boolean(a?.assessment_id) })}
        </div>
        <div class="mt">${readinessCard()}</div>
        <div class="mt">${card("Report history (this session)", "clock", sessionRows, { flush: state.reports.length > 0 })}</div>`;
}

// ---------- nav counts ----------
// The HTTP sidebar count reports the engine’s recorded findings.
function httpFindings() {
    const a = assess();
    return a ? asList(a.findings).filter((f) => String(f.module || "").toLowerCase() === "http") : [];
}

function updateNavCounts() {
    const set = (id, v, title = "") => {
        const el = $(id);
        if (!el) return;
        el.textContent = v;
        el.classList.toggle("hidden", !v);
        el.title = title;
    };
    const scan = committedAnalysis("scan");
    const ports = scan?.parsed === true ? scan.open_port_count : null;
    const packets = committedAnalysis("traffic")?.packet_count;
    set("#navCountDiscovery", committedModule("scan")?.state === "completed" && has(ports) ? String(ports) : "", "Open ports");
    set("#navCountTraffic", ["completed", "partial"].includes(committedModule("traffic")?.state) && has(packets) ? String(packets) : "", "Captured packets");
    const total = assess()?.assessment_id ? asList(assess().findings).length : null;
    set("#navCountHttp", total === null ? "" : String(httpFindings().length), "HTTP findings");
    set("#navCountFindings", total === null ? "" : String(total), "Findings from the engine");
    set("#navCountHistory", state.history.total ? String(state.history.total) : "", "Stored assessments");
}

// ---------- filtering ----------
function applyFilters() {
    ["ports", "packets"].forEach((k) => {
        const q = ui.q[k].trim().toLowerCase();
        $$(`[data-row="${k}"]`).forEach((tr) => tr.classList.toggle("hidden", q && !tr.dataset.s.includes(q)));
    });
    const q = ui.q.findings.trim().toLowerCase();
    let visible = 0;
    // Only the Findings pane (the one holding the search box) is filtered; observations are not.
    const items = $$('.finding[data-item="findings"]').filter((el) => {
        const pane = el.closest(".tabpane");
        return pane && pane.querySelector('[data-filter="findings"]');
    });
    items.forEach((el) => {
        const ok = (!q || el.dataset.s.includes(q))
            && (ui.sev.size === 0 || ui.sev.has(el.dataset.sev))
            && (!ui.status || el.dataset.status === ui.status);
        el.classList.toggle("hidden", !ok);
        if (ok) visible += 1;
    });
    const nm = $("#noMatch");
    if (nm) nm.classList.toggle("hidden", visible > 0 || items.length === 0);
}

// ---------- render orchestration ----------
let previousContext;

function updateChrome() {
    const status = overallStatus();
    const pill = $("#statusPill");
    pill.className = `status-pill ${status.kind}`;
    $(".pill-text", pill).textContent = status.label;

    const a = assess();
    const id = a?.assessment_id;
    const revision = state.assessment.revision;
    const priorVisible = id && !historical() && collectorsBusy();
    const context = `
        <div class="assessment-strip${historical() ? " historical" : ""}">
            <span class="entity-icon">${icon(historical() ? "clock" : "file")}</span>
            <div class="context-identity">
                <span class="context-mode">${historical() ? "Historical assessment · Read only" : "Current assessment"}
                    ${priorVisible ? `<span class="saved-label">Committed evidence</span>` : ""}</span>
                ${id ? `<strong class="mono ctx-target">${esc(a.target)}</strong>`
                    : `<span class="muted">${esc(historical() ? state.history.selectedId
                        : state.assessment.status === "error" ? "Displayed target unavailable" : "No committed target")}</span>`}
            </div>
            ${id ? `<div class="context-meta">
                <div class="ctx-status"><span>Committed status</span>${badge(a.complete ? "Assessment complete" : "Partial assessment", a.complete ? "ok" : "warn")}</div>
                <div><span>Assessment ID</span><code>${esc(id)}</code></div>
                <div><span>${historical() ? "Created" : "Updated"}</span><time datetime="${esc(historical() ? a.created_at : a.updated_at)}">${esc(fmtTime(historical() ? a.created_at : a.updated_at))}</time></div>
                ${revision ? `<details class="revision"><summary>Revision <code>${esc(revision.slice(0, 10))}</code></summary><code>${esc(revision)}</code></details>` : ""}
                ${asList(a.hostname_addresses).length ? `<div class="context-pins"><span>Pinned addresses</span><code>${esc(a.hostname_addresses.join(", "))}</code></div>` : ""}
            </div>` : ""}
            ${historical() ? '<button class="btn sm" data-run="current">Return to current</button>' : ""}
        </div>
        ${state.actionError ? `<div class="notice error action-error" role="status">${icon("x")}<div>${esc(state.actionError)}</div></div>` : ""}`;
    const contextEl = $("#assessmentContext");
    if (context !== previousContext) {
        contextEl.innerHTML = context;
        previousContext = context;
    }
    $("#commandBar").hidden = historical();
    $("#target").disabled = historical() || collectorsBusy();
    const exportButton = $("#exportBtn");
    exportButton.disabled = !canReport();
    exportButton.innerHTML = state.report.status === "loading"
        ? '<span class="spin"></span><span>Exporting…</span>'
        : `${icon("download", "sm")}<span>Export PDF</span>`;
    const runAll = $("#runAllBtn");
    runAll.disabled = !canCollect() || collectorsBusy();
    runAll.innerHTML = state.fullRun && !historical()
        ? `<span class="spin"></span><span>Running…</span>`
        : `${icon("play", "sm")}<span>Run assessment</span>`;
}

function renderAll() {
    renderOverview(); renderDiscovery(); renderTraffic(); renderTls(); renderHttp(); renderFindings(); renderHistory(); renderReports();
    updateNavCounts();
    updateChrome();
    applyFilters();
}

// ==========================================================
// API ACTIONS
// ==========================================================
async function readJson(response) {
    try {
        return await response.json();
    } catch (error) {
        if (error instanceof SyntaxError) return null;
        throw error;
    }
}

async function apiError(response) {
    const data = await readJson(response);
    return `HTTP ${response.status}: ${typeof data?.error === "string" ? data.error : "Request failed."}`;
}

async function fetchHistory(reset = false) {
    const h = state.history;
    if (reset) h.offset = 0;
    const token = beginRequest("history");
    h.status = "loading";
    renderAll();
    try {
        const response = await fetch(`/api/assessments?limit=${h.limit}&offset=${h.offset}`, { cache: "no-store" });
        if (!response.ok) throw new Error(await apiError(response));
        const data = await readJson(response);
        if (!isLatestRequest(token)) return;
        if (!Array.isArray(data?.assessments) || !data.assessments.every((item) => validId(item?.assessment_id))
            || !Number.isInteger(data.pagination?.total) || data.pagination.total < 0) {
            throw new Error("Invalid assessment history response.");
        }
        h.items = data.assessments;
        h.total = data.pagination.total;
        h.status = "ready";
    } catch (error) {
        if (!isLatestRequest(token)) return;
        Object.assign(h, { status: "error", error: error.message, items: [], total: 0 });
    }
    renderAll();
}

const validId = (id) => typeof id === "string" && /^WRA-[0-9a-f]{32}$/.test(id);
const moduleStates = new Set(["not_run", "completed", "failed", "partial"]);

function validAssessment(data, revision, selectedId) {
    if (typeof data?.complete !== "boolean" || !Array.isArray(data.findings)) return false;
    const keys = Object.keys(MODULES);
    if (!keys.every((key) => moduleStates.has(data.modules?.[key]?.state) || (key === "http" && data.modules?.http == null))) return false;
    if (data.assessment_id == null) {
        return !selectedId && !revision && !data.target && !data.complete
            && keys.every((key) => !data.modules[key] || data.modules[key].state === "not_run");
    }
    return validId(data.assessment_id) && typeof data.target === "string" && Boolean(data.target)
        && Boolean(revision) && (!selectedId || data.assessment_id === selectedId);
}

function clearAssessment() {
    Object.assign(state.assessment, { data: null, revision: null });
    state.report = { status: "idle" };
}

async function fetchAssessment({ waitFor = null } = {}) {
    const token = beginRequest("assessment");
    const selectedId = state.history.selectedId;
    const url = selectedId ? `/api/assessments/${encodeURIComponent(selectedId)}` : "/api/assessment";
    Object.assign(state.assessment, { status: "loading", error: null });
    renderAll();
    try {
        if (waitFor) await waitFor;
        if (!isCurrentRequest(token)) return;
        const response = await fetch(`${url}?details=1`, { cache: "no-store" });
        if (!response.ok) throw new Error(await apiError(response));
        const data = await readJson(response);
        if (!isCurrentRequest(token)) return;
        const revision = response.headers.get("X-Assessment-Revision");
        if (!validAssessment(data, revision, selectedId)) throw new Error("Invalid assessment snapshot or revision.");
        if (state.assessment.revision !== revision) state.report = { status: "idle" };
        if (data.target && (selectedId || assess()?.assessment_id !== data.assessment_id)) {
            $("#target").value = data.target;
        }
        Object.assign(state.assessment, { status: "ready", data, revision });
        renderAll();
        return data;
    } catch (error) {
        if (!isCurrentRequest(token)) return;
        clearAssessment();
        Object.assign(state.assessment, { status: "error", error: error.message });
        renderAll();
    }
}

function refreshAssessment() {
    if (!canRefresh()) return;
    state.actionError = null;
    return fetchAssessment();
}

function selectAssessment(id) {
    requests.advance();
    state.history.selectedId = id;
    state.actionError = null;
    clearAssessment();
    $("#target").value = id ? "" : state.currentTargetDraft ?? "";
    // A collector that was already dispatched may commit while History is
    // open. Returning to Current reads after that request settles.
    return fetchAssessment({ waitFor: id ? null : state.collection?.finished });
}

function selectHistory(id) {
    if (!validId(id)) return;
    if (!historical()) state.currentTargetDraft = targetInput();
    return selectAssessment(id);
}

function runCollector(key, binding = null) {
    if (!canCollect() || state.collection) return;
    const target = binding?.target ?? targetInput();
    const id = binding?.assessment_id ?? (key === "scan" ? null : assess()?.assessment_id);
    if (!target || (id && (id !== assess()?.assessment_id || target.toLowerCase() !== assess()?.target?.toLowerCase()))) {
        state.actionError = !target ? "Enter a target before running a collector."
            : `The current assessment targets ${assess()?.target}. Start a new assessment to change the target.`;
        renderAll();
        return;
    }
    const operation = { key, token: beginRequest("collector") };
    state.collection = operation;
    state.actionError = null;
    operation.finished = collect(operation, { target: id ? assess().target : target, assessment_id: id || undefined });
    return operation.finished;
}

async function collect(operation, binding) {
    const { key, token } = operation;
    const label = MODULES[key].label;
    renderAll();
    try {
        const response = await fetch(`/api/${key}`, {
            method: "POST",
            headers: { "Content-Type": "application/json", "X-WebRecon-Request": "1" },
            body: JSON.stringify(binding)
        });
        if (!response.ok) {
            const message = await apiError(response);
            if (!isCurrentRequest(token)) return;
            if ([404, 409].includes(response.status)) await fetchAssessment();
            throw new Error(message);
        }
        const receipt = await readJson(response);
        if (!isCurrentRequest(token)) return;
        if (!validId(receipt?.assessment_id) || typeof receipt.target !== "string" || !receipt.target
            || (binding.assessment_id && (receipt.assessment_id !== binding.assessment_id || receipt.target !== binding.target))) {
            throw new Error("The collector response could not be verified. Refresh the assessment to confirm what was committed.");
        }

        // The receipt acknowledges the commit. Render only the view read
        // from SQLite, which includes the same revision's findings and times.
        const view = await fetchAssessment();
        if (!isCurrentRequest(token)) return;
        if (!view) throw new Error("Collector response received, but the committed assessment could not be loaded.");
        if (view.assessment_id !== receipt.assessment_id || view.target !== receipt.target) {
            throw new Error("The current assessment changed during collection. The dashboard shows the latest committed assessment.");
        }
        return { target: view.target, assessment_id: view.assessment_id };
    } catch (error) {
        if (!isCurrentRequest(token)) return;
        state.actionError = `${label}: ${error.message}`;
        toast(state.actionError, "bad");
    } finally {
        state.collection = null;
        renderAll();
    }
}

function canReport() {
    return state.assessment.status === "ready" && Boolean(assess()?.assessment_id && state.assessment.revision)
        && state.report.status !== "loading" && (historical() || !collectorsBusy());
}

async function runReport() {
    if (!canReport()) return;
    const { assessment_id: id, target } = assess();
    const { revision } = state.assessment;
    const token = beginRequest("report");
    const report = { status: "loading" };
    state.report = report;
    const matches = () => isCurrentRequest(token) && state.report === report
        && assess()?.assessment_id === id && state.assessment.revision === revision;
    renderAll();
    try {
        const response = await fetch(`/api/report?assessment_id=${encodeURIComponent(id)}`, {
            cache: "no-store", headers: { "X-Assessment-Revision": revision }
        });
        if (!matches()) return;
        if (!response.ok) throw new Error(await apiError(response));
        const confirmedTarget = response.headers.get("X-Assessment-Target");
        const filename = response.headers.get("X-Report-Filename");
        if (response.headers.get("X-Assessment-Id") !== id
            || response.headers.get("X-Assessment-Revision") !== revision
            || (confirmedTarget !== null && confirmedTarget !== target)
            || !filename || response.headers.get("Content-Type")?.split(";")[0] !== "application/pdf") {
            throw new Error("The report could not be verified against the displayed assessment revision.");
        }
        const blob = await response.blob();
        if (!matches()) return;
        const url = URL.createObjectURL(blob);
        const link = document.createElement("a");
        link.href = url;
        link.download = filename;
        document.body.appendChild(link);
        link.click();
        link.remove();
        URL.revokeObjectURL(url);
        Object.assign(report, { status: "done", at: Date.now(), file: filename });
        state.reports.unshift({ at: report.at, id, target, file: filename, ok: true });
        log("ok", "PDF report downloaded");
    } catch (error) {
        if (!matches()) return;
        Object.assign(report, { status: "error", error: error.message, at: Date.now() });
        state.reports.unshift({ at: report.at, id, target, file: "—", ok: false });
        log("bad", `Report failed: ${error.message}`);
    }
    renderAll();
}

async function runAll() {
    if (!canCollect() || collectorsBusy()) return;
    const token = beginRequest("fullRun");
    state.fullRun = token;
    log("info", "Full assessment started");
    try {
        const binding = await runCollector("scan");
        if (!binding) return;
        for (const key of ["traffic", "tls", "http"]) {
            if (!isCurrentRequest(token) || assess()?.assessment_id !== binding.assessment_id) return;
            if (!await runCollector(key, binding)) return;
        }
        if (isCurrentRequest(token)) log("info", "Full assessment finished");
    } finally {
        state.fullRun = null;
        renderAll();
    }
}

const ACTIONS = {
    ...Object.fromEntries(Object.keys(MODULES).map((key) => [key, () => {
        if (!collectorsBusy()) return runCollector(key);
    }])),
    report: runReport, assessment: refreshAssessment, current: () => selectAssessment(null),
    history: () => fetchHistory(true), all: runAll
};

// ==========================================================
// NAVIGATION + EVENTS
// ==========================================================
function route() {
    const id = (location.hash || "#overview").slice(1);
    const view = /^[a-z]+$/.test(id) && $(`#view-${id}`) ? id : "overview";
    $$(".view").forEach((v) => v.classList.toggle("active", v.id === `view-${view}`));
    $$("#nav a").forEach((a) => {
        const on = a.dataset.view === view;
        a.classList.toggle("active", on);
        if (on) a.setAttribute("aria-current", "page"); else a.removeAttribute("aria-current");
    });
    const link = $(`#nav a[data-view="${view}"]`);
    const crumb = $("#crumbPage");
    if (link && crumb) {
        crumb.textContent = link.querySelector("span").textContent;
        document.title = `${crumb.textContent} · WebRecon`;
    }
    if (mq.matches && navOpen()) setNav(false);
    if (view === "history" && state.history.status !== "loading") fetchHistory();
    window.scrollTo({ top: 0 });
}

// ---------- sidebar: collapsible on desktop, drawer on mobile ----------
const mq = window.matchMedia("(max-width: 860px)");

function navOpen() {
    return mq.matches ? $("#sidebar").classList.contains("open") : !$(".app").classList.contains("collapsed");
}

function setNav(open) {
    const sb = $("#sidebar");
    if (mq.matches) {
        sb.classList.toggle("open", open);
        $("#scrim").classList.toggle("on", open);
        document.body.classList.toggle("noscroll", open);
        $(".main").inert = open;
        if (open) ($("#nav a[aria-current]") || $("#nav a")).focus();
    } else {
        $(".app").classList.toggle("collapsed", !open);
        try { localStorage.setItem("webrecon-nav", open ? "open" : "closed"); } catch { /* storage unavailable */ }
    }
    $("#menuBtn").setAttribute("aria-expanded", String(open));
}

function initNav() {
    $("#sidebar").classList.remove("open");
    $("#scrim").classList.remove("on");
    document.body.classList.remove("noscroll");
    $(".main").inert = false;
    if (mq.matches) {
        $(".app").classList.remove("collapsed");
        $("#menuBtn").setAttribute("aria-expanded", "false");
        return;
    }
    let stored = null;
    try { stored = localStorage.getItem("webrecon-nav"); } catch { /* storage unavailable */ }
    $(".app").classList.toggle("collapsed", stored === "closed");
    $("#menuBtn").setAttribute("aria-expanded", String(stored !== "closed"));
}

mq.addEventListener("change", initNav);
document.addEventListener("keydown", (e) => {
    if (e.key === "Escape" && mq.matches && navOpen()) { setNav(false); $("#menuBtn").focus(); }
});

document.addEventListener("click", (e) => {
    if (e.target.closest(".skip")) {
        e.preventDefault();
        $("#main").focus();
        return;
    }
    const run = e.target.closest("[data-run]");
    if (run && !run.disabled) { ACTIONS[run.dataset.run](); return; }

    if (e.target.closest("#sidebar a") && mq.matches && navOpen()) {
        setNav(false);
        $("#main").focus({ preventScroll: true });
    }
    const go = e.target.closest("[data-goto]");
    if (go) { location.hash = go.dataset.goto; return; }

    if (e.target.closest("[data-toggle-all]")) {
        const btn = e.target.closest("[data-toggle-all]");
        const items = $$(".tabpane.on .finding:not(.hidden)");
        const open = items.some((d) => !d.open);
        items.forEach((d) => { d.open = open; });
        btn.textContent = open ? "Collapse all" : "Expand all";
        return;
    }
    if (e.target.closest("[data-clear-filters]")) {
        ui.q.findings = ""; ui.sev.clear(); ui.status = "";
        renderFindings(); applyFilters();
        $('[data-filter="findings"]').focus();
        return;
    }

    const tab = e.target.closest("[data-tab]");
    if (tab) {
        ui.findTab = tab.dataset.tab;
        renderFindings();
        applyFilters();
        $(".tab.on").focus();
        return;
    }

    const sev = e.target.closest("button[data-sev]");
    if (sev) {
        const s = sev.dataset.sev;
        ui.sev.has(s) ? ui.sev.delete(s) : ui.sev.add(s);
        sev.classList.toggle("on", ui.sev.has(s));
        sev.setAttribute("aria-pressed", String(ui.sev.has(s)));
        applyFilters();
        return;
    }
    const histRefresh = e.target.closest("[data-history-refresh]");
    if (histRefresh) { fetchHistory(true); return; }
    const histSelect = e.target.closest("[data-history-select]");
    if (histSelect) { selectHistory(histSelect.dataset.historySelect); return; }
    const histPage = e.target.closest("[data-history-page]");
    if (histPage) {
        const h = state.history;
        if (histPage.dataset.historyPage === "prev" && h.offset > 0) h.offset = Math.max(0, h.offset - h.limit);
        if (histPage.dataset.historyPage === "next" && h.offset + h.items.length < h.total) h.offset += h.limit;
        fetchHistory();
        return;
    }
    if (e.target.closest("#menuBtn")) setNav(!navOpen());
    else if (e.target.closest("#scrim")) { setNav(false); $("#menuBtn").focus(); }
});

document.addEventListener("input", (e) => {
    const f = e.target.closest("[data-filter]");
    if (f) { ui.q[f.dataset.filter] = f.value; applyFilters(); }
});

document.addEventListener("change", (e) => {
    if (e.target.matches("[data-filter-status]")) { ui.status = e.target.value; applyFilters(); }
});

$("#target").addEventListener("keydown", (e) => { if (e.key === "Enter") runAll(); });
window.addEventListener("hashchange", route);

// ---------- boot ----------
initNav();
renderAll();
route();
fetchAssessment();
})();
