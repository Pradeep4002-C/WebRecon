"use strict";

const fs = require("node:fs");
const path = require("node:path");
const vm = require("node:vm");

const source = (name) => fs.readFileSync(path.join(__dirname, "../../static/js", name), "utf8");

function deferred() {
    let resolve, reject;
    const promise = new Promise((yes, no) => { resolve = yes; reject = no; });
    return { promise, resolve, reject };
}

function response(data, { status = 200, headers = {}, blob = null } = {}) {
    const keys = Object.fromEntries(Object.entries(headers).map(([key, value]) => [key.toLowerCase(), value]));
    return {
        ok: status >= 200 && status < 300,
        status,
        headers: { get: (key) => keys[key.toLowerCase()] ?? null },
        json: async () => {
            if (data instanceof Error) throw data;
            return data;
        },
        blob: async () => blob
    };
}

function dashboard({ appSource = source("app.js"), hash = "" } = {}) {
    const pending = [], downloads = [], elements = new Map(), events = new Map();
    const element = () => ({
        classList: { toggle() {}, add() {}, remove() {}, contains() { return false; } },
        setAttribute() {}, addEventListener() {}, appendChild() {}, remove() {}, querySelector: get,
        click() { downloads.push(this.download); }, children: [], innerHTML: "", textContent: "", value: "127.0.0.1"
    });
    function get(selector) {
        if (!elements.has(selector)) elements.set(selector, element());
        return elements.get(selector);
    }
    const document = {
        body: element(), createElement: element, querySelector: get,
        querySelectorAll: () => [], addEventListener: (key, callback) => events.set(key, callback)
    };
    get("#statusPill").querySelector = get;
    const window = {
        matchMedia: () => ({ matches: false, addEventListener() {} }),
        addEventListener() {}, scrollTo() {}
    };
    const context = vm.createContext({
        window, document, location: { hash }, SyntaxError, setTimeout() {},
        URL: { createObjectURL: () => "blob:fixture", revokeObjectURL() {} },
        fetch(url, options) {
            const request = { url, options, ...deferred() };
            pending.push(request);
            return request.promise;
        }
    });
    vm.runInContext(source("request-guard.js"), context);
    window.WebReconRequests = context.WebReconRequests;
    vm.runInContext(appSource, context);

    function click(selector, dataset = {}) {
        events.get("click")({ target: { closest: (key) => key === selector ? { dataset } : null } });
    }
    return { pending, downloads, get, click, html: (view) => get("#view-" + view).innerHTML,
        action: (key) => click("[data-run]", { run: key }),
        select: (id) => click("[data-history-select]", { historySelect: id }) };
}

const settle = () => new Promise((resolve) => setImmediate(resolve));

module.exports = { dashboard, deferred, response, settle };
