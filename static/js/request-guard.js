/* ==========================================================
 * WEBRECON — REQUEST SEQUENCING
 *
 * The dashboard runs several asynchronous requests at once. A response that
 * arrives after a newer one, or after the active assessment changed, must not
 * be allowed to replace the newer state.
 *
 * A token is taken before a request starts and checked when its response
 * arrives. It stays current while:
 *   (a) no newer request exists for the same key, and
 *   (b) for evidence-bearing requests, the active assessment epoch has not
 *       changed since the request started.
 *
 * The module has no DOM dependencies so the sequencing rules can be tested
 * directly with `node --test`.
 * ========================================================== */

(function (root, factory) {
    "use strict";

    const api = factory();

    if (typeof module === "object" && module.exports) {
        module.exports = api;
    }

    if (root) {
        root.WebReconRequests = api;
    }
})(typeof globalThis !== "undefined" ? globalThis : this, function () {
    "use strict";

    function createGuard() {
        let epoch = 0;
        const sequences = Object.create(null);

        return {
            /** Reserve the next slot for a request key. */
            start(key) {
                if (typeof key !== "string" || !key) {
                    throw new TypeError("A request key is required.");
                }

                sequences[key] = (sequences[key] || 0) + 1;

                return { key, seq: sequences[key], epoch };
            },

            /**
             * Whether a token still describes the newest request for its key.
             * Pass { identity: false } to ignore assessment changes for
             * requests that carry no assessment evidence.
             */
            isCurrent(token, options) {
                const checkIdentity = !options || options.identity !== false;

                if (!token || typeof token.key !== "string") {
                    return false;
                }

                if (token.seq !== sequences[token.key]) {
                    return false;
                }

                return checkIdentity ? token.epoch === epoch : true;
            },

            /** Mark the start of a new assessment identity. */
            advance() {
                epoch += 1;
                return epoch;
            },

            /** Current epoch and per-key counters, for diagnostics. */
            snapshot() {
                return { epoch, sequences: Object.assign({}, sequences) };
            }
        };
    }

    return { createGuard };
});
