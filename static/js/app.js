// ==========================================
// WEBRECON - FRONTEND CONTROLLER
// ==========================================

const scanBtn = document.getElementById("scanBtn");
const targetInput = document.getElementById("target");
const results = document.getElementById("results");

const captureBtn = document.getElementById("captureBtn");
const trafficResults = document.getElementById("trafficResults");

const analyzeTlsBtn = document.getElementById("analyzeTlsBtn");
const tlsResults = document.getElementById("tlsResults");

const generateReportBtn = document.getElementById("generateReportBtn");
const reportResults = document.getElementById("reportResults");


// ==========================================
// HELPER: ESCAPE HTML
// ==========================================

function escapeHTML(value) {
    return String(value ?? "").replace(/[&<>"']/g, char => ({
        "&": "&amp;",
        "<": "&lt;",
        ">": "&gt;",
        '"': "&quot;",
        "'": "&#039;"
    })[char]);
}


// ==========================================
// 1. NMAP SCAN
// ==========================================

scanBtn.addEventListener("click", async () => {

    const target = targetInput.value.trim() || "127.0.0.1";

    scanBtn.disabled = true;
    scanBtn.textContent = "Scanning...";

    results.innerHTML = `
        <div class="p-4 text-sm text-blue-300">
            🔎 Scanning target. Please wait...
        </div>
    `;

    try {

        const response = await fetch("/api/scan", {
            method: "POST",
            headers: {
                "Content-Type": "application/json"
            },
            body: JSON.stringify({ target })
        });

        const data = await response.json();

        if (!data.success) {
            throw new Error(data.error || "Scan failed.");
        }

        results.innerHTML = `
            <div class="mt-4 rounded-xl bg-slate-900 p-4">
                <div class="mb-3 text-sm font-semibold text-green-400">
                    ✅ Scan completed
                </div>

                <pre class="overflow-x-auto whitespace-pre-wrap text-xs text-slate-200">${escapeHTML(data.output)}</pre>
            </div>
        `;

    } catch (error) {

        results.innerHTML = `
            <div class="mt-4 rounded-xl bg-red-950/40 p-4 text-sm text-red-300">
                ❌ ${escapeHTML(error.message)}
            </div>
        `;

    } finally {

        scanBtn.disabled = false;
        scanBtn.textContent = "Start Scan";
    }
});


// ==========================================
// 2. COMPACT STATISTIC CARD
// ==========================================

function createStatCard(title, value, icon) {

    return `
        <div class="rounded-xl border border-slate-700 bg-slate-900 p-3">
            <div class="text-xs text-slate-400">
                ${icon} ${title}
            </div>

            <div class="mt-1 break-words text-lg font-bold text-white">
                ${escapeHTML(value)}
            </div>
        </div>
    `;
}


// ==========================================
// 3. EXPANDABLE SECTION
// ==========================================

function createSection(title, content, count = "") {

    return `
        <details class="rounded-xl border border-slate-700 bg-slate-900">
            <summary class="flex cursor-pointer list-none items-center justify-between p-4 text-sm font-semibold text-slate-200">
                <span>${title}</span>
                <span class="text-xs text-slate-400">${escapeHTML(count)}　⌄</span>
            </summary>

            <div class="border-t border-slate-700 p-4">
                ${content}
            </div>
        </details>
    `;
}


// ==========================================
// 4. CREATE LIST
// ==========================================

function createList(items, emptyMessage) {

    if (!items || items.length === 0) {
        return `
            <p class="text-xs text-slate-500">
                ${escapeHTML(emptyMessage)}
            </p>
        `;
    }

    return `
        <div class="space-y-2">
            ${items.map(item => `
                <div class="rounded-lg bg-slate-800 p-3 text-xs text-slate-300 break-all">
                    ${escapeHTML(item)}
                </div>
            `).join("")}
        </div>
    `;
}


// ==========================================
// 5. PACKET TABLE
// ==========================================

function createPacketTable(packets) {

    if (!packets || packets.length === 0) {
        return `<p class="text-xs text-slate-500">No packets captured.</p>`;
    }

    const visiblePackets = packets.slice(0, 20);

    return `
        <p class="mb-3 text-xs text-slate-400">
            Showing ${visiblePackets.length} of ${packets.length} packets.
        </p>

        <div class="overflow-x-auto">
            <table class="w-full text-left text-xs">
                <thead class="border-b border-slate-700 text-slate-400">
                    <tr>
                        <th class="p-2">No.</th>
                        <th class="p-2">Source</th>
                        <th class="p-2">Destination</th>
                        <th class="p-2">Protocol</th>
                        <th class="p-2">Info</th>
                    </tr>
                </thead>

                <tbody>
                    ${visiblePackets.map(packet => `
                        <tr class="border-b border-slate-800 text-slate-300">
                            <td class="p-2">${escapeHTML(packet.number)}</td>
                            <td class="p-2">${escapeHTML(packet.source)}</td>
                            <td class="p-2">${escapeHTML(packet.destination)}</td>
                            <td class="p-2">${escapeHTML(packet.protocol)}</td>
                            <td class="p-2">${escapeHTML(packet.info)}</td>
                        </tr>
                    `).join("")}
                </tbody>
            </table>
        </div>
    `;
}


// ==========================================
// 6. TRAFFIC CAPTURE
// ==========================================

captureBtn.addEventListener("click", async () => {

    captureBtn.disabled = true;
    captureBtn.textContent = "Capturing...";

    trafficResults.innerHTML = `
        <div class="rounded-xl bg-slate-900 p-4 text-sm text-blue-300">
            📡 Capturing and analysing network traffic...
        </div>
    `;

    try {

        const response = await fetch("/api/traffic", {
            method: "POST"
        });

        const data = await response.json();

        if (!data.success && !data.packet_count) {
            throw new Error(data.error || "Traffic capture failed.");
        }

        const counts = data.protocol_counts || {};

        const dnsQueries = data.dns_queries || [];
        const dnsResponses = data.dns_responses || [];

        const httpRequests = data.http_requests || [];
        const httpResponses = data.http_responses || [];

        const packets = data.packets || [];

        const statistics = `
            <div class="grid grid-cols-2 gap-3 sm:grid-cols-5">
                ${createStatCard("Packets", data.packet_count || 0, "📦")}
                ${createStatCard("DNS", counts.DNS || 0, "🔎")}
                ${createStatCard("TCP", counts.TCP || 0, "🔗")}
                ${createStatCard("HTTP", counts.HTTP || 0, "🌐")}
                ${createStatCard("HTTPS", counts.HTTPS || 0, "🔒")}
            </div>
        `;

        const dnsContent = `
            <h4 class="mb-2 text-xs font-semibold text-blue-300">
                DNS Queries
            </h4>

            ${createList(dnsQueries, "No DNS queries found.")}

            <h4 class="mb-2 mt-4 text-xs font-semibold text-green-300">
                DNS Responses
            </h4>

            ${createList(dnsResponses, "No DNS responses found.")}
        `;

        const httpContent = `
            <h4 class="mb-2 text-xs font-semibold text-blue-300">
                HTTP Requests
            </h4>

            ${createList(httpRequests, "No HTTP requests found.")}

            <h4 class="mb-2 mt-4 text-xs font-semibold text-green-300">
                HTTP Responses
            </h4>

            ${createList(httpResponses, "No HTTP responses found.")}
        `;

        const rawContent = `
            <pre class="max-h-72 overflow-auto whitespace-pre-wrap break-all text-xs text-slate-300">${escapeHTML(data.output || "No raw output available.")}</pre>
        `;

        trafficResults.innerHTML = `
            <div class="space-y-4">

                ${statistics}

                <div class="space-y-3">

                    ${createSection(
                        "🔎 DNS Analysis",
                        dnsContent,
                        dnsQueries.length + dnsResponses.length
                    )}

                    ${createSection(
                        "🌐 HTTP Analysis",
                        httpContent,
                        httpRequests.length + httpResponses.length
                    )}

                    ${createSection(
                        "📋 Captured Packets",
                        createPacketTable(packets),
                        packets.length
                    )}

                    ${createSection(
                        "🧾 Raw Capture",
                        rawContent
                    )}

                </div>

            </div>
        `;

    } catch (error) {

        trafficResults.innerHTML = `
            <div class="rounded-xl bg-red-950/40 p-4 text-sm text-red-300">
                ❌ ${escapeHTML(error.message)}
            </div>
        `;

    } finally {

        captureBtn.disabled = false;
        captureBtn.textContent = "Capture Traffic";
    }
});


// ==========================================
// 7. TLS PROTOCOL COMPATIBILITY DISPLAY
// ==========================================

function createProtocolTests(protocolTests) {

    if (!protocolTests || protocolTests.length === 0) {
        return `
            <p class="text-xs text-slate-500">
                No protocol compatibility results available.
            </p>
        `;
    }

    return `
        <div class="grid grid-cols-1 gap-3 sm:grid-cols-2">

            ${protocolTests.map(test => {

                const supported = test.supported;

                return `
                    <div class="rounded-xl border ${
                        supported
                            ? "border-green-500/30 bg-green-950/20"
                            : "border-red-500/30 bg-red-950/20"
                    } p-4">

                        <div class="flex items-center justify-between gap-2">

                            <p class="font-semibold text-white">
                                ${escapeHTML(test.version)}
                            </p>

                            <span class="rounded-lg px-2 py-1 text-xs font-semibold ${
                                supported
                                    ? "bg-green-500/20 text-green-300"
                                    : "bg-red-500/20 text-red-300"
                            }">
                                ${supported ? "SUPPORTED" : "NOT SUPPORTED"}
                            </span>

                        </div>

                        <p class="mt-3 text-xs text-slate-400">
                            Negotiated Protocol
                        </p>

                        <p class="mt-1 text-sm text-white">
                            ${escapeHTML(test.protocol || "Not available")}
                        </p>

                        <p class="mt-3 text-xs text-slate-400">
                            Cipher Suite
                        </p>

                        <p class="mt-1 break-all text-xs text-purple-300">
                            ${escapeHTML(test.cipher || "Not available")}
                        </p>

                    </div>
                `;

            }).join("")}

        </div>
    `;
}


// ==========================================
// 8. TLS SECURITY ANALYSIS
// ==========================================

analyzeTlsBtn.addEventListener("click", async () => {

    analyzeTlsBtn.disabled = true;
    analyzeTlsBtn.textContent = "Analyzing...";

    tlsResults.innerHTML = `
        <div class="rounded-xl bg-slate-900 p-4 text-sm text-purple-300">
            🔐 Inspecting certificate and TLS connection using OpenSSL...
        </div>
    `;

    try {

        const response = await fetch("/api/tls", {
            method: "POST"
        });

        const data = await response.json();

        if (!response.ok || !data.success) {
            throw new Error(data.error || "TLS analysis failed.");
        }

        const cert = data.certificate;
        const connection = data.connection;
        const protocolTests = data.protocol_tests || [];

        const findings = [];

        if (cert.self_signed) {
            findings.push({
                level: "warning",
                title: "Self-signed certificate",
                description: "The certificate is self-signed and is not trusted by default by external clients."
            });
        }

        if (cert.certificate_authority === "TRUE") {
            findings.push({
                level: "warning",
                title: "CA:TRUE detected",
                description: "A server certificate should normally have CA:FALSE."
            });
        }

        if (Number(cert.public_key_bits) < 2048) {
            findings.push({
                level: "danger",
                title: "Weak public key",
                description: "The RSA public key is smaller than 2048 bits."
            });
        }

        if (!connection.connected) {
            findings.push({
                level: "danger",
                title: "TLS connection failed",
                description: "Could not establish a TLS connection with the server."
            });
        }

        protocolTests.forEach(test => {

            if (!test.supported) {
                findings.push({
                    level: "warning",
                    title: `${test.version} is not supported`,
                    description: `The server did not successfully negotiate ${test.version}.`
                });
            }

        });

        if (findings.length === 0) {
            findings.push({
                level: "success",
                title: "No basic configuration warnings detected",
                description: "The checks implemented by this dashboard did not identify any of the listed issues."
            });
        }

        const certificateContent = `
            <div class="grid grid-cols-1 gap-3 sm:grid-cols-2">

                ${createStatCard("Subject", cert.subject, "👤")}
                ${createStatCard("Issuer", cert.issuer, "🏢")}
                ${createStatCard("Public Key", cert.public_key_bits + " bits", "🔑")}
                ${createStatCard("Signature", cert.signature_algorithm, "✍️")}
                ${createStatCard("Valid From", cert.valid_from, "📅")}
                ${createStatCard("Valid Until", cert.valid_until, "⏳")}
                ${createStatCard("Self Signed", cert.self_signed ? "Yes" : "No", "📜")}
                ${createStatCard("CA Status", "CA:" + cert.certificate_authority, "🛡️")}

            </div>

            <div class="mt-3 rounded-xl border border-slate-700 bg-slate-900 p-4">
                <p class="text-xs text-slate-400">Subject Alternative Name</p>
                <p class="mt-2 break-all text-sm text-white">
                    ${escapeHTML(cert.subject_alt_name)}
                </p>
            </div>

            <div class="mt-3 rounded-xl border border-slate-700 bg-slate-900 p-4">
                <p class="text-xs text-slate-400">SHA-256 Fingerprint</p>
                <p class="mt-2 break-all text-xs text-purple-300">
                    ${escapeHTML(cert.sha256_fingerprint)}
                </p>
            </div>

            <div class="mt-3 rounded-xl border border-slate-700 bg-slate-900 p-4">
                <p class="text-xs text-slate-400">Serial Number</p>
                <p class="mt-2 break-all text-xs text-slate-300">
                    ${escapeHTML(cert.serial_number)}
                </p>
            </div>
        `;

        const connectionContent = `
            <div class="grid grid-cols-1 gap-3 sm:grid-cols-2">

                ${createStatCard("Host", connection.host, "🌐")}
                ${createStatCard("Port", connection.port, "🔌")}
                ${createStatCard("Protocol", connection.protocol, "🔒")}
                ${createStatCard("Cipher Suite", connection.cipher, "🔐")}

            </div>

            <div class="mt-3 rounded-xl bg-slate-900 p-4">
                <p class="text-xs text-slate-400">Connection Status</p>
                <p class="mt-2 font-semibold ${connection.connected ? "text-green-400" : "text-red-400"}">
                    ${connection.connected ? "✅ Connected successfully" : "❌ Connection failed"}
                </p>
            </div>
        `;

        const findingsContent = `
            <div class="space-y-3">

                ${findings.map(finding => {

                    const styles = {
                        warning: "border-yellow-500/40 bg-yellow-950/30 text-yellow-300",
                        danger: "border-red-500/40 bg-red-950/30 text-red-300",
                        success: "border-green-500/40 bg-green-950/30 text-green-300"
                    };

                    const icons = {
                        warning: "⚠️",
                        danger: "🚨",
                        success: "✅"
                    };

                    return `
                        <div class="rounded-xl border p-4 ${styles[finding.level]}">

                            <p class="font-semibold">
                                ${icons[finding.level]} ${escapeHTML(finding.title)}
                            </p>

                            <p class="mt-2 text-xs opacity-90">
                                ${escapeHTML(finding.description)}
                            </p>

                        </div>
                    `;

                }).join("")}

            </div>
        `;

        tlsResults.innerHTML = `
            <div class="space-y-4">

                <div class="rounded-xl border border-purple-500/30 bg-purple-950/20 p-4">
                    <p class="font-semibold text-purple-300">
                        ✅ TLS Analysis Completed
                    </p>

                    <p class="mt-1 text-xs text-slate-400">
                        OpenSSL successfully inspected the certificate, live connection and protocol compatibility.
                    </p>
                </div>

                ${createSection(
                    "🔐 TLS Protocol Compatibility",
                    createProtocolTests(protocolTests),
                    protocolTests.length
                )}

                ${createSection(
                    "📜 Certificate Information",
                    certificateContent
                )}

                ${createSection(
                    "🔒 Live TLS Connection",
                    connectionContent
                )}

                ${createSection(
                    "⚠️ Security Findings",
                    findingsContent,
                    findings.length
                )}

            </div>
        `;

    } catch (error) {

        tlsResults.innerHTML = `
            <div class="rounded-xl bg-red-950/40 p-4 text-sm text-red-300">
                ❌ ${escapeHTML(error.message)}
            </div>
        `;

    } finally {

        analyzeTlsBtn.disabled = false;
        analyzeTlsBtn.textContent = "🔐 Analyze TLS";
    }
});


// ==========================================
// 9. PDF SECURITY REPORT GENERATION
// ==========================================

generateReportBtn.addEventListener("click", async () => {

    generateReportBtn.disabled = true;
    generateReportBtn.textContent = "Generating PDF...";

    reportResults.innerHTML = `
        <div class="rounded-xl bg-slate-900 p-4 text-sm text-emerald-300">
            📄 Generating your security assessment report...
            <br><br>
            Combining Nmap, TShark and OpenSSL results.
        </div>
    `;

    try {

        // Request the generated PDF from Flask
        const response = await fetch("/api/report", {
            method: "GET"
        });

        // Check whether Flask returned an error
        if (!response.ok) {

            let errorMessage = "PDF generation failed.";

            try {
                const errorData = await response.json();
                errorMessage = errorData.error || errorMessage;
            } catch {
                // Response was not JSON
            }

            throw new Error(errorMessage);
        }

        // Convert the response into a downloadable file
        const pdfBlob = await response.blob();

        // Create a temporary browser URL
        const pdfURL = window.URL.createObjectURL(pdfBlob);

        // Create a temporary download link
        const downloadLink = document.createElement("a");

        downloadLink.href = pdfURL;
        downloadLink.download = "WebRecon_Security_Report.pdf";

        document.body.appendChild(downloadLink);

        // Start the download
        downloadLink.click();

        // Clean up temporary elements
        downloadLink.remove();
        window.URL.revokeObjectURL(pdfURL);

        reportResults.innerHTML = `
            <div class="rounded-xl border border-green-500/30 bg-green-950/20 p-4">

                <p class="font-semibold text-green-400">
                    ✅ Security Report Generated Successfully!
                </p>

                <p class="mt-2 text-sm text-slate-300">
                    Your PDF report has been downloaded.
                </p>

                <p class="mt-2 text-xs text-slate-400">
                    Filename: WebRecon_Security_Report.pdf
                </p>

            </div>
        `;

    } catch (error) {

        reportResults.innerHTML = `
            <div class="rounded-xl border border-red-500/30 bg-red-950/20 p-4">

                <p class="font-semibold text-red-400">
                    ❌ Report Generation Failed
                </p>

                <p class="mt-2 text-sm text-red-300">
                    ${escapeHTML(error.message)}
                </p>

            </div>
        `;

    } finally {

        generateReportBtn.disabled = false;
        generateReportBtn.textContent = "📄 Generate PDF Report";
    }
});
