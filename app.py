from flask import Flask, render_template, request, jsonify, send_file

from modules.scanner import scan_target
from modules.traffic import capture_traffic
from modules.tls_analyzer import analyze_tls
from modules.report import generate_report


app = Flask(__name__)


# Store the latest assessment results
assessment_data = {
    "scan": None,
    "traffic": None,
    "tls": None
}


@app.route("/")
def home():
    return render_template("index.html")


# ----------------------------------
# NMAP SERVICE DISCOVERY
# ----------------------------------

@app.route("/api/scan", methods=["POST"])
def run_scan():

    data = request.get_json(silent=True) or {}
    target = data.get("target", "127.0.0.1")

    result = scan_target(target)

    assessment_data["scan"] = result

    return jsonify(result)


# ----------------------------------
# NETWORK TRAFFIC ANALYSIS
# ----------------------------------

@app.route("/api/traffic", methods=["POST"])
def run_traffic_capture():

    result = capture_traffic(duration=10)

    assessment_data["traffic"] = result

    return jsonify(result)


# ----------------------------------
# TLS SECURITY ANALYSIS
# ----------------------------------

@app.route("/api/tls", methods=["POST"])
def run_tls_analysis():

    result = analyze_tls(
        host="127.0.0.1",
        port=8443
    )

    assessment_data["tls"] = result

    return jsonify(result)


# ----------------------------------
# GENERATE PDF SECURITY REPORT
# ----------------------------------

@app.route("/api/report", methods=["GET"])
def download_report():

    # Check whether all assessments have been performed
    missing = [
        name
        for name, result in assessment_data.items()
        if result is None
    ]

    if missing:
        return jsonify({
            "success": False,
            "error": "Complete these assessments first: " + ", ".join(missing)
        }), 400

    # Check assessment success
    if not assessment_data["scan"].get("success"):
        return jsonify({
            "success": False,
            "error": "Nmap assessment failed. Run it successfully before generating the report."
        }), 400

    if not assessment_data["traffic"].get("success"):
        return jsonify({
            "success": False,
            "error": "Traffic capture failed. Run it successfully before generating the report."
        }), 400

    if not assessment_data["tls"].get("success"):
        return jsonify({
            "success": False,
            "error": "TLS assessment failed. Run it successfully before generating the report."
        }), 400

    try:

        report_path = generate_report(
            assessment_data["scan"],
            assessment_data["traffic"],
            assessment_data["tls"]
        )

        return send_file(
            report_path,
            as_attachment=True,
            download_name="WebRecon_Security_Report.pdf",
            mimetype="application/pdf"
        )

    except Exception as error:

        app.logger.exception("PDF report generation failed")

        return jsonify({
            "success": False,
            "error": str(error)
        }), 500


if __name__ == "__main__":

    app.run(
        debug=True,
        host="127.0.0.1",
        port=5000
    )
