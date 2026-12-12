from flask import Flask, jsonify, request, send_from_directory
from pathlib import Path
import sys

BASE = Path(__file__).resolve().parent

app = Flask(__name__)

# Local defensive API only.
@app.after_request
def security_headers(response):
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Cache-Control"] = "no-store"
    return response

@app.get("/")
def dashboard():
    return send_from_directory(BASE / "apps" / "dashboard", "index.html")

@app.get("/api/status")
def status():
    return jsonify({
        "name": "RED OWL",
        "version": "3.0",
        "status": "operational",
        "mode": "defensive",
        "python": sys.version.split()[0]
    })

@app.get("/api/modules")
def modules():
    return jsonify({
        "modules": [
            {
                "name": "Link Defence",
                "status": "available",
                "description": "Offline phishing URL inspection"
            },
            {
                "name": "System Monitor",
                "status": "available",
                "description": "Read-only local process monitoring"
            },
            {
                "name": "File Protection",
                "status": "planned",
                "description": "Defensive file scanning"
            },
            {
                "name": "Website Audit",
                "status": "available",
                "description": "Authorized website security checks"
            }
        ]
    })


@app.post("/api/website-audit")
def website_audit():
    if not request.is_json:
        return jsonify({"error": "JSON required"}), 415

    data = request.get_json(silent=True) or {}
    url = data.get("url")

    if not isinstance(url, str) or not url.strip():
        return jsonify({"error": "HTTPS URL required"}), 400

    try:
        from website.red_owl_audit import audit_website
        result = audit_website(url)
        return jsonify(result)
    except ValueError as error:
        return jsonify({"error": str(error)}), 400
    except RuntimeError as error:
        return jsonify({"error": str(error)}), 502

@app.post("/api/inspect-url")
def inspect_url():
    if not request.is_json:
        return jsonify({"error": "JSON request required"}), 415

    data = request.get_json(silent=True) or {}
    url = data.get("url")

    if not isinstance(url, str) or not url.strip():
        return jsonify({"error": "A URL is required"}), 400

    if len(url) > 2048:
        return jsonify({"error": "URL is too long"}), 400

    phishing_dir = BASE / "phishing"
    sys.path.insert(0, str(phishing_dir))

    try:
        from red_owl_phishing import inspect_url as inspect
        findings, score, host = inspect(url)

        if score >= 50:
            verdict = "HIGH RISK"
        elif score >= 20:
            verdict = "CAUTION"
        else:
            verdict = "NO OBVIOUS STRUCTURAL WARNING"

        return jsonify({
            "domain": host or "Invalid",
            "score": score,
            "verdict": verdict,
            "findings": findings,
            "disclaimer": "Heuristic inspection only; not proof of safety."
        })
    except Exception:
        app.logger.exception("URL inspection failed")
        return jsonify({"error": "Inspection failed"}), 500

if __name__ == "__main__":
    app.run(
        host="127.0.0.1",
        port=5000,
        debug=False
    )
