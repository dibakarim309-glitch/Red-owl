from flask import Flask, jsonify, request, Response
from workers import wsgi, WorkerEntrypoint, env as worker_env
from pyodide.ffi import run_sync

from red_owl_phishing import inspect_url as inspect
from red_owl_payments import intasend_request

app = Flask(__name__)

@app.after_request
def security_headers(response):
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Cache-Control"] = "no-store"
    return response

@app.get("/api/status")
def status():
    return jsonify({
        "name": "RED OWL",
        "version": "3.0",
        "status": "operational",
        "mode": "defensive",
        "platform": "Cloudflare Workers"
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
                "status": "unavailable",
                "description": "Local-only monitoring is not available in the cloud"
            },
            {
                "name": "File Protection",
                "status": "planned",
                "description": "Defensive file scanning"
            },
            {
                "name": "Website Audit",
                "status": "disabled",
                "description": "Disabled on the public deployment"
            }
        ]
    })

@app.get("/api/database-health")
def database_health():
    try:
        db = request.environ["workers.env"].DB

        result = run_sync(
            db.prepare("""
                SELECT COUNT(*) AS table_count
                FROM sqlite_master
                WHERE type = 'table'
                AND name IN (?, ?, ?)
            """).bind("customers", "subscriptions", "payments").first("table_count")
        )

        count = int(result)

        return jsonify({
            "database": "connected",
            "expected_tables": 3,
            "found_tables": count,
            "healthy": count == 3
        })

    except Exception:
        app.logger.exception("D1 database health check failed")
        return jsonify({
            "database": "unavailable",
            "error": "Database health check failed"
        }), 503


@app.post("/api/website-audit")
def website_audit():
    return jsonify({
        "error": "Website Audit is disabled on the public demo."
    }), 503

@app.post("/api/inspect-url")
def inspect_endpoint():
    if not request.is_json:
        return jsonify({"error": "JSON request required"}), 415

    data = request.get_json(silent=True) or {}
    url = data.get("url")

    if not isinstance(url, str) or not url.strip():
        return jsonify({"error": "A URL is required"}), 400

    if len(url) > 2048:
        return jsonify({"error": "URL is too long"}), 400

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

@app.get("/api/payment-health")
def payment_health():
    stage = "get_environment"
    try:
        env = app.config.get("WORKERS_ENV")
        if env is None:
            raise RuntimeError("Worker environment unavailable")

        stage = "inspect_environment_type"
        env_type = type(env).__name__

        def configured(name):
            value = app.config.get(name)
            return isinstance(value, str) and bool(value.strip())

        stage = "check_publishable_key"
        publishable = configured("INTASEND_PUBLISHABLE_KEY")

        stage = "check_secret_key"
        secret = configured("INTASEND_SECRET_KEY")

        stage = "check_webhook_challenge"
        challenge = configured("INTASEND_WEBHOOK_CHALLENGE")

        return jsonify({
            "payment_module": "loaded",
            "environment_type": env_type,
            "available_payment_names": [
                name for name in dir(env)
                if "INTASEND" in name.upper()
            ],
            "publishable_key_configured": publishable,
            "secret_key_configured": secret,
            "webhook_challenge_configured": challenge
        })
    except Exception as exc:
        app.logger.exception("Payment configuration check failed")
        return jsonify({
            "payment_module": "unavailable",
            "error_type": type(exc).__name__,
            "stage": stage
        }), 503


@app.get("/")
@app.get("/<path:path>")
def frontend(path=""):
    assets = request.environ["workers.env"].ASSETS
    asset_response = run_sync(
        assets.fetch(f"https://assets.local/{path}")
    )
    body = run_sync(asset_response.bytes())

    return Response(
        body,
        status=asset_response.status,
        headers=asset_response.headers
    )

class Default(WorkerEntrypoint):
    async def fetch(self, request):
        for name in (
            "INTASEND_PUBLISHABLE_KEY",
            "INTASEND_SECRET_KEY",
            "INTASEND_WEBHOOK_CHALLENGE",
        ):
            try:
                app.config[name] = getattr(worker_env, name)
            except Exception:
                app.config[name] = None

        app.config["WORKERS_ENV"] = self.env
        return await wsgi.fetch(app, request, self.env)
