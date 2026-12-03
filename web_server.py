"""
QuMail Web Server — enterprise-hardened with global error handlers,
request logging, payload size limits, and graceful shutdown.
"""

import os
import sys
import signal
import logging

# Ensure project root is on Python path
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from flask import Flask, request, jsonify, send_from_directory

from app.controller import QuMailController
from app.stats_tracker import get_stats
from email_client.imap_client import IMAPClient
from config.settings import FLASK_HOST, FLASK_PORT
from config.logger import get_logger

log = get_logger("web_server")

app = Flask(__name__, static_folder="web", static_url_path="/static")

# ── Request size limit (1 MB max) ─────────────────────────────────────────────
app.config["MAX_CONTENT_LENGTH"] = 1 * 1024 * 1024   # 1 MB

# ── Request logging ───────────────────────────────────────────────────────────
@app.before_request
def _log_request():
    log.info("→ %s %s  content_type=%s  size=%s",
             request.method, request.path,
             request.content_type,
             request.content_length or 0)

@app.after_request
def _log_response(response):
    log.info("← %s %s  status=%d", request.method, request.path, response.status_code)
    response.headers["Access-Control-Allow-Origin"] = "*"
    response.headers["Access-Control-Allow-Headers"] = "Content-Type"
    response.headers["Access-Control-Allow-Methods"] = "GET, POST, OPTIONS"
    return response

# ── Global error handlers ─────────────────────────────────────────────────────
@app.errorhandler(400)
def bad_request(e):
    log.warning("400 Bad Request: %s", str(e))
    return jsonify({"success": False, "error": "Bad request", "code": 400}), 400

@app.errorhandler(404)
def not_found(e):
    return jsonify({"success": False, "error": "Not found", "code": 404}), 404

@app.errorhandler(405)
def method_not_allowed(e):
    return jsonify({"success": False, "error": "Method not allowed", "code": 405}), 405

@app.errorhandler(413)
def payload_too_large(e):
    log.warning("413 Payload Too Large from %s", request.remote_addr)
    return jsonify({
        "success": False,
        "error": "Request body exceeds the 1 MB limit.",
        "code": 413,
    }), 413

@app.errorhandler(500)
def internal_error(e):
    log.error("500 Internal Server Error: %s", str(e))
    return jsonify({
        "success": False,
        "error": "An internal server error occurred.",
        "code": 500,
    }), 500


def _require_json():
    """Return an error response if the request is not JSON, else None."""
    if not request.is_json:
        return jsonify({
            "success": False,
            "message": "Content-Type must be application/json",
        }), 415
    return None


controller = QuMailController()

# ── Static Files ──────────────────────────────────────────────────────────────
@app.route("/")
def index():
    return send_from_directory("web", "index.html")

@app.route("/static/<path:filename>")
def static_files(filename):
    return send_from_directory("web", filename)

# ── Key Manager API ───────────────────────────────────────────────────────────
@app.route("/api/v1/km/status", methods=["GET"])
def km_status():
    status = controller.km_status()
    # Return 503 if pool is completely empty
    if status.get("available_keys", 1) == 0:
        log.critical("Key pool is empty — returning 503 for KM status")
        return jsonify({**status, "status": "pool_empty"}), 503
    return jsonify(status)

@app.route("/api/v1/km/replenish", methods=["POST"])
def km_replenish():
    from km_client.etsi_qkd_client import ETSIQKDClient
    client = ETSIQKDClient()
    result = client.replenish_keys(20)
    log.info("Key pool replenished via API — added=%d", result.get("added", 0))
    return jsonify(result)

# ── Send Email ────────────────────────────────────────────────────────────────
@app.route("/api/v1/send", methods=["POST"])
def send_email():
    err = _require_json()
    if err:
        return err

    data = request.get_json(silent=True)
    if not data:
        return jsonify({"success": False, "message": "No JSON body provided"}), 400

    required = ["sender_email", "app_password", "recipient", "subject", "message"]
    for field in required:
        if not data.get(field, "").strip():
            return jsonify({"success": False, "message": f"Missing required field: {field}"}), 400

    result = controller.send_secure_email(
        sender_email=data["sender_email"].strip(),
        app_password=data["app_password"].strip(),
        recipient=data["recipient"].strip(),
        subject=data["subject"].strip(),
        message=data["message"].strip(),
        security_level=data.get("security_level", "QUANTUM_AES"),
    )
    get_stats().record_send(result.get("success", False), result.get("message", ""))
    return jsonify(result)

# ── Decrypt Email ─────────────────────────────────────────────────────────────
@app.route("/api/v1/decrypt", methods=["POST"])
def decrypt_email():
    err = _require_json()
    if err:
        return err

    data = request.get_json(silent=True)
    if not data:
        return jsonify({"success": False, "message": "No JSON body"}), 400

    email_body = data.get("email_body", "").strip()
    key_hex = data.get("key_hex", "").strip()

    if not email_body or not key_hex:
        return jsonify({
            "success": False,
            "message": "Both 'email_body' and 'key_hex' are required.",
        }), 400

    imap = IMAPClient("", "")
    result = imap.decrypt_email(email_body, key_hex)
    get_stats().record_decrypt(result.get("success", False), result.get("message", ""))
    return jsonify(result)

# ── Fetch Inbox ───────────────────────────────────────────────────────────────
@app.route("/api/v1/inbox", methods=["POST"])
def fetch_inbox():
    err = _require_json()
    if err:
        return err

    data = request.get_json(silent=True)
    if not data:
        return jsonify({"success": False, "message": "No JSON body", "emails": []}), 400

    email_addr = data.get("email", "").strip()
    app_password = data.get("app_password", "").strip()

    if not email_addr or not app_password:
        return jsonify({
            "success": False,
            "message": "Both 'email' and 'app_password' are required.",
            "emails": [],
        }), 400

    imap = IMAPClient(email_addr, app_password)
    result = imap.fetch_inbox(limit=15)
    return jsonify(result)

# ── Stats / Dashboard ─────────────────────────────────────────────────────────
@app.route("/api/v1/stats", methods=["GET"])
def get_error_stats():
    return jsonify(get_stats().snapshot())

# ── Graceful Shutdown ─────────────────────────────────────────────────────────
def _shutdown_handler(signum, frame):
    sig_name = "SIGINT" if signum == signal.SIGINT else "SIGTERM"
    log.critical("Received %s — initiating graceful shutdown…", sig_name)
    # Flush all log handlers
    for handler in logging.getLogger("qumail").handlers:
        handler.flush()
    log.info("QuMail server shut down cleanly.")
    sys.exit(0)

signal.signal(signal.SIGINT, _shutdown_handler)
try:
    signal.signal(signal.SIGTERM, _shutdown_handler)
except (OSError, ValueError):
    pass   # SIGTERM may not be available on all platforms

# ── Run ───────────────────────────────────────────────────────────────────────
if __name__ == "__main__":
    log.info("=" * 60)
    log.info("QuMail Web Server Starting — v1.0")
    log.info("=" * 60)
    log.info("Web Interface:   http://%s:%s", FLASK_HOST, FLASK_PORT)
    log.info("Key Manager API: http://%s:%s/api/v1/km/status", FLASK_HOST, FLASK_PORT)
    log.info("=" * 60)

    app.run(host=FLASK_HOST, port=FLASK_PORT, debug=False)
