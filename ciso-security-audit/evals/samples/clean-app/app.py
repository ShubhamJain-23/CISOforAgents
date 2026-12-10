import os
import sqlite3
import time
from collections import defaultdict
from flask import Flask, abort, jsonify, request, session
from markupsafe import escape

app = Flask(__name__)
app.config.update(
    SECRET_KEY=os.environ["SECRET_KEY"],
    DEBUG=False,
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SECURE=True,
    SESSION_COOKIE_SAMESITE="Strict",
)

_RATE_BUCKETS: dict[str, list[float]] = defaultdict(list)


@app.before_request
def enforce_rate_limit():
    now = time.monotonic()
    ip = request.remote_addr or "unknown"
    _RATE_BUCKETS[ip] = [t for t in _RATE_BUCKETS[ip] if now - t < 60.0]
    if len(_RATE_BUCKETS[ip]) >= 60:
        abort(429)
    _RATE_BUCKETS[ip].append(now)


@app.after_request
def add_security_headers(resp):
    resp.headers["Strict-Transport-Security"] = "max-age=63072000; includeSubDomains"
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["X-Frame-Options"] = "DENY"
    resp.headers["Content-Security-Policy"] = "default-src 'self'"
    return resp


@app.route("/orders/<int:order_id>")
def get_order(order_id: int):
    current_user_id = session.get("user_id")
    if not current_user_id:
        abort(401)
    with sqlite3.connect("app.db") as conn:
        row = conn.execute(
            "SELECT id, item FROM orders WHERE id = ? AND user_id = ?",
            (order_id, current_user_id),
        ).fetchone()
    if not row:
        abort(404)
    return jsonify({"id": row[0], "item": escape(row[1])})
