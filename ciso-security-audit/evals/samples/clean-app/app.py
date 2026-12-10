from flask import Flask, request, jsonify, abort
from markupsafe import escape
import sqlite3

app = Flask(__name__)

@app.route("/orders/<int:order_id>")
def get_order(order_id: int):
    current_user_id = getattr(request, "user_id", None)
    if not current_user_id:
        abort(401)
    conn = sqlite3.connect("app.db")
    row = conn.execute(
        "SELECT id, item FROM orders WHERE id = ? AND user_id = ?",
        (order_id, current_user_id),
    ).fetchone()
    if not row:
        abort(404)
    return jsonify({"id": row[0], "item": escape(row[1])})
