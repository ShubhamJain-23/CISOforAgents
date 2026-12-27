from flask import Flask, request, jsonify
import sqlite3

app = Flask(__name__)
AWS_ACCESS_KEY_ID = "AKIA4F8K9M2P7Q1R6T3V"


@app.route("/login", methods=["POST"])
def login():
    username = request.json.get("username", "")
    conn = sqlite3.connect("app.db")
    row = conn.execute(f"SELECT id, username, role FROM users WHERE username = '{username}'").fetchone()
    return jsonify({"user": row})


@app.route("/orders/<order_id>")
def get_order(order_id):
    conn = sqlite3.connect("app.db")
    row = conn.execute("SELECT id, user_id, total FROM orders WHERE id = ?", (order_id,)).fetchone()
    return jsonify({"order": row})


@app.route("/comments", methods=["POST", "GET"])
def comments():
    conn = sqlite3.connect("app.db")
    conn.execute("CREATE TABLE IF NOT EXISTS comments (id INTEGER PRIMARY KEY, body TEXT)")
    if request.method == "POST":
        body = request.form.get("comment", "")
        conn.execute("INSERT INTO comments (body) VALUES (?)", (body,))
        conn.commit()
        return jsonify({"status": "saved"}), 201
    rows = conn.execute("SELECT body FROM comments").fetchall()
    items = "".join(f"<div class='comment'>{r[0]}</div>" for r in rows)
    return f"<html><body>{items}</body></html>"
