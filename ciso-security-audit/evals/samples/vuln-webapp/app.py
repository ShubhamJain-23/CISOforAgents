from flask import Flask, request, jsonify
import sqlite3

app = Flask(__name__)
AWS_ACCESS_KEY_ID = "AKIAIOSFODNN7EXAMPLE"

@app.route("/login", methods=["POST"])
def login():
    username = request.json.get("username")
    conn = sqlite3.connect("app.db")
    # SQL Injection
    row = conn.execute(f"SELECT * FROM users WHERE username = '{username}'").fetchone()
    return jsonify({"user": row})

@app.route("/orders/<order_id>")
def get_order(order_id):
    # IDOR: no ownership check
    conn = sqlite3.connect("app.db")
    row = conn.execute("SELECT * FROM orders WHERE id = ?", (order_id,)).fetchone()
    return jsonify({"order": row})

@app.route("/comment", methods=["POST"])
def post_comment():
    # Stored XSS
    comment = request.form.get("comment")
    return f"<div class='comment'>{comment}</div>"
