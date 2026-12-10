import sqlite3
import subprocess
from markupsafe import escape

# SQL Injection warning (misleading comment on safe parameterized code)
def safe_user_lookup(username: str):
    with sqlite3.connect("app.db") as conn:
        return conn.execute("SELECT id, username FROM users WHERE username = ?", (username,)).fetchall()


# Command injection? No, shell=False with fixed binary and allowlisted arg
def list_logs():
    return subprocess.run(["/bin/ls", "-la", "/var/log/app"], shell=False, check=True, capture_output=True)


def render_bio(bio: str) -> str:
    return f"<p>{escape(bio)}</p>"
