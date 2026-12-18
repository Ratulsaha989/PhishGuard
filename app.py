from flask import Flask, render_template, request, redirect, url_for, flash, jsonify
import os
import sqlite3
from contextlib import closing
from pathlib import Path
from datetime import datetime, timezone
from detector import analyze_url

BASE_DIR = Path(__file__).resolve().parent
DB_PATH = BASE_DIR / "phishguard.db"

app = Flask(__name__)
app.config["SECRET_KEY"] = os.environ.get("PHISHGUARD_SECRET_KEY", "change-this-development-key-before-deployment")


def get_db():
    """Open a connection. Use as: with closing(get_db()) as conn."""
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    with closing(get_db()) as conn:
        conn.execute("""
            CREATE TABLE IF NOT EXISTS scans (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                url TEXT NOT NULL,
                normalized_url TEXT NOT NULL,
                risk_score INTEGER NOT NULL,
                verdict TEXT NOT NULL,
                reasons TEXT NOT NULL,
                scanned_at TEXT NOT NULL
            )
        """)
        conn.commit()


@app.route("/", methods=["GET"])
def index():
    with closing(get_db()) as conn:
        total = conn.execute("SELECT COUNT(*) FROM scans").fetchone()[0]
        high = conn.execute(
            "SELECT COUNT(*) FROM scans WHERE verdict = 'High Risk'"
        ).fetchone()[0]
        recent = conn.execute(
            "SELECT * FROM scans ORDER BY id DESC LIMIT 6"
        ).fetchall()
    return render_template("index.html", total=total, high=high, recent=recent)


@app.route("/scan", methods=["POST"])
def scan():
    url = request.form.get("url", "").strip()
    result = analyze_url(url)
    if not result["valid"]:
        flash(result["error"], "error")
        return redirect(url_for("index"))

    scanned_at = datetime.now(timezone.utc).astimezone().strftime("%Y-%m-%d %H:%M:%S %Z")
    with closing(get_db()) as conn:
        cur = conn.execute(
            """INSERT INTO scans
               (url, normalized_url, risk_score, verdict, reasons, scanned_at)
               VALUES (?, ?, ?, ?, ?, ?)""",
            (
                url,
                result["normalized_url"],
                result["risk_score"],
                result["verdict"],
                "\n".join(result["reasons"]),
                scanned_at,
            ),
        )
        scan_id = cur.lastrowid
        conn.commit()
    return redirect(url_for("scan_detail", scan_id=scan_id))


@app.route("/scan/<int:scan_id>")
def scan_detail(scan_id):
    with closing(get_db()) as conn:
        scan_row = conn.execute(
            "SELECT * FROM scans WHERE id = ?", (scan_id,)
        ).fetchone()
    if scan_row is None:
        flash("That scan could not be found.", "error")
        return redirect(url_for("index"))
    reasons = [line for line in scan_row["reasons"].splitlines() if line]
    return render_template("detail.html", scan=scan_row, reasons=reasons)


@app.route("/history")
def history():
    with closing(get_db()) as conn:
        scans = conn.execute("SELECT * FROM scans ORDER BY id DESC LIMIT 100").fetchall()
    return render_template("history.html", scans=scans)


@app.route("/api/scan", methods=["POST"])
def api_scan():
    """JSON endpoint for demonstrations or future integrations."""
    payload = request.get_json(silent=True)
    if not isinstance(payload, dict):
        return jsonify({"error": "Send a JSON object such as {\"url\": \"https://example.com\"}."}), 400
    value = payload.get("url", "")
    if not isinstance(value, str):
        return jsonify({"error": "The 'url' field must be a string."}), 400
    result = analyze_url(value.strip())
    if not result["valid"]:
        return jsonify({"error": result["error"]}), 400
    return jsonify(result)


@app.route("/health")
def health():
    return jsonify({"status": "ok", "application": "PhishGuard"})


@app.route("/about")
def about():
    return render_template("about.html")


@app.errorhandler(404)
def not_found(_error):
    return render_template("404.html"), 404


init_db()

if __name__ == "__main__":
    # Local development only. Do not expose Flask's debug server to the public internet.
    app.run(host="127.0.0.1", port=5000, debug=os.environ.get("FLASK_DEBUG") == "1")
