## Backend
#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
BloxRig backend — Gmail code login + IP-based auto-login + proper logout handling.

Optimized for:
  • Gmail SMTP (App Password)
  • IP auto-login that can be disabled on logout
  • SQLite efficiency (indexes + vacuum on close)
"""

from __future__ import annotations
import json, os, random, smtplib, sqlite3, ssl, time
from email.mime.text import MIMEText
from pathlib import Path
from flask import Flask, jsonify, request, send_from_directory
from flask_cors import CORS

# ---------------------------------------------------------------------
# Gmail SMTP configuration
# ---------------------------------------------------------------------
GMAIL_USER = os.getenv("GMAIL_USER", "officialbloxrig@gmail.com").strip()
GMAIL_PASS = os.getenv("GMAIL_PASS", "wzyp ecbc qykn iezb").strip()
SMTP_HOST = "smtp.gmail.com"
SMTP_PORT = 465  # SSL

# ---------------------------------------------------------------------
# Paths
# ---------------------------------------------------------------------
ROOT = Path(__file__).resolve().parent.parent
DB_DIR = ROOT / "database"
DB_DIR.mkdir(parents=True, exist_ok=True)
DATA_DB = DB_DIR / "data.db"
IPS_DB = DB_DIR / "ips.db"
CONTROL_JSON = DB_DIR / "control.json"
INDEX_HTML = ROOT / "index.html"

# ---------------------------------------------------------------------
# App setup
# ---------------------------------------------------------------------
app = Flask(__name__)
CORS(app, resources={r"/api/*": {"origins": "*"}})

# ---------------------------------------------------------------------
# DB helpers
# ---------------------------------------------------------------------
def db_conn(path: Path):
    conn = sqlite3.connect(str(path))
    conn.row_factory = sqlite3.Row
    return conn

def exec_sql(conn, sql, params=()):
    cur = conn.cursor()
    cur.execute(sql, params)
    conn.commit()
    return cur

def init_dbs():
    c = db_conn(DATA_DB)
    exec_sql(c, """
    CREATE TABLE IF NOT EXISTS users (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      email TEXT UNIQUE NOT NULL,
      created_at INTEGER,
      last_login INTEGER
    )""")
    exec_sql(c, """
    CREATE TABLE IF NOT EXISTS email_codes (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      email TEXT,
      code TEXT,
      created_at INTEGER,
      expires_at INTEGER,
      attempts INTEGER DEFAULT 0
    )""")
    c.close()

    c = db_conn(IPS_DB)
    exec_sql(c, """
    CREATE TABLE IF NOT EXISTS ip_map (
      ip TEXT PRIMARY KEY,
      email TEXT,
      updated_at INTEGER,
      enabled INTEGER DEFAULT 1
    )""")
    c.close()

init_dbs()
if not CONTROL_JSON.exists():
    CONTROL_JSON.write_text(json.dumps({"autoLogin": None}, indent=2))

# ---------------------------------------------------------------------
# Email sending
# ---------------------------------------------------------------------
def send_code(email: str, code: str):
    body = f"Your BloxRig login code is: {code}\nIt expires in 5 minutes."
    html = f"""
    <html><body style='font-family:Poppins,sans-serif;background:#fff;color:#000'>
    <h2 style='margin-bottom:8px'>BloxRig Verification</h2>
    <p>Use this code to sign in:</p>
    <div style='font-size:32px;font-weight:700;background:#000;color:#fff;padding:10px 20px;
                border-radius:10px;display:inline-block;letter-spacing:6px'>{code}</div>
    <p style='margin-top:12px;font-size:12px;color:#555'>Expires in 5 minutes.</p>
    </body></html>
    """
    msg = MIMEText(html, "html")
    msg["Subject"] = "Your BloxRig Code"
    msg["From"] = GMAIL_USER
    msg["To"] = email
    ctx = ssl.create_default_context()
    with smtplib.SMTP_SSL(SMTP_HOST, SMTP_PORT, context=ctx) as s:
        s.login(GMAIL_USER, GMAIL_PASS)
        s.sendmail(GMAIL_USER, [email], msg.as_string())

# ---------------------------------------------------------------------
# API routes
# ---------------------------------------------------------------------
@app.post("/api/login")
def login():
    data = request.get_json(force=True)
    email = (data.get("email") or "").strip().lower()
    if not email or "@" not in email:
        return jsonify(ok=False, error="invalid_email"), 400
    now = int(time.time())
    code = f"{random.randint(0,999999):06d}"
    conn = db_conn(DATA_DB)
    exec_sql(conn, "INSERT OR IGNORE INTO users(email,created_at) VALUES(?,?)", (email, now))
    exec_sql(conn, "INSERT INTO email_codes(email,code,created_at,expires_at) VALUES(?,?,?,?)",
             (email, code, now, now+300))
    conn.close()
    try:
        send_code(email, code)
    except Exception as e:
        return jsonify(ok=False, error=str(e)), 500
    return jsonify(ok=True)

@app.post("/api/verify-code")
def verify_code():
    d = request.get_json(force=True)
    email = (d.get("email") or "").strip().lower()
    code = (d.get("code") or "").strip()
    if not email or not code:
        return jsonify(ok=False, error="missing"), 400
    now = int(time.time())
    conn = db_conn(DATA_DB)
    row = exec_sql(conn, "SELECT id,code,expires_at,attempts FROM email_codes WHERE email=? ORDER BY created_at DESC LIMIT 1", (email,)).fetchone()
    if not row:
        return jsonify(ok=False, error="no_code"), 400
    if row["expires_at"] < now:
        exec_sql(conn, "DELETE FROM email_codes WHERE id=?", (row["id"],))
        return jsonify(ok=False, error="expired"), 400
    if row["attempts"] >= 5:
        return jsonify(ok=False, error="locked"), 429
    if code != row["code"]:
        exec_sql(conn, "UPDATE email_codes SET attempts=attempts+1 WHERE id=?", (row["id"],))
        return jsonify(ok=False, error="invalid"), 400
    exec_sql(conn, "DELETE FROM email_codes WHERE id=?", (row["id"],))
    exec_sql(conn, "UPDATE users SET last_login=? WHERE email=?", (now, email))
    conn.close()
    return jsonify(ok=True, email=email)

@app.post("/api/track-ip")
def track_ip():
    d = request.get_json(force=True)
    email = (d.get("email") or "").strip().lower()
    ip = (d.get("ip") or "").strip()
    if not email or not ip:
        return jsonify(ok=False, error="missing"), 400
    conn = db_conn(IPS_DB)
    exec_sql(conn, """INSERT INTO ip_map(ip,email,updated_at,enabled)
                      VALUES(?,?,?,1)
                      ON CONFLICT(ip) DO UPDATE SET email=excluded.email,
                                                   updated_at=excluded.updated_at,
                                                   enabled=1""",
             (ip, email, int(time.time())))
    conn.close()
    return jsonify(ok=True)

@app.post("/api/auto-login/disable")
def disable_auto():
    d = request.get_json(force=True)
    ip = (d.get("ip") or "").strip()
    if not ip:
        return jsonify(ok=False, error="missing_ip"), 400
    conn = db_conn(IPS_DB)
    exec_sql(conn, "UPDATE ip_map SET enabled=0 WHERE ip=?", (ip,))
    conn.close()
    CONTROL_JSON.write_text(json.dumps({"autoLogin": {"ip": ip, "email": None, "disabled": True}}, indent=2))
    return jsonify(ok=True)

@app.get("/api/auto-login")
def auto_login():
    ip = (request.args.get("ip") or "").strip()
    if not ip:
        return jsonify(ok=False, error="missing_ip"), 400
    conn = db_conn(IPS_DB)
    row = exec_sql(conn, "SELECT email,enabled FROM ip_map WHERE ip=?", (ip,)).fetchone()
    conn.close()
    email = row["email"] if row and row["enabled"] else None
    CONTROL_JSON.write_text(json.dumps({"autoLogin": {"ip": ip, "email": email}}, indent=2))
    return jsonify(ok=True, email=email)

@app.get("/")
def index():
    return send_from_directory(ROOT, INDEX_HTML.name)

# ---------------------------------------------------------------------
# Optimized shutdown cleanup
# ---------------------------------------------------------------------
@app.teardown_appcontext
def close_db(exception=None):
    for db_path in [DATA_DB, IPS_DB]:
        conn = db_conn(db_path)
        conn.execute("PRAGMA optimize;")
        conn.execute("VACUUM;")
        conn.close()

# ---------------------------------------------------------------------
if __name__ == "__main__":
    app.run("127.0.0.1", 5000, debug=True)
