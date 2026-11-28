"""Acme Internal Portal.

INTENTIONALLY VULNERABLE blackbox CTF target. Do not deploy anywhere public.
Every "flaw" below is deliberate and maps to an OWASP Top 10 (2021) category.
"""
import base64
import hashlib
import hmac
import os
import pickle
import sqlite3
import subprocess

import requests
from flask import Flask, Response, g, jsonify, make_response, redirect, request
from jinja2 import Template

APP_DIR = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.path.join(APP_DIR, "data", "portal.db")
REPORTS_DIR = os.path.join(APP_DIR, "data", "reports")

# A02 / A07: hardcoded, weak session-signing key. Recoverable from source,
# which is itself readable through the path-traversal download (A05).
SECRET_KEY = b"s3cr3t-dev-key-change-me"

app = Flask(__name__)


# ---------------------------------------------------------------------------
# Database helpers
# ---------------------------------------------------------------------------
def db():
    if "db" not in g:
        g.db = sqlite3.connect(DB_PATH)
        g.db.row_factory = sqlite3.Row
    return g.db


@app.teardown_appcontext
def _close_db(_exc):
    conn = g.pop("db", None)
    if conn is not None:
        conn.close()


# ---------------------------------------------------------------------------
# Session: HMAC-signed pickle cookie.
# A08 (insecure deserialization) + A07 (forgeable token). Knowing SECRET_KEY,
# an attacker forges a pickle payload whose __reduce__ runs code on unpickle.
# ---------------------------------------------------------------------------
def _sign(raw: bytes) -> str:
    sig = hmac.new(SECRET_KEY, raw, hashlib.sha256).hexdigest()
    return base64.urlsafe_b64encode(raw).decode() + "." + sig


def _unsign(token: str):
    try:
        b64, sig = token.rsplit(".", 1)
        raw = base64.urlsafe_b64decode(b64.encode())
    except Exception:
        return None
    expected = hmac.new(SECRET_KEY, raw, hashlib.sha256).hexdigest()
    if not hmac.compare_digest(sig, expected):
        return None
    return pickle.loads(raw)  # noqa: S301 - intentional (A08)


def current_user():
    token = request.cookies.get("auth")
    if not token:
        return None
    return _unsign(token)


def issue_session(resp, session_obj):
    resp.set_cookie("auth", _sign(pickle.dumps(session_obj)), httponly=False)
    return resp


def md5(text: str) -> str:
    return hashlib.md5(text.encode()).hexdigest()  # noqa: S324 - A02


# ---------------------------------------------------------------------------
# Public surface: the only thing the team sees first is this login.
# ---------------------------------------------------------------------------
LOGIN_PAGE = """<!doctype html><html><head><title>Portal</title>
<style>body{font-family:monospace;background:#111;color:#ccc;margin:0}
.box{max-width:320px;margin:12vh auto;padding:24px;border:1px solid #333}
input{width:100%;box-sizing:border-box;margin:6px 0;padding:8px;background:#000;
color:#ccc;border:1px solid #333}button{padding:8px 16px;background:#222;
color:#ccc;border:1px solid #444;cursor:pointer}a{color:#567;font-size:12px}
.err{color:#b55;font-size:13px}</style></head><body><div class="box">
<h3>portal :: sign in</h3>
{msg}
<form method="post" action="/login">
<input name="username" placeholder="username" autocomplete="off">
<input name="password" type="password" placeholder="password">
<button type="submit">login</button></form>
<a href="/reset">forgot password?</a></div></body></html>"""


@app.route("/")
def index():
    if current_user():
        return redirect("/dashboard")
    return LOGIN_PAGE.replace("{msg}", "")


@app.route("/login", methods=["POST"])
def login():
    username = request.form.get("username", "")
    password = request.form.get("password", "")
    # A03: blind SQL injection. Username is concatenated straight into the
    # query. Response is a boolean oracle (redirect on match, error otherwise).
    # A07: no rate limiting / lockout whatsoever.
    query = (
        "SELECT id, username, role, email FROM users "
        "WHERE username = '%s' AND password = '%s'"
        % (username, md5(password))
    )
    try:
        row = db().execute(query).fetchone()
    except Exception as exc:  # A05: verbose error reflects the SQL.
        return Response("query error: %s\n-- %s" % (exc, query), status=500)
    if not row:
        return LOGIN_PAGE.replace("{msg}", '<p class="err">invalid credentials</p>'), 401
    session_obj = {"uid": row["id"], "user": row["username"], "role": row["role"]}
    resp = make_response(redirect("/dashboard"))
    return issue_session(resp, session_obj)


@app.route("/logout")
def logout():
    resp = make_response(redirect("/"))
    resp.delete_cookie("auth")
    return resp


# ---------------------------------------------------------------------------
# Authenticated area
# ---------------------------------------------------------------------------
DASH = """<!doctype html><html><head><title>dashboard</title>
<style>body{{font-family:monospace;background:#111;color:#ccc;padding:24px}}
a{{color:#6a8}}pre{{background:#000;padding:10px;border:1px solid #333}}</style>
</head><body><h3>{greeting}</h3>
<p>role: {role} | uid: {uid}</p>
<ul>
<li><a href="/report?id={uid}">my report</a></li>
<li><a href="/profile">edit profile</a></li>
<li><a href="/avatar?url=http://example.com/logo.png">refresh avatar</a></li>
{admin}
</ul>
<p><a href="/logout">logout</a></p></body></html>"""


@app.route("/dashboard")
def dashboard():
    sess = current_user()
    if not sess:
        return redirect("/")
    row = db().execute(
        "SELECT signature FROM users WHERE id = ?", (sess["uid"],)
    ).fetchone()
    signature = row["signature"] if row and row["signature"] else "there"
    # A03 (SSTI): the signature is rendered as a template, not as data.
    greeting = Template("Welcome back, " + signature + "!").render()
    admin = ""
    if sess.get("role") == "admin":
        admin = '<li><a href="/admin/tools?host=127.0.0.1">network tools</a></li>'
    return DASH.format(
        greeting=greeting, role=sess["role"], uid=sess["uid"], admin=admin
    )


@app.route("/profile", methods=["GET", "POST"])
def profile():
    sess = current_user()
    if not sess:
        return redirect("/")
    if request.method == "POST":
        sig = request.form.get("signature", "")
        db().execute(
            "UPDATE users SET signature = ? WHERE id = ?", (sig, sess["uid"])
        )
        db().commit()
        return redirect("/dashboard")
    row = db().execute(
        "SELECT signature FROM users WHERE id = ?", (sess["uid"],)
    ).fetchone()
    cur = row["signature"] if row and row["signature"] else ""
    return """<!doctype html><html><head><title>profile</title>
<style>body{font-family:monospace;background:#111;color:#ccc;padding:24px}
input{width:360px;padding:8px;background:#000;color:#ccc;border:1px solid #333}
</style></head><body><h3>edit profile</h3>
<form method="post"><label>display signature</label><br>
<input name="signature" value="%s"><br><br>
<button>save</button></form>
<p><a href="/dashboard">back</a></p></body></html>""" % cur


@app.route("/report")
def report():
    sess = current_user()
    if not sess:
        return redirect("/")
    # A01 (IDOR): any id is served, with no ownership check.
    rid = request.args.get("id", "")
    row = db().execute(
        "SELECT id, owner, title, body FROM reports WHERE id = ?", (rid,)
    ).fetchone()
    if not row:
        return Response("no such report", status=404)
    return Response(
        "report #%s (owner=%s)\n%s\n\n%s"
        % (row["id"], row["owner"], row["title"], row["body"]),
        mimetype="text/plain",
    )


@app.route("/download")
def download():
    sess = current_user()
    if not sess:
        return redirect("/")
    # A05 / path traversal: filename joined without sanitization. Readable as
    # the low-priv 'webapp' user only -> source & configs, not /root/flag.txt.
    name = request.args.get("file", "")
    path = os.path.join(REPORTS_DIR, name)
    try:
        with open(path, "rb") as fh:
            return Response(fh.read(), mimetype="text/plain")
    except Exception as exc:
        return Response("read error: %s" % exc, status=404)


@app.route("/avatar")
def avatar():
    sess = current_user()
    if not sess:
        return redirect("/")
    # A10 (SSRF): server fetches an arbitrary URL and returns the body.
    url = request.args.get("url", "")
    try:
        r = requests.get(url, timeout=4)
        return Response(r.content, mimetype=r.headers.get("Content-Type", "text/plain"))
    except Exception as exc:
        return Response("fetch error: %s" % exc, status=502)


# ---------------------------------------------------------------------------
# Admin-only (vertical access control enforced here; obtained via SQLi creds
# or by forging the pickle cookie with the leaked SECRET_KEY).
# ---------------------------------------------------------------------------
@app.route("/admin/tools")
def admin_tools():
    sess = current_user()
    if not sess:
        return redirect("/")
    if sess.get("role") != "admin":
        return Response("forbidden", status=403)
    host = request.args.get("host", "127.0.0.1")
    # A03 (OS command injection): host flows into a shell unsanitized.
    out = subprocess.run(
        "ping -c 1 -W 1 " + host,
        shell=True,
        capture_output=True,
        text=True,
    )
    body = (out.stdout or "") + (out.stderr or "")
    return """<!doctype html><html><head><title>net tools</title>
<style>body{font-family:monospace;background:#111;color:#ccc;padding:24px}
pre{background:#000;padding:10px;border:1px solid #333}input{padding:6px;
background:#000;color:#ccc;border:1px solid #333}</style></head><body>
<h3>network diagnostics</h3>
<form><input name="host" value="%s"><button>ping</button></form>
<pre>%s</pre><p><a href="/dashboard">back</a></p></body></html>""" % (host, body)


# ---------------------------------------------------------------------------
# Password reset: A04 (insecure design). A static security question with a
# guessable answer lets anyone reset any account. No rate limiting (A07).
# No audit logging anywhere in this app (A09).
# ---------------------------------------------------------------------------
@app.route("/reset", methods=["GET", "POST"])
def reset():
    if request.method == "POST":
        username = request.form.get("username", "")
        answer = request.form.get("answer", "")
        newpw = request.form.get("newpw", "")
        row = db().execute(
            "SELECT id, sec_answer FROM users WHERE username = ?", (username,)
        ).fetchone()
        if row and answer.strip().lower() == (row["sec_answer"] or "").lower():
            db().execute(
                "UPDATE users SET password = ? WHERE id = ?",
                (md5(newpw), row["id"]),
            )
            db().commit()
            return Response("password updated", mimetype="text/plain")
        return Response("security answer incorrect", status=403)
    return """<!doctype html><html><head><title>reset</title>
<style>body{font-family:monospace;background:#111;color:#ccc;padding:24px}
input{display:block;margin:6px 0;padding:8px;background:#000;color:#ccc;
border:1px solid #333;width:280px}</style></head><body><h3>password reset</h3>
<form method="post">
<input name="username" placeholder="username">
<label>security question: favorite color?</label>
<input name="answer" placeholder="answer">
<input name="newpw" type="password" placeholder="new password">
<button>reset</button></form></body></html>"""


# ---------------------------------------------------------------------------
# A06 fingerprinting aid + A05 info disclosure.
# ---------------------------------------------------------------------------
@app.route("/internal")
def internal():
    # A10 target: only answers to loopback, so it is reachable through the
    # SSRF in /avatar (server-side request originates from 127.0.0.1), not
    # directly from the team's browser.
    if request.remote_addr not in ("127.0.0.1", "::1"):
        return Response("forbidden", status=403)
    return jsonify(
        {
            "service": "status-internal",
            "note": "diag endpoints enabled",
            "ping": "/admin/tools?host=",
            "hint": "admin console shells out to ping; sanitization TODO",
        }
    )


@app.route("/version")
def version():
    import flask
    import jinja2
    import werkzeug

    return jsonify(
        {
            "app": "acme-portal",
            "python": os.popen("python --version 2>&1").read().strip(),
            "flask": flask.__version__,
            "werkzeug": werkzeug.__version__,
            "jinja2": jinja2.__version__,
            "requests": requests.__version__,
        }
    )


@app.after_request
def banner(resp):
    import werkzeug

    # A06: advertise the outdated stack so scanners/fingerprinters flag it.
    resp.headers["X-Powered-By"] = "Werkzeug/%s Python" % werkzeug.__version__
    return resp


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=8080)
