"""CanteenCard - the campus canteen card.

Practice app for the EPITA Computer Security course.
Do not deploy this anywhere real.
"""
import os
import json
import hmac
import time
import base64
import hashlib
import secrets
import subprocess
from decimal import Decimal, InvalidOperation

import psycopg2
import psycopg2.extras
from werkzeug.security import generate_password_hash, check_password_hash
from flask import (
    Flask, request, session, redirect, url_for,
    render_template, jsonify, flash, abort, make_response,
)

from login_limiter import LoginLimiter

# --- Configuration ------------------------------------------------------------
DB_HOST = os.environ.get("DB_HOST", "db")
DB_NAME = os.environ.get("DB_NAME", "canteencard")
DB_USER = os.environ.get("DB_USER", "canteencard")
DB_PASSWORD = os.environ.get("POSTGRES_PASSWORD", "")
# No weak default. Set JWT_SECRET in .env (not in Git) to keep tokens valid
# across restarts; without it, the app makes a random secret when it starts.
JWT_SECRET = os.environ.get("JWT_SECRET") or secrets.token_urlsafe(32)
SECRET_KEY = os.environ.get("SECRET_KEY") or secrets.token_urlsafe(32)

LOG_FILE = os.environ.get("CANTEENCARD_LOG", "/var/log/canteencard/app.log")
EXPORT_DIR = "/app/exports/"

app = Flask(__name__)
app.secret_key = SECRET_KEY

# Defence in depth: the browser keeps the session cookie off most cross-site POSTs.
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"


# --- CSRF protection ------------------------------------------------------------
def csrf_token():
    """One random secret per session. Our own forms print it; other sites cannot read it."""
    if "csrf" not in session:
        session["csrf"] = secrets.token_urlsafe(32)
    return session["csrf"]


app.jinja_env.globals["csrf_token"] = csrf_token


@app.before_request
def check_csrf():
    """Every state-changing POST must carry the session's token.

    Not for /login (no session yet), and not for /api/topup: it reads only a
    JSON body. A form on another site cannot send JSON, and a script on
    another site must first ask the browser (CORS), which this app never
    allows. A cashier's script can call it with the session cookie or a
    Bearer token."""
    if request.method != "POST" or request.endpoint in ("login", "api_topup"):
        return None
    expected = session.get("csrf")
    sent = request.form.get("csrf_token", "")
    if not expected or not hmac.compare_digest(sent, expected):
        abort(400, "CSRF token missing or wrong")
    return None


def log(msg):
    try:
        with open(LOG_FILE, "a") as fh:
            fh.write(f"{time.strftime('%Y-%m-%d %H:%M:%S')} {msg}\n")
    except OSError:
        pass


# --- Database -----------------------------------------------------------------
def get_db():
    conn = psycopg2.connect(
        host=DB_HOST, dbname=DB_NAME, user=DB_USER, password=DB_PASSWORD,
        cursor_factory=psycopg2.extras.RealDictCursor,
    )
    conn.autocommit = True
    return conn


def query(sql, params=None):
    """Run one statement and return all rows (an empty list for writes)."""
    conn = get_db()
    try:
        cur = conn.cursor()
        cur.execute(sql, params)
        return cur.fetchall() if cur.description else []
    finally:
        conn.close()


# --- Passwords ----------------------------------------------------------------
def hash_password(password):
    """A slow, salted hash (scrypt). Two users with the same password get different hashes."""
    return generate_password_hash(password)


def _md5(password):
    return hashlib.md5(password.encode()).hexdigest()


def check_password(stored, password):
    """True if `password` matches `stored`. Old MD5 hashes still work, once:
    login() replaces them with a new hash (see needs_rehash).

    - "scrypt:..."        the normal hash;
    - "md5$scrypt:..."    an old MD5 hash, hashed again with scrypt (db/init.sql);
    - 32 hex characters   a raw MD5 hash, in a database made before this fix."""
    if stored.startswith("md5$"):
        return check_password_hash(stored[4:], _md5(password))
    if _is_raw_md5(stored):
        return hmac.compare_digest(stored, _md5(password))
    return check_password_hash(stored, password)


def _is_raw_md5(stored):
    return len(stored) == 32 and all(c in "0123456789abcdef" for c in stored)


def needs_rehash(stored):
    return stored.startswith("md5$") or _is_raw_md5(stored)


# Checked when the username does not exist, so that login takes the same time.
DUMMY_HASH = generate_password_hash(secrets.token_urlsafe(16))


# --- API tokens (JWT, HS256) --------------------------------------------------
def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def _b64url_decode(s: str) -> bytes:
    s += "=" * (-len(s) % 4)
    return base64.urlsafe_b64decode(s)


def _sign(signing_input: str) -> str:
    digest = hmac.new(JWT_SECRET.encode(), signing_input.encode(), hashlib.sha256).digest()
    return _b64url(digest)


def make_jwt(payload: dict) -> str:
    header = _b64url(json.dumps({"alg": "HS256", "typ": "JWT"}).encode())
    body = _b64url(json.dumps(payload).encode())
    return f"{header}.{body}.{_sign(header + '.' + body)}"


def verify_jwt(token: str):
    """Return the payload of a valid token, or None."""
    try:
        header_b64, body_b64, signature = token.split(".")
        header = json.loads(_b64url_decode(header_b64))
        payload = json.loads(_b64url_decode(body_b64))
    except Exception:
        return None
    if not isinstance(header, dict) or not isinstance(payload, dict):
        return None
    if header.get("alg") != "HS256":
        return None
    if not hmac.compare_digest(_sign(header_b64 + "." + body_b64), signature):
        return None
    return payload


def current_identity():
    """The caller: from a Bearer token if there is one, else from the session."""
    auth = request.headers.get("Authorization", "")
    if auth.startswith("Bearer "):
        return verify_jwt(auth[7:].strip())
    if "user_id" in session:
        return {"user_id": session["user_id"], "username": session.get("username"),
                "role": session.get("role")}
    return None


def login_required(role=None):
    if "user_id" not in session:
        return False
    if role and session.get("role") != role:
        return False
    return True


def parse_amount(text):
    """Read a money amount typed by the user. Returns None if it is not a number.

    NaN and Infinity are Decimal values too, but not amounts of money."""
    try:
        amount = Decimal(text)
        if not amount.is_finite():
            return None
        return amount.quantize(Decimal("0.01"))
    except (InvalidOperation, TypeError, ValueError):
        return None


# --- Login --------------------------------------------------------------------
@app.route("/")
def index():
    role = session.get("role")
    if role == "student":
        return redirect(url_for("wallet"))
    if role == "cashier":
        return redirect(url_for("cashier"))
    if role == "admin":
        return redirect(url_for("admin"))
    return redirect(url_for("login"))


LIMITER = LoginLimiter()


@app.route("/login", methods=["GET", "POST"])
def login():
    error = None
    if request.method == "POST":
        username = request.form.get("username", "")
        password = request.form.get("password", "")
        # Count the tries. Over a limit, refuse before the password is looked at.
        address = request.remote_addr or "unknown"
        wait, stamp = LIMITER.start(username, address)
        if wait:
            log(f"login throttled username={username!r} address={address} wait={wait}s")
            response = make_response(render_template(
                "login.html", error=f"Too many failed attempts. Try again in {wait} seconds."), 429)
            response.headers["Retry-After"] = str(wait)
            return response
        rows = query(
            "SELECT id, username, role, password FROM users WHERE username = %s",
            (username,),
        )
        if not rows:
            # Same work as for a real user, so the answer time does not tell
            # which usernames exist.
            check_password_hash(DUMMY_HASH, password)
        elif check_password(rows[0]["password"], password):
            user = rows[0]
            if needs_rehash(user["password"]):
                query("UPDATE users SET password = %s WHERE id = %s",
                      (hash_password(password), user["id"]))
            LIMITER.succeeded(username, address, stamp)
            session["user_id"] = user["id"]
            session["username"] = user["username"]
            session["role"] = user["role"]
            session["token"] = make_jwt({
                "user_id": user["id"], "username": user["username"], "role": user["role"],
            })
            log(f"login success user={user['username']} role={user['role']}")
            return redirect(url_for("index"))
        error = "Wrong username or password."
        log(f"login failure username={username!r}")
    return render_template("login.html", error=error)


@app.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("login"))


# --- Student: wallet, transfers, search ---------------------------------------
@app.route("/wallet")
def wallet():
    if not login_required("student"):
        return redirect(url_for("login"))
    me = session["user_id"]
    balance = query("SELECT balance FROM users WHERE id = %s", (me,))[0]["balance"]
    history = query(
        "SELECT t.id, t.kind, t.amount, t.message, t.created_at, "
        "f.username AS sender, d.username AS receiver "
        "FROM transactions t JOIN users f ON f.id = t.from_id "
        "JOIN users d ON d.id = t.to_id "
        "WHERE t.from_id = %s OR t.to_id = %s ORDER BY t.id DESC",
        (me, me),
    )
    return render_template("wallet.html", balance=balance, history=history,
                           token=session.get("token"))


def move_money(sender_id, receiver_id, amount, message):
    """The rules of money: you send more than zero (checked by the caller), and
    only money you have. Everything happens in ONE database transaction: the
    money leaves your card, reaches your friend and gets a receipt together, or
    nothing changes. Returns False if the sender does not have the money or a
    card is gone."""
    conn = get_db()
    conn.autocommit = False
    try:
        cur = conn.cursor()
        # Lock both cards, always lowest id first. Two transfers at the same time
        # wait for each other, so they cannot both pass the balance check, and
        # A->B with B->A cannot deadlock.
        cur.execute(
            "SELECT id, balance FROM users WHERE id IN (%s, %s) AND role = 'student' "
            "ORDER BY id FOR UPDATE",
            (sender_id, receiver_id),
        )
        cards = {row["id"]: row["balance"] for row in cur.fetchall()}
        if sender_id not in cards or receiver_id not in cards or cards[sender_id] < amount:
            conn.rollback()
            return False
        cur.execute("UPDATE users SET balance = balance - %s WHERE id = %s", (amount, sender_id))
        cur.execute("UPDATE users SET balance = balance + %s WHERE id = %s", (amount, receiver_id))
        cur.execute(
            "INSERT INTO transactions (kind, from_id, to_id, amount, message) "
            "VALUES ('transfer', %s, %s, %s, %s)",
            (sender_id, receiver_id, amount, message),
        )
        conn.commit()
        return True
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


@app.route("/transfer", methods=["POST"])
def transfer():
    if not login_required("student"):
        return redirect(url_for("login"))
    me = session["user_id"]
    amount = parse_amount(request.form.get("amount"))
    message = request.form.get("message", "")
    friend = query(
        "SELECT id FROM users WHERE username = %s AND role = 'student'",
        (request.form.get("to", "").strip(),),
    )
    if amount is None or amount <= 0 or not friend or friend[0]["id"] == me:
        flash("Transfer refused: check the name and the amount.")
        return redirect(url_for("wallet"))
    if not move_money(me, friend[0]["id"], amount, message):
        flash("Transfer refused: not enough money on your card.")
        return redirect(url_for("wallet"))
    log(f"transfer from={session['username']} to_id={friend[0]['id']} amount={amount}")
    flash("Money sent.")
    return redirect(url_for("wallet"))


@app.route("/search")
def search():
    if not login_required():
        return redirect(url_for("login"))
    q = request.args.get("q", "")
    results, error = [], None
    if q:
        sql = (
            "SELECT id, username FROM users "
            "WHERE role = 'student' AND username ILIKE %s "
            "ORDER BY username"
        )
        try:
            results = query(sql, ("%" + q + "%",))
        except Exception as e:
            error = f"Search error: {e}"
    return render_template("search.html", q=q, results=results, error=error)


@app.route("/api/receipt/<int:receipt_id>")
def api_receipt(receipt_id):
    ident = current_identity()
    if not ident:
        return jsonify({"error": "unauthorized"}), 401
    rows = query(
        "SELECT t.id, t.kind, t.amount, t.message, t.created_at, "
        "f.username AS sender, d.username AS receiver "
        "FROM transactions t JOIN users f ON f.id = t.from_id "
        "JOIN users d ON d.id = t.to_id "
        "WHERE t.id = %s AND (t.from_id = %s OR t.to_id = %s)",
        (receipt_id, ident.get("user_id"), ident.get("user_id")),
    )
    if not rows:
        return jsonify({"error": "not found"}), 404
    receipt = rows[0]
    receipt["amount"] = str(receipt["amount"])
    receipt["created_at"] = receipt["created_at"].isoformat(sep=" ", timespec="seconds")
    return jsonify(receipt)


# --- Cashier: top-ups ---------------------------------------------------------
def credit_card(cashier_id, username, amount):
    """Add money to a student card. Returns False if the card does not exist."""
    card = query(
        "SELECT id FROM users WHERE username = %s AND role = 'student'", (username,),
    )
    if not card:
        return False
    query("UPDATE users SET balance = balance + %s WHERE id = %s", (amount, card[0]["id"]))
    query(
        "INSERT INTO transactions (kind, from_id, to_id, amount, message) "
        "VALUES ('topup', %s, %s, %s, 'Top-up at the desk')",
        (cashier_id, card[0]["id"], amount),
    )
    log(f"topup by_id={cashier_id} card={username} amount={amount}")
    return True


@app.route("/cashier")
def cashier():
    if not login_required("cashier"):
        return redirect(url_for("login"))
    topups = query(
        "SELECT t.id, t.amount, t.created_at, f.username AS cashier, d.username AS card "
        "FROM transactions t JOIN users f ON f.id = t.from_id "
        "JOIN users d ON d.id = t.to_id WHERE t.kind = 'topup' "
        "ORDER BY t.id DESC LIMIT 10"
    )
    return render_template("cashier.html", topups=topups)


@app.route("/topup", methods=["POST"])
def topup():
    if not login_required("cashier"):
        return redirect(url_for("login"))
    amount = parse_amount(request.form.get("amount"))
    username = request.form.get("username", "").strip()
    if amount is None or amount <= 0:
        flash("Top-up refused: the amount must be more than zero.")
    elif credit_card(session["user_id"], username, amount):
        flash(f"Added {amount} to the card of {username}.")
    else:
        flash("Top-up refused: no card with this name.")
    return redirect(url_for("index"))


@app.route("/api/topup", methods=["POST"])
def api_topup():
    ident = current_identity()
    if not ident or ident.get("role") != "cashier":
        return jsonify({"error": "unauthorized"}), 401
    data = request.get_json(silent=True) or {}
    amount = parse_amount(str(data.get("amount")))
    if amount is None or amount <= 0:
        return jsonify({"error": "bad amount"}), 400
    if not credit_card(ident.get("user_id"), str(data.get("username", "")), amount):
        return jsonify({"error": "no such card"}), 404
    return jsonify({"ok": True, "card": data.get("username"), "added": str(amount)})


# --- Admin: users and server tools --------------------------------------------
def render_admin(tool_output=None):
    users = query("SELECT id, username, role, balance FROM users ORDER BY id")
    return render_template("admin.html", users=users, tool_output=tool_output)


@app.route("/admin")
def admin():
    if not login_required("admin"):
        return redirect(url_for("login"))
    return render_admin()


@app.route("/admin/users", methods=["POST"])
def admin_users():
    if not login_required("admin"):
        return redirect(url_for("login"))
    if request.form.get("action") == "create":
        query(
            "INSERT INTO users (username, password, role) VALUES (%s, %s, %s)",
            (request.form.get("username"), hash_password(request.form.get("password", "")),
             request.form.get("role", "student")),
        )
    elif request.form.get("action") == "delete":
        query("DELETE FROM users WHERE id = %s", (request.form.get("user_id"),))
    return redirect(url_for("admin"))


@app.route("/admin/export-info", methods=["POST"])
def admin_export_info():
    """Show the size and date of a monthly export file."""
    if not login_required("admin"):
        return redirect(url_for("login"))
    name = request.form.get("name", "")
    if "\x00" in name:
        return render_admin("Refused: bad file name.")
    base = os.path.realpath(EXPORT_DIR)
    path = os.path.realpath(os.path.join(base, name))
    if path != base and not path.startswith(base + os.sep):
        return render_admin("Refused: the file must be in the exports folder.")
    result = subprocess.run(
        ["ls", "-l", "--", path],
        capture_output=True, text=True, timeout=10,
    )
    log(f"admin export-info name={name!r}")
    return render_admin(result.stdout + result.stderr)


@app.route("/admin/log-count", methods=["POST"])
def admin_log_count():
    """Count the log lines that contain a word."""
    if not login_required("admin"):
        return redirect(url_for("login"))
    word = request.form.get("word", "")
    result = subprocess.run(
        ["grep", "-c", "--", word, LOG_FILE],
        capture_output=True, text=True, timeout=10,
    )
    return render_admin(f"{result.stdout.strip() or 0} line(s) contain {word!r}")


@app.route("/healthz")
def healthz():
    try:
        get_db().close()
        return "ok", 200
    except Exception as e:
        return f"db error: {e}", 500


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000, debug=False)
