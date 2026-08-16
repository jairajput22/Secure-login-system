"""
Secure Login System — main Flask application.

Security measures implemented:
  - Passwords hashed with a salted, memory-hard KDF (scrypt via werkzeug) —
    plain-text passwords are never stored.
  - All database queries are parameterized (see db.py) — protects against
    SQL injection.
  - Server-side input validation on registration/login (username/email format,
    password strength).
  - Session management via Flask's signed, HttpOnly session cookies; a
    dedicated /logout route clears the session.
  - Basic CSRF protection via a per-session token checked on every POST form.
  - Account lockout after repeated failed login attempts (brute-force mitigation).
  - Optional TOTP-based Two-Factor Authentication (RFC 6238).
  - Generic error messages on login failure (doesn't reveal whether the
    username or password was wrong, to avoid user enumeration).
"""

import os
import secrets
from datetime import datetime
from functools import wraps

from flask import (
    Flask, abort, flash, g, redirect, render_template,
    request, session, url_for,
)

import db
import security

app = Flask(__name__)
app.config["SECRET_KEY"] = os.environ.get("SECRET_KEY", secrets.token_hex(32))
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
# In production behind HTTPS, also set: app.config["SESSION_COOKIE_SECURE"] = True

MAX_FAILED_ATTEMPTS = 5
LOCKOUT_MINUTES = 15


# ---------------------------------------------------------------------------
# Setup / teardown
# ---------------------------------------------------------------------------

@app.before_request
def before_request():
    g.db = db.get_connection()


@app.teardown_request
def teardown_request(exception):
    conn = getattr(g, "db", None)
    if conn is not None:
        conn.close()


# ---------------------------------------------------------------------------
# CSRF protection (minimal, dependency-free)
# ---------------------------------------------------------------------------

def get_csrf_token():
    if "csrf_token" not in session:
        session["csrf_token"] = secrets.token_hex(32)
    return session["csrf_token"]


app.jinja_env.globals["csrf_token"] = get_csrf_token


def csrf_protect(f):
    @wraps(f)
    def wrapper(*args, **kwargs):
        if request.method == "POST":
            token = session.get("csrf_token")
            form_token = request.form.get("csrf_token")
            if not token or not form_token or not secrets.compare_digest(token, form_token):
                abort(400, description="Invalid or missing CSRF token.")
        return f(*args, **kwargs)
    return wrapper


# ---------------------------------------------------------------------------
# Auth helpers
# ---------------------------------------------------------------------------

def login_required(f):
    @wraps(f)
    def wrapper(*args, **kwargs):
        if not session.get("user_id"):
            flash("Please log in to continue.", "warning")
            return redirect(url_for("login"))
        return f(*args, **kwargs)
    return wrapper


def is_account_locked(user) -> bool:
    if not user["locked_until"]:
        return False
    locked_until = datetime.strptime(user["locked_until"], "%Y-%m-%d %H:%M:%S")
    return datetime.utcnow() < locked_until


# ---------------------------------------------------------------------------
# Routes
# ---------------------------------------------------------------------------

@app.route("/")
def index():
    if session.get("user_id"):
        return redirect(url_for("dashboard"))
    return redirect(url_for("login"))


@app.route("/register", methods=["GET", "POST"])
@csrf_protect
def register():
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")
        confirm_password = request.form.get("confirm_password", "")

        ok, msg = security.validate_username(username)
        if not ok:
            flash(msg, "error")
            return render_template("register.html")

        ok, msg = security.validate_email(email)
        if not ok:
            flash(msg, "error")
            return render_template("register.html")

        ok, msg = security.validate_password_strength(password)
        if not ok:
            flash(msg, "error")
            return render_template("register.html")

        if password != confirm_password:
            flash("Passwords do not match.", "error")
            return render_template("register.html")

        # Parameterized lookups — safe from SQL injection
        if db.get_user_by_username(g.db, username):
            flash("That username is already taken.", "error")
            return render_template("register.html")

        if db.get_user_by_email(g.db, email):
            flash("That email is already registered.", "error")
            return render_template("register.html")

        password_hash = security.hash_password(password)
        db.create_user(g.db, username, email, password_hash)

        flash("Account created successfully! Please log in.", "success")
        return redirect(url_for("login"))

    return render_template("register.html")


@app.route("/login", methods=["GET", "POST"])
@csrf_protect
def login():
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        ip_address = request.remote_addr

        user = db.get_user_by_username(g.db, username)

        # Generic message regardless of *why* it failed — avoids leaking
        # whether the username exists (prevents user enumeration).
        generic_error = "Invalid username or password."

        if not user:
            db.log_login_event(g.db, None, username, success=False, ip_address=ip_address)
            flash(generic_error, "error")
            return render_template("login.html")

        if is_account_locked(user):
            flash("This account is temporarily locked due to repeated failed "
                  "login attempts. Please try again later.", "error")
            db.log_login_event(g.db, user["id"], username, success=False, ip_address=ip_address)
            return render_template("login.html")

        if not security.verify_password(user["password_hash"], password):
            db.record_failed_attempt(g.db, user["id"], MAX_FAILED_ATTEMPTS, LOCKOUT_MINUTES)
            db.log_login_event(g.db, user["id"], username, success=False, ip_address=ip_address)
            flash(generic_error, "error")
            return render_template("login.html")

        # Password correct — reset failed-attempt counter
        db.reset_failed_attempts(g.db, user["id"])

        if user["totp_enabled"]:
            # Don't fully log in yet — require the 2FA step first.
            session["pending_2fa_user_id"] = user["id"]
            return redirect(url_for("verify_2fa"))

        session.clear()
        session["user_id"] = user["id"]
        session["username"] = user["username"]
        db.log_login_event(g.db, user["id"], username, success=True, ip_address=ip_address)
        flash(f"Welcome back, {user['username']}!", "success")
        return redirect(url_for("dashboard"))

    return render_template("login.html")


@app.route("/verify-2fa", methods=["GET", "POST"])
@csrf_protect
def verify_2fa():
    pending_user_id = session.get("pending_2fa_user_id")
    if not pending_user_id:
        return redirect(url_for("login"))

    user = db.get_user_by_id(g.db, pending_user_id)
    if not user:
        session.pop("pending_2fa_user_id", None)
        return redirect(url_for("login"))

    if request.method == "POST":
        code = request.form.get("totp_code", "").strip()
        if security.verify_totp(user["totp_secret"], code):
            session.clear()
            session["user_id"] = user["id"]
            session["username"] = user["username"]
            db.log_login_event(g.db, user["id"], user["username"], success=True,
                                ip_address=request.remote_addr)
            flash(f"Welcome back, {user['username']}!", "success")
            return redirect(url_for("dashboard"))
        else:
            db.log_login_event(g.db, user["id"], user["username"], success=False,
                                ip_address=request.remote_addr)
            flash("Invalid authentication code. Please try again.", "error")

    return render_template("verify_2fa.html")


@app.route("/dashboard")
@login_required
def dashboard():
    user = db.get_user_by_id(g.db, session["user_id"])
    return render_template("dashboard.html", user=user)


@app.route("/setup-2fa", methods=["GET", "POST"])
@login_required
@csrf_protect
def setup_2fa():
    user = db.get_user_by_id(g.db, session["user_id"])

    if request.method == "POST":
        code = request.form.get("totp_code", "").strip()
        pending_secret = session.get("pending_totp_secret")
        if not pending_secret:
            flash("Session expired. Please try setting up 2FA again.", "error")
            return redirect(url_for("setup_2fa"))

        if security.verify_totp(pending_secret, code):
            db.set_totp_secret(g.db, user["id"], pending_secret)
            db.enable_totp(g.db, user["id"], True)
            session.pop("pending_totp_secret", None)
            flash("Two-Factor Authentication has been enabled on your account!", "success")
            return redirect(url_for("dashboard"))
        else:
            flash("Incorrect code. Please check your authenticator app and try again.", "error")

    # Generate (or reuse) a pending secret for this setup session
    if "pending_totp_secret" not in session:
        session["pending_totp_secret"] = security.generate_totp_secret()

    secret = session["pending_totp_secret"]
    otpauth_uri = security.build_otpauth_uri(secret, user["username"])
    return render_template("setup_2fa.html", secret=secret, otpauth_uri=otpauth_uri, user=user)


@app.route("/disable-2fa", methods=["POST"])
@login_required
@csrf_protect
def disable_2fa():
    db.enable_totp(g.db, session["user_id"], False)
    flash("Two-Factor Authentication has been disabled.", "success")
    return redirect(url_for("dashboard"))


@app.route("/logout")
def logout():
    session.clear()
    flash("You have been logged out.", "success")
    return redirect(url_for("login"))


if __name__ == "__main__":
    db.init_db()
    print("[*] Database initialized (app.db)")
    print("[*] Starting Secure Login System on http://127.0.0.1:5000")
    app.run(debug=True)
