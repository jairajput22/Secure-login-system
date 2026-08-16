# 🔒 Secure Login System

A secure login web app built with **Flask**, implementing hashed-password authentication, protection against SQL injection, session management, and optional Two-Factor Authentication (2FA).

## Features

- ✅ **User registration and login** with hashed passwords (see note below on bcrypt/Argon2 vs. scrypt)
- ✅ **Input validation** — username format, email format, password strength (length, upper/lowercase, digit, special character)
- ✅ **SQL injection protection** — every database query in the entire app uses parameterized placeholders (see `db.py`); user input is never concatenated into SQL
- ✅ **Session management** — signed, HttpOnly cookies via Flask sessions; a dedicated **logout** route that fully clears the session
- ✅ **Optional Two-Factor Authentication (2FA)** — TOTP (RFC 6238), compatible with Google Authenticator / Authy / Microsoft Authenticator
- ✅ Bonus hardening included beyond the core requirements:
  - **CSRF protection** on every form (per-session token, checked on every POST)
  - **Account lockout** after 5 failed login attempts (15-minute lock) to slow brute-force attacks
  - **Generic login error messages** (doesn't reveal whether the username or the password was wrong — prevents user enumeration)
  - **Login event logging** (success/failure, IP, timestamp) for auditing

## ⚠️ Important note on the crypto libraries used

This project was built in an **offline environment without access to PyPI**, so it could not install `bcrypt`, `argon2-cffi`, or `pyotp`. Instead:

- **Password hashing** uses `werkzeug.security`'s `scrypt`-based hasher (Werkzeug ships with Flask, so no extra install is needed). **scrypt is also a salted, memory-hard KDF** and is OWASP's recommended alternative when bcrypt/Argon2 aren't available — it provides the same core security properties (resistant to GPU/rainbow-table attacks, unique salt per password).
- **2FA (TOTP)** is implemented **from scratch, RFC 6238-compliant**, using only Python's standard library (`hmac`, `hashlib`, `base64`, `time`) — no `pyotp` needed. It's fully tested and interoperable with real authenticator apps.

**If you have internet access**, you can swap in the more commonly-cited libraries with a couple of line changes:
```bash
pip install bcrypt        # or: pip install argon2-cffi
pip install pyotp qrcode[pil]
```
then update `hash_password()` / `verify_password()` in `security.py` accordingly. The rest of the app (`app.py`, `db.py`, templates) doesn't need to change.

## Project structure

```
secure-login-system/
├── app.py                 # Flask app: routes, session/CSRF/lockout logic
├── db.py                   # SQLite layer — all queries parameterized
├── security.py              # Password hashing, TOTP (2FA), input validation
├── requirements.txt
├── templates/
│   ├── base.html
│   ├── register.html
│   ├── login.html
│   ├── verify_2fa.html
│   ├── setup_2fa.html
│   └── dashboard.html
├── static/
│   └── style.css
└── README.md
```

## Setup & run

```bash
pip install -r requirements.txt
python app.py
```

Then open **http://127.0.0.1:5000** in your browser. The SQLite database (`app.db`) is created automatically on first run.

## How to use it

1. **Register** a new account (`/register`) — username, email, and a password meeting the strength rules.
2. **Log in** (`/login`) with your credentials.
3. From the **dashboard**, click **"Enable Two-Factor Authentication"** to set up 2FA:
   - Add the shown setup key to an authenticator app (Google Authenticator, Authy, etc. — choose "manual entry" / "enter a setup key")
   - Enter the 6-digit code it generates to confirm and enable 2FA
4. **Log out and log back in** — you'll now be asked for your 2FA code after your password, before being let in.
5. You can **disable 2FA** at any time from the dashboard.

## Security measures — how each requirement is met

| Requirement | Implementation |
|---|---|
| Hashed passwords | `werkzeug.security.generate_password_hash(..., method="scrypt")` — salted, memory-hard hashing; plaintext passwords are never stored or logged |
| Input validation | Server-side regex checks for username/email format and password complexity in `security.py`, enforced before any DB write |
| SQL injection protection | All queries in `db.py` use `?` parameterized placeholders — confirmed by testing a `' OR '1'='1` login payload, which is safely treated as a literal string, not SQL |
| Session management | Flask's signed, `HttpOnly`, `SameSite=Lax` session cookies; `/logout` calls `session.clear()` |
| Logout feature | `GET /logout` route clears the session and redirects to login |
| Optional 2FA | TOTP (RFC 6238) implemented from scratch in `security.py`; setup/verify/disable flows in `app.py` |

## Testing performed

The full flow was tested programmatically (registration, weak-password rejection, SQL-injection payload handling, password hashing at rest, login, session-protected routes, logout, 5-failed-attempts lockout, full 2FA setup → forced 2FA challenge on next login → wrong-code rejection → correct-code login → disable, and missing-CSRF-token rejection) — all passed.

## Production deployment notes

This is built for learning purposes. Before deploying for real:
- Set `app.config["SESSION_COOKIE_SECURE"] = True` and serve over HTTPS only
- Set a fixed, secret `SECRET_KEY` via an environment variable (don't rely on the auto-generated one, which changes on every restart and invalidates all sessions)
- Run behind a production WSGI server (e.g. Gunicorn/uWSGI), not Flask's built-in dev server
- Consider rate-limiting login attempts by IP as well as by account
- Consider adding password-reset-via-email and email verification flows
