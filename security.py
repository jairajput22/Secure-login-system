"""
Security helpers:
  - Password hashing (via werkzeug's scrypt-based hasher — a strong, salted,
    memory-hard KDF with the same security goals as bcrypt/Argon2)
  - A from-scratch TOTP (Time-based One-Time Password, RFC 6238) implementation
    for optional Two-Factor Authentication, using only the Python standard
    library (hmac/hashlib/base64/time) — no third-party package required.
  - Basic input validation (username, email, password strength).

NOTE ON PASSWORD HASHING CHOICE
--------------------------------
This project was built in an offline environment without access to PyPI, so
it uses werkzeug.security's `generate_password_hash(..., method="scrypt")`
instead of bcrypt/argon2-cffi. scrypt is also a salted, memory-hard,
industry-accepted password hashing algorithm (recommended by OWASP as an
alternative to bcrypt/Argon2). If you have internet access, you can swap in
bcrypt or Argon2 by:
    pip install bcrypt          # or: pip install argon2-cffi
and replacing hash_password()/verify_password() below accordingly — the rest
of the app doesn't need to change.
"""

import base64
import hashlib
import hmac
import os
import re
import secrets
import struct
import time

from werkzeug.security import generate_password_hash, check_password_hash

# ---------------------------------------------------------------------------
# Password hashing
# ---------------------------------------------------------------------------

def hash_password(password: str) -> str:
    return generate_password_hash(password, method="scrypt")


def verify_password(password_hash: str, password: str) -> bool:
    return check_password_hash(password_hash, password)


# ---------------------------------------------------------------------------
# Input validation
# ---------------------------------------------------------------------------

USERNAME_REGEX = re.compile(r"^[a-zA-Z0-9_]{3,20}$")
EMAIL_REGEX = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")


def validate_username(username: str):
    if not username or not USERNAME_REGEX.match(username):
        return False, "Username must be 3-20 characters (letters, numbers, underscore only)."
    return True, None


def validate_email(email: str):
    if not email or not EMAIL_REGEX.match(email):
        return False, "Please enter a valid email address."
    return True, None


def validate_password_strength(password: str):
    if not password or len(password) < 8:
        return False, "Password must be at least 8 characters long."
    if not re.search(r"[A-Z]", password):
        return False, "Password must contain at least one uppercase letter."
    if not re.search(r"[a-z]", password):
        return False, "Password must contain at least one lowercase letter."
    if not re.search(r"[0-9]", password):
        return False, "Password must contain at least one digit."
    if not re.search(r"[^a-zA-Z0-9]", password):
        return False, "Password must contain at least one special character."
    return True, None


# ---------------------------------------------------------------------------
# TOTP — RFC 6238 (stdlib-only implementation)
# ---------------------------------------------------------------------------

def generate_totp_secret() -> str:
    """Generate a random base32 secret suitable for authenticator apps."""
    random_bytes = secrets.token_bytes(20)
    return base64.b32encode(random_bytes).decode("utf-8")


def _hotp(secret_b32: str, counter: int, digits: int = 6) -> str:
    key = base64.b32decode(secret_b32.upper())
    counter_bytes = struct.pack(">Q", counter)
    hmac_hash = hmac.new(key, counter_bytes, hashlib.sha1).digest()
    offset = hmac_hash[-1] & 0x0F
    truncated = hmac_hash[offset:offset + 4]
    code_int = struct.unpack(">I", truncated)[0] & 0x7FFFFFFF
    return str(code_int % (10 ** digits)).zfill(digits)


def get_totp(secret_b32: str, for_time: float = None, step: int = 30, digits: int = 6) -> str:
    if for_time is None:
        for_time = time.time()
    counter = int(for_time // step)
    return _hotp(secret_b32, counter, digits)


def verify_totp(secret_b32: str, code: str, step: int = 30, digits: int = 6, valid_window: int = 1) -> bool:
    """Accept the code if it matches the current time step or one step
    before/after (to tolerate small clock drift), using constant-time compare."""
    if not code or not code.isdigit() or len(code) != digits:
        return False
    now = time.time()
    for offset in range(-valid_window, valid_window + 1):
        candidate = get_totp(secret_b32, now + offset * step, step, digits)
        if hmac.compare_digest(candidate, code):
            return True
    return False


def build_otpauth_uri(secret_b32: str, account_name: str, issuer: str = "SecureLoginApp") -> str:
    """Build the otpauth:// URI that authenticator apps (Google Authenticator,
    Authy, etc.) can scan as a QR code to add this account."""
    from urllib.parse import quote

    label = quote(f"{issuer}:{account_name}")
    return (
        f"otpauth://totp/{label}?secret={secret_b32}&issuer={quote(issuer)}"
        f"&algorithm=SHA1&digits=6&period=30"
    )
