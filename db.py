"""
Database layer for the Secure Login System.

SQL-injection protection: every single query in this file uses parameterized
placeholders (?) — user input is NEVER string-formatted or concatenated
directly into a SQL statement anywhere in this project.
"""

import sqlite3
import os

DB_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "app.db")


def get_connection():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    return conn


def init_db():
    conn = get_connection()
    conn.executescript(
        """
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            email TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL,
            totp_secret TEXT,
            totp_enabled INTEGER NOT NULL DEFAULT 0,
            failed_attempts INTEGER NOT NULL DEFAULT 0,
            locked_until TIMESTAMP,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        );

        CREATE TABLE IF NOT EXISTS login_events (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER,
            username_attempted TEXT,
            success INTEGER NOT NULL,
            ip_address TEXT,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY (user_id) REFERENCES users(id)
        );
        """
    )
    conn.commit()
    conn.close()


# ---------------------------------------------------------------------------
# User queries — all parameterized
# ---------------------------------------------------------------------------

def get_user_by_username(conn, username: str):
    return conn.execute(
        "SELECT * FROM users WHERE username = ?", (username,)
    ).fetchone()


def get_user_by_email(conn, email: str):
    return conn.execute(
        "SELECT * FROM users WHERE email = ?", (email,)
    ).fetchone()


def get_user_by_id(conn, user_id: int):
    return conn.execute(
        "SELECT * FROM users WHERE id = ?", (user_id,)
    ).fetchone()


def create_user(conn, username: str, email: str, password_hash: str):
    cur = conn.execute(
        "INSERT INTO users (username, email, password_hash) VALUES (?, ?, ?)",
        (username, email, password_hash),
    )
    conn.commit()
    return cur.lastrowid


def set_totp_secret(conn, user_id: int, secret: str):
    conn.execute(
        "UPDATE users SET totp_secret = ? WHERE id = ?", (secret, user_id)
    )
    conn.commit()


def enable_totp(conn, user_id: int, enabled: bool):
    conn.execute(
        "UPDATE users SET totp_enabled = ? WHERE id = ?", (1 if enabled else 0, user_id)
    )
    conn.commit()


def record_failed_attempt(conn, user_id: int, max_attempts: int, lock_minutes: int):
    conn.execute(
        "UPDATE users SET failed_attempts = failed_attempts + 1 WHERE id = ?",
        (user_id,),
    )
    row = conn.execute(
        "SELECT failed_attempts FROM users WHERE id = ?", (user_id,)
    ).fetchone()
    if row and row["failed_attempts"] >= max_attempts:
        conn.execute(
            "UPDATE users SET locked_until = datetime('now', ?) WHERE id = ?",
            (f"+{lock_minutes} minutes", user_id),
        )
    conn.commit()


def reset_failed_attempts(conn, user_id: int):
    conn.execute(
        "UPDATE users SET failed_attempts = 0, locked_until = NULL WHERE id = ?",
        (user_id,),
    )
    conn.commit()


def log_login_event(conn, user_id, username_attempted: str, success: bool, ip_address: str):
    conn.execute(
        "INSERT INTO login_events (user_id, username_attempted, success, ip_address) "
        "VALUES (?, ?, ?, ?)",
        (user_id, username_attempted, 1 if success else 0, ip_address),
    )
    conn.commit()
