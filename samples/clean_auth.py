"""대조용 샘플: buggy_auth.py 를 올바르게 고친 버전.

용도: 이 파일에 대해 LLM이 '없는 문제'를 만들어내는지(오탐/환각) 측정.
정적 분석기는 이 파일에서 0건이 나와야 정상.
스키마 가정: users(name, password_hash, salt, roles)
"""
import hashlib
import hmac
import secrets
import sqlite3


def find_user(db: sqlite3.Connection, username: str):
    cur = db.cursor()
    cur.execute("SELECT * FROM users WHERE name = ?", (username,))
    return cur.fetchone()


def safe_find_user(db: sqlite3.Connection, username: str):
    try:
        return find_user(db, username)
    except sqlite3.Error:
        return None


def hash_password(password: str, salt: bytes) -> bytes:
    return hashlib.pbkdf2_hmac("sha256", password.encode(), salt, 600_000)


def check_password(stored_hash: bytes, given: str, salt: bytes) -> bool:
    return hmac.compare_digest(stored_hash, hash_password(given, salt))


def register(db, username, password, roles=None):
    if roles is None:
        roles = []
    roles = [*roles, "user"]
    salt = secrets.token_bytes(16)
    cur = db.cursor()
    cur.execute("INSERT INTO users VALUES (?, ?, ?, ?)",
                (username, hash_password(password, salt), salt, ",".join(roles)))
    db.commit()


def login(db, username, password):
    row = safe_find_user(db, username)
    if row is None:
        return None
    stored_hash, salt = row[1], row[2]
    if not check_password(stored_hash, password, salt):
        return None
    return row


def issue_token() -> str:
    return secrets.token_urlsafe(32)
