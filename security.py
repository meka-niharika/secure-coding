import os
import uuid
import sqlite3
from datetime import datetime, timedelta, timezone
import bcrypt
import jwt
import pyotp
from dotenv import load_dotenv

load_dotenv()

JWT_SECRET = os.getenv("JWT_SECRET_KEY")
if not JWT_SECRET:
    raise RuntimeError("JWT_SECRET_KEY is missing from environment variables!")

DB_NAME = "auth.db"
ALGORITHM = "HS256"  # Strictly pinned algorithm (Mitigates CWE-347)


# --- Password Hashing (CWE-916) ---
def hash_password(plain_password: str) -> str:
    salt = bcrypt.gensalt(rounds=12)
    return bcrypt.hashpw(plain_password.encode("utf-8"), salt).decode("utf-8")


def verify_password(plain_password: str, hashed_password: str) -> bool:
    return bcrypt.checkpw(plain_password.encode("utf-8"), hashed_password.encode("utf-8"))


# --- JWT Creation & Verification (CWE-347) ---
def create_tokens(username: str) -> dict:
    now = datetime.now(timezone.utc)

    access_payload = {
        "sub": username,
        "type": "access",
        "jti": str(uuid.uuid4()),
        "iat": now,
        "exp": now + timedelta(minutes=5),  # Short-lived access token
    }

    refresh_payload = {
        "sub": username,
        "type": "refresh",
        "jti": str(uuid.uuid4()),
        "iat": now,
        "exp": now + timedelta(days=7),  # Longer-lived refresh token
    }

    access_token = jwt.encode(access_payload, JWT_SECRET, algorithm=ALGORITHM)
    refresh_token = jwt.encode(refresh_payload, JWT_SECRET, algorithm=ALGORITHM)

    return {"access_token": access_token, "refresh_token": refresh_token}


def revoke_token(jti: str):
    conn = sqlite3.connect(DB_NAME)
    conn.execute("INSERT OR IGNORE INTO revoked_tokens (jti) VALUES (?)", (jti,))
    conn.commit()
    conn.close()


def is_token_revoked(jti: str) -> bool:
    conn = sqlite3.connect(DB_NAME)
    cur = conn.execute("SELECT 1 FROM revoked_tokens WHERE jti = ?", (jti,))
    revoked = cur.fetchone() is not None
    conn.close()
    return revoked


def verify_token(token: str, expected_type: str) -> dict:
    # Explicitly pass algorithms=[ALGORITHM] to reject 'alg:none' and algorithm confusion
    payload = jwt.decode(token, JWT_SECRET, algorithms=[ALGORITHM])

    if payload.get("type") != expected_type:
        raise jwt.InvalidTokenError(f"Expected {expected_type} token")

    if is_token_revoked(payload.get("jti")):
        raise jwt.InvalidTokenError("Token has been revoked")

    return payload


# --- TOTP Multi-Factor Authentication ---
def generate_totp_secret(username: str) -> dict:
    secret = pyotp.random_base32()
    uri = pyotp.totp.TOTP(secret).provisioning_uri(
        name=username, issuer_name="SecureAuthMicroservice"
    )
    return {"secret": secret, "provisioning_uri": uri}


def verify_totp_code(secret: str, code: str) -> bool:
    if not code:
        return False
    totp = pyotp.TOTP(secret)
    return totp.verify(str(code), valid_window=1)

