import time
import sqlite3 
import io
import qrcode
import base64
from functools import wraps
from flask import Flask, request, jsonify , send_from_directory
import jwt
from security import (
    DB_NAME,
    hash_password,
    verify_password,
    create_tokens,
    verify_token,
    revoke_token,
    generate_totp_secret,
    verify_totp_code,
)

app = Flask(__name__)

MAX_FAILED_ATTEMPTS = 5
LOCKOUT_SECONDS = 300  # 5-minute lockout (Mitigates CWE-307)


def init_db():
    conn = sqlite3.connect(DB_NAME)
    conn.execute("""
        CREATE TABLE IF NOT EXISTS users (
            username TEXT PRIMARY KEY,
            password_hash TEXT NOT NULL,
            totp_secret TEXT,
            failed_attempts INTEGER DEFAULT 0,
            locked_until REAL DEFAULT 0
        )
    """)
    conn.execute("""
        CREATE TABLE IF NOT EXISTS revoked_tokens (
            jti TEXT PRIMARY KEY
        )
    """)
    conn.commit()
    conn.close()


def require_access_token(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        auth_header = request.headers.get("Authorization", "")
        if not auth_header.startswith("Bearer "):
            return jsonify({"error": "Missing or malformed Authorization header"}), 401

        token = auth_header.split(" ", 1)[1]
        try:
            payload = verify_token(token, expected_type="access")
            request.user = payload["sub"]
            request.token_payload = payload
        except jwt.ExpiredSignatureError:
            return jsonify({"error": "Access token expired"}), 401
        except jwt.InvalidTokenError as e:
            return jsonify({"error": f"Invalid token: {str(e)}"}), 401

        return f(*args, **kwargs)
    return decorated

@app.route("/", methods=["GET"])
def home():
    return send_from_directory(".", "index.html")

@app.route("/register", methods=["POST"])
def register():
    data = request.get_json() or {}
    username = data.get("username", "").strip()
    password = data.get("password", "")

    if not username or len(password) < 8:
        return jsonify({"error": "Username required and password must be >= 8 chars"}), 400

    pw_hash = hash_password(password)
    try:
        conn = sqlite3.connect(DB_NAME)
        conn.execute(
            "INSERT INTO users (username, password_hash) VALUES (?, ?)",
            (username, pw_hash),
        )
        conn.commit()
        conn.close()
    except sqlite3.IntegrityError:
        return jsonify({"error": "Username already exists"}), 409

    return jsonify({"message": f"User '{username}' registered successfully"}), 201


@app.route("/login", methods=["POST"])
def login():
    data = request.get_json() or {}
    username = data.get("username", "").strip()
    password = data.get("password", "")
    totp_code = data.get("totp_code", "")

    conn = sqlite3.connect(DB_NAME)
    conn.row_factory = sqlite3.Row
    user = conn.execute("SELECT * FROM users WHERE username = ?", (username,)).fetchone()

    if not user:
        conn.close()
        return jsonify({"error": "Invalid credentials"}), 401

    # Check account lockout (CWE-307)
    now = time.time()
    if now < user["locked_until"]:
        remaining = int(user["locked_until"] - now)
        conn.close()
        return jsonify({"error": f"Account locked. Try again in {remaining}s"}), 429

    # Verify password
    if not verify_password(password, user["password_hash"]):
        attempts = user["failed_attempts"] + 1
        locked_until = now + LOCKOUT_SECONDS if attempts >= MAX_FAILED_ATTEMPTS else 0
        conn.execute(
            "UPDATE users SET failed_attempts = ?, locked_until = ? WHERE username = ?",
            (attempts, locked_until, username),
        )
        conn.commit()
        conn.close()
        if locked_until > 0:
            return jsonify({"error": "Too many failed attempts. Account locked for 5 minutes."}), 429
        return jsonify({"error": "Invalid credentials"}), 401

    # Verify TOTP MFA if enabled
    if user["totp_secret"]:
        if not verify_totp_code(user["totp_secret"], totp_code):
            conn.close()
            return jsonify({"error": "Invalid or missing MFA TOTP code"}), 401

    # Reset failed attempts on successful login
    conn.execute(
        "UPDATE users SET failed_attempts = 0, locked_until = 0 WHERE username = ?",
        (username,),
    )
    conn.commit()
    conn.close()

    tokens = create_tokens(username)
    return jsonify(tokens), 200


@app.route("/enable-mfa", methods=["POST"])
@require_access_token
def enable_mfa():
    mfa_data = generate_totp_secret(request.user)
    conn = sqlite3.connect(DB_NAME)
    conn.execute(
        "UPDATE users SET totp_secret = ? WHERE username = ?",
        (mfa_data["secret"], request.user),
    )
    conn.commit()
    conn.close()

    # Generate QR code locally in memory (no external internet needed)
    img = qrcode.make(mfa_data["provisioning_uri"])
    buf = io.BytesIO()
    img.save(buf, format="PNG")
    qr_b64 = base64.b64encode(buf.getvalue()).decode("utf-8")
    mfa_data["qr_image"] = f"data:image/png;base64,{qr_b64}"

    return jsonify(mfa_data), 200



@app.route("/refresh", methods=["POST"])
def refresh():
    data = request.get_json() or {}
    refresh_token = data.get("refresh_token", "")

    try:
        payload = verify_token(refresh_token, expected_type="refresh")
        # Rotate refresh token: revoke the old one so it cannot be reused
        revoke_token(payload["jti"])
        new_tokens = create_tokens(payload["sub"])
        return jsonify(new_tokens), 200
    except jwt.InvalidTokenError as e:
        return jsonify({"error": f"Refresh failed: {str(e)}"}), 401


@app.route("/logout", methods=["POST"])
@require_access_token
def logout():
    data = request.get_json() or {}
    # Revoke current access token
    revoke_token(request.token_payload["jti"])

    # Also revoke refresh token if provided
    refresh_token = data.get("refresh_token")
    if refresh_token:
        try:
            ref_payload = verify_token(refresh_token, expected_type="refresh")
            revoke_token(ref_payload["jti"])
        except jwt.InvalidTokenError:
            pass

    return jsonify({"message": "Logged out and tokens revoked"}), 200


@app.route("/protected", methods=["GET"])
@require_access_token
def protected():
    return jsonify({"message": f"Access granted! Hello, {request.user}."}), 200


if __name__ == "__main__":
    init_db()
    app.run(debug=True, port=5000)

