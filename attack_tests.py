import base64
import json
import uuid
import requests
import pyotp

BASE_URL = "http://127.0.0.1:5000"

# Generate unique test usernames so existing users in auth.db are untouched
test_alice = f"alice_{uuid.uuid4().hex[:6]}"
test_bob = f"bob_{uuid.uuid4().hex[:6]}"


def b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("utf-8")


print(f"=== 1. NORMAL FLOW & MFA TEST ({test_alice}) ===")
requests.post(f"{BASE_URL}/register", json={"username": test_alice, "password": "StrongPassword123"})
res = requests.post(f"{BASE_URL}/login", json={"username": test_alice, "password": "StrongPassword123"})
tokens = res.json()
print("Initial Login:", res.status_code, list(tokens.keys()))

# Enable MFA
headers = {"Authorization": f"Bearer {tokens['access_token']}"}
mfa_res = requests.post(f"{BASE_URL}/enable-mfa", headers=headers).json()
totp_secret = mfa_res["secret"]
print("MFA Enabled. Secret generated.")

# Login with MFA
code = pyotp.TOTP(totp_secret).now()
mfa_login = requests.post(
    f"{BASE_URL}/login",
    json={"username": test_alice, "password": "StrongPassword123", "totp_code": code},
).json()
access_token = mfa_login["access_token"]
refresh_token = mfa_login["refresh_token"]
print("MFA Login Success:", "access_token" in mfa_login)


print("\n=== 2. ATTACK TEST: alg:none TOKEN FORGERY (CWE-347) ===")
_, payload_b64, _ = access_token.split(".")
forged_header = b64url_encode(json.dumps({"alg": "none", "typ": "JWT"}).encode())
forged_token = f"{forged_header}.{payload_b64}."
atk1 = requests.get(f"{BASE_URL}/protected", headers={"Authorization": f"Bearer {forged_token}"})
print(f"Attack 1 Result (Expected 401): {atk1.status_code} -> {atk1.json()}")


print("\n=== 3. ATTACK TEST: LOGOUT & REVOKED TOKEN REPLAY ===")
requests.post(
    f"{BASE_URL}/logout",
    headers={"Authorization": f"Bearer {access_token}"},
    json={"refresh_token": refresh_token},
)
atk2_access = requests.get(f"{BASE_URL}/protected", headers={"Authorization": f"Bearer {access_token}"})
atk2_refresh = requests.post(f"{BASE_URL}/refresh", json={"refresh_token": refresh_token})
print(f"Replay Access Token (Expected 401): {atk2_access.status_code} -> {atk2_access.json()}")
print(f"Replay Refresh Token (Expected 401): {atk2_refresh.status_code} -> {atk2_refresh.json()}")


print(f"\n=== 4. ATTACK TEST: BRUTE FORCE LOCKOUT (CWE-307) ({test_bob}) ===")
requests.post(f"{BASE_URL}/register", json={"username": test_bob, "password": "BobPassword123"})
for i in range(1, 7):
    r = requests.post(f"{BASE_URL}/login", json={"username": test_bob, "password": "WrongPassword"})
    print(f"Attempt {i}: Status {r.status_code} -> {r.json()}")
