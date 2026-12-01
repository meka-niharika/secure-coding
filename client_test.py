import requests
import pyotp

BASE_URL = "http://127.0.0.1:5000"

session = {
    "access_token": None,
    "refresh_token": None,
    "totp_secret": None,
}


def register():
    username = input("Enter new username: ").strip()
    password = input("Enter new password (min 8 chars): ").strip()
    res = requests.post(f"{BASE_URL}/register", json={"username": username, "password": password})
    print(f"[{res.status_code}]", res.json())


def login():
    username = input("Username: ").strip()
    password = input("Password: ").strip()
    
    # Helper for demo: show current TOTP code if enabled in this session
    if session["totp_secret"]:
        current_code = pyotp.TOTP(session["totp_secret"]).now()
        print(f"(Demo Hint - Current TOTP code is: {current_code})")
        
    totp_code = input("6-digit MFA code (press Enter to skip if not enabled): ").strip()

    res = requests.post(
        f"{BASE_URL}/login",
        json={"username": username, "password": password, "totp_code": totp_code},
    )
    data = res.json()
    print(f"[{res.status_code}]", data)

    if res.status_code == 200:
        session["access_token"] = data["access_token"]
        session["refresh_token"] = data["refresh_token"]


def enable_mfa():
    if not session["access_token"]:
        print("You must log in first!")
        return

    headers = {"Authorization": f"Bearer {session['access_token']}"}
    res = requests.post(f"{BASE_URL}/enable-mfa", headers=headers)
    data = res.json()
    print(f"[{res.status_code}]", data)

    if res.status_code == 200:
        session["totp_secret"] = data["secret"]
        print("MFA enabled! You will need a 6-digit code on your next login.")


def access_protected():
    if not session["access_token"]:
        print("No access token in session. Trying without token...")
        headers = {}
    else:
        headers = {"Authorization": f"Bearer {session['access_token']}"}

    res = requests.get(f"{BASE_URL}/protected", headers=headers)
    print(f"[{res.status_code}]", res.json())


def refresh_tokens():
    if not session["refresh_token"]:
        print("No refresh token available. Log in first!")
        return

    res = requests.post(f"{BASE_URL}/refresh", json={"refresh_token": session["refresh_token"]})
    data = res.json()
    print(f"[{res.status_code}]", data)

    if res.status_code == 200:
        session["access_token"] = data["access_token"]
        session["refresh_token"] = data["refresh_token"]
        print("Tokens rotated! Old refresh token is now revoked.")


def logout():
    if not session["access_token"]:
        print("Not logged in!")
        return

    headers = {"Authorization": f"Bearer {session['access_token']}"}
    res = requests.post(
        f"{BASE_URL}/logout",
        headers=headers,
        json={"refresh_token": session["refresh_token"]},
    )
    print(f"[{res.status_code}]", res.json())


def main():
    while True:
        print("\n--- Secure Auth Client Menu ---")
        print("1. Register")
        print("2. Login")
        print("3. Enable MFA (TOTP)")
        print("4. Access Protected Resource")
        print("5. Refresh Token")
        print("6. Logout (Revoke Tokens)")
        print("0. Exit")

        choice = input("Select an option: ").strip()
        if choice == "1":
            register()
        elif choice == "2":
            login()
        elif choice == "3":
            enable_mfa()
        elif choice == "4":
            access_protected()
        elif choice == "5":
            refresh_tokens()
        elif choice == "6":
            logout()
        elif choice == "0":
            break
        else:
            print("Invalid option.")


if __name__ == "__main__":
    main()

