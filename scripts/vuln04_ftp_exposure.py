import requests

BASE_URL = "https://herokuapp.com"
SENSITIVE_PATHS = [
    "/ftp",
    "/ftp/acquisitions.md",
    "/ftp/incident-support.kdbx",
    "/ftp/coupons_2013.md.bak"
]

print("[*] Checking for Unauthenticated Sensitive File Exposure...\n")
for path in SENSITIVE_PATHS:
    url = f"{BASE_URL}{path}"
    response = requests.get(url)
    if response.status_code == 200:
        print(f"[+] EXPOSED (200 OK) -> {url} ({len(response.content)} bytes)")
    else:
        print(f"[-] Protected/Not Found ({response.status_code}) -> {url}")

