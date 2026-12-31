import requests

BASE_URL = "https://herokuapp.com"
METRICS_URL = f"{BASE_URL}/metrics"

print("[*] Auditing Prometheus /metrics Endpoint for Unauthenticated Access...\n")
response = requests.get(METRICS_URL)

if response.status_code == 200 and "process_cpu" in response.text:
    lines = [line for line in response.text.splitlines() if not line.startswith("#") and line.strip()]
    print(f"[+] VULNERABLE: /metrics is publicly accessible (Status: 200 OK)")
    print(f"[+] Total exposed telemetry metrics: {len(lines)}")
    for sample in lines[:5]:
        print(f"    {sample}")
else:
    print(f"[-] Endpoint secured or unavailable (Status: {response.status_code})")

