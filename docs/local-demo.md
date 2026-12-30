# Local demonstration: finding and fixing a header baseline

This demo needs only Python 3.11+ and loopback access. It sends no requests to external systems and uses synthetic content.

## 1. Start the local server

```bash
rm -f /tmp/0xnull-demo-url
python3 examples/local_demo.py --port 8000 --ready-file /tmp/0xnull-demo-url &
SERVER_PID=$!
trap 'kill "$SERVER_PID" 2>/dev/null || true' EXIT
for _ in {1..50}; do
  [[ -s /tmp/0xnull-demo-url ]] && break
  sleep 0.1
done
[[ -s /tmp/0xnull-demo-url ]] || { echo "Demo did not start"; exit 1; }
```

Available routes:

| Route | Purpose |
| :--- | :--- |
| `/insecure` | Intentionally incomplete security-header baseline |
| `/secure` | Hardened response headers |
| `/cookie` | Synthetic cookie missing recommended attributes |

The server accepts only an IPv4 loopback bind. Port `0` asks the operating system for a free port and writes the actual URL to the ready file.

## 2. Capture the insecure baseline

```bash
python3 tools/http_headers_audit.py http://127.0.0.1:8000/insecure \
  --allow-private \
  --json \
  --sarif local-demo.sarif \
  --sarif-location examples/nginx-headers.conf > local-demo-report.json
```

The captured [insecure JSON report](examples/local-demo-report.json) contains six findings:

- missing Content-Security-Policy;
- no explicit clickjacking protection;
- missing X-Content-Type-Options;
- missing Referrer-Policy;
- missing Permissions-Policy;
- informational Server disclosure.

The matching [SARIF report](examples/local-demo.sarif) was validated against the official OASIS SARIF 2.1.0 schema. It contains deterministic fingerprints and points Code Scanning alerts to the reviewed [`examples/nginx-headers.conf`](../examples/nginx-headers.conf) anchor.

## 3. Apply a defensive baseline

Review and adapt [`examples/nginx-headers.conf`](../examples/nginx-headers.conf) to the application. In Nginx, include it inside the appropriate `server {}` block and test before reload:

```bash
sudo nginx -t
sudo systemctl reload nginx
```

Do not enable HSTS until every required host supports HTTPS. A CSP must be tested against actual application assets; copying a policy without review can break the application.

## 4. Verify the hardened route

```bash
python3 tools/http_headers_audit.py http://127.0.0.1:8000/secure \
  --allow-private --json > local-demo-secure-report.json
```

The captured [hardened JSON report](examples/local-demo-secure-report.json) has no high, medium, or low findings. One informational `technology_disclosure` observation remains for the synthetic demo Server header; it is intentionally not hidden.

Compare the two reports locally:

```bash
python3 - <<'PY'
import json
from pathlib import Path

paths = {
    "insecure": Path("docs/examples/local-demo-report.json"),
    "secure": Path("docs/examples/local-demo-secure-report.json"),
}
for name, path in paths.items():
    report = json.loads(path.read_text(encoding="utf-8"))
    print(name, len(report["findings"]), sorted({item["severity"] for item in report["findings"]}))
PY
```

Expected output:

```text
insecure 6 ['info', 'low', 'medium']
secure 1 ['info']
```

The comparison demonstrates only the implemented header baseline. It does not establish application security.

## 5. Use the same evidence in CI

Follow the [Code Scanning integration](code-scanning.md) to generate JSON/SARIF on a trusted runner and upload findings to GitHub. For a complete local simulation, stop the server with `kill "$SERVER_PID"` or let the configured shell trap clean it up on exit.
