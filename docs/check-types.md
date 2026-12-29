# Check types

Server mode can run less than a full check. Local mode always runs `code`.

| Type | What runs | Starts the app |
|---|---|---|
| `full` | gitleaks, semgrep, trivy, ZAP spider and active scan, all probes | yes |
| `demo` | gitleaks, semgrep, trivy, ZAP passive baseline, all probes | yes |
| `code` | gitleaks, semgrep, trivy | no |
| `dast` | ZAP spider and active scan, all probes | yes |
| `targeted:ssrf`, `targeted:sqli`, `targeted:cmdi`, `targeted:xss`, `targeted:traversal` | that one probe, no ZAP | yes |

`code-only` and `code_only` mean `code`; `dast-only` and `dast_only` mean `dast`.

## Probes

Tessera's own probes report a finding only when the response proves the attack
worked.

| Probe | Proof |
|---|---|
| `sqli` | True and false conditions change the result, or a database error comes back |
| `cmdi` | The shell evaluates an arithmetic expression next to a random marker |
| `xss` | An HTML tag from the request comes back unescaped |
| `traversal` | The server returns `/etc/passwd` |
| `ssrf` | A canary server inside the sandbox receives the request |
| `open_redirect` | The `Location` header points at the attacker's host |
| `ssti` | The template engine evaluates an arithmetic expression |
| `crlf` | A line break in a parameter adds a header to the response |
| `idor` | Another user, or nobody, can read an object only its owner lists. See [signed-in checks](signed-in-checks.md) |

Limits of the probes:

- Routes are discovered for Flask, FastAPI and Express only.
- Routes with a parameter in the path are skipped. Bodies are sent as forms.
- At most 200 endpoints and 1600 requests per check.
- The SSRF probe is skipped if the canary cannot start.

ZAP findings are a different kind: they are ZAP's own alerts at ZAP's severity,
without proof. They are stored but not marked as proven.

## Start one from the API

```bash
curl -X POST "$TESSERA_URL/api/scans" \
  -H "X-Tessera-Settings-Token: $TESSERA_SETTINGS_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"repository_id": 3, "scan_profile": "targeted:ssrf", "commit_sha": "<full sha>"}'
```

Attacks always go to the copy of the app Tessera started, never to a URL you
supply.

## What the agent may change

With an [agent gateway](agent-gateway.md), the agent may narrow a `full` or
`demo` check to `code`, or to fewer probes. It cannot widen a check or turn a
targeted check into a full one.
