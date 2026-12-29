# Server mode

Local mode checks a folder on your machine. Server mode runs the same checks
for a team, on every push, and adds attacks on a running copy of the app.
It is optional.

## What it adds

- **Checks on every push and pull request**, through a GitHub App.
- **Attacks on a running copy.** The app is built and started in a Docker
  sandbox, probed with OWASP ZAP and proof checks, then destroyed.
- **Proof.** A runtime finding shows the request that worked and the response.
- **Faster repeat checks.** gitleaks and semgrep skip unchanged files. trivy
  always reads the whole project.
- **Sign-in** with GitHub.

## Start

You need Docker on Linux x86-64; the runner images download x86-64 scanner
binaries. Set `DOCKER_GID` in `.env` to the group id of the Docker socket on
your host (`stat -c %g /var/run/docker.sock`).

```bash
cp .env.example .env    # fill in the GitHub App and OAuth values
./bin/server.sh
```

The script starts Postgres, Redis, the engine, the workers and the
dashboard, then prints the dashboard address.

## Settings

| Value | Purpose |
|---|---|
| `GITHUB_APP_ID`, `GITHUB_PRIVATE_KEY`, `GITHUB_WEBHOOK_SECRET` | The GitHub App. Webhooks are refused without the secret |
| `GITHUB_CLIENT_ID`, `GITHUB_CLIENT_SECRET` | Dashboard sign-in |
| `TESSERA_SETTINGS_TOKEN` | Protects the engine API. Required on any shared host |
| `AUTH_SECRET` | Signs the session cookie |
| `DASHBOARD_URL` | Public address; the OAuth callback is this plus `/api/auth/callback` |
| `TESSERA_TRACKED_REPOSITORIES` | Comma-separated allowlist of repositories; empty means all installed |
| `AGENT_BASE_URL`, `AGENT_MODEL`, `AGENT_API_KEY` | Model that reviews findings; optional. See [models](local-model.md) |

## More

- [GitHub App setup](github-app.md)
- [Check types](check-types.md)
- [Signed-in access checks](signed-in-checks.md)
- [Agent integration](agent-gateway.md)
- [Security notes](controls.md): read the limits first

## Tests

```bash
cd engine && .venv/bin/pip install -r requirements-dev.txt && .venv/bin/python -m pytest -q
cd web && npm install && npx tsc --noEmit
```
