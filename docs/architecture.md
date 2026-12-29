# Architecture

Tessera checks code for security problems. It has two modes that share one
engine, one set of scanners and one dashboard.

- **Local mode** checks a folder on your machine. See [local mode](local-mode.md).
- **Server mode** checks GitHub repositories on every push and can attack a
  running copy of the app. See [server mode](server-mode.md).

## Parts

| Part | Where | What it does |
|---|---|---|
| Dashboard | `web/` | Next.js app. Shows projects, checks and findings. Talks to the engine through its own `/api/engine` proxy. |
| Engine | `engine/tessera/` | FastAPI service. Starts checks, stores results, groups and scores findings. |
| Code runner | `runners/code/` | Server mode only. Runs the code scanners from a Redis queue. |
| Live runner | `runners/live/` | Server mode only. Builds the app, starts it, attacks it, removes it. |
| Sample app | `sample-app/` | A small Flask app with deliberate holes, for trying server mode. |

Local mode needs none of the runners: the engine runs the scanners itself on a
background thread and keeps its data in SQLite. Server mode uses Postgres and
Redis.

## Engine layout

| Package | Role |
|---|---|
| `routes/` | HTTP API |
| `store/` | Database tables and session |
| `pipeline/` | Planning a check, getting the source, running scanners, reading their output |
| `triage/` | Grouping findings into issues, severity, CVSS score, evidence, code inventory |
| `sandbox/` | Starting the app in Docker, probes, signed-in access checks |
| `review/` | Optional AI review: model endpoint, prompts, fix text |
| `github/` | GitHub App client, repository sync, Check Runs and PR comments |

## Scanners

| Tool | Finds |
|---|---|
| gitleaks | Secrets in files |
| semgrep | Unsafe code patterns: public rule packs plus the rules in `engine/tessera/rules/` |
| trivy | Vulnerable packages (`trivy fs`), risky Dockerfile and config settings |
| osv-scanner, trufflehog | Optional extras, see [local mode](local-mode.md) |
| OWASP ZAP and Tessera's own probes | Server mode only: problems in the running app |

## A check in local mode

1. You pick a folder. The engine records it as a project.
2. The engine runs every installed scanner on the folder.
3. Results are normalized, findings inside build output and dependency folders
   are dropped, duplicates are grouped into issues and each gets a severity.
4. Each finding gets built-in fix advice. If a model is configured, it reviews
   the findings and can rewrite the advice or mark a finding as a false alarm.

## A check in server mode

1. GitHub sends a signed webhook for a push or pull request. A push and its
   pull request share one check when they arrive within 30 minutes.
2. In `manual` mode the check waits for approval. In `auto` mode it starts.
3. The engine checks out the commit and updates the code inventory: file
   hashes, languages, dependencies, routes and risky calls.
4. A plan is chosen. With an agent gateway configured the agent may narrow the
   plan; otherwise the plan follows the check type. See [check types](check-types.md).
5. The code runner runs the scanners. gitleaks and semgrep look only at changed
   files on a repeat check; trivy always reads the whole project.
6. For check types that need it, the live runner builds the app from its
   Dockerfile or Compose file, starts it, runs ZAP and the probes, and removes it.
7. Findings are stored and the GitHub Check Run is completed.
8. AI review, if configured, runs after that.

## Stack

Next.js, Tailwind CSS and TypeScript for the dashboard. FastAPI and SQLAlchemy
for the engine. SQLite locally; Postgres, Redis and Docker in server mode.

For what is and is not protected, see [security notes](controls.md).
