# Local mode

Run Tessera on your own machine and check any folder. No GitHub, no
Docker, no account.

## Start

```bash
bin/local.sh
```

Open <http://localhost:3001>. There is no sign-in: you land on **Apps**.

The first start creates the Python environment and installs the dashboard
packages, so it takes a few minutes.

## Check a folder

1. On **Apps**, press **Browse** and pick the folder that holds your project
   (or paste its full path).
2. Press **Check this folder**.
3. The check page opens and fills in as each scanner finishes.

The files are read where they are. Nothing is copied or uploaded. Press
**Check again** on a project to re-run it; a folder is always checked in full.

## Scanners

A check uses every scanner it finds on your `PATH` and skips the rest. The
**Setup** card on the Apps page shows what is installed.

| Tool | Finds | Install |
| --- | --- | --- |
| gitleaks | Leaked secrets and keys | `brew install gitleaks` |
| semgrep | Unsafe code patterns | `brew install semgrep` |
| trivy | Vulnerable dependencies, Docker and IaC misconfigurations | `brew install trivy` |
| osv-scanner (optional) | Extra dependency advisories. Sends package names and versions to osv.dev | `brew install osv-scanner` |
| trufflehog (optional) | Whether a leaked secret is still live. Off unless `TESSERA_VERIFY_SECRETS=true`, because it sends the secret to its provider | `brew install trufflehog` |

Restart `bin/local.sh` after installing a tool.

## What goes over the network

- Your code is not uploaded. gitleaks, semgrep and trivy read it on disk.
- semgrep downloads its rule packs and trivy downloads the vulnerability
  database. semgrep usage metrics are turned off.
- The two optional tools above send what the table says.
- A model chosen in Settings must be on this machine. A model set through
  `AGENT_BASE_URL` at startup can be anywhere, and it receives the findings
  with code excerpts.

## AI review with a local model

Optional. A model on your machine explains each finding and drafts a fix.
Without it, checks still run and findings come with the built-in fix advice.

1. Run a model server on your machine. With Ollama:

   ```bash
   brew install ollama
   ollama serve
   ollama pull qwen2.5-coder:14b
   ```

   LM Studio works too: download a coder model and start its local server.

2. In the dashboard open **Settings**, pick **Ollama** or **LM Studio** (or
   type the address of any OpenAI-compatible server), press **Find models**,
   choose one and press **Use this model**.

The choice is saved and applies from the next check; no restart. **Turn off**
removes it. Only addresses on this machine (`localhost`, `127.0.0.1`) are
accepted, so findings and code cannot be sent elsewhere from the browser.

You can also set the model at startup instead of in the dashboard:

```bash
LOCAL_MODEL=ollama bin/local.sh
LOCAL_MODEL=1 AGENT_MODEL=<LM Studio model name> bin/local.sh
```

Small models are slow on long finding lists; a local review may take up to
five minutes.

## What local mode does not do

- **Attacks on a running app (DAST).** These build your app in a container and
  need Docker and [server mode](server-mode.md).
- **Checks on every push.** That needs the GitHub App.

## Safety

Local mode turns sign-in off and lets the dashboard list folders on the
machine, so it is only for a computer you use alone. The API listens on
`127.0.0.1`. The dashboard ignores `TESSERA_LOCAL_MODE` in a production build
that is not served from localhost, and the Docker deployment does not set it.
