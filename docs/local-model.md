# Models

AI review is optional. Without a model, checks still run and every finding
keeps its built-in fix advice.

A model can change three things about a finding: the fix text, the confidence,
and whether it is closed as a false alarm. It cannot add findings.

## Local mode

Choose the model in the dashboard under **Settings**. See
[local mode](local-mode.md). Or set it at start:

```bash
LOCAL_MODEL=ollama bin/local.sh
LOCAL_MODEL=1 AGENT_MODEL=<LM Studio model name> bin/local.sh
```

## Server mode

Set these in `.env`. Any server that speaks the OpenAI chat-completions format
works.

```text
AGENT_PROVIDER=ollama
AGENT_MODEL=qwen2.5-coder:14b
AGENT_ALLOWED_MODELS=ollama:qwen2.5-coder:14b
AGENT_BASE_URL=http://host.docker.internal:11434/v1
AGENT_API_KEY=local
AGENT_TIMEOUT_SECONDS=300
```

- `AGENT_API_KEY` must not be empty, even for a local server that ignores it.
  An empty key turns the direct model off.
- Inside Docker `127.0.0.1` is the container itself, so use
  `host.docker.internal` for a model on the host.
- The engine asks for the `json_object` response format. LM Studio rejects it
  and needs `AGENT_RESPONSE_FORMAT=none`; `docker/compose.yml` does not pass
  that variable yet, so add it there if you use LM Studio in server mode.
- A hosted provider works the same way with its URL and key. The findings and
  code excerpts are then sent to that provider.

## Good to know

- Small models are slow and write weaker fixes. A model loaded with a small
  context can fail on checks with many findings.
- An [agent gateway](agent-gateway.md) is a separate, optional way to do
  planning and review.

## Other switches

These are read by the engine. `bin/local.sh` passes them through from your
shell; `docker/compose.yml` does not pass them yet.

| Variable | Default | Effect |
|---|---|---|
| `TESSERA_SEMGREP_CONFIGS` | ten rule packs | Comma-separated semgrep registry packs |
| `TESSERA_OSV_SCANNER` | `true` | Second dependency check, if osv-scanner is installed |
| `TESSERA_VERIFY_SECRETS` | `false` | trufflehog checks whether found secrets are live |

`GET /api/scans/{id}/sarif` returns a check's findings as SARIF 2.1.0. With
trivy installed, a CycloneDX SBOM is written to the check's artifacts as
`sbom.cdx.json`.
