# Agent gateway

Optional, server mode only. Instead of calling a model directly, Tessera can
send planning and review to an agent server that keeps memory per repository.
The client is written for a Hermes API server; the header and toolset names
below are that server's.

Scanners still produce the evidence. The agent chooses how much to run and
explains what was found.

## Settings

```text
AGENT_GATEWAY_API_URL=http://host.docker.internal:8642/v1
AGENT_GATEWAY_API_KEY=<the server's API key>
AGENT_GATEWAY_TIMEOUT_SECONDS=420
AGENT_GATEWAY_SESSION_PREFIX=tessera:repo
```

Without `AGENT_GATEWAY_API_KEY` the gateway is off: the plan follows the check
type and review uses the direct model, if one is configured.

Before each run Tessera calls `GET /v1/toolsets` and requires a toolset named
`security`. Install the `hermes-security` plugin on the agent server to provide
it. If the toolset is missing, that gateway run fails and Tessera falls back as
described below.

## Memory

Each repository has a stable memory key, sent as `X-Hermes-Session-Key`:

```text
tessera:repo:<repository_id>
```

Session ids are new for each plan and each review, so a retry does not replay
a failed run.

## Planning

Before scanner jobs are created, Tessera sends the repository, commit, check
type, available tools and changed files, and gets back a plan:

```json
{
  "profile": "full",
  "code_tools": ["gitleaks", "semgrep"],
  "dast_profile": "full",
  "targeted_probes": ["sqli", "xss"],
  "reasoning": "short reason",
  "confidence": "high"
}
```

The plan is checked before use: it must stay inside the requested check type,
name only available tools, and may not turn a targeted check into a full one.
If planning fails or the plan is invalid, the check runs the default plan and
records `agent_plan.status = fallback`.

## Review

1. A check finishes with findings.
2. Tessera creates an audit row in `gateway_runs`, then calls `POST /v1/runs`
   with the findings and code excerpts.
3. It polls `GET /v1/runs/{run_id}` until the run ends or times out.
4. The reply must be one JSON object. Triage values, confidence values and fix
   text are validated. Entries for findings Tessera did not send are ignored.
5. Fix text, confidence, triage and the step-by-step walkthrough are stored on
   the findings.

Findings are reviewed in batches of 10, up to the 60 highest-priority ones.
Every finding keeps its built-in fix advice either way.

If the gateway run fails and `AGENT_API_KEY` is set, review falls back to the
direct model.

## Runs page

The dashboard page `/runs` (hidden in local mode) lists gateway runs with
repository, check, status, model, duration and output. The API is
`GET /api/agent-runs` and `GET /api/agent-runs/{id}`.

## Limits

This is not a sandbox. The agent server reads repository content and may run
its own tools, so point it only at repositories you trust, keep its API key on
the server, and do not expose its port to the internet.
