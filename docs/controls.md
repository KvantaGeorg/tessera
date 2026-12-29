# Security notes

What Tessera enforces in code, and what it does not. Read the limits before
running server mode anywhere other than your own machine.

## Enforced

**GitHub**
- Every webhook signature is verified. Without a webhook secret the endpoint
  refuses all requests.
- Installation tokens are created when needed, not stored.
- `TESSERA_TRACKED_REPOSITORIES` limits which installed repositories are
  synced, checked and shown.

**Starting checks**
- A repository in `manual` mode creates a check that waits for approval and
  does nothing until approved. A denied check never runs. The denial reason is
  stored and shown on the check page.
- Attacks run only against the copy of the app that Tessera started itself.
  There is no way to point them at a URL.

**Running**
- Every scanner call has a time limit.
- The app copy is removed when the check ends.
- A plain Dockerfile target runs with CPU, memory and process limits. Compose
  targets get memory and process limits on services that publish ports.
- Probes have a request budget, and ZAP has a time limit.

**Secrets**
- gitleaks runs with redaction, and secret values are masked in the code
  excerpts Tessera stores for them.
- Local mode generates its session secrets at each start and does not write
  them to disk.

**AI review**
- Model output is parsed and validated before anything is stored.
- A model chosen in the dashboard must be on this machine.
- The model may draft a fix. It never commits, pushes or opens a pull request.

## Not protected

- **The live runner has the host Docker socket.** It needs it to build and
  start the app. Anything that takes over that container controls Docker on
  the host.
- **The app under test shares a network with Postgres, Redis and the engine**,
  and its outbound traffic is not restricted. Only check code you trust.
- **The runners have no CPU or memory limits** in `docker/compose.yml`.
- **Attacks are not filtered by endpoint.** POST, PUT and PATCH routes are
  attacked too, including ones that delete or pay. Never attack a copy that is
  connected to real data.
- **Evidence is kept.** Scan artifacts and stored excerpts are not deleted
  automatically.
- **Excerpts from semgrep findings and probe responses are not redacted**, and
  they are sent to the review model.
- **The engine API has no authentication in development** when
  `TESSERA_SETTINGS_TOKEN` is empty, and compose publishes its port. Set the
  token on any shared host.
- **No record of who did what.** Checks, approvals and denials do not store
  the person.
- **Local mode has no sign-in** and can list folders on the machine. Use it
  only on a computer you use alone.
- **The review model can close a finding as a false alarm.** Check closed
  findings if a result looks too clean.

## The sample app

`sample-app/` is vulnerable on purpose and its keys are fake. Do not put it on
the public internet.
