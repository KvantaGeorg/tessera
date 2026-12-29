# Tessera

Find security holes in any project folder, on your own machine.

Pick a folder and Tessera shows what to fix in plain words: leaked keys,
unsafe code, packages with known vulnerabilities. No account, no upload.

## Run

```bash
brew install gitleaks semgrep trivy
bin/local.sh
```

Open http://localhost:3001 and press **Try it**. You need Python 3 and
Node.js; the first start installs the rest.

## How it works

- Open-source scanners read the folder in place. It does not have to be a
  git repository.
- Each finding has the file, the line, the reason and the fix.
- A local model (Ollama or LM Studio) can write the explanations. It is
  optional, and your code never leaves the computer.

Local mode reads code only and has no sign-in, so use it on your own computer.

## Coming soon

GitHub checks: a check on every push and pull request, with the result posted
in the pull request. The code is in the repository (server mode), but it has
not been run end to end, so treat it as unfinished.

## Docs

- [Local mode](docs/local-mode.md)
- [Server mode](docs/server-mode.md): not released yet, see below
- [Architecture](docs/architecture.md)
