# Sample app

A small Flask app that is vulnerable on purpose. Tessera's server mode uses it
as something safe to attack. Check it in local mode too: pick this folder on
the Apps page.

**Never put it on the public internet.** Its keys are fake.

## Start it by hand

```bash
docker compose up --build
```

It listens on `http://localhost:5000`.

## What is wrong with it

| Where | Problem |
|---|---|
| `/search?q=` | Reflected cross-site scripting |
| `/user?id=` | SQL injection |
| `/ping?host=` | Command injection |
| `/fetch?url=` | Server-side request forgery |
| `app.py` | A secret written in the code, debug mode on |
| `requirements.txt` | A package with known vulnerabilities |

`tessera.runtime.json` in the repository root tells Tessera how to start it and
which two test users to sign in as.
