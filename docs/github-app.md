# GitHub App

Server mode connects to GitHub through a GitHub App that you register
yourself. The app sends signed webhooks; Tessera checks out the commit and
writes a Check Run and a pull-request comment.

## Register the app

| Setting | Value |
|---|---|
| Webhook URL | `https://<engine host>/webhooks/github` |
| Callback URL | `https://<dashboard host>/api/auth/callback` |
| Events | Push, Pull request |
| Permissions | Contents: read. Metadata: read. Checks: read and write. Pull requests: read and write |

## Settings

```bash
GITHUB_WEBHOOK_SECRET=<long random value>
GITHUB_APP_ID=123456
GITHUB_PRIVATE_KEY="-----BEGIN RSA PRIVATE KEY-----\n...\n-----END RSA PRIVATE KEY-----"
GITHUB_CLIENT_ID=Iv23...
GITHUB_CLIENT_SECRET=...
AUTH_SECRET=<long random value>
DASHBOARD_URL=https://<dashboard host>
```

The private key may contain literal `\n`; the engine turns them into line
breaks. Without `GITHUB_WEBHOOK_SECRET` the webhook endpoint refuses every
request.

## What happens on an event

- A push to any branch creates a check. Tag pushes and branch deletions are
  ignored.
- Pull-request actions `opened`, `reopened`, `synchronize` and
  `ready_for_review` create a check, or reuse the push's check when the
  repository, commit and branch match and it is less than 30 minutes old.
- Pull requests from forks are checked out from `refs/pull/<number>/head` of
  the base repository.
- The repository's mode decides what happens next: `auto` starts the check,
  `manual` waits for approve or deny.
- Installing the app syncs its repositories.

## Not yet tried

The webhook and checkout paths are covered by tests with signed sample events.
A pull request created on GitHub has not been run end to end.
