# Signed-in access checks

The proof engine can sign in as two test users and try to read one user's
objects as the other. A finding is created only when the second user, or a
client with no session, receives the same object its owner receives.

## Setup

Add an `auth` block to `tessera.runtime.json` in the repository root:

```json
{
  "path": "sample-app",
  "mode": "dockerfile",
  "auth": {
    "login": { "method": "POST", "path": "/login", "format": "form" },
    "users": [
      { "username": "alice", "password": "alice-sandbox" },
      { "username": "bob", "password": "bob-sandbox" }
    ]
  }
}
```

- `users` holds exactly the fields your login route expects. Two users are required.
- `format` is `form` or `json`.
- Cookie sessions work as is. For token logins add `"token_field": "access_token"`
  (dots reach nested fields). The token is sent as `Authorization: Bearer <token>`;
  change that with `token_header` and `token_prefix`.

Use throwaway accounts that exist only in the sandboxed copy of the app, seeded
by the app itself or its fixtures. Never put real credentials in this file.

## How the check works

1. Both users sign in. If either login fails, the check stops without findings.
2. For every `GET` route with no parameters (a listing), each user's response is
   read. Ids that one user sees and the other does not are that user's private objects.
3. Each private id is requested on object routes of the same resource (for
   `/orders`, routes such as `/orders/<id>` or `/order?id=`), as the owner, as
   the other user and with no session.
4. If the other user gets the owner's response, that is reported as broken access
   control (high, CWE-639). If a client with no session gets it, that is reported
   as missing authentication (critical, CWE-306).

Apart from the sign-in request itself, the check sends `GET` requests only.
It runs with the `full`, `demo` and `dast` check types when the `auth` block
is present and all probes are selected; it is skipped if the agent narrows
the probes.

## Limits

- Only reading is tested. Changing or deleting another user's object is not.
- Objects are found through listings that return JSON with an `id` field. Apps
  that render HTML lists, or have no listing route, are not covered.
- Routes are matched to listings by their first path segment, so `/orders` is
  not tried against `/invoices/<id>`. In an app where every route starts with
  `/api`, all resources look like one.
- At most 5 ids per listing and 300 requests per check.
- Role checks (user versus admin) and business-logic rules are not tested.
- Route discovery covers Flask, FastAPI and Express.
