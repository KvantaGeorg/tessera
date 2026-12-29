"""Thin wrapper around the parts of the GitHub REST API the App uses.

Every call opens a short-lived HTTP connection. Calls made on behalf of an
installation first exchange the App's signed JWT for an installation token.
"""

from __future__ import annotations

import time
from typing import Any

import httpx
import jwt

from tessera.env import settings

_MEDIA_TYPE = "application/vnd.github+json"
_REST_VERSION = "2022-11-28"
_REPOSITORIES_PER_PAGE = 100

# The JWT is back-dated a minute to tolerate clock drift and expires well
# inside GitHub's ten-minute ceiling.
_JWT_BACKDATE_SECONDS = 60
_JWT_LIFETIME_SECONDS = 540

_QUICK_TIMEOUT = 20
_SLOW_TIMEOUT = 30


class GitHubAppNotConfigured(RuntimeError):
    """The App id or private key has not been provided."""


class GitHubAppError(RuntimeError):
    """GitHub answered an installation request with an error status."""


def _bearer_headers(credential: str) -> dict[str, str]:
    return {
        "Accept": _MEDIA_TYPE,
        "Authorization": f"Bearer {credential}",
        "X-GitHub-Api-Version": _REST_VERSION,
    }


def _only_set(**fields: Any) -> dict[str, Any]:
    """Drop the optional request fields that were left empty."""
    return {key: value for key, value in fields.items() if value}


class GitHubAppClient:
    def __init__(self) -> None:
        self.api_url = settings.github_api_url.rstrip("/")

    # -- credentials ---------------------------------------------------------

    def app_jwt(self) -> str:
        """Sign a short-lived token that identifies the App itself."""
        app_id, signing_key = settings.github_app_id, settings.github_private_key
        if not (app_id and signing_key):
            raise GitHubAppNotConfigured(
                "GITHUB_APP_ID and GITHUB_PRIVATE_KEY must be configured"
            )
        issued = int(time.time())
        claims = {
            "iat": issued - _JWT_BACKDATE_SECONDS,
            "exp": issued + _JWT_LIFETIME_SECONDS,
            "iss": app_id,
        }
        return jwt.encode(claims, signing_key, algorithm="RS256")

    def installation_token(self, installation_id: int) -> str:
        """Trade the App JWT for a token scoped to one installation."""
        url = f"{self.api_url}/app/installations/{installation_id}/access_tokens"
        headers = _bearer_headers(self.app_jwt())
        with httpx.Client(timeout=_QUICK_TIMEOUT) as http:
            reply = http.post(url, headers=headers)
            reply.raise_for_status()
            return reply.json()["token"]

    def _installation_headers(self, installation_id: int) -> dict[str, str]:
        return _bearer_headers(self.installation_token(installation_id))

    # -- repositories --------------------------------------------------------

    def list_installation_repositories(self, installation_id: int) -> list[dict[str, Any]]:
        """Every repository the installation can see, following pagination."""
        headers = self._installation_headers(installation_id)
        url = f"{self.api_url}/installation/repositories"
        collected: list[dict[str, Any]] = []
        with httpx.Client(timeout=_SLOW_TIMEOUT) as http:
            page_number = 1
            while True:
                reply = http.get(
                    url,
                    headers=headers,
                    params={"per_page": _REPOSITORIES_PER_PAGE, "page": page_number},
                )
                reply.raise_for_status()
                page = reply.json().get("repositories", [])
                collected += page
                # A short page is the last one.
                if len(page) < _REPOSITORIES_PER_PAGE:
                    return collected
                page_number += 1

    def fetch_repository(
        self, installation_id: int, owner: str, repo: str
    ) -> dict[str, Any]:
        headers = self._installation_headers(installation_id)
        with httpx.Client(timeout=_QUICK_TIMEOUT) as http:
            reply = http.get(f"{self.api_url}/repos/{owner}/{repo}", headers=headers)
            reply.raise_for_status()
            return reply.json()

    # -- check runs and comments ---------------------------------------------

    def create_check_run(
        self,
        installation_id: int,
        owner: str,
        repo: str,
        *,
        name: str,
        head_sha: str,
        status: str,
        conclusion: str | None = None,
        details_url: str | None = None,
        output: dict[str, Any] | None = None,
        external_id: str | None = None,
    ) -> dict[str, Any]:
        optional = _only_set(
            conclusion=conclusion,
            details_url=details_url,
            output=output,
            external_id=external_id,
        )
        return self._send(
            installation_id,
            "POST",
            f"/repos/{owner}/{repo}/check-runs",
            {"name": name, "head_sha": head_sha, "status": status, **optional},
        )

    def update_check_run(
        self,
        installation_id: int,
        owner: str,
        repo: str,
        check_run_id: int,
        *,
        status: str,
        conclusion: str | None = None,
        details_url: str | None = None,
        output: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        optional = _only_set(
            conclusion=conclusion, details_url=details_url, output=output
        )
        return self._send(
            installation_id,
            "PATCH",
            f"/repos/{owner}/{repo}/check-runs/{check_run_id}",
            {"status": status, **optional},
        )

    def create_pull_request_comment(
        self,
        installation_id: int,
        owner: str,
        repo: str,
        number: int,
        body: str,
    ) -> dict[str, Any]:
        # Pull requests share the issue comment endpoint.
        return self._send(
            installation_id,
            "POST",
            f"/repos/{owner}/{repo}/issues/{number}/comments",
            {"body": body},
        )

    def _send(
        self,
        installation_id: int,
        method: str,
        path: str,
        payload: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Issue one installation-scoped request and decode the JSON reply."""
        headers = self._installation_headers(installation_id)
        with httpx.Client(timeout=_SLOW_TIMEOUT) as http:
            reply = http.request(
                method, f"{self.api_url}{path}", headers=headers, json=payload
            )
        if reply.status_code >= 400:
            raise GitHubAppError(
                f"GitHub API {method} {path} returned {reply.status_code}: "
                f"{reply.text[:300]}"
            )
        return reply.json()
