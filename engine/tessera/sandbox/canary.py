"""A throwaway HTTP listener that proves server-side request forgery.

For each scan one small container joins the sandbox network and remembers
every request it receives. An SSRF payload is a URL on that listener carrying a
unique token; when the token shows up in the listener's log, the target app
fetched an attacker-chosen URL by itself.
"""

from __future__ import annotations

import json
import time
from contextlib import suppress
from dataclasses import dataclass
from urllib.request import urlopen

from docker.errors import DockerException

from tessera.env import settings

CANARY_IMAGE = "python:3.12-slim"
CANARY_PORT = 8080

_LOG_PATH = "/__hits"
_POLL_SECONDS = 0.5

# Runs inside the container via ``python -c``. Any request is logged and
# answered with 200, except the log path, which returns the log as JSON.
_LISTENER_SOURCE = f"""
import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

seen = []


class Listener(BaseHTTPRequestHandler):
    def answer(self):
        if self.path == "{_LOG_PATH}":
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(json.dumps(seen).encode())
            return
        agent = self.headers.get("User-Agent", "")
        seen.append({{"path": self.path, "method": self.command, "ua": agent}})
        self.send_response(200)
        self.end_headers()
        self.wfile.write(b"tessera-canary")

    do_GET = do_POST = do_HEAD = answer

    def log_message(self, *args):
        pass


ThreadingHTTPServer(("0.0.0.0", {CANARY_PORT}), Listener).serve_forever()
"""


@dataclass
class Canary:
    """Handle to a running listener container."""

    name: str
    container: object

    @property
    def base_url(self) -> str:
        return f"http://{self.name}:{CANARY_PORT}"

    def hits(self) -> list[dict]:
        """Every request logged so far; empty when the listener cannot be read."""
        try:
            return json.loads(_fetch_log(self.base_url, wait=5).decode("utf-8", errors="replace"))
        except Exception:  # noqa: BLE001
            return []

    def was_hit(self, token: str) -> dict | None:
        """The first logged request whose path contains ``token``, if any."""
        matching = (entry for entry in self.hits() if token in entry.get("path", ""))
        return next(matching, None)


def start_canary(client, scan_run_id: int, timeout: float = 30.0) -> Canary | None:
    """Start the scan's listener and wait until it accepts requests.

    Returns None when Docker refuses or the listener does not come up within
    ``timeout`` seconds; SSRF checks are then skipped by the caller.
    """
    name = f"tessera-canary-{scan_run_id}"
    try:
        with suppress(DockerException):
            # A leftover from an interrupted scan would block the name.
            client.containers.get(name).remove(force=True)
        started = client.containers.run(
            CANARY_IMAGE,
            name=name,
            command=["python", "-c", _LISTENER_SOURCE],
            network=settings.docker_network,
            detach=True,
            pids_limit=64,
            mem_limit="128m",
        )
    except DockerException:
        return None

    listener = Canary(name=name, container=started)
    give_up_at = time.time() + timeout
    while time.time() < give_up_at:
        try:
            _fetch_log(listener.base_url, wait=2)
        except Exception:  # noqa: BLE001
            time.sleep(_POLL_SECONDS)
        else:
            return listener
    stop_canary(listener)
    return None


def stop_canary(canary: Canary | None) -> None:
    """Remove the listener container; a missing container is not an error."""
    if canary is not None:
        with suppress(DockerException):
            canary.container.remove(force=True)  # type: ignore[attr-defined]


def _fetch_log(base_url: str, *, wait: float) -> bytes:
    with urlopen(f"{base_url}{_LOG_PATH}", timeout=wait) as response:
        return response.read()
