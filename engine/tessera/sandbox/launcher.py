"""Bring a scanned repository up as a live app that the dynamic checks can hit.

Two launch styles are supported: a single image built from a root ``Dockerfile``
and a Docker Compose project. Which one is used comes from the files found in
the repository, the ``TESSERA_RUNTIME_MODE`` setting, and an optional
``tessera.runtime.json`` file in the repository root.
"""

from __future__ import annotations

import json
import subprocess
import time
from contextlib import suppress
from dataclasses import dataclass
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.request import urlopen

import docker
import yaml
from docker.errors import DockerException
from docker.models.containers import Container
from sqlalchemy import select
from sqlalchemy.orm import Session

from tessera.env import settings
from tessera.store.kinds import RuntimeStatus, ScanStatus
from tessera.store.schema import RuntimeEnvironment, ScanRun, utcnow

RUNTIME_CONFIG = "tessera.runtime.json"
COMPOSE_FILES = ("docker-compose.yml", "docker-compose.yaml", "compose.yml", "compose.yaml")
# A compose runtime has no single image, so its ``image_tag`` column stores
# "compose:<project>:<compose file>" and stop_runtime() reads the project back.
COMPOSE_PREFIX = "compose:"
TARGET_MEMORY = "256m"
TARGET_PIDS = 128

_KNOWN_MODES = ("auto", "dockerfile", "compose")
_FALLBACK_PORT = 5000
_HALF_A_CPU = 500_000_000
_OVERRIDE_SERVICE = (
    "  {service}:\n"
    "    ports: !reset []\n"
    "    mem_limit: {memory}\n"
    "    pids_limit: {pids}\n"
    "    security_opt:\n"
    "      - no-new-privileges:true\n"
)


class RuntimeStartError(RuntimeError):
    """The target app could not be built, started, or reached."""


@dataclass(frozen=True)
class RuntimeSpec:
    """How to launch the app: the launch style, its manifest, and the build root."""

    kind: str
    path: Path
    root: Path


# --- public entry points ---------------------------------------------------


def start_runtime(db: Session, scan_run: ScanRun, workdir: Path) -> RuntimeEnvironment:
    """Build and start the app for ``scan_run`` and wait until it answers HTTP."""
    spec = _detect_runtime(workdir)
    runtime = _begin_build(db, scan_run)
    client = _client()
    is_compose = spec.kind != "dockerfile"
    try:
        if is_compose:
            _start_compose(client, db, scan_run, runtime, spec.root, spec.path)
        else:
            _start_dockerfile(client, db, scan_run, runtime, spec.root)
    except Exception as exc:
        if spec.kind == "compose":
            _cleanup_compose(client, _compose_project(scan_run.id))
        runtime.status = RuntimeStatus.ERROR.value
        db.commit()
        raise RuntimeStartError(str(exc)) from exc
    return runtime


def stop_runtime(db: Session, runtime: RuntimeEnvironment | None) -> None:
    """Tear down whatever start_runtime() created and mark the record stopped."""
    if runtime is None:
        return
    with suppress(RuntimeStartError):
        _discard_resources(_client(), runtime)
    runtime.status = RuntimeStatus.STOPPED.value
    runtime.destroyed_at = utcnow()
    db.commit()


def _discard_resources(client, runtime: RuntimeEnvironment) -> None:
    tag = runtime.image_tag or ""
    if tag.startswith(COMPOSE_PREFIX):
        project = tag.removeprefix(COMPOSE_PREFIX).split(":", 1)[0]
        _cleanup_compose(client, project)
        return
    if runtime.container_id:
        _force_remove_container(client, runtime.container_id)
    if tag:
        with suppress(DockerException):
            client.images.remove(tag, force=True)


# --- working out what to launch --------------------------------------------


def _detect_runtime(root: Path) -> RuntimeSpec:
    """Apply ``tessera.runtime.json`` (when present) and pick the launch style."""
    overrides = _load_runtime_config(root)
    app_root = _configured_root(root, overrides.get("path"))
    mode = _configured_mode(overrides.get("mode") or overrides.get("kind"))
    return _detect_runtime_in(app_root, mode)


def _load_runtime_config(root: Path) -> dict:
    config_file = root / RUNTIME_CONFIG
    if not config_file.is_file():
        return {}
    try:
        parsed = json.loads(config_file.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise RuntimeStartError(f"{RUNTIME_CONFIG} is not valid JSON: {exc}") from exc
    if not isinstance(parsed, dict):
        raise RuntimeStartError(f"{RUNTIME_CONFIG} must contain a JSON object")
    return parsed


def _configured_root(root: Path, subdir) -> Path:
    """The directory to build from: the repository root unless a sub-path is set."""
    if not subdir:
        return root
    if not isinstance(subdir, str):
        raise RuntimeStartError(f"{RUNTIME_CONFIG} path must be a string")
    resolved = (root / subdir).resolve()
    if not (resolved.is_relative_to(root.resolve()) and resolved.is_dir()):
        raise RuntimeStartError(
            f"{RUNTIME_CONFIG} path must be an existing directory inside the repository"
        )
    return resolved


def _configured_mode(requested) -> str:
    if requested is None:
        return settings.runtime_mode
    if not isinstance(requested, str):
        raise RuntimeStartError(f"{RUNTIME_CONFIG} mode must be a string")
    return requested.lower()


def _detect_runtime_in(root: Path, mode: str) -> RuntimeSpec:
    dockerfile = root / "Dockerfile"
    has_dockerfile = dockerfile.is_file()
    compose_file = _first_compose_file(root)

    if mode == "dockerfile" and not has_dockerfile:
        raise RuntimeStartError("TESSERA_RUNTIME_MODE=dockerfile requires a root Dockerfile")
    if mode == "compose" and compose_file is None:
        raise RuntimeStartError("TESSERA_RUNTIME_MODE=compose requires a root docker-compose.yml")
    if mode not in _KNOWN_MODES:
        raise RuntimeStartError("TESSERA_RUNTIME_MODE must be auto, dockerfile, or compose")

    # A Dockerfile wins unless compose was asked for explicitly.
    if has_dockerfile and mode != "compose":
        return RuntimeSpec(kind="dockerfile", path=dockerfile, root=root)
    if compose_file is None:
        raise RuntimeStartError(
            "No root Dockerfile or docker-compose.yml found. Runtime launch needs "
            "one of those at the repository root."
        )
    return RuntimeSpec(kind="compose", path=compose_file, root=root)


def _first_compose_file(root: Path) -> Path | None:
    for filename in COMPOSE_FILES:
        if (root / filename).is_file():
            return root / filename
    return None


# --- database bookkeeping ---------------------------------------------------


def _begin_build(db: Session, scan_run: ScanRun) -> RuntimeEnvironment:
    """Fetch or create the scan's runtime row and reset it to a fresh build."""
    owned_by_scan = RuntimeEnvironment.scan_run_id == scan_run.id
    runtime = db.scalar(select(RuntimeEnvironment).where(owned_by_scan))
    if runtime is None:
        runtime = RuntimeEnvironment(scan_run_id=scan_run.id)
        db.add(runtime)
    for column in ("app_url", "container_id", "image_tag", "destroyed_at"):
        setattr(runtime, column, None)
    runtime.status = RuntimeStatus.BUILDING.value
    scan_run.status = ScanStatus.BUILDING_APP.value
    db.commit()
    return runtime


def _mark_ready(
    db: Session,
    scan_run: ScanRun,
    runtime: RuntimeEnvironment,
    *,
    app_url: str,
    container_id: str,
    image_tag: str,
    runtime_kind: str,
) -> None:
    runtime.status = RuntimeStatus.READY.value
    runtime.app_url, runtime.container_id, runtime.image_tag = app_url, container_id, image_tag
    metrics = dict(scan_run.metrics_json or {})
    metrics.update(runtime_url=app_url, runtime_kind=runtime_kind)
    scan_run.metrics_json = metrics
    db.commit()


# --- single Dockerfile ------------------------------------------------------


def _start_dockerfile(
    client,
    db: Session,
    scan_run: ScanRun,
    runtime: RuntimeEnvironment,
    root: Path,
) -> None:
    name = f"tessera-target-scan-{scan_run.id}"
    tag = f"{name}:latest"
    _force_remove_container(client, name)
    runtime.image_tag = tag
    db.commit()

    client.images.build(path=str(root), tag=tag, rm=True, forcerm=True)
    try:
        runtime.status = RuntimeStatus.STARTING.value
        db.commit()
        container = _run_target_image(client, tag, name, scan_run.id)
        try:
            url = f"http://{name}:{_container_port(container)}"
            _wait_for_app(url)
            _mark_ready(
                db,
                scan_run,
                runtime,
                app_url=url,
                container_id=container.id,
                image_tag=tag,
                runtime_kind="dockerfile",
            )
        except Exception:
            with suppress(DockerException):
                container.remove(force=True)
            raise
    except Exception:
        # The image is only useful to a running scan; do not leave it behind.
        with suppress(DockerException):
            client.images.remove(tag, force=True)
        raise


def _run_target_image(client, tag: str, name: str, scan_run_id: int):
    """Start the built image detached, with the sandbox resource limits applied."""
    limits = {
        "mem_limit": TARGET_MEMORY,
        "nano_cpus": _HALF_A_CPU,
        "pids_limit": TARGET_PIDS,
        "security_opt": ["no-new-privileges"],
    }
    return client.containers.run(
        tag,
        name=name,
        detach=True,
        network=settings.docker_network,
        labels={"tessera.scan_run": str(scan_run_id)},
        **limits,
    )


# --- Docker Compose ---------------------------------------------------------


def _compose_project(scan_run_id: int) -> str:
    return f"tessera-scan-{scan_run_id}"


def _project_filter(project: str) -> dict[str, str]:
    return {"label": f"com.docker.compose.project={project}"}


def _start_compose(
    client,
    db: Session,
    scan_run: ScanRun,
    runtime: RuntimeEnvironment,
    root: Path,
    compose_path: Path,
) -> None:
    project = _compose_project(scan_run.id)
    tag = f"{COMPOSE_PREFIX}{project}:{compose_path}"
    runtime.image_tag = tag
    db.commit()
    _cleanup_compose(client, project)

    scan_artifacts = Path(settings.scan_workspace) / "artifacts" / f"scan-{scan_run.id}"
    _compose_up(root, project, compose_path, _compose_override(compose_path, scan_artifacts))

    target = _compose_target(client.containers.list(filters=_project_filter(project)))
    if target.id:
        with suppress(DockerException, TypeError):
            client.api.update_container(target.id, mem_limit=TARGET_MEMORY)
    # Join the scanner's network so the target is reachable by container name.
    with suppress(DockerException):
        client.networks.get(settings.docker_network).connect(target)

    url = f"http://{target.name}:{_container_port(target)}"
    _wait_for_app(url)
    _mark_ready(
        db,
        scan_run,
        runtime,
        app_url=url,
        container_id=target.id or "",
        image_tag=tag,
        runtime_kind="compose",
    )


def _compose_up(root: Path, project: str, compose_path: Path, override: Path | None) -> None:
    """Run ``docker compose up`` for the project; the caller cleans up on failure."""
    manifests = [compose_path] if override is None else [compose_path, override]
    argv = ["docker", "compose"]
    for manifest in manifests:
        argv += ["-f", str(manifest)]
    argv += ["-p", project, "up", "-d", "--build", "--remove-orphans"]
    try:
        finished = subprocess.run(
            argv,
            cwd=str(root),
            timeout=settings.dast_timeout_seconds,
            capture_output=True,
            text=True,
            check=False,
        )
    except FileNotFoundError as exc:
        raise RuntimeStartError("docker compose CLI is unavailable in the DAST worker") from exc
    except subprocess.TimeoutExpired as exc:
        raise RuntimeStartError("docker compose up timed out") from exc
    if finished.returncode:
        tail = (finished.stderr or finished.stdout or "").strip()[-1500:]
        raise RuntimeStartError(f"docker compose up failed: {tail}")


def _compose_override(compose_path: Path, artifacts_dir: Path) -> Path | None:
    """Write an override file that drops host port mappings and caps resources.

    Without it two scans of apps publishing the same host port would clash.
    Returns None when the compose file is unreadable or publishes no ports.
    """
    try:
        document = yaml.safe_load(compose_path.read_text(encoding="utf-8")) or {}
    except (OSError, yaml.YAMLError):
        return None
    services = document.get("services") or {}
    if not isinstance(services, dict):
        return None
    with_ports = [
        service
        for service, definition in services.items()
        if isinstance(definition, dict) and definition.get("ports")
    ]
    if not with_ports:
        return None
    blocks = [
        _OVERRIDE_SERVICE.format(service=service, memory=TARGET_MEMORY, pids=TARGET_PIDS)
        for service in with_ports
    ]
    artifacts_dir.mkdir(parents=True, exist_ok=True)
    destination = artifacts_dir / "compose.override.yml"
    destination.write_text("services:\n" + "".join(blocks), encoding="utf-8")
    return destination


def _compose_target(containers) -> Container:
    """Pick the container to test: prefer running ones that expose a port."""
    pool = [c for c in containers if c.status == "running"] or list(containers)
    if not pool:
        raise RuntimeStartError("Docker Compose started no target containers")
    exposing = (c for c in pool if _exposed_ports(c))
    return next(exposing, pool[0])


def _cleanup_compose(client, project: str) -> None:
    """Remove the project's containers, networks and built images, ignoring errors."""
    scope = _project_filter(project)
    for container in _list_or_empty(lambda: client.containers.list(all=True, filters=scope)):
        with suppress(DockerException):
            container.remove(force=True)
    for network in _list_or_empty(lambda: client.networks.list(filters=scope)):
        with suppress(DockerException):
            network.remove()
    # Compose names the images it builds "<project>-<service>".
    image_prefix = f"{project}-"
    for image in _list_or_empty(client.images.list):
        if any(tag.startswith(image_prefix) for tag in image.tags or []):
            with suppress(DockerException):
                client.images.remove(image.id, force=True)


# --- shared Docker and HTTP helpers ------------------------------------------


def _client():
    try:
        return docker.from_env()
    except DockerException as exc:
        raise RuntimeStartError(f"Docker is unavailable: {exc}") from exc


def _list_or_empty(fetch) -> list:
    try:
        return list(fetch())
    except DockerException:
        return []


def _force_remove_container(client, name_or_id: str) -> None:
    with suppress(DockerException):
        client.containers.get(name_or_id).remove(force=True)


def _exposed_ports(container) -> dict:
    return (container.attrs.get("Config") or {}).get("ExposedPorts") or {}


def _container_port(container) -> int:
    """First port the image declares with EXPOSE, or 5000 when it declares none."""
    for declared in _exposed_ports(container):
        number = declared.partition("/")[0]
        with suppress(ValueError):
            return int(number)
    return _FALLBACK_PORT


def _http_status(url: str) -> int:
    try:
        with urlopen(url, timeout=2) as response:
            return response.status
    except HTTPError as exc:
        return exc.code


def _wait_for_app(url: str, timeout: int | None = None) -> None:
    """Poll ``url`` once a second until it answers with anything below HTTP 500."""
    give_up_at = time.monotonic() + (timeout or settings.runtime_health_timeout_seconds)
    problem = "no response"
    while time.monotonic() < give_up_at:
        try:
            status = _http_status(url)
        except URLError as exc:
            problem = str(exc.reason)
        else:
            if status < 500:
                return
            problem = f"HTTP {status}"
        time.sleep(1)
    raise RuntimeStartError(f"Target app did not become healthy: {problem}")
