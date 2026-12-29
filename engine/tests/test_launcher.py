"""Working out how to start the application under test."""

import json

import pytest

from factories import write_tree
from tessera.env import settings
from tessera.sandbox import launcher

MANIFESTS = {
    "Dockerfile": "FROM scratch\n",
    "docker-compose.yml": "services: {}\n",
    "compose.yaml": "services: {}\n",
}


@pytest.fixture
def runtime_mode(monkeypatch):
    """Setter for the configured runtime mode; starts out as ``auto``."""

    def choose(mode: str) -> None:
        monkeypatch.setattr(settings, "runtime_mode", mode)

    choose("auto")
    return choose


@pytest.mark.parametrize(
    ("mode", "present", "kind", "manifest"),
    [
        pytest.param(
            "auto",
            ["Dockerfile", "docker-compose.yml"],
            "dockerfile",
            "Dockerfile",
            id="dockerfile-beats-compose",
        ),
        pytest.param(
            "auto", ["docker-compose.yml"], "compose", "docker-compose.yml", id="compose-alone"
        ),
        pytest.param(
            "compose", ["compose.yaml"], "compose", "compose.yaml", id="compose-yaml-spelling"
        ),
    ],
)
def test_manifest_in_the_root_selects_the_runtime(
    tmp_path, runtime_mode, mode, present, kind, manifest
):
    runtime_mode(mode)
    write_tree(tmp_path, {name: MANIFESTS[name] for name in present})

    found = launcher._detect_runtime(tmp_path)

    assert found.kind == kind
    assert found.path == tmp_path / manifest


def test_checkout_without_any_manifest_cannot_be_started(tmp_path, runtime_mode):
    with pytest.raises(launcher.RuntimeStartError, match="No root Dockerfile"):
        launcher._detect_runtime(tmp_path)


def test_runtime_file_points_detection_at_a_subfolder(tmp_path, runtime_mode):
    pointer = json.dumps({"path": "sample-app", "mode": "dockerfile"}) + "\n"
    write_tree(
        tmp_path,
        {"sample-app/Dockerfile": MANIFESTS["Dockerfile"], "tessera.runtime.json": pointer},
    )
    subfolder = tmp_path / "sample-app"

    found = launcher._detect_runtime(tmp_path)

    assert found.kind == "dockerfile"
    assert found.root == subfolder.resolve()
    assert found.path == subfolder / "Dockerfile"


def test_runtime_file_may_not_point_outside_the_checkout(tmp_path, runtime_mode):
    write_tree(tmp_path, {"tessera.runtime.json": '{"path": "../outside"}\n'})

    with pytest.raises(launcher.RuntimeStartError, match="inside the repository"):
        launcher._detect_runtime(tmp_path)


def test_override_file_unpublishes_ports_of_services_that_publish_any(tmp_path):
    services = (
        "services:\n"
        "  app:\n"
        "    image: example\n"
        "    ports:\n"
        "      - '5000:5000'\n"
        "  worker:\n"
        "    image: example\n"
    )
    write_tree(tmp_path, {"docker-compose.yml": services})

    override = launcher._compose_override(tmp_path / "docker-compose.yml", tmp_path / "artifacts")

    assert override is not None
    written = override.read_text(encoding="utf-8")
    assert "app:" in written
    assert "ports: !reset []" in written
    assert "worker:" not in written
