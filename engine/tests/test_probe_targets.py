"""Which discovered endpoints a dynamic check should probe."""

import pytest

from tessera.sandbox.probe import select_affected_endpoints
from tessera.triage.surface import Endpoint


@pytest.fixture
def search_and_user() -> list[Endpoint]:
    """Two GET endpoints, each defined in its own routes file."""
    return [
        Endpoint("GET", route, source_file, 1, ["q"])
        for route, source_file in (("/search", "routes/public.py"), ("/user", "routes/users.py"))
    ]


def test_full_check_probes_everything_that_was_discovered(search_and_user):
    chosen, stats = select_affected_endpoints(search_and_user, ["routes/users.py"], full_scan=True)

    assert chosen == search_and_user
    assert stats == {
        "mode": "full",
        "discovered_endpoints": 2,
        "selected_endpoints": 2,
        "affected_files": ["routes/users.py"],
    }


def test_incremental_check_probes_routes_of_changed_files(search_and_user):
    chosen, stats = select_affected_endpoints(search_and_user, ["routes/users.py"], full_scan=False)

    assert [endpoint.route for endpoint in chosen] == ["/user"]
    assert stats == {
        "mode": "incremental",
        "discovered_endpoints": 2,
        "selected_endpoints": 1,
        "affected_files": ["routes/users.py"],
    }


def test_incremental_check_probes_nothing_when_no_route_file_changed(search_and_user):
    only_user = search_and_user[1:]

    chosen, stats = select_affected_endpoints(only_user, ["README.md"], full_scan=False)

    assert chosen == []
    assert stats["selected_endpoints"] == 0
