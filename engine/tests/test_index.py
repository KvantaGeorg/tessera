"""File hashing and the incremental plan built from two hash snapshots."""

from factories import write_tree
from tessera.pipeline.index import build_scan_plan, file_hashes


def test_first_snapshot_schedules_every_file(tmp_path):
    write_tree(tmp_path, {"app.py": "print('hello')\n", "requirements.txt": "Flask==2.3.3\n"})

    snapshot = file_hashes(tmp_path)
    plan = build_scan_plan(None, snapshot)

    assert set(snapshot) == {"app.py", "requirements.txt"}
    assert plan["full_scan"] is True
    assert plan["scan_files"] == ["app.py", "requirements.txt"]


def test_edit_schedules_only_the_changed_file(tmp_path):
    write_tree(tmp_path, {"app.py": "print('hello')\n", "requirements.txt": "Flask==2.3.3\n"})
    before = file_hashes(tmp_path)
    write_tree(tmp_path, {"app.py": "print('changed')\n"})

    plan = build_scan_plan(before, file_hashes(tmp_path))

    assert plan["full_scan"] is False
    assert plan["modified"] == ["app.py"]
    assert plan["scan_files"] == ["app.py"]
    assert plan["unchanged_count"] == 1


def test_removed_file_is_listed_as_deleted_and_not_scheduled(tmp_path):
    leftover = write_tree(tmp_path, {"old.py": "old\n"}) / "old.py"
    before = file_hashes(tmp_path)
    leftover.unlink()

    plan = build_scan_plan(before, file_hashes(tmp_path))

    assert plan["deleted"] == ["old.py"]
    assert plan["scan_files"] == []
