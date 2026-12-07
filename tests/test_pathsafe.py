"""pathsafe.bad_path: a name component that a Windows writer would split or misread is refused."""
from pathlib import Path

import pytest

from dfir.pathsafe import bad_path


@pytest.mark.parametrize("name", [
    "..\\..\\x",            # ext4 allows a backslash in a name: on Windows it is a separator
    "\\abs\\x",             # would become a rooted path on the destination drive
    "a\\x2db.mount",        # systemd-escaped unit name: would be silently nested
    "a/b",                  # a forward slash inside one component
    "bad\x00name", "tab\tname", "bell\x07", "esc\x1bname", "unit\x1f",  # control characters
])
@pytest.mark.parametrize("long_paths", [False, True])
def test_separator_or_control_character_in_a_component_is_refused(tmp_path, name, long_paths):
    why = bad_path(tmp_path / "x", ["etc", name], long_paths=long_paths)
    assert why, name
    assert repr(name) in why


def test_reason_names_the_problem(tmp_path):
    assert "path separator" in bad_path(tmp_path / "x", ["a\\b"])
    assert "path separator" in bad_path(tmp_path / "x", ["a/b"])
    assert "control character" in bad_path(tmp_path / "x", ["a\x01b"])


def test_ordinary_names_still_pass(tmp_path):
    for name in ("auth.log", "auth.log.1", ".bash_history", "sshd_config", "mnt-data.mount",
                 "x~", "name with spaces", "unicode-é中"):
        assert bad_path(tmp_path / name, [name]) is None, name
    assert bad_path(tmp_path / "a" / "b", ["a", "b"], long_paths=True) is None
