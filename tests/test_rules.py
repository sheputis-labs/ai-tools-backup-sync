import pytest

from aisync import cli, doctor
from aisync.adapter import link_text
from aisync.claude import is_private_host, script_files
from aisync.herdr import fnv1a


def test_fnv1a_known_values():
    assert fnv1a(b"") == "cbf29ce484222325"
    assert fnv1a(b"a") == "af63dc4c8601ec8c"


@pytest.mark.parametrize(
    ("url", "private"),
    [
        ("https://mcp.example.com/x", False),
        ("http://localhost:3000", True),
        ("http://192.168.1.9/x", True),
        ("https://[::1]/x", True),
        ("https://git.acme.corp", True),
        ("http://[broken", True),
    ],
)
def test_private_hosts(url, private):
    assert is_private_host(url) is private


def test_script_files_need_no_shell(mac):
    script = mac.home / ".claude/statusline.sh"
    for command in (
        "bash ~/.claude/statusline.sh",
        'bash "$HOME/.claude/statusline.sh"',
        "${HOME}/.claude/statusline.sh; rm x",
    ):
        expected = [] if ";" in command else [script]
        assert script_files(command, mac) == expected
    assert script_files(None, mac) == script_files("echo 'open", mac) == []


def test_doctor_reports_missing_programs(monkeypatch, capsys):
    monkeypatch.setattr(doctor.shutil, "which", lambda name: None)
    assert cli.main(["doctor"]) == 1
    assert "gitleaks: not installed" in capsys.readouterr().out


def test_windows_link_targets():
    assert link_text(r"\\?\C:\Users\jo\x") == r"C:\Users\jo\x"
    assert link_text(r"\\?\UNC\server\share") == r"\\server\share"
    assert link_text("../x") == "../x"
