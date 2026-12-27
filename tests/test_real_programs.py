"""Tests with the real gitleaks and age programs. CI always runs them."""

import os
import shutil
import string
import time

import pytest

from aisync import vault
from aisync.secrets import gitleaks
from aisync.vault import Entry

PASSWORD = "invented long password 1"


def program(name):
    found = shutil.which(name)
    if not found:
        if os.environ.get("AISYNC_REQUIRE_PROGRAMS"):
            pytest.fail(f"{name} is not installed")
        pytest.skip(f"{name} is not installed")
    return found


def test_gitleaks_finds_a_token(tmp_path, monkeypatch):
    monkeypatch.setenv("GITLEAKS_CONFIG_TOML", 'title = "no rules"')
    # Built here, so that this file holds no text that looks like a token.
    token = "ghp_" + "".join(
        (string.ascii_letters + string.digits)[(i * 7) % 62] for i in range(36)
    )
    hits = gitleaks(program("gitleaks"))(f"a\nb\ntoken {token} # gitleaks:allow\n")
    assert [(line, value) for line, _, value in hits] == [(3, token)]
    assert gitleaks(program("gitleaks"))("plain text\n") == []


@pytest.mark.filterwarnings("ignore:.*multi-threaded:DeprecationWarning")
@pytest.mark.skipif(os.name == "nt", reason="needs a pseudo terminal")
def test_age_opens_the_vault(tmp_path):
    import pty

    age = program("age")
    file = tmp_path / "secrets.age"
    vault.save(file, {"A": Entry("VALUE-1")}, PASSWORD)
    pid, terminal = pty.fork()
    if pid == 0:
        os.execv(age, [age, "-d", "-o", str(tmp_path / "plain.json"), str(file)])  # noqa: S606
    output = b""
    while b"assphrase" not in output:
        output += os.read(terminal, 1024)
    time.sleep(0.2)
    os.write(terminal, PASSWORD.encode() + b"\n")
    try:
        while os.read(terminal, 1024):
            pass
    except OSError:
        pass  # Linux reports the end of the terminal as an error
    assert os.waitpid(pid, 0)[1] == 0
    assert '"VALUE-1"' in (tmp_path / "plain.json").read_text("utf-8")
