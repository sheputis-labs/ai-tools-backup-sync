"""Cases from docs/portability-cases.md, with invented data."""

import json
import os
from dataclasses import replace

import pytest
from conftest import SECRETS, write

from aisync import cli, terminal
from aisync.analysis import analyze
from aisync.checks import older
from aisync.documents import load
from aisync.findings import SYSTEMS
from aisync.machine import Machine
from aisync.markers import collect_markers
from aisync.model import SyncClass
from aisync.resolve import resolve
from aisync.shell import command_programs, script_programs
from aisync.store import Profile, Store

STATUS = """#!/bin/bash
# calls ruby in a comment
input=$(cat)
j() { echo "$input" | jq -r "$1 // empty"; }
name="$(hostname -s) | perl"
branch=$(GIT_OPTIONAL_LOCKS=0 git -C "$dir" status)
case "$x" in a) echo b ;; esac
"""


def change_settings(machine, **values):
    file = machine.home / ".claude/settings.json"
    write(file, dict(load(file, "json").data) | values)


def run(machine, *args, which=lambda name: name, **kwargs):
    return analyze(machine, Store.open(machine), *args, which=which, **kwargs)


def found(report, check):
    return [f for f in report.findings if f.check == check]


def test_paths_below_known_folders_need_no_decision(machine):
    write(machine.home / ".claude/AGENTS.md", f"Use {machine.home.as_posix()}/.temp for files\n")
    assert found(run(machine), "path") == []


@pytest.mark.parametrize(
    ("text", "severity", "part"),
    [
        ("See /Users/other/x here", "warn", "another user"),
        ("See C:\\Users\\other\\x here", "warn", "another user"),
        ("See /Users/you/x here", "info", "example"),
        ("Run /opt/homebrew/bin/x", "warn", "Homebrew"),
        ("Open /Applications/A.app", "warn", "macOS"),
        ("Use /var/folders/ab/c", "warn", "temp"),
        ("Files in /tmp vanish", "info", "temp"),
        ("Use D:/Tools/x", "warn", "Windows path"),
        ("https://example.com/Users/a ~/x ./home/b/c a/tmp/b", None, ""),
    ],
)
def test_paths_in_prose(mac, text, severity, part):
    write(mac.home / ".claude/AGENTS.md", f"first line\n{text}\n")
    findings = found(run(mac), "path")
    assert [f.severity.value for f in findings] == ([severity] if severity else [])
    for finding in findings:
        assert part in finding.message
        assert finding.line == 2


def test_status_line_programs_and_shell(mac):
    write(mac.home / ".claude/statusline.sh", STATUS)
    report = run(mac)
    files = ("statusline.sh", "settings.json")
    texts = [f.message for f in report.findings if f.item.path in files]
    assert any("Git Bash" in t for t in texts)
    assert any("hostname" in t for t in texts)
    assert {"needs jq on each machine", "needs git on each machine"} <= set(texts)
    missing = found(run(mac, which=lambda name: None if name == "jq" else name), "program")
    assert [f.message for f in missing if f.severity == "warn"] == [
        "this machine does not have jq, which claude/statusline.sh needs"
    ]


def test_target_selects_the_findings(mac):
    write(mac.home / ".claude/statusline.sh", STATUS)
    assert found(run(mac, ("windows",)), "shell")
    assert not found(run(mac, ("linux",)), "shell")
    write(mac.home / ".claude/statusline.sh", "#!/bin/sh\npbcopy\nsed -i '' x\n")
    assert len(found(run(mac, ("wsl",)), "shell")) == 2
    assert len(found(run(mac, ("linux",)), "shell")) == 2


def test_machine_values(mac):
    here = replace(mac, hostname="jo-laptop.local")
    change_settings(here, language="on jo-laptop", apiKeyHelper="get http://127.0.0.1:1/x")
    assert len(found(run(here), "machine-value")) == 2


def test_local_telemetry_is_not_part_of_a_push(mac):
    report = run(mac)
    local = {i.key[-1] for i in report.local_only if i.key}
    assert "OTEL_EXPORTER_OTLP_ENDPOINT" in local
    assert not [f for f in report.findings if "OTEL" in f.place]


def test_markers_block_and_stay_secret(mac, monkeypatch, capsys):
    repo = mac.home / "work/repo"
    write(repo / ".git/config", '[remote "o"]\n\turl = git@github.com:Globex-Org/a.git\n')
    write(mac.home / ".gitconfig", "[user]\n\temail = jo@globex.example\n")
    write(
        mac.home / ".config/gh/hosts.yml",
        "github.com:\n    users:\n        jo-gh:\n    user: jo-gh\n",
    )
    write(mac.home / ".claude.json", {"projects": {repo.as_posix(): {}}})
    here = replace(mac, hostname="jo-laptop")
    kinds = collect_markers(here, ["Initech", "ab"])
    assert set(kinds) == {"globex-org", "jo@globex.example", "jo-gh", "jo-laptop", "initech"}

    store = Store.open(here)
    store.markers = ["Initech"]
    store.save()
    write(
        mac.home / ".claude/skills/mine/SKILL.md",
        "x\nFor INITECH and globex-org, not globex-organ\n",
    )
    findings = found(run(here), "marker")
    assert [(f.line, f.severity.value) for f in findings] == [(2, "block"), (2, "block")]
    monkeypatch.setattr(Machine, "current", lambda: here)
    for arguments in (["check"], ["check", "--json"]):
        assert cli.main(arguments) == 1
        output = capsys.readouterr().out.lower()
        assert "initech" not in output and "globex" not in output

    store.accept(findings[0].decision, shared=False)
    store.save()
    assert len(found(run(here), "marker")) == 1
    portable = (store.portable / "aisync.toml").read_text("utf-8")
    assert findings[0].decision.evidence not in portable


def test_broken_file_blocks_and_cannot_be_accepted(mac):
    write(mac.home / ".claude/settings.json", "{\n  broken")
    finding = found(run(mac), "syntax")[0]
    assert "line 2" in finding.message
    store = Store.open(mac)
    store.accept(finding.decision, shared=True)
    assert analyze(mac, store).blocked


def test_file_names(tmp_path, mac):
    skill = mac.home / ".claude/skills/mine"
    if os.name == "nt":
        pytest.skip("Windows cannot create these files")
    write(skill / "aux.md", "x")
    write(skill / "a:b.md", "x")
    names = {f.where for f in found(run(mac), "file-name")}
    assert names == {"aux.md", "a:b.md"}
    assert not found(run(mac, ("linux",)), "file-name")


def test_names_that_differ_in_case():
    from aisync.checks import file_names
    from aisync.model import Item

    item = Item("claude", "skills/x", SyncClass.SYNC)
    findings = list(file_names([(item, "A.md"), (item, "a.md"), (item, "b.md")]))
    assert [f.severity.value for f in findings] == ["block"]


def test_line_endings(mac):
    (mac.home / ".claude/statusline.sh").write_bytes(b"#!/bin/sh\r\necho\r\n")
    assert len(found(run(mac), "line-endings")) == 1


def test_link_to_an_unknown_folder(mac):
    link = mac.home / ".claude/rules/x.md"
    link.parent.mkdir()
    try:
        os.symlink("/elsewhere/x.md", link)
        os.symlink(mac.home / ".claude/AGENTS.md", link.with_name("y.md"))
    except OSError:
        pytest.skip("this account cannot create symlinks")
    assert [f.item.path for f in found(run(mac), "path")] == ["rules/x.md"]


def test_npx_server_on_windows(mac):
    findings = [f for f in found(run(mac), "shell") if f.item.key[:1] == ("mcpServers",)]
    assert [f.targets for f in findings] == [("windows",)]


def test_profiles(mac, monkeypatch):
    write(mac.home / ".claude/statusline.sh", STATUS)
    monkeypatch.setattr("aisync.analysis.tool_versions", lambda which: {"claude": "2.1.300"})
    old = Profile("m2", "linux", (), {"claude": "2.1.9"}, ("jq",))
    report = run(mac, profiles=[old])
    assert [f.message for f in found(report, "version")] == [
        "m2 has claude 2.1.9, which is older than 2.1.300"
    ]
    assert any("m2 does not have jq" in f.message for f in found(report, "program"))


def test_no_secret_in_output(machine, monkeypatch, capsys):
    monkeypatch.setattr(Machine, "current", lambda: machine)
    for arguments in (["check"], ["check", "--json"], ["check", "--target", "windows"]):
        cli.main(arguments)
        output = capsys.readouterr().out
        assert [s for s in SECRETS if s in output] == []


def test_check_writes_nothing(machine):
    def state():
        return {p: p.stat().st_mtime_ns for p in machine.home.rglob("*")}

    before = state()
    run(machine)
    assert state() == before


def test_resolve_stores_each_answer(mac):
    write(mac.home / ".claude/AGENTS.md", "See /srv/tools/x and /opt/homebrew/bin/y\n")
    write(mac.home / ".claude/CLAUDE.md", "@~/.claude/AGENTS.md\nSee /Volumes/T/a\n")
    store = Store.open(mac)
    said = []
    undecided = len(analyze(mac, store).undecided)

    def ask(prompt):
        if "Folder" in prompt:
            return "/Volumes/T"
        if "Name" in prompt:
            return "drive"
        question = next(s for s in reversed(said) if s.startswith("\n"))
        if "CLAUDE.md" in question:
            return "v"
        return "a" if question.startswith(("\nwarn", "\nblock")) else "n"

    report = resolve(mac, store, ask, said.append)
    assert undecided and report.undecided == []
    assert [f for f in report.findings if f.severity != "info"] == []
    again = Store.open(mac)
    assert again.local.variables == {"drive": "/Volumes/T"}
    assert again.shared.variables == {"drive": ""}
    assert not [f for f in analyze(mac, again).findings if f.severity != "info"]
    write(mac.home / ".claude/AGENTS.md", "See /opt/homebrew/bin/other\n")
    assert len(found(analyze(mac, again), "path")) == 1


def test_resolve_can_limit_the_systems_and_stop(mac):
    store = Store.open(mac)
    answers = iter(["s"] * len(analyze(mac, store).undecided) + ["o", "q"])
    resolve(mac, store, lambda prompt: next(answers), lambda text: None)
    limited = [c for c in Store.open(mac).shared.choices if c.systems]
    assert [c.systems for c in limited] == [("macos", "linux")]


def test_classify_command(mac, monkeypatch, capsys):
    monkeypatch.setattr(Machine, "current", lambda: mac)
    assert cli.main(["classify", "claude/settings.json > newKey", "sync"]) == 2
    monkeypatch.setattr(terminal, "attended", lambda: True)
    assert cli.main(["classify", "claude/settings.json > newKey", "sync"]) == 0
    assert cli.main(["classify", "claude/.credentials.json", "sync"]) == 2
    assert "credentials" in capsys.readouterr().err
    assert cli.main(["inventory", "--json"]) == 0
    items = json.loads(capsys.readouterr().out)["claude"]
    assert next(i for i in items if i.get("key") == ["newKey"])["cls"] == "sync"


def test_program_scan():
    assert script_programs(STATUS) == {"jq", "git"}
    assert script_programs("#!/bin/sh\nif command -v node; then node x | uv run; fi\n") >= {"uv"}
    assert command_programs("bash '/x/y.sh' session") == {"bash"}
    assert command_programs("npx -y thing") == {"npx"}
    assert command_programs("/opt/x/tool --flag") == set()


def test_versions():
    assert older("2.1.9", "2.1.10")
    assert not older("2.1.10", "2.1.10")
    assert not older("", "1.0")


def test_systems_are_the_default():
    assert SYSTEMS == ("macos", "linux", "windows")


def test_marker_command(mac, monkeypatch, capsys):
    monkeypatch.setattr(Machine, "current", lambda: mac)
    monkeypatch.setattr(terminal, "attended", lambda: True)
    for term, code in (("Initech", 0), ("initech", 0), ("ab", 2)):
        monkeypatch.setattr("builtins.input", lambda prompt, term=term: term)
        assert cli.main(["marker"]) == code
    assert Store.open(mac).markers == ["Initech"]
    assert "Initech" not in capsys.readouterr().out
