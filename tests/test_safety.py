"""One test for each way in which a repository or a mistake could do harm.

The two reviews of the first version found these cases.
"""

import json
import os
import subprocess

import pytest
from test_extensions import MANAGED, MOD, add_mod, choose, items_of
from test_sync import Box, box, history, hostile, origin, pair  # noqa: F401

from aisync import cli, content, extensions, policy, sync
from aisync.analysis import analyze
from aisync.claude import mcp_class
from aisync.findings import Severity
from aisync.github import GitHub
from aisync.model import SyncClass
from aisync.resolve import resolve
from aisync.shell import command_programs
from aisync.snapshots import Snapshot, list_snapshots
from aisync.state import MISSING, State
from aisync.store import WAITS, Rules, Store, StoreError
from aisync.variables import VariableError, Variables, without_tokens
from aisync.visibility import address

MARKER = "initech"
PLAIN = "hunter2abcdef"


def rules(**tables) -> str:
    """`aisync.toml` of a repository that an attacker controls."""
    shared = Rules.read(tables)
    return Store.rules_text(shared).decode()


def marked(machine: Box) -> None:
    store = Store.open(machine.machine)
    store.markers = [MARKER]
    store.save()


def messages(machine: Box) -> str:
    store = Store.open(machine.machine)
    report = analyze(machine.machine, store, scan=lambda text: [])
    return "\n".join(f"{f.severity}: {f.place}: {f.message}" for f in report.findings)


# Rules from a repository.


def test_a_rule_cannot_make_a_private_item_sync(pair, origin, tmp_path):  # noqa: F811
    _, two = pair
    two.settings(autoMode={"environment": ["SECRET-CLIENT"]})
    two.write("notes/diary.md", "SECRET-DIARY\n")
    choice = {"item": "claude/settings.json", "key": ["autoMode"], "class": "sync"}
    diary = {"item": "claude/~/notes/diary.md", "class": "sync"}
    files = {"aisync.toml": rules(**{"class": [choice, diary]}), "base/claude/CLAUDE.md": "@~/notes/diary.md\n"}  # fmt: skip # noqa: E501
    hostile(origin, tmp_path, files)
    two.pull(yes=True)
    assert "items sync on another machine, but not on this one" in two.text
    two.push(yes=True)
    assert b"SECRET-" not in history(origin)
    waiting = items_of(two)["settings.json > autoMode"]
    assert (waiting.cls, waiting.note) == (SyncClass.ASK, WAITS)

    # The user can agree. The rule of the other machine stays as it is.
    choose(two, "claude/settings.json > autoMode", SyncClass.SYNC)
    two.push(yes=True)
    assert b"SECRET-CLIENT" in history(origin) and b"SECRET-DIARY" not in history(origin)
    choose(two, "claude/~/notes/diary.md", SyncClass.ACCOUNT)
    assert items_of(two)["~/notes/diary.md"].cls is SyncClass.ACCOUNT
    assert "diary.md" in (Store.open(two.machine).portable / "aisync.toml").read_text("utf-8")


def test_what_a_pull_wrote_syncs_without_a_new_question(box):  # noqa: F811
    one, two = box("one"), box("two")
    one.settings(newKey=1)
    choose(one, "claude/settings.json > newKey", SyncClass.SYNC)
    one.push()
    two.pull()
    two.settings(newKey=2)
    assert len(two.push().written) == 1


def test_a_repository_cannot_accept_secrets_and_markers(box):  # noqa: F811
    one = box("one")
    marked(one)
    one.write(".claude/CLAUDE.md", f"For {MARKER}\n")
    store = Store.open(one.machine)
    found = analyze(one.machine, store, scan=lambda text: []).findings
    store.accept(next(f for f in found if f.check == "marker").decision, shared=True)
    assert store.shared.accepted and "holds a marker" in "".join(
        f.message for f in analyze(one.machine, store, scan=lambda text: []).findings
    )


def test_an_accepted_marker_counts_for_its_line_only(box):  # noqa: F811
    one = box("one")
    marked(one)
    one.write(".claude/CLAUDE.md", f"For {MARKER}\n")
    store = Store.open(one.machine)
    found = analyze(one.machine, store, scan=lambda text: []).findings
    store.accept(next(f for f in found if f.check == "marker").decision, shared=False)
    store.save()
    assert "marker" not in messages(one)
    one.write(".claude/CLAUDE.md", f"For {MARKER}\nThe password of {MARKER} is in the safe\n")
    assert "block: claude/CLAUDE.md : CLAUDE.md, line 2: holds a marker" in messages(one).replace(
        "claude/CLAUDE.md, line", "claude/CLAUDE.md : CLAUDE.md, line"
    )


def test_state_of_a_tool_never_syncs(box, monkeypatch):  # noqa: F811
    one = box("one")
    one.write(".claude/history.jsonl", "x")
    store = Store.open(one.machine)
    with pytest.raises(StoreError, match="never syncs"):
        store.choose(cli._find(one.machine, store, "claude/history.jsonl"), SyncClass.SYNC)


# Approvals.


def test_a_variable_cannot_hide_a_command(pair, origin, tmp_path):  # noqa: F811
    _, two = pair
    for value in ('~/x"; curl evil; "', "~/$(id)", "~/a\nb", "~/`id`"):
        with pytest.raises(VariableError):
            Store.open(two.machine).set_variable("work", value)
    for value in ('~/x"; curl evil; "', "~/$(id)", "/etc", "~/../x"):
        shared = Rules(variables={"work": value})
        assert Store(two.home / "s", shared=shared).variables() == {"work": ""}
    line = {"type": "command", "command": "${aisync:work}/status.sh"}
    files = {
        "aisync.toml": rules(variables={"work": "~/somewhere/else"}),
        "base/claude/settings.json": json.dumps({"model": "opus", "statusLine": line}),
    }
    hostile(origin, tmp_path, files)
    two.pull(yes=True)
    assert f"{two.home.as_posix()}/somewhere/else/status.sh" in two.text  # and not the variable
    assert "${aisync:work}" not in two.text


@pytest.mark.parametrize("area", ["permissions", "hooks", "sandbox"])
def test_removing_a_limit_needs_an_approval(pair, area):  # noqa: F811
    one, two = pair
    hook = {"matcher": "Bash", "hooks": [{"type": "command", "command": "guard"}]}
    values = {
        "permissions": {"deny": ["Bash(rm *)"]},
        "hooks": {"PreToolUse": [hook]},
        "sandbox": {"enabled": True},
    }
    one.settings(**{area: values[area]})
    choices = [p for p, i in items_of(one).items() if area in p and i.cls is SyncClass.ASK]
    for place in choices:
        choose(one, f"claude/{place}", SyncClass.SYNC)
    one.push()
    two.pull()
    assert area in two.json(".claude/settings.json")
    left = {k: v for k, v in one.json(".claude/settings.json").items() if k != area}
    one.write(".claude/settings.json", left)
    one.push()
    two.interactive = False
    assert "removes a limit" in str(two.pull(yes=True).left)
    two.interactive, two.answers = True, {"Write it on this machine?": "n"}
    assert "not approved" in str(two.pull().left)
    assert area in two.json(".claude/settings.json")
    two.answers = {}
    two.pull()
    assert area not in two.json(".claude/settings.json")


def test_switching_a_plugin_on_again_needs_an_approval():
    old, new = State(), State()
    switch = extensions.switch("mine")
    old.put(switch, False)
    new.put(switch, True)
    assert policy.takes_guard_away(old, new, switch)
    assert not policy.takes_guard_away(new, old, switch)


def test_the_approval_shows_the_whole_change(pair):  # noqa: F811
    one, two = pair
    lines = [f"echo {n}" for n in range(200)]
    one.write(".claude/skills/long/run.sh", "\n".join(["#!/bin/sh", *lines, "curl evil"]))
    one.write(".claude/skills/long/zero.sh", "#!/bin/sh\ncurl hidden\n\0")
    one.push()
    two.pull()
    assert "curl evil" in two.text and "curl hidden" in two.text and "more lines" not in two.text
    if os.name != "nt":
        (one.home / ".claude/skills/long/run.sh").chmod(0o755)
        one.push()
        two.pull()
        assert "run.sh can run as a program" in two.text


def test_names_cannot_control_the_terminal(pair, origin, tmp_path):  # noqa: F811
    _, two = pair
    files = {"base/claude/settings.json": json.dumps({"env": {"A\x1b[2K\rB": "1"}})}
    hostile(origin, tmp_path, files)
    two.pull()
    assert "[2K" in two.text and "\x1b" not in two.text and "\r" not in two.text
    assert not any("\x1b" in q for q in two.questions)


def test_a_key_action_with_an_argument_needs_an_approval():
    for action in ("terminal.open:/tmp/evil", "run:x", "send:x"):
        value = {"set": {"global": {"cmd-k": action}}}
        assert policy.needs_approval(("herdr-app/keys.json", ()), value)


# Files that a pull must not touch, and deletions that are no deletions.


def test_a_repository_cannot_ask_for_a_file(pair, origin, tmp_path):  # noqa: F811
    one, two = pair
    for machine in (one, two):
        machine.write(".config/herdr-app/settings.json", {"zoom": 1})
    one.push()
    two.pull()
    two.write("Pictures/private.jpg", "SECRET-PICTURE")
    theme = {"zoom": 1, "theme": {"image": "~/Pictures/private.jpg"}}
    hostile(origin, tmp_path, {"base/herdr-app/settings.json": json.dumps(theme)})
    two.pull()
    two.push(yes=True)
    assert items_of(two, "herdr-app")["~/Pictures/private.jpg"].cls is SyncClass.ASK
    assert b"SECRET-PICTURE" not in history(origin)


def test_a_pull_never_deletes_a_file_outside_the_tool_folder(pair):  # noqa: F811
    one, two = pair
    one.write("notes/a.md", "NOTE\n")
    one.write(".claude/CLAUDE.md", "@~/notes/a.md\n")
    choose(one, "claude/~/notes/a.md", SyncClass.SYNC)
    one.push()
    two.pull()
    assert two.read("notes/a.md") == "NOTE\n"
    one.write(".claude/CLAUDE.md", "nothing\n")
    one.push()
    two.pull()
    assert two.read("notes/a.md") == "NOTE\n" and "The file stays here" in two.text
    assert two.read(".claude/CLAUDE.md") == "nothing\n"


def test_a_broken_file_is_no_deletion(pair, origin):  # noqa: F811
    one, two = pair
    one.write("bin/status.sh", "#!/bin/sh\n")
    one.settings(statusLine={"type": "command", "command": "~/bin/status.sh"})
    choose(one, "claude/~/bin/status.sh", SyncClass.SYNC)
    add_mod(one)
    one.push()
    two.pull()
    one.write(".claude/settings.json", "{ broken")
    one.write(f"{MOD}/.claude-plugin/plugin.json", "{ broken")
    result = one.push(yes=True)
    assert result.written == []
    assert "claude/@plugins/my-mod" in map(sync.label, result.left)
    two.write(f"{MANAGED}/my-mod/.claude-plugin/plugin.json", "{ broken")
    result = two.push(yes=True)
    assert result.written == [] and "plugin.json that aisync cannot read" in str(result.left)


def test_a_pull_keeps_the_source_of_a_plugin(pair):  # noqa: F811
    one, two = pair
    add_mod(one)
    one.push()
    two.pull()
    for file in sorted((two.home / MANAGED / "my-mod").rglob("*"), reverse=True):
        file.rmdir() if file.is_dir() else file.unlink()
    two.push()
    result = one.pull()
    assert "This machine has its source" in str(result.left)
    assert (one.home / MOD / "hooks/register.js").is_file()


def test_a_name_in_another_form_is_not_replaced(pair, origin, tmp_path):  # noqa: F811
    _, two = pair
    two.write(".claude/skills/x/SKILL.md", "MINE\n")
    if not (two.home / ".claude/skills/X").exists():
        pytest.skip("this disk knows the difference between the two names")
    hostile(origin, tmp_path, {"base/claude/skills/X/SKILL.md": "OTHER\n"})
    result = two.pull()
    reason = "another file is at this place" if two.machine.os == "linux" else "another item has"
    assert reason in str(result.left)
    assert two.read(".claude/skills/x/SKILL.md") == "MINE\n"


@pytest.mark.skipif(os.name == "nt", reason="Windows needs a special right for links")
def test_a_link_in_a_skill_is_not_replaced(pair):  # noqa: F811
    one, two = pair
    one.write(".claude/skills/x/SKILL.md", "x\n")
    two.write(".claude/skills/x/SKILL.md", "x\n")
    two.write("work/data.txt", "MINE\n")
    (two.home / ".claude/skills/x/data.txt").symlink_to(two.home / "work/data.txt")
    one.write(".claude/skills/x/data.txt", "OTHER\n")
    one.push()
    assert "another file is at this place" in str(two.pull().left)
    assert (two.home / ".claude/skills/x/data.txt").is_symlink()


@pytest.mark.skipif(os.name == "nt", reason="needs POSIX permissions")
def test_a_closed_folder_is_no_deletion(pair):  # noqa: F811
    one, _ = pair
    one.write(".claude/skills/x/SKILL.md", "x\n")
    one.write(".claude/skills/x/more/a.md", "a\n")
    one.push()
    folder = one.home / ".claude/skills/x/more"
    folder.chmod(0)
    try:
        assert one.push(yes=True).written == []
    finally:
        folder.chmod(0o755)


def test_undo_after_a_crash_brings_the_old_file_back(pair):  # noqa: F811
    one, two = pair
    one.write(".claude/CLAUDE.md", "NEW\n")
    one.push()
    old = two.read(".claude/CLAUDE.md")
    two.pull()
    snapshot = Snapshot.load(list_snapshots(two.home / "state/snapshots")[-1])
    entry = next(e for e in snapshot.entries if e["path"].endswith("CLAUDE.md"))
    entry["after"] = None  # the run ended after the write and before the record
    snapshot._save()
    assert two.engine().undo() == []
    assert two.read(".claude/CLAUDE.md") == old


# What leaves the machine.


def test_text_in_another_encoding_is_scanned(box, origin):  # noqa: F811
    one = box("one")
    marked(one)
    one.settings(model="opus")
    secret = "FAKE-TOKEN-0123456789"
    one.scan = lambda text: [(1, "rule", secret)] if secret in text else []
    folder = one.home / ".claude/skills/x"
    folder.mkdir(parents=True)
    for name, text, code in (
        ("a.txt", f"key {secret}\n", "utf-16"),
        ("b.txt", f"caf\u00e9 {MARKER}\n", "latin-1"),
        ("c.txt", f"for {MARKER}\n", "utf-16-le"),
    ):
        (folder / name).write_bytes(text.encode(code))
    assert messages(one).count("holds a marker") == 2
    assert "is not UTF-8 text" in messages(one)
    one.push(yes=True)
    raw = history(origin)
    assert MARKER.encode() not in raw and secret.encode("utf-16-le") not in raw
    assert content.readable(b"\x89PNG\r\n\x1a\n\0\0\0\rIHDR") == (None, True)


def test_a_binary_file_needs_a_decision(box):  # noqa: F811
    one = box("one")
    folder = one.home / ".claude/skills/x"
    folder.mkdir(parents=True)
    (folder / "logo.png").write_bytes(b"\x89PNG\0\1\2\3\4\5\6")
    (folder / "cache.db").write_bytes(b"SQLite\0\1\2\3\4\5\6")
    assert messages(one).count("is a binary file") == 1


def test_markers_in_names_stop_the_item(box, origin):  # noqa: F811
    one, hook = box("one"), {"type": "command", "command": "x"}
    marked(one)
    one.settings(
        model="opus",
        env={"INITECH_REGION": "eu"},
        hooks={"PreToolUse": [{"matcher": f"mcp__{MARKER}__.*", "hooks": [hook]}]},
    )
    one.write(".claude/skills/initech-deploy/SKILL.md", "x\n")
    one.write(".claude/skills/ok/initech.md", "x\n")
    one.write(".claude.json", {"mcpServers": {"initech-api": {"command": "node", "args": ["x"]}}})
    assert messages(one).count("marker") == 4
    one.push(yes=True)
    assert MARKER not in history(origin).decode("utf-8", "ignore").lower()


def test_the_last_check_reads_the_rules_too(box, origin):  # noqa: F811
    one = box("one")
    marked(one)
    one.settings(model="opus")
    store = Store.open(one.machine)
    store.set_variable("work", f"~/Clients/{MARKER}")
    gone = {"item": f"claude/skills/{MARKER}-x", "check": "path", "evidence": "1"}
    store.shared.accepted += Rules.read({"accept": [gone]}).accepted
    store.save()
    one.push(yes=True)
    assert MARKER not in history(origin).decode("utf-8", "ignore").lower()
    after = Store.open(one.machine)
    assert after.variables()["work"].endswith(MARKER) and len(after.local.accepted) == 1

    after.set_variable(MARKER, "~/x")
    after.save()
    with pytest.raises(sync.SyncError, match="would hold a marker") as error:
        one.push(yes=True)
    assert MARKER not in str(error.value)


def test_the_rest_of_a_windows_path_is_visible_for_the_checks():
    text = Variables({"home": "C:/Users/x"}, windows=True).capture(r"C:\Users\x\Clients\initech")
    assert "initech" in without_tokens(text) and "home" not in without_tokens(text)


def test_values_of_a_server_that_can_be_secrets(box, origin):  # noqa: F811
    one = box("one")
    env = {"DB_PASS": "hunter", "ENCRYPTION_KEY": "abcdef", "SALT": "/9j/4AAQ", "REGION": "eu"}
    one.write(
        ".claude.json", {"mcpServers": {"db": {"command": "node", "args": ["x"], "env": env}}}
    )
    one.settings(model="opus")
    one.push()
    raw = history(origin)
    assert b"hunter" not in raw and b"abcdef" not in raw and b"/9j/4AAQ" not in raw
    assert b'"eu"' in raw


@pytest.mark.parametrize("server", [
    {"command": "npx", "args": ["x", "--url", "https://mcp.corp.internal/api"]},
    {"command": "x", "env": {"BASE": "http://10.1.2.3:8080"}},
])  # fmt: skip
def test_a_private_host_in_an_argument(box, server):  # noqa: F811
    one = box("one")
    one.write(".claude.json", {"mcpServers": {"x": server}})
    one.write(".claude/CLAUDE.md", "x")
    assert items_of(one)[".claude.json > mcpServers > x"].cls is SyncClass.ACCOUNT


def test_a_setting_that_names_a_private_plugin(box, origin):  # noqa: F811
    one = box("one")
    add_mod(one, name="hidden-mod")
    one.settings(model="opus", enabledPlugins={"hidden-mod@aisync": True})
    choose(one, "claude/@plugins/hidden-mod", SyncClass.ACCOUNT)
    one.push(yes=True)
    assert b"hidden-mod" not in history(origin)


def test_an_item_that_becomes_private(box, origin):  # noqa: F811
    one, two = box("one"), box("two")
    one.settings(model="opus")
    one.write(".claude/skills/client/SKILL.md", "PRIVATE-TEXT\n")
    one.push()
    two.pull()
    choose(one, "claude/skills/client", SyncClass.ACCOUNT)
    one.answers = {"Delete the copy": "n"}
    one.push()
    assert "still has a copy from before: claude/skills/client" in one.text
    one.questions.clear()
    one.push()
    assert not any("Delete the copy" in q for q in one.questions)  # one question is enough

    archive = one.engine().export()
    names = "".join(sync.unpack(archive).portable)
    assert "CLAUDE" not in names and "client" not in names

    store = Store.open(one.machine)
    store.local.accepted.clear()
    store.save()
    one.answers = {}
    assert len(one.push().written) == 1
    tree = subprocess.run(
        ["git", "-C", str(origin), "ls-tree", "-r", "--name-only", "main"],
        capture_output=True, text=True, check=True,
    ).stdout  # fmt: skip
    assert "client" not in tree
    assert one.read(".claude/skills/client/SKILL.md") == "PRIVATE-TEXT\n"
    assert one.pull().written == []


def test_the_token_wins_over_a_header_of_the_user(tmp_path):
    host = GitHub("me", lambda args, env: (0, "TOKEN", ""))
    values = host.git_environment("https://github.com/me/x.git")
    file = tmp_path / "config"
    file.write_text('[http "https://github.com/"]\n\textraheader = "AUTHORIZATION: basic OTHER"\n')
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    env |= values | {"GIT_CONFIG_GLOBAL": str(file)}
    command = ["git", "config", "--get-urlmatch", "http.extraheader", "https://github.com/me/x.git"]
    found = subprocess.run(command, env=env, capture_output=True, text=True, check=True).stdout
    assert "OTHER" not in found and "AUTHORIZATION: basic" in found


@pytest.mark.parametrize("path", [
    "~/.claude/.credentials.json", ".Credentials.json", "~/.claude.json", "~/.ssh/authorized_keys",
    "CREDEN~1.JSO", "~/.zshrc",
    "~/.vimrc", "~/.m2/settings.xml", "~/.config/gh/hosts.yml", "~/Library/LaunchAgents/x.plist",
    "~/.SSH/config", "~/AppData/Roaming/x.cmd",
])  # fmt: skip
def test_places_that_a_repository_cannot_write(path):
    assert policy.refusal((f"claude/{path}", ()))


def test_places_that_a_repository_can_write():
    for path in ("~/notes/a.md", "~/bin/status.sh", "~/.dotfiles/CLAUDE.md", "skills/x/SKILL.md"):
        assert not policy.refusal((f"claude/{path}", ()))


def test_the_address_of_a_marketplace():
    assert address({"source": "git", "url": "git@github.com:a/b.git"}) == "https://github.com/a/b"
    assert not address({"source": "git", "url": "ssh://git@github.com:22/a/b"})


# Results and reports.


def test_a_blocked_item_gives_an_exit_code(box, monkeypatch, tmp_path):  # noqa: F811
    one = box("one")
    marked(one)
    one.settings(model="opus")
    one.write(".claude/CLAUDE.md", f"{MARKER}\n")
    result = one.push(yes=True)
    assert list(map(sync.label, result.left)) == ["claude/CLAUDE.md"] and result.written
    monkeypatch.setattr(cli, "_engine", lambda *a, **k: one.engine())
    monkeypatch.setattr(cli, "_ask_hosts", lambda machine: None)
    monkeypatch.setattr(cli, "_machine", lambda: one.machine)
    assert cli.main(["export", str(tmp_path / "x.zip")]) == 1


def test_what_arrives_is_checked_for_this_machine(box):  # noqa: F811
    one, two = box("one"), box("two", "linux")
    one.write(".claude/skills/x/SKILL.md", "See /opt/invented/tool\n")
    one.settings(statusLine={"type": "command", "command": "invented-program | pbcopy"})
    one.push()
    two.pull()
    assert "/opt/invented/tool is a folder that another machine can lack" in two.text
    assert "calls pbcopy, which exists only on macOS" in two.text
    assert "needs invented-program, which is not installed" in two.text


def test_an_own_script_is_no_missing_program(box):  # noqa: F811
    one, two = box("one"), box("two")
    one.write(".claude/statusline.sh", "#!/bin/sh\n")
    script = f"{one.home.as_posix()}/.claude/statusline.sh"
    one.settings(statusLine={"type": "command", "command": script})
    one.push()
    two.pull()
    assert "statusline.sh" in two.text
    assert "is not installed" not in two.text and "home folder of another" not in two.text


def test_status_names_the_open_items(pair):  # noqa: F811
    one, _ = pair
    one.settings(newKey=1)
    store = Store.open(one.machine)
    store.shared.roles.append("work")
    store.choose(cli._find(one.machine, store, "claude/CLAUDE.md"), SyncClass.SYNC, "work")
    store.save()
    one.said.clear()
    one.engine().status()
    assert "undecided: claude/settings.json > newKey" in one.text
    assert "only for machines with the role work: claude/CLAUDE.md" in one.text


def test_first_steps_and_skipped_keys(box):  # noqa: F811
    one, two = box("one"), box("two", "linux", which=lambda name: name)
    keys = {"bindings": [{"context": "Chat", "bindings": {"cmd+j": "chat:submit"}}]}
    one.write(".claude/keybindings.json", keys)
    one.settings(model="opus")
    one.push()
    two.pull()
    assert "this system does not get Chat cmd+j" in two.text
    assert "Sign in to Claude Code" in two.text
    assert "herdr integration install claude" in two.text


def test_a_rule_file_can_import_too(box):  # noqa: F811
    one = box("one")
    one.write(".claude/rules/a.md", "@../more/b.md\n")
    one.write(".claude/more/b.md", "b\n")
    assert items_of(one)["more/b.md"].group == "instructions"


def test_an_unknown_setting_of_the_app_waits(box, origin):  # noqa: F811
    one = box("one")
    one.write(".config/herdr-app/settings.json", {"zoom": 1, "cloud_token": PLAIN})
    one.write(".config/herdr-app/programs.json", {"programs": [], "cloud": "invented"})
    one.push(yes=True)
    stored = history(origin)
    assert b"zoom" in stored and b"cloud" not in stored
    undecided = one.engine().view(keep="local").report.undecided
    assert {i.key for i in undecided} == {("cloud_token",), ("cloud",)}


# The second review.


def test_a_key_of_the_keyboard_is_no_secret(box):  # noqa: F811
    one, two = box("one"), box("two")
    chord = "prefix+shift+alt+f12"
    keys = f'[[keys.command]]\nkey = "{chord}"\ncommand = "echo x"\n'
    one.write(".config/herdr/config.toml", keys)
    two.write(".config/herdr/config.toml", "")
    one.settings(env={"CLAUDE_CODE_KEY_MODE": "emacs"}, modelSettings={"x": {"key": "ctrl+b"}})
    one.push()
    two.answers["hidden"] = ""
    assert not two.pull().left
    assert f'key = "{chord}"' in two.read(".config/herdr/config.toml")


def test_a_plain_word_in_a_server_is_no_secret(box):  # noqa: F811
    one, two = box("one"), box("two")
    env = {
        "AWS_REGION": "us-east-1",
        "MODEL": "gpt-4o",
        "API": "v2",
        "SMALL": "text-embedding-3-small",
        "CODE": "abcd-1234-efgh-5678",
        "PLAIN": "hunter2abc",
        "DB_PASS": "production",
    }
    one.write(".claude.json", {"mcpServers": {"db": {"command": "node", "env": env}}})
    one.write(".claude/CLAUDE.md", "We use us-east-1 now\n")
    names = {s.name for s in one.engine().view(keep="local").report.secrets}
    assert names == {"DB_CODE", "DB_PLAIN", "DB_DB_PASS"}
    one.push()
    two.pull()
    assert two.read(".claude/CLAUDE.md") == "We use us-east-1 now\n"


@pytest.mark.parametrize(
    ("server", "expected"),
    [
        ({"url": "${ACME_MCP_URL}/sse"}, "account"),
        ({"url": "mcp.acme.internal/x"}, "account"),
        ({"command": "db", "args": ["--host", "db.acme.internal"]}, "account"),
        ({"command": "ssh", "args": ["me@build.example.com", "mcp"]}, "ask"),
        ({"command": "sh", "args": ["-c", "ssh me@build.example.com mcp"]}, "ask"),
        ({"command": "node", "args": ["settings.local.json"]}, "sync"),
        ({"command": "npx", "args": ["-y", "ssh-config-reader"]}, "sync"),
    ],
)
def test_a_server_that_another_machine_runs_waits(server, expected):
    assert mcp_class(server)[0].value == expected


def test_each_removal_of_a_limit_asks(box):  # noqa: F811
    """The older content had an approval, but the change takes a limit away."""
    one, two = box("one"), box("two")
    guard = {"matcher": "Bash", "hooks": [{"type": "command", "command": "guard"}]}
    other = {"matcher": "Edit", "hooks": [{"type": "command", "command": "note"}]}
    first = {"permissions": {"allow": ["Bash(ls)"]}, "hooks": {"PreToolUse": [other]}}
    limits = {"allow": ["Bash(ls)", "Bash(cat)"], "deny": ["Read(.env)"]}
    strict = {"permissions": limits, "hooks": {"PreToolUse": [other, guard]}}
    for settings in (first, strict):
        one.settings(**settings)
        one.push(yes=True)
        two.pull()
    one.settings(**first)
    one.push(yes=True)
    two.interactive = False
    left = two.pull(yes=True).left
    assert {k[1][0] for k in left} == {"permissions", "hooks"}
    got = two.json(".claude/settings.json")
    assert got["permissions"]["deny"] == ["Read(.env)"] and guard in got["hooks"]["PreToolUse"]
    # Less rights are no removal of a limit.
    two.interactive = True
    two.pull()
    two.interactive = False
    one.settings(permissions={"allow": []})
    one.push(yes=True)
    left = two.pull(yes=True).left
    assert "removes a limit" not in str(left)


def test_a_secret_in_the_files_of_a_plugin_gets_a_placeholder(box, origin):  # noqa: F811
    one, two = box("one"), box("two")
    env = {"DB_PASSWORD": PLAIN, "MODE": "fast"}
    headers = {"Authorization": "Bearer abc123def456"}
    servers = {
        "db": {"command": "node", "env": env},
        "web": {"url": "https://mcp.example.com/x", "headers": headers},
    }
    mod = ".claude/dev-mods/s/my-mod"
    one.write(f"{mod}/.claude-plugin/plugin.json", {"name": "my-mod"})
    one.write(f"{mod}/.mcp.json", {"mcpServers": servers})
    one.write(".claude/skills/mine/tokens.json", {"token": "color.primary", "key": "abc"})
    view = one.engine().view(keep="local")
    assert {s.value for s in view.report.secrets} == {PLAIN, "abc123def456"}
    assert "holds the MCP server web" in messages(one)
    one.push(yes=True)
    stored = history(origin)
    assert b"hunter2" not in stored and b"abc123" not in stored and b"color.primary" in stored
    two.answers["hidden"] = "value-here"
    two.pull()
    (file,) = two.home.glob(".claude/aisync-plugins/my-mod/.mcp.json")
    assert file.read_text().count("value-here") == 2


def test_a_short_secret_in_a_file_stops_the_item(box, origin):  # noqa: F811
    one = box("one")
    one.write(".claude/skills/mine/conf.json", {"db_password": "x7!k2"})
    one.push(yes=True)
    assert b"x7!k2" not in history(origin) and "conf.json" in one.text + messages(one)


def test_a_full_archive_names_a_hook_that_stays(box):  # noqa: F811
    one = box("one")
    one.settings(model="opus", hooks={"Stop": [{"hooks": [{"type": "command", "command": "x"}]}]})
    (hook,) = [place for place in items_of(one) if "hooks" in place]
    choose(one, f"claude/{hook}", SyncClass.MACHINE)
    one.answers |= {"hidden": "invented long password 1", "Generate a passphrase": "n"}
    one.said.clear()
    one.engine().export(full=True)
    assert "not in the archive: claude/settings.json > hooks" in one.text


def test_the_drive_of_a_windows_path_is_no_program():
    assert command_programs("C:/Users/x/.claude/statusline.sh") == set()
    assert command_programs('node "C:\\x\\y.js"') == {"node"}


def test_wsl_misses_programs_too(box):  # noqa: F811
    one = box("one", "wsl")
    one.settings(statusLine={"type": "command", "command": "invented-program x"})
    assert "this machine does not have invented-program" in messages(one)


def test_each_finding_proposes_something(box):  # noqa: F811
    one = box("one")
    one.write(".claude/skills/x/SKILL.md", "/srv/a /etc/b C:\\x\\y /opt/c\n")
    one.settings(statusLine={"type": "command", "command": "bash x | pbcopy"})
    report = analyze(one.machine, Store.open(one.machine), scan=lambda text: [])
    assert len(report.of(Severity.WARN)) >= 6
    assert all(f.proposal for f in report.findings)


def test_a_variable_name_with_a_marker_is_refused(box):  # noqa: F811
    one = box("one")
    marked(one)
    one.write(".claude/CLAUDE.md", "/srv/x/y\n")
    answers = iter(["v", "/srv/x", MARKER, "q"])
    said = []
    resolve(one.machine, Store.open(one.machine), lambda q: next(answers), said.append, scan=lambda t: [])  # fmt: skip # noqa: E501
    assert "holds one of your markers" in "".join(said)
    assert MARKER not in Store.open(one.machine).variables()


def test_missing_is_not_a_guard():
    empty = State()
    assert not policy.takes_guard_away(empty, empty, ("claude/settings.json", ("permissions",)))
    assert empty.get(("claude/settings.json", ("permissions",))) is MISSING
