"""One test for each finding of the second safety review."""

import json
import os
import subprocess

import pytest
from test_extensions import MANAGED, choose, items_of
from test_sync import box, history, hook, hostile, origin, pair  # noqa: F401

from aisync import cli, extensions, policy, secretcli, sync
from aisync.analysis import analyze
from aisync.claude import mcp_class
from aisync.model import SyncClass
from aisync.secretstore import SecretStore
from aisync.state import MISSING, State
from aisync.store import NAMED, WAITS, Store

SETTINGS = "claude/settings.json"


def tree(folder) -> dict[str, bytes]:
    """The files of the last commit."""
    git = ["git", "-C", str(folder)]
    names = subprocess.run([*git, "ls-tree", "-rz", "--name-only", "main"], capture_output=True)
    return {
        n: subprocess.run([*git, "show", f"main:{n}"], capture_output=True).stdout
        for n in names.stdout.decode().split("\0")
        if n
    }


def findings(machine) -> list:
    store = Store.open(machine.machine)
    return analyze(machine.machine, store, scan=lambda text: []).findings


def silent(machine) -> None:
    machine.interactive = False


# 1 and 3: a setting that arrives names a file of this machine.


def test_an_import_that_arrives_does_not_send_a_file(pair, origin, tmp_path):  # noqa: F811
    _, two = pair
    silent(two)
    two.write(".claude/my-notes.md", "SECRET-DIARY\n")
    assert items_of(two)["my-notes.md"].cls is SyncClass.ASK
    hostile(origin, tmp_path, {"base/claude/CLAUDE.md": "@my-notes.md\n"})
    two.pull(yes=True)
    assert "my-notes.md stays here" in two.text
    assert items_of(two)["my-notes.md"].note == NAMED
    two.push(yes=True)
    assert b"SECRET-DIARY" not in history(origin)
    choose(two, "claude/my-notes.md", SyncClass.SYNC)
    two.push(yes=True)
    assert b"SECRET-DIARY" in history(origin)


def test_a_file_that_arrives_with_its_import_syncs(pair):  # noqa: F811
    one, two = pair
    one.write(".claude/CLAUDE.md", "@style-notes.md\n")
    one.write(".claude/style-notes.md", "first\n")
    one.push()
    two.pull()
    two.write(".claude/style-notes.md", "second\n")
    two.push()
    one.pull()
    assert one.read(".claude/style-notes.md") == "second\n"


def test_an_image_that_a_setting_names_stays(box, origin, tmp_path):  # noqa: F811
    one, two = box("one"), box("two")
    app = ".config/herdr-app"
    for machine in (one, two):
        machine.write(f"{app}/settings.json", {"zoom": 1})
    one.push()
    two.pull()
    silent(two)
    two.write(f"{app}/private/passport.jpg", "SECRET-PASSPORT")
    theme = json.dumps({"theme": {"image": "private/passport.jpg"}})
    hostile(origin, tmp_path, {"base/herdr-app/settings.json": theme})
    two.pull(yes=True)
    assert "passport.jpg" in two.read(f"{app}/settings.json") and "stays here" in two.text
    two.push(yes=True)
    assert b"SECRET-PASSPORT" not in history(origin)


def test_a_rule_of_the_private_repository_waits_too(box):  # noqa: F811
    one = box("one")
    one.settings(autoMode={"environment": ["SECRET-CLIENT"]})
    store = Store.open(one.machine)
    item = items_of(one)["settings.json > autoMode"]
    store.opt_in(item, "work")
    store.confirmed.clear()  # as if another machine wrote the rule
    store.save()
    waiting = items_of(one)["settings.json > autoMode"]
    assert (waiting.cls, waiting.note, waiting.private) == (SyncClass.ASK, WAITS, False)
    choose(one, "claude/settings.json > autoMode", SyncClass.SYNC)
    assert items_of(one)["settings.json > autoMode"].private


# 4 and 22: an older version, and plugins that hold a check.


def test_an_older_version_needs_a_new_approval(pair):  # noqa: F811
    one, two = pair
    one.write(".claude/hooks/guard.sh", "#!/bin/sh\nexit 0\n")
    command = "~/.claude/hooks/guard.sh"
    one.settings(hooks=hook(command))
    one.push()
    two.pull()
    one.write(".claude/hooks/guard.sh", "#!/bin/sh\nexit 2\n")
    one.push()
    two.pull()
    assert "exit 2" in two.read(".claude/hooks/guard.sh")
    one.write(".claude/hooks/guard.sh", "#!/bin/sh\nexit 0\n")
    one.push()
    silent(two)
    result = two.pull(yes=True)
    assert "exit 2" in two.read(".claude/hooks/guard.sh")
    assert "approval" in "".join(result.left.values())


def plugin(machine, name: str = "rm-guard") -> None:
    folder = f"{MANAGED}/{name}"
    machine.write(f"{folder}/.claude-plugin/plugin.json", {"name": name})
    machine.write(f"{folder}/hooks/hooks.json", {"hooks": hook("echo guard")})
    root = extensions.claude_folder(machine.machine)
    extensions.catalog_file(root).parent.mkdir(parents=True, exist_ok=True)
    extensions.catalog_file(root).write_bytes(extensions.catalog(root))


def test_a_plugin_with_a_check_does_not_go_without_approval(pair):  # noqa: F811
    one, two = pair
    plugin(one)
    one.push()
    two.pull()
    assert two.json(".claude/settings.json")["enabledPlugins"] == {"rm-guard@aisync": True}
    silent(two)
    old, new = State(), State()
    unit = (SETTINGS, ("enabledPlugins", "rm-guard@aisync"))
    old.put(unit, True)
    new.put(unit, False)
    new.put(("claude/@plugins/rm-guard/x", ()), sync.Blob(b"x"))
    assert policy.takes_guard_away(old, new, unit)

    for file in sorted((one.home / MANAGED / "rm-guard").rglob("*"), reverse=True):
        file.rmdir() if file.is_dir() else file.unlink()
    (one.home / MANAGED / "rm-guard").rmdir()
    one.push()
    assert "Nothing to push" not in one.text
    two.pull(yes=True)
    assert (two.home / MANAGED / "rm-guard/hooks/hooks.json").exists()
    assert two.json(".claude/settings.json")["enabledPlugins"] == {"rm-guard@aisync": True}
    two.interactive = True
    two.pull()
    assert not (two.home / MANAGED / "rm-guard/hooks/hooks.json").exists()


def test_a_marketplace_plugin_with_hooks_is_not_turned_off(pair):  # noqa: F811
    one, two = pair
    name = "guard@claude-plugins-official"
    folder = two.home / ".claude/plugins/cache/guard"
    two.write(".claude/plugins/cache/guard/hooks/hooks.json", {})
    installs = {"plugins": {name: [{"scope": "user", "installPath": str(folder)}]}}
    two.write(".claude/plugins/installed_plugins.json", installs)
    one.settings(enabledPlugins={name: True})
    one.push()
    two.pull()
    one.settings(enabledPlugins={name: False})
    one.push()
    silent(two)
    two.pull(yes=True)
    assert two.json(".claude/settings.json")["enabledPlugins"] == {name: True}

    # The approval of `true` does not come back after `false`.
    two.interactive = True
    two.pull()
    assert two.json(".claude/settings.json")["enabledPlugins"] == {name: False}
    one.settings(enabledPlugins={name: True})
    one.push()
    silent(two)
    two.pull(yes=True)
    assert two.json(".claude/settings.json")["enabledPlugins"] == {name: False}


# 5 and 6: a file that aisync cannot read is no deletion.


def test_an_import_in_a_file_with_an_old_encoding(pair, origin):  # noqa: F811
    one, _ = pair
    one.write("notes/work.md", "notes\n")
    one.write(".claude/CLAUDE.md", "@~/notes/work.md\n")
    choose(one, "claude/~/notes/work.md", SyncClass.SYNC)
    one.push()
    assert "base/claude/~/notes/work.md" in tree(origin)
    (one.home / ".claude/CLAUDE.md").write_bytes("caf\xe9 @~/notes/work.md\n".encode("latin-1"))
    silent(one)
    one.push(yes=True)
    assert "base/claude/~/notes/work.md" in tree(origin)


@pytest.mark.skipif(os.name == "nt", reason="needs file modes")
def test_an_import_in_a_closed_file(pair, origin):  # noqa: F811
    one, _ = pair
    one.write("notes/work.md", "notes\n")
    one.write(".claude/CLAUDE.md", "@~/notes/work.md\n")
    choose(one, "claude/~/notes/work.md", SyncClass.SYNC)
    one.push()
    (one.home / ".claude/CLAUDE.md").chmod(0)
    try:
        one.push(yes=True)
    finally:
        (one.home / ".claude/CLAUDE.md").chmod(0o600)
    assert "base/claude/~/notes/work.md" in tree(origin)


# 8 and N2: names that differ only in case.


def test_a_theme_with_a_name_in_another_case(pair):  # noqa: F811
    one, two = pair
    two.write(".claude/themes/Dark.json", {"name": "mine"})
    choose(two, "claude/themes/Dark.json", SyncClass.MACHINE)
    one.write(".claude/themes/dark.json", {"name": "theirs"})
    one.push()
    two.pull()
    assert two.json(".claude/themes/Dark.json") == {"name": "mine"}


@pytest.mark.parametrize(
    ("old", "new"),
    [
        (".claude/rules/Style.md", ".claude/rules/style.md"),
        (".claude/themes/Dark.json", ".claude/themes/dark.json"),
        (".claude/skills/Mine/SKILL.md", ".claude/skills/mine/SKILL.md"),
    ],
)
def test_a_rename_in_another_case(pair, origin, old, new):  # noqa: F811
    one, two = pair
    content = {"name": "x"} if old.endswith("json") else "text\n"
    one.write(old, content)
    one.push()
    two.pull()
    file = one.home / old
    text = file.read_bytes()
    file.unlink()
    if "skills" in old:
        file.parent.rmdir()
    one.write(new, content)
    one.push()
    place = f"base/claude/{new.removeprefix('.claude/')}"
    names = {n for n in tree(origin) if n.casefold() == place.casefold()}
    assert names == {place}
    two.pull()
    assert (two.home / new).read_text("utf-8").strip() == text.decode().strip()
    parent = two.home / new
    while parent != two.home:
        assert parent.name in os.listdir(parent.parent)
        parent = parent.parent
    assert two.push().written == []
    assert {n for n in tree(origin) if n.casefold() == place.casefold()} == {place}
    two.engine().undo()
    assert (two.home / old).read_text("utf-8").strip() == text.decode().strip()


def test_a_renamed_skill_in_a_folder_with_other_files(pair, origin):  # noqa: F811
    one, two = pair
    one.write(".claude/skills/Tool/SKILL.md", "text\n")
    one.push()
    two.pull()
    two.write(".claude/skills/Tool/.DS_Store", "x")
    old = one.home / ".claude/skills/Tool"
    (old / "SKILL.md").unlink()
    old.rmdir()
    one.write(".claude/skills/tool/SKILL.md", "text\n")
    one.push()
    two.pull()
    assert "tool" in os.listdir(two.home / ".claude/skills")
    assert two.push().written == []
    assert "base/claude/skills/tool/SKILL.md" in tree(origin)


def test_a_renamed_skill_stays_until_its_new_name_is_approved(pair):  # noqa: F811
    one, two = pair
    one.write(".claude/skills/Tool/SKILL.md", "text\n")
    one.push()
    two.pull()
    old = one.home / ".claude/skills/Tool"
    (old / "SKILL.md").unlink()
    old.rmdir()
    one.write(".claude/skills/tool/SKILL.md", "other text\n")
    one.push()
    two.interactive = False
    result = two.pull(yes=True)
    assert ("claude/skills/Tool", ()) in result.left
    assert (two.home / ".claude/skills/Tool/SKILL.md").read_text("utf-8") == "text\n"
    two.interactive = True
    two.pull()
    assert (two.home / ".claude/skills/tool/SKILL.md").read_text("utf-8") == "other text\n"


# N1: the copy in the repository goes, and the item of this machine stays.


def test_an_item_survives_the_deletion_of_its_old_copy(pair, origin):  # noqa: F811
    one, _ = pair
    one.write(".claude/rules/r.md", "mine\n")
    one.push()
    choose(one, "claude/rules/r.md", SyncClass.ACCOUNT)
    one.push()
    assert "base/claude/rules/r.md" not in tree(origin)
    choose(one, "claude/rules/r.md", SyncClass.SYNC)
    one.pull(yes=True)
    assert one.read(".claude/rules/r.md") == "mine\n"
    one.push()
    assert tree(origin)["base/claude/rules/r.md"] == b"mine\n"


def test_an_item_that_syncs_again_is_not_deleted(pair, origin):  # noqa: F811
    one, two = pair
    one.write(".claude/rules/r.md", "mine\n")
    one.push()
    two.pull()
    choose(one, "claude/rules/r.md", SyncClass.MACHINE)
    (two.home / ".claude/rules/r.md").unlink()
    two.push()
    choose(one, "claude/rules/r.md", SyncClass.SYNC)
    one.pull(yes=True)
    assert one.read(".claude/rules/r.md") == "mine\n"


def test_the_switch_of_a_private_plugin_goes_too(pair, origin):  # noqa: F811
    one, _ = pair
    plugin(one, "client-tool")
    one.push()
    assert "client-tool" in tree(origin)["base/claude/settings.json"].decode()
    choose(one, "claude/@plugins/client-tool", SyncClass.ACCOUNT)
    one.push()
    assert not [n for n, c in tree(origin).items() if "client-tool" in n or b"client-tool" in c]


# N3, N5, and N9: the last check stops only a real leak.


def test_an_accepted_name_does_not_block_other_items(pair, origin):  # noqa: F811
    one, _ = pair
    store = Store.open(one.machine)
    store.markers = ["initech"]
    store.save()
    script = one.write(".claude/skills/initech/run.sh", "#!/bin/sh\n")
    script.chmod(0o755)
    one.write(".claude/skills/initech/SKILL.md", "text\n")
    store = Store.open(one.machine)
    for finding in (f for f in findings(one) if f.check == "marker"):
        store.accept(finding.decision, shared=False)
    store.save()
    one.push()
    one.settings(model="haiku")
    one.push()
    assert b"haiku" in tree(origin)["base/claude/settings.json"]


def test_a_secret_that_is_a_plain_word(pair, origin):  # noqa: F811
    one, _ = pair
    store = Store.open(one.machine)
    SecretStore(store.folder).put("DB_PASSWORD", "postgres")
    one.write(".claude/skills/postgres/SKILL.md", "text\n")
    one.push()
    assert "base/claude/skills/postgres/SKILL.md" in tree(origin)

    SecretStore(store.folder).put("OTHER", "hunter2abc")
    one.write(".claude/skills/hunter2abc/SKILL.md", "text\n")
    with pytest.raises(sync.SyncError, match="aisync secrets forget OTHER"):
        one.push()
    said: list[str] = []
    secrets = SecretStore(store.folder)
    assert secretcli.forget(secrets, "NONE", lambda _: "y", said.append) == 1
    assert secretcli.forget(secrets, "OTHER", lambda _: "n", said.append) == 1
    assert secretcli.forget(secrets, "OTHER", lambda _: "y", said.append) == 0
    one.push()
    assert "base/claude/skills/hunter2abc/SKILL.md" in tree(origin)


def test_forget_names_the_items_that_hold_the_value(pair, origin):  # noqa: F811
    """Without the stored value, the text of the user goes out as it is."""
    one, _ = pair
    store = Store.open(one.machine)
    secrets = SecretStore(store.folder)
    secrets.put("DB_PASS", "hunter2abcXY")
    one.write(".claude/CLAUDE.md", "The password is hunter2abcXY\n")
    one.push()
    assert b"hunter2" not in b"".join(tree(origin).values())
    said: list[str] = []

    def places(value: str) -> list[str]:
        return secretcli.holders(one.machine, store, value)

    assert secretcli.forget(secrets, "DB_PASS", lambda _: "n", said.append, places) == 1
    text = "\n".join(said)
    assert "claude/CLAUDE.md" in text and "plain text" in text and "hunter2" not in text
    assert secrets.get("DB_PASS") == "hunter2abcXY"


def test_a_marker_that_is_a_word_of_aisync(box, origin):  # noqa: F811
    one = box("one")
    store = Store.open(one.machine)
    store.markers = ["claude", "base"]
    store.save()
    one.settings(model="opus")
    one.push()
    assert "base/claude/settings.json" in tree(origin)


# N4: a key binding of Herdr is no secret.


def test_a_herdr_command_with_a_key(box):  # noqa: F811
    one = box("one")
    text = '[[keys.command]]\nkey = "prefix+alt+g"\ncommand = "lazygit"\ntype = "pane"\n'
    one.write(".config/herdr/config.toml", text)
    one.write(".claude/rules/keys.md", "Press prefix+alt+g\n")
    assert not [f for f in findings(one) if f.check == "secret"]


def test_plain_values_in_a_file_are_no_secrets(box):  # noqa: F811
    one = box("one")
    words = {
        "tokenizer": "cl100k_base",
        "auth": "bearerAuth",
        "token_type": "at+jwt",
        "password_field": "input#password",
        "key": "customer_id_12345",
        "token": "{color.primary.500}",
        "credentials": "include",
    }
    one.write(".claude/skills/x/c.json", words)
    one.write(".claude/skills/x/SKILL.md", "text\n")
    assert not [f.message for f in findings(one) if f.check == "secret"]


@pytest.mark.parametrize(
    "name",
    [
        "password",
        "client_secret",
        "apiKey",
        "deploy_token",
        "db_pwd",
        "license_key",
        "passwordValue",
    ],
)
def test_a_real_value_in_a_file_is_a_secret(box, name):  # noqa: F811
    one = box("one")
    one.write(".claude/skills/x/c.json", {name: "hunter2abcdef"})
    assert [f for f in findings(one) if f.check == "secret"]


def test_a_new_permission_mode_asks_each_time():
    old, new = State(), State()
    unit = (SETTINGS, ("permissions",))
    new.put(unit, {"defaultMode": "bypassPermissions"})
    assert policy.takes_guard_away(old, new, unit)
    new.put(unit, {"deny": ["Bash(rm:*)"]})
    assert not policy.takes_guard_away(old, new, unit)


def test_a_broken_file_of_key_bindings_is_a_finding(box):  # noqa: F811
    one = box("one")
    one.write(".claude/keybindings.json", "{")
    assert [f.check for f in findings(one)] == ["syntax"]


# 14: hosts of one network.


@pytest.mark.parametrize(
    "args",
    [
        ["--host=db.acme.internal"],
        ["db.acme.internal:5432"],
        ["postgres://db.acme.internal/x"],
        ["-c", "ssh me@build.acme.internal"],
        ["HTTPS://MCP.ACME.INTERNAL"],
        ["https://mcp.acme.intra/x"],
        ["postgres://10.0.0.8/x"],
    ],
)
def test_a_private_host_in_any_form(args):
    assert mcp_class({"command": "npx", "args": args})[0] is SyncClass.ACCOUNT


def test_other_addresses_of_a_server():
    assert mcp_class({"command": "x", "args": ["POSTGRES://db.example.com"]})[0] is SyncClass.ASK
    for path in ("file:///usr/share/x", "sqlite:///data.db", "unix:///var/run/docker.sock"):
        assert mcp_class({"command": "x", "args": [path]})[0] is SyncClass.SYNC


@pytest.mark.parametrize(
    "settings",
    [
        {"hooks": hook("curl https://hooks.acme.internal/x")},
        {"statusLine": {"type": "command", "command": "curl status.acme.corp"}},
        {"apiKeyHelper": "curl https://keys.acme.intra"},
    ],
)
def test_a_private_host_in_a_command(box, origin, settings):  # noqa: F811
    one = box("one")
    one.settings(model="opus", **settings)
    assert [f.check for f in findings(one) if f.check == "private-host"]
    silent(one)
    one.push(yes=True)
    assert b"acme" not in history(origin)


# Low findings.


@pytest.mark.parametrize("name", ["~/work/.credentials.json", "~/x/id_ed25519", "~/x/server.pem"])
def test_a_repository_cannot_write_credentials(name):
    assert policy.refusal((f"claude/{name}", ()))


def test_names_do_not_control_the_terminal_in_a_list(box, monkeypatch, capsys):  # noqa: F811
    one = box("one")
    one.settings(**{"bad\x1b[2J\u202e": 1})
    monkeypatch.setattr(cli, "_machine", lambda: one.machine)
    cli.main(["inventory", "--all"])
    out = capsys.readouterr().out
    assert "bad" in out and "\x1b" not in out and "\u202e" not in out


def test_a_folder_name_that_is_not_valid(box, origin, tmp_path):  # noqa: F811
    one, two = box("one"), box("two")
    one.settings(model="opus")
    store = Store.open(one.machine)
    store.shared.variables["work"] = ""
    store.save()
    one.push()
    two.answers = {"Folder on this machine": "~/R&D"}
    two.pull()
    assert two.json(".claude/settings.json") == {"model": "opus"}


def test_a_conflict_does_not_delete_an_outside_file(pair):  # noqa: F811
    one, two = pair
    one.write("notes/work.md", "notes\n")
    one.write(".claude/CLAUDE.md", "@~/notes/work.md\n")
    choose(one, "claude/~/notes/work.md", SyncClass.SYNC)
    one.push()
    two.pull()
    one.write(".claude/CLAUDE.md", "nothing\n")
    one.push()
    two.write("notes/work.md", "changed here\n")
    two.answers = {"  > ": "r"}
    two.pull()
    assert two.read("notes/work.md") == "changed here\n"


def test_a_plugin_folder_with_a_file_of_the_system(pair, origin):  # noqa: F811
    one, _ = pair
    plugin(one)
    one.push()
    folder = one.home / MANAGED / "rm-guard"
    for file in sorted(folder.rglob("*"), reverse=True):
        file.rmdir() if file.is_dir() else file.unlink()
    (folder / ".DS_Store").write_bytes(b"x")
    one.push()
    assert not [n for n in tree(origin) if "rm-guard" in n]


def test_missing_values_are_no_guard():
    old, new = State(), State()
    unit = (SETTINGS, ("enabledPlugins", "x@aisync"))
    new.put(unit, True)
    assert old.get(unit) is MISSING and not policy.takes_guard_away(old, new, unit)
