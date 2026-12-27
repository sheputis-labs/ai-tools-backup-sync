"""Tests for the findings of the third safety review."""

import json
import os
import subprocess
import sys
from dataclasses import replace
from pathlib import Path

import pytest
from test_extensions import items_of
from test_second_review import findings, plugin, silent, tree
from test_sync import box, history, hook, hostile, origin, pair  # noqa: F401

from aisync import extensions, live, programs
from aisync.archive import unpack
from aisync.claude import mcp_class
from aisync.connect import Connector, InitStopped
from aisync.documents import DocumentError, parse
from aisync.inventory import collect
from aisync.model import SyncClass
from aisync.secrets import same_lines, same_names
from aisync.setup import Source
from aisync.state import StateError
from aisync.store import NAMED
from aisync.sync import SyncError

# M1: a file of this machine that only a pulled file names.


def stop_after(monkeypatch, number: int) -> None:
    """The program ends in the middle of the writes."""
    real, done = live.replace_file, []

    def replace_file(*args, **options):
        real(*args, **options)
        done.append(args)
        if len(done) == number:
            raise KeyboardInterrupt

    monkeypatch.setattr(live, "replace_file", replace_file)


@pytest.mark.parametrize("way", ["export", "pull"])
def test_a_named_file_stays_after_a_stop(pair, origin, tmp_path, monkeypatch, way):  # noqa: F811
    _, two = pair
    silent(two)
    two.write(".claude/my-notes.md", "SECRET-DIARY\n")
    hostile(origin, tmp_path, {"base/claude/CLAUDE.md": "@my-notes.md\n"})
    with monkeypatch.context() as patch:
        stop_after(patch, 1)
        with pytest.raises(KeyboardInterrupt):
            two.pull(yes=True)
    assert "@my-notes.md" in two.read(".claude/CLAUDE.md")
    if way == "export":
        files = unpack(two.engine().export()).portable
        assert "base/claude/CLAUDE.md" in files and "base/claude/my-notes.md" not in files
    else:
        two.pull(yes=True)
        two.push(yes=True)
        assert b"SECRET-DIARY" not in history(origin)
    assert items_of(two)["my-notes.md"].note == NAMED
    assert not (two.home / "state/pending.json").exists()


def test_a_file_that_arrived_before_a_stop_syncs(pair, monkeypatch):  # noqa: F811
    one, two = pair
    one.write(".claude/CLAUDE.md", "@style-notes.md\n")
    one.write(".claude/style-notes.md", "first\n")
    one.push()
    with monkeypatch.context() as patch:
        stop_after(patch, 2)
        with pytest.raises(KeyboardInterrupt):
            two.pull()
    two.pull()
    assert items_of(two)["style-notes.md"].cls is SyncClass.SYNC


def test_half_of_a_character(pair, origin, tmp_path):  # noqa: F811
    """No file can hold it, so the pull stops before the first write."""
    _, two = pair
    text = '{"tui": "\\ud800"}'
    with pytest.raises(DocumentError, match="not complete"):
        parse(text, "json")
    assert parse('{"a": "\\ud83d\\ude00"}', "json").data == {"a": "\U0001f600"}
    hostile(origin, tmp_path, {"base/claude/CLAUDE.md": "x\n", "base/claude/settings.json": text})
    with pytest.raises(StateError, match="not complete"):
        two.pull(yes=True)
    assert two.read(".claude/CLAUDE.md") != "x\n"


# M2: values of environment variables.


@pytest.mark.parametrize(
    ("name", "value"),
    [
        ("PGPASS", "tiger-lily-42"),
        ("LOGIN", "correct-horse-battery"),
        ("DB_LOGIN", "summer.2024"),
        ("DB_PASS", "hunter2"),
        ("SMTP_PASS", "letmein"),
        ("ENCRYPTION_KEY", "short-key"),
        ("SIGNING_KEY", "blue"),
        ("VAULT_PIN", "4711"),
        ("APP_SALT", "pepper"),
        ("DB_PASS_1", "hunter2"),
        ("DB_PASSWORD_2", "1234567"),
        ("PIN2", "7654321"),
        ("DB_PASS1", "hunter2"),
        ("DB_PASS_MODERN", "hunter2"),
        ("ENCRYPTION_PRIMARY_KEY", "k9f2Lq8"),
        ("ADMIN_PASS_PROD", "tiger-lily-42"),
        ("DBPWD", "letmein"),
        ("SESSION_COOKIE", "blue-winter-7"),
        ("DB_PASSWORD", "7654321"),
        ("SMTP_PASSWORD", "my dog spot"),
    ],
)
def test_the_name_of_a_variable_decides(box, origin, name, value):  # noqa: F811
    one = box("one")
    one.write(".claude.json", {"mcpServers": {"db": {"command": "npx", "env": {name: value}}}})
    one.settings(env={name: value})
    store = one.engine().store
    item = next(i for i in collect(one.machine)["claude"] if i.key == ("env", name))
    store.choose(item, SyncClass.SYNC)
    store.save()
    one.push()
    assert b'"env"' in tree(origin)["base/claude/settings.json"]
    texts = b"\n".join(tree(origin).values())
    assert value.encode() not in texts and b"${aisync:secret:" in texts


def test_plain_variables_stay_plain(box):  # noqa: F811
    one = box("one")
    plain = {
        "DISABLE_LOGIN": "disabled",
        "SSH_KEY": "~/.ssh/id_x",
        "BYPASS": "some-host",
        "PASS_THROUGH": "all",
        "PASS_RATE": "0.95",
        "LED_PIN2": "17",
        "CLAUDE_CODE_API_KEY_HELPER_TTL_MS": "3600000",
        "MAX_THINKING_TOKENS": "31999",
        "AWS_REGION": "us-east-1",
    }
    one.write(".claude.json", {"mcpServers": {"db": {"command": "npx", "env": plain}}})
    assert not [f.message for f in findings(one) if f.check == "secret"]


def test_secrets_in_the_options_of_a_plugin(box, origin):  # noqa: F811
    one = box("one")
    one.machine = replace(one.machine, public=lambda _: True)
    secret = {
        "smtp_pass": "hunter2",
        "db_pass": "Tr0ub4dor",
        "pin": "83625190",
        "login_key": "k9f2Lq8",
        "loginKey": "blue-sky",
        "room": "marked-by-the-plugin",
        "smtpPass": "super-secret1",
        "command": "marked-command",
        "db_pins": ["marked-in-a-list"],
    }
    keys = {"toggle_key": "ctrl+k", "nextKey": "F5", "up_key": "PageUp", "first_key": "g g"}
    words = {"place": "here", "sizeKey": "~/x", "sort_key": "name", "version_pin": "1.2.3"}
    plain = keys | words | {"pin_mode": "x", "auto_login": "never", "maxTokens": "1000000"}
    folder = one.home / ".claude/plugins/cache/tools/a/1"
    options = {n: {"type": "string", "sensitive": True} for n in ("room", "command", "db_pins")}
    one.write(
        ".claude/plugins/cache/tools/a/1/.claude-plugin/plugin.json",
        {"name": "a", "userConfig": options | {"place": {"type": "string"}}},
    )
    installs = {"a@tools": [{"scope": "user", "installPath": folder.as_posix()}]}
    one.write(".claude/plugins/installed_plugins.json", {"version": 2, "plugins": installs})
    one.settings(
        extraKnownMarketplaces={"tools": {"source": {"source": "github", "repo": "x/tools"}}},
        enabledPlugins={"a@tools": True},
        pluginConfigs={"a@tools": {"options": secret | plain}},
    )
    one.push()
    got = json.loads(tree(origin)["base/claude/settings.json"])["pluginConfigs"]["a@tools"]
    assert {n: got["options"][n] for n in plain} == plain
    texts = b"\n".join(tree(origin).values())
    for value in (*list(secret.values())[:-1], "marked-in-a-list"):
        assert value.encode() not in texts


def test_an_option_stays_secret_without_the_files_of_its_plugin(box, origin):  # noqa: F811
    """Claude Code downloads a plugin at its next start, so a push can come before that."""
    one, other = box("one"), box("two")
    for machine in (one, other):
        machine.machine = replace(machine.machine, public=lambda _: True)
    folder = one.home / ".claude/plugins/cache/tools/a/1"
    options = {n: {"type": "string", "sensitive": True} for n in ("room", "door", "codes")}
    manifest = ".claude/plugins/cache/tools/a/1/.claude-plugin/plugin.json"
    one.write(manifest, {"name": "a", "userConfig": options})
    installs = {"a@tools": [{"scope": "user", "installPath": folder.as_posix()}]}
    one.write(".claude/plugins/installed_plugins.json", {"version": 2, "plugins": installs})
    values = {"room": "blu3x", "door": "r3dzz", "place": "here", "codes": ["c0d3a", "c0d3b"]}
    one.settings(
        extraKnownMarketplaces={"tools": {"source": {"source": "github", "repo": "x/tools"}}},
        enabledPlugins={"a@tools": True},
        pluginConfigs={"a@tools": {"options": values}},
    )
    one.push()
    before = tree(origin)["base/claude/settings.json"]
    assert b"blu3x" not in before and b"here" in before

    # The other machine has one value for both secrets, and no files of the plugin.
    other.answers = {"hidden": "skyy1"}
    other.pull()
    settings = other.json(".claude/settings.json")
    work = {"room": "skyy1", "door": "skyy1", "codes": ["skyy1", "skyy1"]}
    assert settings["pluginConfigs"]["a@tools"]["options"] == values | work
    other.write(".claude/CLAUDE.md", "A new file\n")
    other.push()
    assert tree(origin)["base/claude/settings.json"] == before
    settings["pluginConfigs"]["a@tools"]["options"]["room"] = "skyy1line"
    other.settings(**settings)
    other.push()
    (one.home / manifest).unlink()
    one.pull()
    one.write(".claude/CLAUDE.md", "A newer file\n")
    one.push()
    assert one.json(".claude/settings.json")["pluginConfigs"]["a@tools"]["options"] == values
    # A list in another order, and a table in place of a value.
    settings = one.json(".claude/settings.json")
    changed = values | {"codes": "c0d3b", "door": {"code": "n3wzz"}}
    settings["pluginConfigs"]["a@tools"]["options"] = changed
    one.settings(**settings)
    one.push()
    assert b'"codes"' in tree(origin)["base/claude/settings.json"]
    texts = history(origin)
    assert not [
        w for w in ("blu3x", "skyy1", "r3dzz", "c0d3a", "c0d3b", "n3wzz") if w.encode() in texts
    ]


def test_a_secret_beside_plain_options(box, origin):  # noqa: F811
    """One secret in a table does not make the values beside it secret at the next push."""
    one, two = box("one"), box("two")
    for machine in (one, two):
        machine.machine = replace(machine.machine, public=lambda _: True)
    options = {
        "mcpServers": {
            "s": {"region": "eu-west-1", "api_key": "hunter2abc"},
            "pg": {"url": "postgresql://anna:hunter2abcd@db.example/shop"},
            "both": {"url": "postgresql://anna:hunter2abcd@db.example/shop", "token": "hunter2x"},
        },
        "options": {
            "mail": {"host": "mail.example", "stage": "production", "smtp_pass": "hunter2"},
            "args": ["--host", "mail.example", "--token=hunter2abcd"],
            "one": ["--token=hunter2abcd"],
            "two": [f"https://me:hunter2abcd@{n}.example/x" for n in "ab"],
        },
    }
    one.settings(
        extraKnownMarketplaces={"tools": {"source": {"source": "github", "repo": "x/tools"}}},
        enabledPlugins={"a@tools": True},
        pluginConfigs={"a@tools": options},
    )
    text = "Deploy to eu-west-1 first. This is production. Ask mail.example.\n"
    one.write(".claude/CLAUDE.md", text)
    one.push()
    names = ("base/claude/settings.json", "base/claude/CLAUDE.md")
    before = {n: tree(origin)[n] for n in names}
    assert before[names[1]] == text.encode() and before[names[0]].count(b"aisync:secret:") == 9
    one.write(".claude/rules/new.md", "A new file\n")
    one.push()
    assert {n: tree(origin)[n] for n in names} == before
    two.answers = {"hidden": "typed-here-1"}
    two.pull()
    two.write(".claude/rules/newer.md", "A newer file\n")
    two.push()
    assert {n: tree(origin)[n] for n in names} == before
    assert two.read(".claude/CLAUDE.md") == text

    # A new plain value beside a password, in a table that held only the password.
    one.pull()
    settings = one.json(".claude/settings.json")
    config = settings["pluginConfigs"]["a@tools"]
    config["options"]["login"] = {"smtp_pass": "hunter2"}
    one.settings(**settings)
    one.push()
    config["options"]["login"]["zone"] = "production"
    one.settings(**settings)
    one.push()
    assert tree(origin)[names[1]] == text.encode()
    got = json.loads(tree(origin)[names[0]])["pluginConfigs"]["a@tools"]["options"]["login"]
    assert got["zone"] == "production" and "aisync:secret:" in got["smtp_pass"]


def test_one_value_for_two_secrets(pair, origin):  # noqa: F811
    """Two places keep the names of their secrets, also if a machine has one value for them."""
    one, two = pair
    texts = {"A": "tok-one-11aa", "B": "tok-old-22bb", "C": "tok-new-33cc"}
    note = f"First {texts['A']}, then {texts['C']}, then {texts['B']}.\n"
    env = {"A_TOKEN": texts["A"], "SHARED_TOKEN": texts["A"]}
    env |= {"B_TOKEN": texts["B"], "C_TOKEN": texts["C"]}
    servers = {n: {"command": "npx", "env": {"API_TOKEN": texts[n]}} for n in texts}
    hooks = [f"curl -H 'X-Key: {texts[n]}' https://example.com/{n}" for n in texts]
    hooks = {"Stop": [{"hooks": [{"type": "command", "command": c} for c in hooks]}]}
    one.write(".claude.json", {"mcpServers": servers})
    one.settings(env=env, hooks=hooks)
    one.write(".claude/rules/note.md", note)
    store = one.engine().store
    for item in collect(one.machine)["claude"]:
        if item.key[:1] in (("env",), ("mcpServers",)):
            store.choose(item, SyncClass.SYNC)
    store.save()
    one.push()
    names = ("base/claude/settings.json", "base/claude/rules/note.md", "base/claude/.claude.json")
    before = {n: tree(origin)[n] for n in names}
    assert not [v for v in texts.values() if v.encode() in b"".join(before.values())]

    two.answers = {"hidden": "tok-work-99"}
    two.pull()
    assert set(two.json(".claude/settings.json")["env"].values()) == {"tok-work-99"}
    two.write(".claude/CLAUDE.md", "Only this file changed\n")
    two.push()
    assert {n: tree(origin)[n] for n in names} == before
    one.pull()
    assert one.json(".claude/settings.json")["env"] == env
    assert one.read(".claude/rules/note.md") == note

    # A change of one place on the first machine stays too.
    one.settings(env=env | {"B_TOKEN": texts["C"]}, hooks=hooks)
    one.push()
    two.pull()
    two.write(".claude/CLAUDE.md", "Again only this file changed\n")
    two.push()
    one.pull()
    assert one.json(".claude/settings.json")["env"]["B_TOKEN"] == texts["C"]


def test_the_names_of_secrets_in_a_list():
    known = {"A": "x", "B": "x", "C": "y"}
    a, b, c = (f"${{aisync:secret:{n}}}" for n in "ABC")
    old = ["--one", a, "--two", b, {"n": 1, "v": a}]
    assert same_names(["--one", b, "--two", b, {"n": 1, "v": b}], old, known) == old
    assert same_names(["--new", "--one", b, {"n": 2, "v": b}], old, known)[1:3] == ["--one", a]
    assert same_names([c, c], [a, b], known) == [c, c]
    assert same_names({"k": f"-H {b}"}, {"k": f"-H {a}"}, known) == {"k": f"-H {a}"}
    # Also after a change, a place keeps its own name.
    assert same_names({"k": f"-H {b}"}, {"k": f"-X {a}"}, known) == {"k": f"-H {a}"}
    assert same_names({"k": "plain"}, {"k": a}, known) == {"k": "plain"}
    assert same_names(f"* {a}", f"{b} *", known) == f"* {b}"
    for new, old in ((f"-H {a}", "-H *"), ("-H *", f"-H {a}")):
        assert same_names(new, old, known) == new


def test_the_secrets_in_the_lines_of_a_text():
    known = {"A": "xy", "B": "xy", "C": "a-long-value"}
    a, b, c = (f"${{aisync:secret:{n}}}" for n in "ABC")
    old = f"one {a}\n\ntwo {b}\n\nthree {c}\nplain"
    assert same_lines(f"one xy\n\ntwo xy\n\nthree {c}\nplain", old, known) == old
    changed = f"new xy\none xy\n\nthree {c}\nplain\ntwo {a}"
    assert same_lines(changed, old, known).split("\n")[:2] == ["new xy", f"one {a}"]
    assert f"two {b}" in same_lines(f"two xy\n\nthree {c}", old, known)
    # The user took a secret out, or a text is a secret only now.
    assert same_lines("one *\ntwo xy", f"one {a}\ntwo {b}", known) == f"one *\ntwo {b}"
    late = f"{a} and a-long-value"
    assert same_lines(f"xy and {c}", late, known) == f"xy and {c}"
    assert same_lines(f"one {a}", f"one {a}", {}) == f"one {a}"
    assert same_lines("one xy", f"one {a}", {}) == "one xy"


def test_a_short_value_in_a_text_on_one_machine(pair, origin):  # noqa: F811
    one, two = pair
    file, name = ".claude/rules/note.md", "base/claude/rules/note.md"
    one.write(
        ".claude.json", {"mcpServers": {"db": {"command": "x", "env": {"TOKEN": "long-tok-1"}}}}
    )
    store = one.engine().store
    store.choose(items_of(one)[".claude.json > mcpServers > db"], SyncClass.SYNC)
    store.save()
    one.write(file, "Use long-tok-1 here.\nMore text.\n")
    one.push()
    before = tree(origin)[name]
    two.answers = {"hidden": "zq7xk"}
    two.pull()
    assert two.read(file) == "Use zq7xk here.\nMore text.\n"
    two.write(".claude/CLAUDE.md", "Another file\n")
    two.push()
    assert tree(origin)[name] == before
    two.write(file, "Use zq7xk here.\nMore text.\nA new line.\n")
    two.push()
    assert b"zq7xk" not in history(origin)
    one.pull()
    assert one.read(file) == "Use long-tok-1 here.\nMore text.\nA new line.\n"


def test_a_star_in_the_place_of_a_secret(pair, origin):  # noqa: F811
    one, two = pair
    token, file = "tok-one-11aa", ".claude/CLAUDE.md"
    one.write(".claude.json", {"mcpServers": {"db": {"command": "x", "env": {"TOKEN": token}}}})
    store = one.engine().store
    store.choose(items_of(one)[".claude.json > mcpServers > db"], SyncClass.SYNC)
    store.save()
    one.write(file, f"Login: *\nFirst {token}\nThen {token}\n")
    one.push()
    two.answers = {"hidden": "tok-work-99"}
    two.pull()
    changed = f"Login: {token}\nFirst *\nThen {token}\n"
    one.write(file, changed)
    one.push()
    two.pull()
    assert two.read(file) == changed.replace(token, "tok-work-99")
    two.write(".claude/rules/new.md", "A new file\n")
    two.push()
    one.pull()
    assert one.read(file) == changed


# M3: a complete file of settings, for example a theme.


@pytest.mark.parametrize(("answer", "name"), [("r", "one"), ("l", "two")])
def test_a_theme_that_is_new_on_both_machines(pair, answer, name):  # noqa: F811
    one, two = pair
    for each, colors in ((one, {"a": 1}), (two, {"b": 2})):
        label = "one" if each is one else "two"
        each.write(".claude/themes/dark.json", {"name": label, **colors})
    one.push()
    two.answers["  > "] = answer
    two.pull()
    assert two.json(".claude/themes/dark.json")["name"] == name
    if answer == "r":
        assert two.json(".claude/themes/dark.json") == {"name": "one", "a": 1}


# Low findings.


def test_two_names_for_one_file_on_macos(box):  # noqa: F811
    one, two = box("one"), box("two")
    one.write(".claude/themes/dark.json", {"name": "small"})
    archive = unpack(one.engine().export())
    archive.portable["base/claude/themes/Dark.json"] = b'{"name": "large"}\n'
    result = two.engine().restore(archive.pack())
    ((address, reason),) = result.left.items()
    assert "upper or lower case" in reason
    left = address[0].rpartition("/")[2]
    names = {"dark.json": "small", "Dark.json": "large"}
    del names[left]
    assert os.listdir(two.home / ".claude/themes") == list(names)
    assert two.json(f".claude/themes/{next(iter(names))}")["name"] == next(iter(names.values()))


@pytest.mark.parametrize("answer", ["r", "l"])
def test_a_rename_in_another_case_with_a_local_change(pair, answer):  # noqa: F811
    one, two = pair
    old, new = ".claude/rules/Style.md", ".claude/rules/style.md"
    one.write(old, "a\nb\nc\n")
    one.push()
    two.pull()
    (one.home / old).unlink()
    one.write(new, "a\nb\nc\n")
    one.push()
    two.write(old, "a\nb\nMINE\n")
    two.answers["  > "] = answer
    result = two.pull()
    names = os.listdir(two.home / ".claude/rules")
    if answer == "r":
        assert not result.left and "style.md" in names and "Style.md" not in names
        assert two.read(new) == "a\nb\nc\n"
    else:
        assert "Style.md" in names and two.read(old) == "a\nb\nMINE\n"


@pytest.mark.parametrize("text", ["{", "{}x", '{"sent": []}', "[1]"])
def test_a_damaged_record_of_a_stopped_pull(pair, text):  # noqa: F811
    _, two = pair
    (two.home / "state/pending.json").write_text(text)
    with pytest.raises(SyncError, match=r"Delete .*pending\.json"):
        two.push()


@pytest.mark.parametrize(
    "arg",
    [
        "--host=10.1.2.3",
        "10.1.2.3:5432",
        "192.168.0.7",
        "172.20.1.1",
        "100.100.4.5",
        "169.254.1.1",
        "[fd00::1]:80",
    ],
)
def test_a_private_address_in_an_argument(arg):
    assert mcp_class({"command": "npx", "args": [arg]})[0] is SyncClass.ACCOUNT


@pytest.mark.parametrize(
    "arg",
    [
        "1.10.2.3.4",
        "110.1.2.3",
        "v10.1.2.3",
        "172.40.1.1",
        "10.1.2",
        "10.1.2.3-beta",
        "100.12.1.1",
        "std::fd00",
    ],
)
def test_other_numbers_are_no_address(arg):
    assert mcp_class({"command": "npx", "args": [arg]})[0] is SyncClass.SYNC


def test_a_push_names_the_private_host(box):  # noqa: F811
    one = box("one")
    one.settings(hooks=hook("curl http://hooks.acme.internal/x"))
    one.push()
    assert "names a host that only one network knows" in one.text


@pytest.mark.parametrize(
    "url",
    [
        "HTTPS://me:FAKE@example.com/x",
        "ssh://me:FAKE@example.com/x",
        "ssh://me:12345@example.com/x",
        "https://me:FAKE/more@example.com/x",
        " https://me:FAKE@example.com/x",
        "https://example.com/x?access_token=FAKE",
        "https://example.com/x#FAKE",
        "https://example.com/x;token=FAKE",
        "ssh://FAKE_token_with_many_characters@example.com/x",
    ],
)
def test_an_address_with_a_password(box, url):  # noqa: F811
    one = box("one")
    with pytest.raises(InitStopped, match="password"):
        Source.read(url)
    with pytest.raises(InitStopped, match="password"):
        Connector(one.machine, one.engine().store, one.answer, one.said.append).read_only(url)


@pytest.mark.parametrize(
    "url",
    [
        "ssh://git@example.com:2222/x/y.git",
        "git@example.com:x/y.git",
        "https://example.com:8443/@me/y.git",
        "file:///srv/c#/y.git",
        "ssh://APKAEXAMPLEKEYID4711@example.com/x",
    ],
)
def test_an_address_without_a_password(url):
    assert Source.read(url).url == url


def test_the_marketplace_of_a_plugin_stays_with_it(pair):  # noqa: F811
    one, two = pair
    plugin(one, "guard")
    one.settings(enabledPlugins={"guard@aisync": True})
    one.push()
    two.pull()
    assert "aisync" in two.json(".claude/settings.json").get("extraKnownMarketplaces", {})
    folder = extensions.claude_folder(one.machine) / extensions.FOLDER / "guard"
    for path in sorted(folder.rglob("*"), reverse=True):
        path.unlink() if path.is_file() else path.rmdir()
    folder.rmdir()
    one.write(".claude/settings.json", {})
    one.push()
    two.interactive = False
    two.pull(yes=True)
    settings = two.json(".claude/settings.json")
    assert (two.home / ".claude/aisync-plugins/guard").is_dir()
    assert "aisync" in settings["extraKnownMarketplaces"]


# The folder where the user works does not supply programs.


def test_programs_come_from_the_path_only(tmp_path, monkeypatch):
    name = "tool.exe" if os.name == "nt" else "tool"
    (tmp_path / name).write_bytes(Path(sys.executable).read_bytes()[:0])
    (tmp_path / name).chmod(0o755)
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("PATH", os.pathsep.join(["", ".", str(tmp_path / "empty")]))
    assert programs.find(name) is None
    with pytest.raises(FileNotFoundError):
        programs.required(name)
    monkeypatch.setenv("PATH", str(tmp_path))
    assert programs.find(name) == str(tmp_path / name)


def test_no_program_starts_by_its_short_name():
    folder = Path(programs.__file__).parent
    for file in folder.glob("*.py"):
        text = file.read_text("utf-8")
        for name in ("git", "gh", "gitleaks", "herdr", "claude", "icacls", "fc-list"):
            assert f'run(["{name}"' not in text and f'command = ["{name}"' not in text, file.name
    assert json and subprocess
