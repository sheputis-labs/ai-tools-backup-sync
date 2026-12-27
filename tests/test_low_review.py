"""Tests for the findings of the safety review of group 13."""

import json
import os
import time

import pytest
from test_extensions import choose
from test_low_findings import NOTE, SETTINGS, STORED, TOKEN, add_file, commands, token, with_token
from test_second_review import silent, tree
from test_sync import box, history, origin, pair  # noqa: F401

from aisync import cli
from aisync.model import SyncClass
from aisync.repository import BehindError, Repository
from aisync.secrets import plain_now, same_lines, same_names

THEME = {"name": "n", "base": "dark", "overrides": {"a": "red", "b": "blue"}}
SHORT = "zq7xk"


def with_value(two, value: str) -> None:
    servers = two.json(".claude.json")["mcpServers"]
    servers["db"]["env"]["TOKEN"] = value
    two.write(".claude.json", {"mcpServers": servers})


@pytest.fixture
def short(pair):  # noqa: F811
    """The second machine has a short value for the secret of the first one."""
    one, two = pair
    with_token(one)
    one.write(NOTE, f"Use {TOKEN} here.\nMore text.\n")
    one.push()
    two.answers = {"hidden": SHORT}
    two.pull()
    two.answers = {}
    return one, two


# 1 and 3: one side deletes a table, and the other side changes it.


@pytest.mark.parametrize("new", ["", ".claude/themes/nord.json"])
@pytest.mark.parametrize("answer", ["l", "r", "", None])
@pytest.mark.parametrize("change", [{"a": "MINE"}, {"c": "x"}])
def test_a_theme_that_the_other_machine_deletes(pair, origin, new, answer, change):  # noqa: F811
    one, two = pair
    old = ".claude/themes/Nord.json"
    one.write(old, THEME)
    one.push()
    two.pull()
    (one.home / old).unlink()
    if new:
        one.write(new, THEME)
    one.push()
    mine = THEME | {"overrides": THEME["overrides"] | change}
    two.write(old, mine)
    two.answers = {"  > ": answer or "s"}
    if answer is None:
        silent(two)
    two.pull(yes=answer is None)
    files = [f.name for f in (two.home / ".claude").glob("themes/*")]
    if answer == "r":
        assert files == ([new.split("/")[-1]] if new else [])
        return
    assert files == ["Nord.json"] and two.json(old) == mine
    two.push()
    stored = {n: json.loads(c) for n, c in tree(origin).items() if "/themes/" in n}
    if answer == "l":
        assert stored == {"base/claude/themes/Nord.json": mine}
    else:
        assert stored == ({"base/claude/themes/nord.json": THEME} if new else {})


def test_a_server_that_the_other_machine_deletes(pair):  # noqa: F811
    one, two = pair
    with_token(one)
    one.push()
    two.answers = {"hidden": SHORT}
    two.pull()
    one.write(".claude.json", {"mcpServers": {}})
    one.push()
    servers = two.json(".claude.json")["mcpServers"]
    servers["db"]["env"]["MODE"] = "fast"
    two.write(".claude.json", {"mcpServers": servers})
    two.answers = {"  > ": "l"}
    two.pull()
    assert two.json(".claude.json")["mcpServers"] == servers


def test_two_changes_in_one_table_of_settings(pair):  # noqa: F811
    """Variables are items of their own, so this is no conflict."""
    one, two = pair
    one.settings(env={"A_MODE": "1"})
    choose(one, "claude/settings.json > env > A_MODE", SyncClass.SYNC)
    one.push()
    two.pull()
    one.write(".claude/settings.json", {"model": "opus", "tui": "full"})
    one.push()
    two.settings(env={"A_MODE": "1", "MINE": "2"})
    assert two.pull().left == {}
    assert two.json(".claude/settings.json")["env"] == {"MINE": "2"}


# 2: a push stops after it stored the new names.


@pytest.mark.parametrize("name", ["note.md", "other.md"])
@pytest.mark.parametrize("quiet", [False, True])
def test_a_new_value_and_a_push_that_stops(short, origin, monkeypatch, name, quiet):  # noqa: F811
    _, two = short
    with_value(two, "wm4ty")
    (two.home / NOTE).rename(two.home / f".claude/rules/{name}")
    with monkeypatch.context() as patch:

        def behind(*_):
            raise BehindError

        patch.setattr(Repository, "publish", behind)
        with pytest.raises(BehindError):
            two.push()
    if quiet:
        silent(two)
    two.pull()
    two.push(yes=True)
    if name != "note.md":
        text = tree(origin)[f"base/claude/rules/{name}"].decode()
        assert text == f"Use {token('DB_TOKEN_2')} here.\nMore text.\n"
    assert SHORT.encode() not in history(origin) and b"wm4ty" not in history(origin)


# 6: a new name is free on this machine, but the repository has it.


def test_a_new_name_that_the_repository_has(pair, origin):  # noqa: F811
    one, two = pair
    with_token(one)
    one.write(NOTE, f"Use {TOKEN} here.\n")
    one.push()
    two.answers = {"hidden": "long-tok-2"}
    two.pull()
    one.settings(env={"DB_TOKEN": "long-tok-3"})
    choose(one, "claude/settings.json > env > DB_TOKEN", SyncClass.SYNC)
    one.push()
    assert json.loads(tree(origin)[SETTINGS])["env"]["DB_TOKEN"] == token("DB_TOKEN_2")
    with_value(two, "long-tok-4")
    two.answers = {"hidden": "long-tok-5"}
    two.pull()
    assert two.json(".claude/settings.json")["env"]["DB_TOKEN"] == "long-tok-5"
    two.push()
    assert tree(origin)[STORED].decode() == f"Use {token('DB_TOKEN_3')} here.\n"
    one.answers = {"hidden": "typed-it"}
    one.pull()
    assert one.read(NOTE) == "Use typed-it here.\n"
    assert one.json(".claude/settings.json")["env"]["DB_TOKEN"] == "long-tok-3"


def test_the_same_server_on_two_machines_has_one_name(pair, origin):  # noqa: F811
    """The first sync of a machine that has the item already."""
    one, two = pair
    with_token(one)
    one.push()
    with_token(two, "long-tok-2")
    assert two.pull().left == {}
    two.push()
    data = json.loads(tree(origin)["base/claude/.claude.json"])
    assert data["mcpServers"]["db"]["env"]["TOKEN"] == token("DB_TOKEN")
    assert two.json(".claude.json")["mcpServers"]["db"]["env"]["TOKEN"] == "long-tok-2"


# 7: a plain word in the line of a short secret becomes a secret.


def test_a_line_that_gets_a_second_secret(short, origin):  # noqa: F811
    one, two = short
    one.write(NOTE, f"Use {TOKEN} with postgres99x\n")
    one.push()
    two.pull()
    assert two.read(NOTE) == f"Use {SHORT} with postgres99x\n"
    servers = two.json(".claude.json")["mcpServers"]
    servers["pg"] = {"command": "x", "env": {"PASSWORD": "postgres99x"}}
    two.write(".claude.json", {"mcpServers": servers})
    choose(two, "claude/.claude.json > mcpServers > pg", SyncClass.SYNC)
    two.push()
    text = tree(origin)[STORED].decode()
    assert text == f"Use {token('DB_TOKEN')} with {token('PG_PASSWORD')}\n"


# 8: the check for plain text.


def test_plain_text_near_other_changes():
    a, b = token("A"), token("B")
    assert plain_now(f"a {a}\nb {b}", f"a {b}\nb word") == {"B"}
    assert plain_now(f"login: {a}\nx\ny\nz", "x\ny\nz\nlogin: word") == {"A"}
    assert plain_now(f"login: {a}\nx", f"login: word\nx\nand {a} here") == {"A"}
    assert plain_now(f"login: {a}\nx", f"x\nlogin: {a}\nmore") == set()


def test_plain_text_in_a_file_with_a_new_name(short, origin):  # noqa: F811
    _, two = short
    silent(two)
    (two.home / NOTE).unlink()
    two.write(".claude/rules/other.md", "Use new-words here.\nMore text.\n")
    result = two.push(yes=True)
    assert "held the secret DB_TOKEN" in " ".join(result.left.values())
    assert b"new-words" not in history(origin)


# 13: names in another case inside a skill, and two secrets with one value.


def test_two_files_of_one_skill_that_differ_in_case(pair, origin):  # noqa: F811
    one, two = pair
    one.write(".claude/skills/a/SKILL.md", "a\n")
    one.push()
    two.pull()
    one.write(".claude/skills/a/Notes.md", "one\n")
    one.push()
    two.write(".claude/skills/a/notes.md", "two\n")
    two.write(".claude/CLAUDE.md", "new text\n")
    two.pull()
    result = two.push()
    assert "in upper or lower case" in " ".join(result.left.values())
    files = tree(origin)
    assert files["base/claude/CLAUDE.md"] == b"new text\n"
    assert files["base/claude/skills/a/Notes.md"] == b"one\n"
    assert "base/claude/skills/a/notes.md" not in files


@pytest.mark.parametrize("answer", ["l", "r", "s"])
def test_a_file_of_a_skill_with_a_new_name(pair, origin, answer):  # noqa: F811
    one, two = pair
    folder = ".claude/skills/a/"
    for name in ("SKILL.md", "Notes.md", "More.md"):
        one.write(folder + name, f"{name}\ntext\n")
    one.push()
    two.pull()
    for name in ("Notes.md", "More.md"):
        (one.home / folder / name).rename(one.home / folder / name.lower())
    one.push()
    two.write(folder + "Notes.md", "Notes.md\nMINE\n")
    two.answers = {"  > ": answer}
    result = two.pull()
    names = sorted(os.listdir(two.home / folder))
    if answer == "s":
        assert result.left and names == ["More.md", "Notes.md", "SKILL.md"]
        assert two.read(folder + "Notes.md") == "Notes.md\nMINE\n"
        return
    mine = "Notes.md" if answer == "l" else "notes.md"
    assert result.left == {} and names == sorted(["SKILL.md", "more.md", mine])
    two.answers = {}
    assert two.pull().written == [] and two.questions == []
    two.push()
    stored = {n.split("/")[-1] for n in tree(origin) if "/skills/a/" in n}
    assert stored == {"SKILL.md", "more.md", mine}
    text = tree(origin)[f"base/claude/skills/a/{mine}"]
    assert text == (b"Notes.md\nMINE\n" if answer == "l" else b"Notes.md\ntext\n")


def test_a_changed_line_with_one_of_two_equal_values():
    known = {"DB": SHORT, "API": SHORT}
    old = f"db: {token('DB')}\napi: {token('API')}\nend"
    new = f"db: {SHORT}\napi: {SHORT}, for all\nend"
    assert same_lines(new, old, known) == f"db: {token('DB')}\napi: {token('API')}, for all\nend"


def test_a_second_name_from_linux_stays(pair, origin):  # noqa: F811
    one, two = pair
    one.write(".claude/skills/Tool/SKILL.md", "large\n")
    one.push()
    add_file(origin, "base/claude/skills/tool/SKILL.md", "small\n")
    before = tree(origin)
    two.pull()
    folder = two.home / ".claude/skills/Tool"
    folder.rename(folder.with_name("tool"))
    silent(two)
    result = two.push(yes=True)
    assert result.left and tree(origin) == before


# Findings of the review of the fixes.


def servers(machine, **values) -> None:
    data = {name: {"command": "x", **value} for name, value in values.items()}
    machine.write(".claude.json", {"mcpServers": data})
    for name in values:
        choose(machine, f"claude/.claude.json > mcpServers > {name}", SyncClass.SYNC)


def test_a_short_value_of_a_setting_stays_a_word_in_a_text(pair, origin):  # noqa: F811
    one, _ = pair
    servers(one, llm={"env": {"PASSWORD": "admin1"}})
    one.push()
    text = "Log in as admin1 for drafts.\n"
    one.write(".claude/CLAUDE.md", text)
    servers(one, llm={"env": {"PASSWORD": "admin1"}}, db={"args": ["--user", "admin1"]})
    one.push()
    files = tree(origin)
    assert files["base/claude/CLAUDE.md"].decode() == text
    data = json.loads(files["base/claude/.claude.json"])["mcpServers"]
    assert data["db"]["args"] == ["--user", "admin1"]
    assert data["llm"]["env"]["PASSWORD"] == token("LLM_PASSWORD")


@pytest.mark.parametrize("word", ["admin", "admin1"])
def test_a_user_name_that_was_the_password_too(pair, origin, word):  # noqa: F811
    one, _ = pair
    user = {"args": ["--user", word], "env": {"USER_NAME": word}}
    servers(one, db=user | {"env": {"PASSWORD": word}}, ws={"args": ["--user", word]})
    one.push()
    before = tree(origin)["base/claude/.claude.json"]
    servers(one, db=user | {"env": {"PASSWORD": "long-tok-7"}}, ws={"args": ["--user", word]})
    one.push()
    assert tree(origin)["base/claude/.claude.json"] == before
    assert one.engine().secrets.get("DB_PASSWORD") == "long-tok-7"


def test_a_password_that_looks_like_a_variable():
    old = f"Use {token('A')} here."
    for new in ("pa$word99x", "%word99x%b", "$word99x", "$1abc", "${not a name}"):
        assert plain_now(old, f"Use {new} here.") == {"A"}, new
    for new in ("Use here:\n  hunter-two-x", "Use:\nhunter-two-x\nhere"):
        assert plain_now(old, new) == {"A"}, new
    for new in ("${DB_TOKEN}", "$DB_TOKEN", "%DB_TOKEN%", "$env:DB_TOKEN"):
        assert plain_now(old, f"Use {new} here.") == set(), new


def test_the_backup_has_the_names_of_the_next_push(pair, origin, monkeypatch):  # noqa: F811
    one, two = pair
    with_token(one)
    one.write(NOTE, f"Use {TOKEN} here.\n")
    one.push()
    two.answers = {"hidden": "long-tok-2"}
    two.pull()
    one.settings(env={"DB_TOKEN": "long-tok-3"})
    choose(one, "claude/settings.json > env > DB_TOKEN", SyncClass.SYNC)
    one.push()  # the repository has DB_TOKEN_2 now
    two.answers = {"hidden": ""}
    two.pull()
    with_value(two, "long-tok-4")
    commands(monkeypatch, two)
    found = {}
    monkeypatch.setattr(cli.secretcli, "require_terminal", lambda: None)
    monkeypatch.setattr(
        cli.secretcli, "backup", lambda store, values, *_, **__: found.update(values) or True
    )
    assert cli.main(["secrets", "backup"]) == 0
    assert found["DB_TOKEN"] == "long-tok-4" and found["DB_TOKEN_3"] == "long-tok-2"
    assert "DB_TOKEN_2" not in found


def test_a_new_file_beside_a_deleted_one(short, origin):  # noqa: F811
    _, two = short
    head = "---\nname: {}\ndescription: Writes {}\ntools: Read\n---\n"
    two.write(".claude/agents/deploy.md", head.format("deploy", "logs") + f"Use {SHORT} here.\n")
    two.push()
    (two.home / ".claude/agents/deploy.md").unlink()
    two.write(".claude/agents/poet.md", head.format("poet", "poems") + "Write in rhymes.\n")
    silent(two)
    assert not any("/agents/" in file for file, _ in two.push(yes=True).left)
    names = {n for n in tree(origin) if "/agents/" in n}
    assert names == {"base/claude/agents/poet.md"}


def test_a_changed_theme_beside_a_second_name(pair, origin):  # noqa: F811
    one, two = pair
    one.write(".claude/themes/Nord.json", THEME)
    one.push()
    add_file(origin, "base/claude/themes/nord.json", json.dumps(THEME | {"name": "linux"}))
    two.pull()
    two.write(".claude/themes/Nord.json", THEME | {"base": "light"})
    assert two.push().left == {}
    files = {n: json.loads(c) for n, c in tree(origin).items() if "/themes/" in n}
    assert files["base/claude/themes/Nord.json"]["base"] == "light"
    assert files["base/claude/themes/nord.json"]["name"] == "linux"


def test_a_changed_line_with_one_of_two_equal_long_values(pair, origin):  # noqa: F811
    one, two = pair
    servers(one, db={"env": {"TOKEN": TOKEN}}, web={"env": {"TOKEN": "long-tok-2"}})
    one.write(NOTE, f"db {TOKEN}\nweb long-tok-2\n")
    one.push()
    two.answers = {"hidden": "same-for-all"}
    two.pull()
    two.write(NOTE, "db same-for-all now\nweb same-for-all now\n")
    two.push()
    text = tree(origin)[STORED].decode()
    assert text == f"db {token('DB_TOKEN')} now\nweb {token('WEB_TOKEN')} now\n"


def test_a_held_secret_does_not_take_a_name(pair, origin):  # noqa: F811
    one, two = pair
    with_token(two)
    two.write(".claude/CLAUDE.md", "changed\n")
    silent(two)
    assert two.push(yes=True).left  # a new secret waits for a decision
    assert two.engine().secrets.all() == {}
    one.pull()
    one.settings(env={"DB_TOKEN": "long-tok-3"})
    choose(one, "claude/settings.json > env > DB_TOKEN", SyncClass.SYNC)
    one.push()
    two.interactive, two.answers = True, {"hidden": "typed-it"}
    two.pull()
    assert two.json(".claude/settings.json")["env"]["DB_TOKEN"] == "typed-it"


def test_a_number_that_is_a_limit_or_a_time(pair):  # noqa: F811
    one, _ = pair
    one.settings(maxTokens=83625190)
    numbers = {"last_access_token": 1766850000, "max_password": 12345678, "bypass": 300}
    one.write(".claude/skills/a/x.json", numbers)
    assert one.push().left == {}


def test_the_checks_of_many_lines_are_fast():
    names = [f"N{n}" for n in range(60)]
    old = [f"the line {n} of a long text" for n in range(1500)]
    for n, name in enumerate(names):
        old[n * 20] = f"use {token(name)} in line {n}"
    new = [f"{line}, changed" if "$" not in line else f"use word-{line[-2:]}" for line in old]
    start = time.monotonic()
    assert plain_now("\n".join(old), "\n".join(new)) == set(names)
    known = {f"S{n}_TOKEN": f"value-{n}" for n in range(400)}
    table = {
        f"s{n}": {"env": {"TOKEN": token(f"S{n}_TOKEN")}, "args": ["a", "b"]} for n in range(400)
    }
    changed = {name: value | {"args": ["b", "c"]} for name, value in table.items()}
    assert same_names(changed, table, known) == changed
    assert time.monotonic() - start < 8


# Findings of the third review.

AGENT = "---\nname: {0}\ndescription: {1}\n---\n{2}\n"
VALUES = "".join(f"KEY_{n}=value{n}\n" for n in range(200))
RULES = "".join(f"\u7b2c{n}\u6761\u89c4\u5219\u5f88\u91cd\u8981\n" for n in range(200))  # Chinese
RENAMED = {
    "agent": (
        AGENT.format("deploy", "Sends logs", "Use {} here."),
        AGENT.format("ship", "x", "Use {} here."),
    ),
    "values": (VALUES + "LOGIN={}\n",) * 2,
    "chinese": (RULES + "\u5bc6\u7801{}\n",) * 2,
    "each": ("db: {0}\nlogin {0}\n- web {0}\n",) * 2,
    "list": (
        "".join(f"Rule {n} is about tests.\n" for n in range(10)) + "Log in as {} first.\n",
        "".join(f"- Rule {n} is about tests.\n" for n in range(10)) + "- Log in as {} first.\n",
    ),
}


@pytest.mark.parametrize("texts", RENAMED.values(), ids=RENAMED)
def test_a_renamed_file_with_a_new_password(pair, origin, texts):  # noqa: F811
    one, _ = pair
    with_token(one)
    one.write(".claude/agents/old.md", texts[0].format(TOKEN))
    one.push()
    (one.home / ".claude/agents/old.md").unlink()
    one.write(".claude/agents/new.md", texts[1].format("hunter-two-x"))
    silent(one)
    assert "gets plain text now" in str(one.push(yes=True).left)
    assert b"hunter-two-x" not in history(origin)


def test_an_unrelated_agent_with_two_equal_lines(pair, origin):  # noqa: F811
    one, _ = pair
    with_token(one)
    head = "---\nname: {}\ndescription: {}\ntools: Read\nmodel: opus\n---\n"
    one.write(".claude/agents/old.md", head.format("deploy", "Sends logs") + f"Use {TOKEN} here.\n")
    one.push()
    (one.home / ".claude/agents/old.md").unlink()
    one.write(".claude/agents/poet.md", head.format("poet", "Finds a rhyme") + "Write a poem.\n")
    silent(one)
    one.push(yes=True)
    assert "base/claude/agents/poet.md" in tree(origin)


def test_a_password_in_a_large_text():
    lines = [f"step {n}" for n in range(120)] + ['cd "$HOME/work"', f"login {token('A')}"]
    old = "\n".join(lines)
    for value in ("hunter-two-x", "hunter two x"):
        new = "\n".join(f"  {line}" for line in lines).replace(token("A"), value)
        assert plain_now(old, new) == {"A"}, value
    new = "\n".join(f"  {line}" for line in lines)
    for same in (new, new.replace(token("A"), "$TOKEN"), new.replace(token("A"), "")):
        assert plain_now(old, same) == set()
    # A new variable in another line explains nothing.
    old = f"login {token('A')}"
    assert plain_now(old, "login hunter-two-x\nexport PATH=$PATH:/x") == {"A"}


def test_what_is_only_a_deleted_secret():
    old = f"Use {token('A')} here.\nMore."
    assert plain_now(old, "Use here.\nThis line is about tests.\nMore.") == set()
    assert plain_now(old, "Use here:\nhunter-two-x\nMore.") == {"A"}
    assert plain_now(f"Password: {token('A')}", "Password:\n  correct horse battery") == {"A"}
    assert plain_now(f"login {token('A')}{token('B')}", "login $USER$PASSW") == set()


@pytest.mark.parametrize("place", ["server", "settings", "file"])
def test_an_old_value_that_moves_with_the_change(short, origin, place):  # noqa: F811
    _, two = short
    text = f"login {SHORT} now"
    two.write(".claude.json", {"mcpServers": {"db": {"command": "x", "env": {"TOKEN": SHORT}}}})
    servers(two, db={"env": {"TOKEN": SHORT}}, ws={"args": [f"Use {SHORT} here."]})
    two.push()
    assert SHORT.encode() not in history(origin)
    two.write(NOTE, f"More text.\n{text}\n")
    two.push()
    changed = {"db": {"env": {"TOKEN": "long-tok-9"}}}
    if place == "server":
        servers(two, **changed, web={"args": [text]})
        two.write(NOTE, "More text.\n")
    elif place == "settings":
        servers(two, **changed)
        two.settings(statusLine={"type": "command", "command": text})
        choose(two, "claude/settings.json > statusLine", SyncClass.SYNC)
        two.write(NOTE, "More text.\n")
    else:
        servers(two, **changed)
        two.write(NOTE, f"More text.\nUse {SHORT} here.\n")
    two.push()
    assert SHORT.encode() not in history(origin)
    assert "${aisync:secret:DB_TOKEN_2}" in str(tree(origin))
    assert two.engine().secrets.get("DB_TOKEN_2") == SHORT


def test_numbers_that_are_passwords(pair):  # noqa: F811
    one, _ = pair
    number = 8362519012
    names = ("oneTimePassword", "lastPassPassword", "age_passphrase")
    for n, name in enumerate(names):
        one.write(f".claude/skills/s{n}/x.json", {name: number})
    servers(one, **{f"m{n}": {"env": {name: number}} for n, name in enumerate(names)})
    more = ("BOT_TOKEN", "DB_LOGIN", "SIGNING_KEY", "VAULTPIN")
    servers(one, **{f"m{n}": {"env": {name: number}} for n, name in enumerate(names + more)})
    left = {address[1][-1] if address[1] else address[0] for address in one.push().left}
    assert left == {f"claude/skills/s{n}" for n in range(3)} | {f"m{n}" for n in range(7)}


def test_numbers_that_are_no_passwords(pair):  # noqa: F811
    one, _ = pair
    names = {"bypass": 83625190, "compass": 83625190, "spin": 83625190, "minPassword": 83625190}
    one.write(".claude/skills/a/x.json", names | {"last_pass": 1735300000, "num_pass": 123456})
    servers(one, db={"env": {"MAX_THINKING_TOKENS": 83625190, "bypass": 83625190}})
    assert one.push().left == {}


def test_two_equal_values_below_a_new_heading(pair, origin):  # noqa: F811
    one, two = pair
    servers(one, db={"env": {"TOKEN": TOKEN}}, web={"env": {"TOKEN": "long-tok-2"}})
    one.write(NOTE, f"Top\ndb {TOKEN}\nweb long-tok-2\n")
    one.push()
    two.answers = {"hidden": "same-for-all"}
    two.pull()
    two.write(NOTE, "Top\n# Logins\nweb same-for-all now\ndb same-for-all now\n")
    two.push()
    text = tree(origin)[STORED].decode()
    assert f"web {token('WEB_TOKEN')} now\ndb {token('DB_TOKEN')} now\n" in text


def test_a_pull_keeps_a_value_that_it_writes(pair, origin):  # noqa: F811
    one, two = pair
    with_token(two, SHORT)
    silent(two)
    assert two.push(yes=True).left and two.engine().secrets.all() == {}
    one.pull()
    with_token(one)
    one.write(NOTE, f"Use {TOKEN} here.\n")
    one.push()
    two.interactive, two.answers = True, {"hidden": SHORT, "  > ": "l"}
    two.pull()
    assert two.engine().secrets.get("DB_TOKEN") == SHORT
    with_token(two, "long-tok-9")
    two.push()
    assert SHORT.encode() not in history(origin)
    assert tree(origin)[STORED].decode() == f"Use {token('DB_TOKEN_2')} here.\n"


@pytest.mark.parametrize("change", ["variable", "password", "delete"])
def test_a_new_secret_after_a_push_that_stops(pair, origin, monkeypatch, change):  # noqa: F811
    one, _ = pair
    with_token(one)
    one.write(NOTE, f"Use {TOKEN} here.\n")

    def refused(self, *_):
        raise BehindError

    with monkeypatch.context() as patch:
        patch.setattr(Repository, "publish", refused)
        with pytest.raises(BehindError):
            one.push()
    if change == "delete":
        one.write(".claude.json", {"mcpServers": {}})
    else:
        with_token(one, "${DB_TOKEN}" if change == "variable" else "long-tok-9")
    one.push()
    assert TOKEN.encode() not in history(origin)
    assert "Use ${aisync:secret:DB_TOKEN" in tree(origin)[STORED].decode()


def test_a_pull_stores_no_new_name_of_this_machine(pair, origin):  # noqa: F811
    one, two = pair
    with_token(one)
    one.write(NOTE, f"Use {TOKEN} here.\n" + "Line\n" * 9 + "More.\n")
    one.push()
    two.answers = {"hidden": "long-tok-2"}
    two.pull()
    with_value(two, "long-tok-3")
    one.write(NOTE, f"Use {TOKEN} here.\n" + "Line\n" * 9 + "More text.\n")
    one.push()
    two.pull()
    assert two.engine().secrets.all() == {"DB_TOKEN": "long-tok-2"}
    # Another machine takes the next name for another secret.
    data = {"command": "x", "env": {"TOKEN": token("DB_TOKEN_2")}}
    stored = json.loads(tree(origin)["base/claude/.claude.json"])
    stored["mcpServers"]["ws"] = data
    add_file(origin, "base/claude/.claude.json", json.dumps(stored))
    two.answers = {"hidden": "typed-it"}
    two.pull()
    servers = two.json(".claude.json")["mcpServers"]
    assert servers["ws"]["env"]["TOKEN"] == "typed-it"
    two.push()
    assert tree(origin)[STORED].decode().startswith(f"Use {token('DB_TOKEN_3')} here.\n")
    assert two.engine().secrets.get("DB_TOKEN_3") == "long-tok-2"
