"""Tests for the open low points of the reviews of group 13."""

import json
import os
import time

import pytest
from test_low_findings import (
    NOTE,
    ONE_NAME,
    SETTINGS,
    STORED,
    TOKEN,
    add_file,
    choose,
    commands,
    one_name,
    token,
    with_token,
)
from test_low_review import SHORT, servers, short, with_value  # noqa: F401
from test_second_review import silent, tree
from test_sync import Box, box, history, origin, pair  # noqa: F401

from aisync import cli
from aisync.content import Piece
from aisync.findings import Finding, Severity
from aisync.model import Item, SyncClass
from aisync.repository import BehindError, Repository, RepositoryError
from aisync.resolve import resolve
from aisync.secrets import (
    Lines,
    Secret,
    _one_secret,
    _secret_number,
    plain_now,
    same_but_secret,
    same_lines,
    unique_names,
)
from aisync.sync import SyncError

A, B, C = map(token, "ABC")
CURL = "curl -u"  # in one text with a password, the secret scan of this project stops


# 14.1: a new variable beside a plain password.


@pytest.mark.parametrize(
    ("old", "new", "names"),
    [
        (f"{CURL} admin:{A} https://x", f"{CURL} $USER:hunter-two-x https://x", {"A"}),
        (f"login {A} {B} now", "login $USER hunter-two-x now", {"A", "B"}),
        (f"run --user me --key {A}", "run --user $NAME --key hunter-two-x", {"A"}),
        # Here, a variable is in the place of each secret.
        (f"{CURL} admin:{A} https://x", f"{CURL} $USER:$PASSWORD https://y", set()),
        (f"login {A}{B}", "login $USER$PASSW", set()),
        (f"token: {A}", "token: ${DB_TOKEN}  # from the shell", set()),
        (f"run -k {A} -v", "run -v -k $KEY", set()),
        (f"login {A} now", "login now, as $USER", set()),
    ],
)
def test_a_variable_beside_a_plain_password(old, new, names):
    assert plain_now(old, new) == names


# 14.2: the line below a line that lost its secret.


@pytest.mark.parametrize(
    ("old", "new", "names"),
    [
        (f"- Token {A}", "- Token\n  - value hunter-two-x", {"A"}),
        (f"Token {A}\nMore.", "Token\n\n    the word is hunter-two-x\nMore.", {"A"}),
        (f"- Token {A}", "- Token\n  - value $TOKEN", set()),
        (f"- Token {A}\n- b", "- Token\n# web\n- b", set()),
        (f"Token {A}\nMore.", "Token\n# Notes\nMore.", set()),
        (f"Token {A}\nMore.", "Token\nhunter-two-x\nMore.", {"A"}),
        (f"- Token: {A}", "- Token:\n- hunter-two-x", {"A"}),
        (f"- Token {A}\n- b", "- Token\n- This line is new\n  with more words\n- b", set()),
    ],
)
def test_the_line_below_a_line_without_its_secret(old, new, names):
    assert plain_now(old, new) == names


# 14.5: two secrets with one value, and both lines get new words.


def test_each_old_line_counts_once():
    known = {"A": "same-for-all", "B": "same-for-all"}
    old = f"server a {A}\nserver b {B}"
    new = "server c same-for-all\nserver d same-for-all"
    assert same_lines(new, old, known) == f"server c {A}\nserver d {B}"
    # A line that moved, and got another word, keeps the name of the line that it looks like.
    new = "server b same-for-all now\nserver a same-for-all now"
    assert same_lines(new, old, known) == f"server b {B} now\nserver a {A} now"
    # Two copies of one line have one name, also if the other line is gone.
    old = f"db {A}\nweb {B}"
    new = "db same-for-all one\ndb same-for-all two"
    assert same_lines(new, old, known) == f"db {A} one\ndb {A} two"


# 14.9: a short file with a new name, and many secrets in one line.


def test_a_line_with_many_secrets():
    line = f"db://{A}:{B}@{C}/{A}"
    assert same_but_secret(line, ["other", "  db://me:hunter-two@host/x"])
    assert not same_but_secret(line, ["db://me:hunter two@host/x"])
    assert not same_but_secret(line, ["db://me:@host/x"])
    assert not same_but_secret(line, ["db://me:hunter@host"])
    assert same_but_secret(f"to {A}, {B}, {C}", ["to one,, two, three"])
    start = time.monotonic()
    commas = ",".join([A, B, C, A, B])
    assert not same_but_secret(commas, ["a" + ",b" * 900 + ", c"] * 50)
    assert time.monotonic() - start < 1


def test_a_short_file_with_a_new_name_and_many_secrets(pair, origin):  # noqa: F811
    one, _ = pair
    env = {"USER_KEY": "user-val-1", "PASSWORD": "pass-val-2", "HOST_TOKEN": "host-val-3"}
    servers(one, db={"env": env})
    one.write(NOTE, "# Database\ndb://user-val-1:pass-val-2@host-val-3\n")
    one.push()
    assert b"pass-val-2" not in history(origin)
    silent(one)
    (one.home / NOTE).unlink()
    one.write(".claude/rules/other.md", "# Storage\ndb://user-new-1:pass-new-2@host-new-3\n")
    result = one.push(yes=True)
    assert "held the secret" in " ".join(result.left.values())
    assert b"pass-new-2" not in history(origin)


# 14.10: names of numbers.


@pytest.mark.parametrize(
    ("name", "secret"),
    [
        ("SMSPIN", True),
        ("ACCESSPIN", True),
        ("smsPin", True),
        ("oneTimePass", True),
        ("one_time_pass", True),
        ("ONE_TIME_PASS", True),
        ("PIN", True),
        ("spin", False),
        ("SPIN", False),
        ("max_spin", False),
        ("last_pass", False),
        ("num_pass", False),
        ("first_time_pass", False),
        ("bypass", False),
    ],
)
def test_the_name_of_a_number(name, secret):
    item = Item("claude", "skills/a", SyncClass.SYNC)
    assert _secret_number(Piece(item, "48213374", "x.json", (name,), number=True)) == secret


# 14.4: an old short value in a line with a path, or with another indentation.


@pytest.mark.parametrize(
    ("before", "after"),
    [
        ("sh {home}/run.sh login {value} now", "sh {home}/run.sh login {value} now"),
        ("    login {value} now", "login {value} now"),
        ("- sh {home}/run.sh {value} now", "  - sh {home}/run.sh {value} now"),
    ],
)
@pytest.mark.parametrize("place", ["server", "file"])
def test_an_old_value_that_moves_in_another_form(short, origin, before, after, place):  # noqa: F811
    _, two = short
    before, after = (t.format(home=two.home.as_posix(), value=SHORT) for t in (before, after))
    two.write(NOTE, f"More text.\n{before}\n")
    two.push()
    assert SHORT.encode() not in history(origin)
    two.write(NOTE, "More text.\n")
    changed = {"db": {"env": {"TOKEN": "long-tok-9"}}}
    if place == "server":
        servers(two, **changed, web={"args": [after]})
    else:
        servers(two, **changed)
        two.write(".claude/rules/other.md", f"A new title\n{after}\n")
    two.push()
    assert SHORT.encode() not in history(origin)
    assert two.engine().secrets.get("DB_TOKEN_2") == SHORT


# 14.7: `aisync check` shows the warning of a push.


def test_check_names_a_place_that_held_a_secret(pair, origin, monkeypatch, capsys):  # noqa: F811
    one, _ = pair
    with_token(one)
    one.write(NOTE, f"Use {TOKEN} here.\nMore text.\n")
    one.push()
    commands(monkeypatch, one)
    cli.main(["check", "--json"])
    assert "held-secret" not in capsys.readouterr().out
    one.write(NOTE, "Use hunter-two-x here.\nMore text.\n")
    before = tree(origin)
    cli.main(["check"])
    output = capsys.readouterr().out
    assert "note.md" in output and "held the secret DB_TOKEN, and gets plain text now" in output
    assert "hunter-two-x" not in output
    cli.main(["check", "--json"])
    found = [f for f in json.loads(capsys.readouterr().out)["findings"] if f["severity"] == "warn"]
    held = [f["item"] for f in found if f["check"] == "held-secret"]
    assert held == ["claude/rules/note.md"]
    assert tree(origin) == before
    one.push()
    cli.main(["check"])
    assert "held the secret" not in capsys.readouterr().out


# 14.8: two machines give an item a new name, and the names differ only in case.


def rename(machine, folder: str, old: str, new: str) -> None:
    place = machine.home / folder
    (place / old).rename(place / new)


@one_name
@pytest.mark.parametrize("answer", ["l", "r"])
@pytest.mark.parametrize("edits", [(), ("one",), ("two",), ("one", "two")])
@pytest.mark.parametrize("first", ["tool", "Tool"])
@pytest.mark.parametrize(("folder", "ending"), [("rules", ".md"), ("skills", "/SKILL.md")])
def test_names_in_another_case_settle(pair, origin, folder, ending, first, edits, answer):  # noqa: F811
    """`first` is the new name on machine one. With the old name, only machine two renames."""
    one, two = pair
    place, tail = f".claude/{folder}", ending.partition("/")[0]
    one.write(f"{place}/Tool{ending}", "a\nb\nc\n")
    one.push()
    two.pull()
    names = {"one": first, "two": "TOOL"}
    for name, machine in (("one", one), ("two", two)):
        rename(machine, place, f"Tool{tail}", f"{names[name]}{tail}")
        if name in edits:
            machine.write(f"{place}/{names[name]}{ending}", f"a\nb\n{name}\n")
        machine.answers["  > "] = answer
    for machine in (one, two, one, two):
        machine.pull()
        machine.push()
    repository = "one" in edits and answer == "r"
    name = first if repository else "TOOL"
    text = "one" if repository else "two" if "two" in edits else "c"
    for machine in (one, two):
        assert os.listdir(machine.home / place) == [f"{name}{tail}"]
        assert machine.read(f"{place}/{name}{ending}") == f"a\nb\n{text}\n"
        assert machine.pull().left == {} == machine.push().left
    assert [n for n in tree(origin) if folder in n] == [f"base/claude/{folder}/{name}{ending}"]


@one_name
@pytest.mark.parametrize("answers", ["rs", "rl", "ll", "rr"])
def test_a_renamed_skill_that_another_machine_changed(
    pair,  # noqa: F811
    origin,  # noqa: F811
    monkeypatch,
    answers,
):
    one, two = pair
    place = ".claude/skills"
    for file in ("SKILL.md", "more.md", "same.md"):
        one.write(f"{place}/Tool/{file}", "a\n")
    one.push()
    two.pull()
    for file in ("SKILL.md", "more.md", "new.md"):
        one.write(f"{place}/Tool/{file}", "one\n")
    one.push()
    rename(two, place, "Tool", "TOOL")
    two.write(f"{place}/TOOL/SKILL.md", "two\n")
    two.write(f"{place}/TOOL/own.md", "own\n")
    given = iter(answers)
    answer = two.answer
    monkeypatch.setattr(two, "answer", lambda text: next(given) if text == "  > " else answer(text))
    result = two.pull()
    assert "has the name TOOL on this machine" in two.text
    (name,) = os.listdir(two.home / place)
    texts = {p.name: p.read_text("utf-8") for p in (two.home / place / name).iterdir()}
    kept = {"same.md": "a\n", "own.md": "own\n"}
    if answers == "rs":
        assert result.left and name == "TOOL"
        assert texts == kept | {"SKILL.md": "two\n", "more.md": "a\n"}
        before = tree(origin)
        two.push()
        assert tree(origin) == before
        return
    chosen = {"r": "one\n", "l": None}
    assert name == ("TOOL" if answers == "ll" else "Tool")
    assert texts == kept | {
        "SKILL.md": chosen[answers[0]] or "two\n",
        "more.md": chosen[answers[1]] or "a\n",
        "new.md": "one\n",
    }
    two.push()
    one.pull()
    assert os.listdir(one.home / place) == [name]
    found = {p.name: p.read_text("utf-8") for p in (one.home / place / name).iterdir()}
    assert found == texts
    assert {n.split("/")[3] for n in tree(origin) if "/skills/" in n} == {name}


# 14.6: a push stops after it stored a new name, and another machine takes the name.

MINE = "claude/settings.json > env > DB_TOKEN"


def stopped_push(machine, monkeypatch, arrives: bool = False) -> None:
    publish = Repository.publish

    def refused(*args):
        if arrives:
            publish(*args)
        raise BehindError

    with monkeypatch.context() as patch:
        patch.setattr(Repository, "publish", refused)
        with pytest.raises(BehindError):
            machine.push()


def with_setting(machine, value: str = "long-tok-2") -> None:
    machine.settings(env={"DB_TOKEN": value})
    choose(machine, MINE, SyncClass.SYNC)


@pytest.fixture
def taken(pair, monkeypatch):  # noqa: F811
    """Machine two stored a value as DB_TOKEN. Then machine one used the name for a server."""
    one, two = pair
    with_setting(two)
    stopped_push(two, monkeypatch)
    assert two.engine().secrets.all() == {"DB_TOKEN": "long-tok-2"}
    with_token(one)
    one.push()
    return one, two


@pytest.mark.parametrize("case", ["pull", "notice", "text", "quiet"])
def test_another_machine_takes_a_stored_name(taken, origin, case):  # noqa: F811
    _, two = taken
    if case == "notice":
        two.engine().fetch()
    if case == "text":
        two.settings()
        two.write(NOTE, "Use long-tok-2 here.\n")
    two.pull(dry_run=True)
    assert set(two.engine().secrets.all()) == {"DB_TOKEN"}
    two.answers = {"hidden": "typed-it"}
    two.interactive = case != "quiet"
    result = two.pull(yes=True)
    assert "DB_TOKEN_2" in two.text and "long-tok-2" not in two.text
    if case == "quiet":
        assert not (two.home / ".claude.json").exists()
        assert "needs a value for DB_TOKEN" in " ".join(result.left.values())
        two.interactive = True
        two.pull()
    assert two.json(".claude.json")["mcpServers"]["db"]["env"]["TOKEN"] == "typed-it"
    two.push()
    assert two.engine().secrets.all() == {"DB_TOKEN": "typed-it", "DB_TOKEN_2": "long-tok-2"}
    files = tree(origin)
    if case == "text":
        assert files[STORED].decode() == f"Use {token('DB_TOKEN_2')} here.\n"
    else:
        assert json.loads(files[SETTINGS])["env"]["DB_TOKEN"] == token("DB_TOKEN_2")
    assert b"long-tok-2" not in history(origin)
    assert two.pull().written == [] and "Nothing to push" in (two.push(), two.text)[1]
    assert two.engine().secrets.unsent == {}


@pytest.mark.parametrize("case", ["arrived", "same place"])
def test_a_stored_name_that_stays(pair, monkeypatch, case):  # noqa: F811
    one, two = pair
    with_setting(two)
    if case == "arrived":
        publish = Repository.publish

        def lost(self, *args):
            publish(self, *args)
            raise RepositoryError("the connection is gone")

        with monkeypatch.context() as patch:
            patch.setattr(Repository, "publish", lost)
            with pytest.raises(RepositoryError):
                two.push()
    else:
        stopped_push(two, monkeypatch)
        with_setting(one, "long-tok-1")
        one.push()
    two.answers = {"hidden": "typed-it"}
    assert two.pull().left == {}
    two.push()
    assert two.engine().secrets.all() == {"DB_TOKEN": "long-tok-2"}
    assert two.json(".claude/settings.json")["env"]["DB_TOKEN"] == "long-tok-2"
    assert two.engine().secrets.unsent == {}


def test_a_name_from_resolve_that_another_machine_takes(pair, monkeypatch):  # noqa: F811
    one, two = pair
    two.write(NOTE, "Use long-tok-2 here.\n")
    finds(two, "long-tok-2")
    engine = two.engine()
    answers = {"Name of the secret": "DB_TOKEN"}
    resolve(
        two.machine,
        engine.store,
        lambda prompt: next((a for part, a in answers.items() if part in prompt), "k"),
        two.said.append,
        engine.secrets,
        two.scan,
        **engine.facts(),
    )
    assert engine.secrets.all() == {"DB_TOKEN": "long-tok-2"}
    with_token(one)
    one.push()
    two.answers = {"hidden": "typed-it"}
    two.pull()
    assert two.json(".claude.json")["mcpServers"]["db"]["env"]["TOKEN"] == "typed-it"
    assert two.engine().secrets.all() == {"DB_TOKEN": "typed-it", "DB_TOKEN_2": "long-tok-2"}


# 14.11: machine one changes a password, and its note keeps the old one with a new name.

OTHER = ".claude/rules/other.md"


@pytest.fixture(params=["long-tok-2", SHORT])
def renewed(pair, request):  # noqa: F811
    """Machine two has its own value. Machine one has a new one in the server."""
    one, two = pair
    with_token(one)
    one.write(NOTE, f"Use {TOKEN} here.\nMore text.\n")
    one.push()
    two.answers = {"hidden": request.param}
    two.pull()
    with_token(one, "long-tok-3")
    one.push()
    two.answers = {"  > ": "l", "hidden": "typed-it"}
    return one, two, request.param


@pytest.mark.parametrize("change", ["file", "line", "both"])
@pytest.mark.parametrize("answer", ["l", "s"])
def test_a_line_that_moves_while_its_password_changes(
    renewed,
    origin,  # noqa: F811
    change,
    answer,
):
    one, two, value = renewed
    if change == "file":
        (two.home / NOTE).rename(two.home / OTHER)
    else:
        two.write(NOTE, "More text.\n")
        two.write(OTHER, f"Use {value} here.\n")
    if change == "both":
        with_value(two, "long-tok-4")
    here = two.read(OTHER)
    two.answers["  > "] = answer
    two.pull()
    two.push()
    stored = tree(origin)["base/claude/rules/other.md"].decode()
    assert stored.startswith(f"Use {token('DB_TOKEN_2')} here.\n")
    one.pull()
    assert one.read(OTHER).startswith(f"Use {TOKEN} here.\n")
    assert two.read(OTHER) == here
    names = {"DB_TOKEN": "long-tok-4" if change == "both" else value, "DB_TOKEN_2": value}
    assert two.engine().secrets.all() == names
    assert value.encode() not in history(origin)


@pytest.mark.parametrize("change", ["delete", "variable", "note"])
def test_a_password_that_both_machines_change(renewed, origin, change):  # noqa: F811
    one, two, value = renewed
    with_value(two, "long-tok-4")
    assert two.pull().left == {}
    assert two.engine().secrets.all() == {"DB_TOKEN": "long-tok-4", "DB_TOKEN_2": value}
    if change == "delete":
        two.write(".claude.json", {"mcpServers": {}})
    elif change == "variable":
        with_value(two, "${DB_TOKEN}")
    else:
        two.write(NOTE, f"Use {value} here.\nOther text.\n")
    two.push()
    assert tree(origin)[STORED].decode().startswith(f"Use {token('DB_TOKEN_2')} here.\n")
    one.pull()
    assert one.read(NOTE).startswith(f"Use {TOKEN} here.\n")
    assert two.read(NOTE).startswith(f"Use {value} here.\n")
    assert value.encode() not in history(origin)


# Findings of the review of this group.


def start(pair, value: str, note: str = "Use {} here.\nMore text.\n"):  # noqa: F811
    """Both machines have the server and a note, and machine two has its own value."""
    one, two = pair
    with_token(one)
    one.write(NOTE, note.format(TOKEN))
    one.push()
    two.answers = {"hidden": value}
    two.pull()
    two.answers = {"  > ": "l", "hidden": "typed-it"}
    return one, two


def finds(machine, value: str) -> None:
    """The secret scan finds this value on each line that has it."""

    def scan(text: str) -> list:
        lines = enumerate(text.split("\n"), 1)
        return [(number, "api-key", value) for number, line in lines if value in line]

    machine.scan = scan


def resolved(machine, name: str = "") -> None:
    """With a name, the user keeps the value that `resolve` found under this name."""
    engine = machine.engine()

    def ask(prompt: str) -> str:
        return name if "Name of" in prompt else "k" if name else "q"

    known = (machine.machine, engine.store, ask, machine.said.append, engine.secrets, machine.scan)
    resolve(*known, **engine.facts())


@pytest.mark.parametrize("value", ["long-tok-2", SHORT])
@pytest.mark.parametrize("case", ["push", "resolve", "second secret"])
def test_an_earlier_value_whose_name_is_taken(pair, origin, monkeypatch, value, case):  # noqa: F811
    one, two = start(pair, value)
    with_value(two, "long-tok-4")
    two.write(NOTE, "More text.\n")
    two.write(OTHER, f"Use {value} here.\n")
    if case == "resolve":
        resolved(two)
    else:
        stopped_push(two, monkeypatch)
    if case == "second secret":
        servers(one, db={"env": {"TOKEN": TOKEN, "TOKEN_2": "long-tok-3"}})
    else:
        with_token(one, "long-tok-3")
    one.push()
    two.pull()
    two.push()
    assert value.encode() not in history(origin)
    stored = tree(origin)["base/claude/rules/other.md"].decode()
    if case == "second secret":
        assert two.json(".claude.json")["mcpServers"]["db"]["env"]["TOKEN_2"] == "typed-it"
        assert stored == f"Use {token('DB_TOKEN_3')} here.\n"
        return
    assert stored == f"Use {token('DB_TOKEN_2')} here.\n"
    one.pull()
    assert one.read(OTHER) == f"Use {TOKEN} here.\n"


@pytest.mark.parametrize("value", ["long-tok-2", SHORT])
def test_an_earlier_value_in_two_files(pair, origin, value):  # noqa: F811
    one, two = pair
    one.write(OTHER, f"See {TOKEN} there.\n")
    start(pair, value)
    with_value(two, "long-tok-4")
    resolved(two)
    with_token(one, "long-tok-3")
    one.write(NOTE, "More text.\n")
    one.push()
    two.answers["  > "] = "r"
    two.pull()
    two.push()
    assert value.encode() not in history(origin)
    assert two.engine().secrets.all() == {"DB_TOKEN": "long-tok-4", "DB_TOKEN_2": value}
    stored = tree(origin)["base/claude/rules/other.md"].decode()
    assert stored == f"See {token('DB_TOKEN_2')} there.\n"


@pytest.mark.parametrize("answer", ["l", "r"])
def test_a_new_password_in_a_line_that_moved(renewed, origin, answer):  # noqa: F811
    """Machine two replaced the password at all places, so the line has no earlier value."""
    one, two, _ = renewed
    with_value(two, "long-tok-4")
    two.write(NOTE, "More text.\n")
    two.write(OTHER, "Use long-tok-4 here.\n")
    two.answers["  > "] = answer
    two.pull()
    two.push()
    server = json.loads(tree(origin)["base/claude/.claude.json"])["mcpServers"]["db"]
    assert server["env"]["TOKEN"] == token("DB_TOKEN")
    one.pull()
    assert one.json(".claude.json")["mcpServers"]["db"]["env"]["TOKEN"] == "long-tok-3"
    assert two.engine().secrets.get("DB_TOKEN") == "long-tok-4"


BLOCKS = "dev:\n  password: {}\nprod:\n  password: {}\n"
EXPORTS = "export DB_A_PASS={}\nexport DB_B_PASS={}\n"


@pytest.mark.parametrize(
    ("old", "new"),
    [
        (BLOCKS, "dev:\n  password: {}\nprod:\n    password: {}\n"),
        (BLOCKS, "dev:\n    password: {}\nprod:\n    password: {}\n"),
        (EXPORTS, 'export DB_B_PASS="{1}"\nexport MODE=fast\n'),
        (EXPORTS, 'export DB_B_PASS="{1}"\nexport DB_A_PASS="{0}"\n'),
        (
            "https://me:{}@a.example/x\nhttps://me:{}@b.example/x\n",
            "https://me:{1}@b.example/x?y\nhttps://me:{0}@a.example/x?y\n",
        ),
    ],
)
def test_one_value_for_two_secrets_in_an_edited_line(old, new):
    known = {"A": "long-tok-5", "B": "long-tok-5"}
    live = new.format("long-tok-5", "long-tok-5").replace("long-tok-5", A)
    assert same_lines(live, old.format(A, B), known) == new.format(A, B)


def test_the_next_item_of_a_list_can_be_a_password():
    assert plain_now(f"- Password {A}\n", "- Password\n- hunter-two-x\n") == {"A"}


@pytest.mark.parametrize("change", ["setting", "file"])
def test_a_plain_word_that_equals_an_indented_secret(pair, origin, change):  # noqa: F811
    one, two = start(pair, "admin", "Login:\n    {}\n")
    if change == "setting":
        data = two.json(".claude.json")["mcpServers"]
        servers(two, db={"env": data["db"]["env"]}, web={"args": ["--user", "admin"]})
    else:
        two.write(OTHER, "admin\n")
    two.push()
    one.pull()
    if change == "setting":
        assert one.json(".claude.json")["mcpServers"]["web"]["args"] == ["--user", "admin"]
    else:
        assert one.read(OTHER) == "admin\n"


@pytest.mark.parametrize("change", ["move", "password"])
def test_a_second_secret_in_a_line_of_its_own(pair, change):  # noqa: F811
    one, two = pair
    first = {"TOKEN_1": TOKEN}
    servers(one, srv={"env": first})
    one.write(NOTE, f"The login:\n{TOKEN}\n")
    one.push()
    two.answers = {"hidden": "long-tok-2"}
    two.pull()
    servers(one, srv={"env": {**first, "TOKEN_2": "long-tok-3"}})
    one.write(NOTE, "The login:\nlong-tok-3\n")
    one.push()
    if change == "move":
        two.write(NOTE, "The login:\n")
        two.write(OTHER, "long-tok-2\n")
    else:
        servers(two, srv={"env": {"TOKEN_1": "long-tok-4"}})
    two.answers = {"  > ": "l", "hidden": "typed-it"}
    two.pull()
    assert two.json(".claude.json")["mcpServers"]["srv"]["env"]["TOKEN_2"] == "typed-it"


def test_one_new_server_on_two_machines_after_a_push_that_stops(pair, monkeypatch):  # noqa: F811
    one, two = pair
    with_setting(two)
    stopped_push(two, monkeypatch)
    for machine in (one, two):
        with_token(machine, "long-tok-2")
    one.push()
    two.answers = {"  > ": "s"}
    assert two.pull().left == {}
    assert not [q for q in two.questions if "  > " in q]
    two.push()
    assert two.engine().secrets.all() == {"DB_TOKEN": "long-tok-2", "DB_TOKEN_2": "long-tok-2"}


def test_a_name_of_the_repository_that_the_user_gives_in_resolve(pair):  # noqa: F811
    one, two = pair
    with_token(one)
    one.push()
    two.answers = {"hidden": "", "  > ": "s"}
    assert two.pull().left
    two.write(NOTE, "Use long-tok-2 here.\n")
    finds(two, "long-tok-2")
    resolved(two, "DB_TOKEN")
    assert two.pull().left == {}
    assert two.engine().secrets.all() == {"DB_TOKEN": "long-tok-2"}
    assert two.json(".claude.json")["mcpServers"]["db"]["env"]["TOKEN"] == "long-tok-2"


@pytest.mark.parametrize("keep", [True, False])
def test_a_line_that_the_other_machine_deletes(pair, origin, keep):  # noqa: F811
    """The last synced state loses the line before machine two sends its copy."""
    one, two = start(pair, SHORT)
    two.write(OTHER, f"Use {SHORT} here.\n")
    if not keep:
        two.write(NOTE, "More text.\n")
    one.write(NOTE, "More text.\n")
    one.push()
    two.pull()
    two.pull()
    two.push()
    assert tree(origin)["base/claude/rules/other.md"].decode() == f"Use {token('DB_TOKEN')} here.\n"
    assert SHORT.encode() not in history(origin)
    assert not (two.home / "state/moved.json").exists()


def test_a_line_that_the_other_machine_deletes_while_an_item_waits(pair, origin):  # noqa: F811
    """The item with the copy does not sync yet, so its text is not in the state."""
    one, two = start(pair, SHORT)
    two.write(OTHER, f"Use {SHORT} here.\nThe key is long-tok-7.\n")
    finds(two, "long-tok-7")
    one.write(NOTE, "More text.\n")
    one.push()
    two.pull()
    two.push()
    two.write(OTHER, f"Use {SHORT} here.\n")
    two.push()
    assert tree(origin)["base/claude/rules/other.md"].decode() == f"Use {token('DB_TOKEN')} here.\n"
    assert SHORT.encode() not in history(origin)
    assert not (two.home / "state/moved.json").exists()


def test_a_line_that_moves_to_a_file_with_a_conflict(pair, origin):  # noqa: F811
    one, two = pair
    one.write(OTHER, "Text.\n")
    start(pair, SHORT)
    one.write(OTHER, "Text of one.\n")
    one.push()
    two.write(NOTE, "More text.\n")
    two.write(OTHER, f"Text of two.\nUse {SHORT} here.\n")
    two.answers["  > "] = "s"
    two.pull()
    two.push()
    two.answers["  > "] = "l"
    two.pull()
    two.push()
    stored = tree(origin)["base/claude/rules/other.md"].decode()
    assert stored == f"Text of two.\nUse {token('DB_TOKEN')} here.\n"
    assert SHORT.encode() not in history(origin)
    assert not (two.home / "state/moved.json").exists()


# Findings of the second review: names in another case.


@one_name
@pytest.mark.parametrize("quiet", [False, True])
@pytest.mark.parametrize("other", [False, True])
@pytest.mark.parametrize(("folder", "ending"), [("rules", ".md"), ("skills", "/SKILL.md")])
def test_a_new_name_that_waits_deletes_nothing(pair, origin, folder, ending, other, quiet):  # noqa: F811
    """Machine two renames the item and puts plain text in the place of a secret, or a key that
    the scan finds. With `other`, machine one renamed the item before."""
    one, two = pair
    place, tail = f".claude/{folder}", ending.partition("/")[0]
    with_token(one)
    one.write(f"{place}/Tool{ending}", f"Use {TOKEN} here.\nMore text.\n")
    one.push()
    two.answers = {"hidden": "long-tok-2", "  > ": "s"}
    two.pull()
    name = "TOOL" if other else "Tool"
    if other:
        rename(one, place, f"Tool{tail}", f"TOOL{tail}")
        one.push()
    rename(two, place, f"Tool{tail}", f"tool{tail}")
    word = "hunter-two-x" if quiet else "long-key-9"
    two.write(f"{place}/tool{ending}", f"Use {word} here.\nMore text.\n")
    finds(two, "long-key-9")
    two.interactive = not quiet
    for _ in range(2):
        two.pull(yes=True)
        two.push(yes=True)
    assert f"base/claude/{folder}/{name}{ending}" in tree(origin)
    one.pull()
    assert one.read(f"{place}/{name}{ending}") == f"Use {TOKEN} here.\nMore text.\n"
    assert word.encode() not in history(origin)


@one_name
@pytest.mark.parametrize("answer", ["l", "r"])
@pytest.mark.parametrize("names", [("refs", "REFS"), ("Refs", "refs")])
def test_a_folder_in_a_skill_with_a_name_in_another_case(pair, origin, names, answer):  # noqa: F811
    one, two = pair
    place = ".claude/skills/mine"
    for file in ("SKILL.md", "Refs/a.md", "Refs/b.md"):
        one.write(f"{place}/{file}", "a\n")
    one.push()
    two.pull()
    for machine, name in ((one, names[0]), (two, names[1])):
        if name != "Refs":
            rename(machine, place, "Refs", name)
        machine.answers["  > "] = answer
    one.write(f"{place}/{names[0]}/a.md", "one\n")
    for _ in range(3):
        for machine in (one, two):
            machine.pull()
            machine.push()
    kept = names[0] if answer == "r" else names[1]
    text = "one\n" if answer == "r" else "a\n"
    for machine in (one, two):
        assert sorted(os.listdir(machine.home / place)) == sorted(["SKILL.md", kept])
        assert machine.read(f"{place}/{kept}/a.md") == text
        assert machine.read(f"{place}/{kept}/b.md") == "a\n"
        assert machine.pull().left == {} == machine.push().left
    assert {n.split("/")[4] for n in tree(origin) if "/mine/" in n} == {"SKILL.md", kept}


@one_name
def test_the_question_shows_the_text_under_the_new_name(pair):  # noqa: F811
    one, two = pair
    one.write(".claude/rules/Tool.md", "a\nb\nc\n")
    one.push()
    two.pull()
    rename(one, ".claude/rules", "Tool.md", "tool.md")
    one.write(".claude/rules/tool.md", "a\nb\nTHEIRS\n")
    one.push()
    two.write(".claude/rules/Tool.md", "a\nb\nMINE\n")
    two.answers["  > "] = "s"
    two.pull()
    assert "It has the name tool.md in the repository." in two.text
    assert "THEIRS" in two.text and "MINE" in two.text


@one_name
def test_a_pull_of_one_item_by_its_old_name(pair):  # noqa: F811
    one, two = pair
    one.write(".claude/rules/Tool.md", "a\n")
    one.push()
    two.pull()
    rename(one, ".claude/rules", "Tool.md", "tool.md")
    one.push()
    two.pull(only=["claude/rules/Tool.md"])
    assert os.listdir(two.home / ".claude/rules") == ["tool.md"]


# On Linux, `Tool` and `tool` can be two items. These tests run where the disk keeps them apart.

two_names = pytest.mark.skipif(ONE_NAME, reason="needs a disk of Linux")


@pytest.fixture
def linux(box, origin, request):  # noqa: F811
    """Each machine added one of the two names. The parameter is the file under `tool`."""
    one, two = box("one", "linux"), box("two", "linux")
    file = getattr(request, "param", "SKILL.md")
    one.write(".claude/skills/Tool/SKILL.md", "Tool\n")
    two.write(f".claude/skills/tool/{file}", "tool\n")
    for machine in (one, two, one):
        machine.answers = {"  > ": "s"}
        machine.pull()
        machine.push()
    stored = {n for n in tree(origin) if "/skills/" in n}
    assert stored == {"base/claude/skills/Tool/SKILL.md", f"base/claude/skills/tool/{file}"}
    for machine in (one, two):
        assert sorted(os.listdir(machine.home / ".claude/skills")) == ["Tool", "tool"]
    return one, two


@two_names
@pytest.mark.parametrize("change", ["move", "delete", "edit"])
def test_two_items_whose_names_differ_in_case(linux, origin, change):  # noqa: F811
    one, two = linux
    place = ".claude/skills"
    (one.home / place / "Tool/SKILL.md").unlink()
    (one.home / place / "Tool").rmdir()
    text = {"move": "Tool\n", "delete": "tool\n", "edit": "new\n"}[change]
    one.write(f"{place}/tool/SKILL.md", text)
    for machine in (one, two, one):
        assert machine.pull().left == {}
        machine.push()
    for machine in (one, two):
        assert os.listdir(machine.home / place) == ["tool"]
        assert machine.read(f"{place}/tool/SKILL.md") == text
    assert "base/claude/skills/Tool/SKILL.md" not in tree(origin)


@two_names
@pytest.mark.parametrize("linux", ["SKILL.md", "new.md"], indirect=True)
def test_a_split_skill_that_gets_a_third_name(linux, origin):  # noqa: F811
    one, two = linux
    rename(one, ".claude/skills", "Tool", "TOOL")
    for machine in (one, two, one, two):
        machine.pull()
        machine.push()
    before = tree(origin)
    for machine in (one, two, one, two):
        assert machine.pull().written == []
        machine.push()
    assert tree(origin) == before
    texts = [
        {p.read_text("utf-8") for p in (m.home / ".claude/skills").rglob("*.md")}
        for m in (one, two)
    ]
    assert texts == [{"Tool\n", "tool\n"}] * 2


@two_names
@pytest.mark.parametrize("answer", ["l", "r"])
def test_a_new_name_on_linux_and_an_edit(box, origin, answer):  # noqa: F811
    one, two = box("one", "linux"), box("two", "linux")
    one.write(".claude/rules/Tool.md", "a\n")
    one.push()
    two.pull()
    rename(one, ".claude/rules", "Tool.md", "TOOL.md")
    one.write(".claude/rules/TOOL.md", "one\n")
    one.push()
    rename(two, ".claude/rules", "Tool.md", "tool.md")
    two.answers["  > "] = answer
    two.pull()
    assert "It has the name tool.md on this machine." in two.text
    two.push()
    one.pull()
    for machine in (one, two):
        assert os.listdir(machine.home / ".claude/rules") == [
            "TOOL.md" if answer == "r" else "tool.md"
        ]


# `aisync check` shows its findings also if the search for replaced secrets is not possible.


def test_check_without_the_search_for_replaced_secrets(pair, monkeypatch, capsys):  # noqa: F811
    one, _ = pair
    with_token(one)
    one.push()
    (one.home / "state/copies.json").write_text("{")
    commands(monkeypatch, one)
    assert cli.main(["check"]) != 2
    assert "The search for replaced secrets did not finish: copies.json" in capsys.readouterr().out
    assert cli.main(["check", "--json"]) != 2
    data = json.loads(capsys.readouterr().out)
    assert data["findings"] and "copies.json" in data["replaced_secrets"]


def test_check_runs_the_scan_only_once(pair, monkeypatch):  # noqa: F811
    one, _ = pair
    with_token(one)
    one.push()
    commands(monkeypatch, one)
    texts = []
    one.scan = lambda text: texts.append(text) or []
    cli.main(["check"])
    assert not texts  # the first analysis uses the real gitleaks, or none


# Findings of the second look at the fixes.


def by_hand(machine, **values) -> None:
    servers(machine, **{name: {"args": args} for name, args in values.items()})


def test_options_in_another_order(pair):  # noqa: F811
    """The place in a list does not tell which secret it is."""
    one, two = pair
    by_hand(one, web=["--api-key", "long-key-1", "--token", "long-tok-1"])
    one.push()
    by_hand(two, web=["--token", "long-tok-2", "--api-key", "long-key-2"])
    two.answers = {"  > ": "r", "hidden": "typed-it"}
    two.pull()
    args = two.json(".claude.json")["mcpServers"]["web"]["args"]
    assert args == ["--api-key", "typed-it", "--token", "typed-it"]


def test_one_password_for_two_servers_of_the_other_machine(pair):  # noqa: F811
    one, two = pair
    servers(one, a={"env": {"PASS": TOKEN}}, b={"env": {"PASS": TOKEN}})
    one.push()
    servers(two, b={"env": {"PASS": "long-tok-2"}})
    two.answers = {"  > ": "l", "hidden": "typed-it"}
    two.pull()
    data = two.json(".claude.json")["mcpServers"]
    assert data["a"]["env"]["PASS"] == "typed-it" and data["b"]["env"]["PASS"] == "long-tok-2"


@pytest.mark.parametrize("value", ["hunter", SHORT, "482913"])
@pytest.mark.parametrize("change", ["stay", "move", "copy"])
def test_an_earlier_value_in_a_line_that_the_other_machine_deletes(pair, origin, value, change):  # noqa: F811
    one, two = start(pair, value)
    with_value(two, "long-tok-4")
    if change != "stay":
        two.write(OTHER, f"Use {value} here.\n")
    if change == "move":
        two.write(NOTE, "More text.\n")
    one.write(NOTE, "More text.\n")
    one.push()
    two.pull()
    two.push()
    assert f"Use {value} here." not in history(origin).decode("utf-8", "ignore")
    files = {n: c.decode() for n, c in tree(origin).items() if "/rules/" in n}
    if change != "stay":
        assert files["base/claude/rules/other.md"] == f"Use {token('DB_TOKEN_2')} here.\n"


@pytest.mark.parametrize("value", ["hunter", "482913"])
@pytest.mark.parametrize("answer", ["l", "s"])
def test_a_moved_line_with_a_new_name_and_another_indentation(pair, origin, value, answer):  # noqa: F811
    one, two = start(pair, value)
    with_token(one, "long-tok-3")
    one.push()
    two.write(NOTE, "More text.\n")
    two.write(OTHER, f"- Login:\n    Use {value} here.\n")
    two.answers["  > "] = answer
    two.pull()
    two.push()
    stored = tree(origin)["base/claude/rules/other.md"].decode()
    assert stored == f"- Login:\n    Use {token('DB_TOKEN_2')} here.\n"


def test_two_secrets_with_one_short_value_in_a_moved_block(pair, origin):  # noqa: F811
    one, two = pair
    servers(one, a={"env": {"PASS": "long-tok-1"}}, b={"env": {"PASS": "long-tok-2"}})
    block = "dev:\n  password: {}\nprod:\n  password: {}\n"
    one.write(NOTE, block.format("long-tok-1", "long-tok-2"))
    one.push()
    two.answers = {"hidden": "hunter"}
    two.pull()
    (two.home / NOTE).unlink()
    moved = "envs:\n  dev:\n    password: {}\n  prod:\n    password: {}\n"
    two.write(OTHER, moved.format("hunter", "hunter"))
    two.push()
    stored = tree(origin)["base/claude/rules/other.md"].decode()
    assert stored == moved.format(token("A_PASS"), token("B_PASS"))


def test_a_block_with_a_new_indentation():
    old = "dev:\n  password: {}\nprod:\n  password: {}\n"
    new = "envs:\n  dev:\n    password: {}\n  prod:\n    password: {}\n"
    lines = Lines({"A": "long-tok-5", "B": "long-tok-5"})
    lines.add(old.format(A, B))
    assert lines.keep(new.format(A, A), old.format(A, B)) == new.format(A, B)


def test_a_value_of_an_item_that_is_equal_on_both_machines(pair, origin):  # noqa: F811
    one, two = pair
    with_token(one)
    one.push()
    with_token(two, "long-tok-2")
    two.pull()
    assert two.engine().secrets.all() == {"DB_TOKEN": "long-tok-2"}
    with_token(two, "long-tok-4")
    two.write(NOTE, "Use long-tok-2 here.\n")
    two.push()
    assert b"long-tok-2" not in history(origin)


def test_a_line_that_a_pull_takes_away_leaves_no_note(pair):  # noqa: F811
    one, two = start(pair, SHORT)
    one.write(NOTE, "More text.\n")
    one.push()
    two.pull()
    assert not (two.home / "state/moved.json").exists()


# A folder below `rules` or `themes` whose new name waits.


@one_name
@pytest.mark.parametrize("quiet", [False, True])
@pytest.mark.parametrize("folder", ["rules", "themes"])
def test_a_folder_whose_new_name_waits(pair, origin, folder, quiet):  # noqa: F811
    one, two = pair
    place, end = f".claude/{folder}", ".md" if folder == "rules" else ".json"
    text = "{}\n" if folder == "rules" else '{{"name": "{}"}}\n'
    for name in ("a", "b"):
        one.write(f"{place}/Web/{name}{end}", text.format(name))
    one.push()
    two.pull()
    before = {n for n in tree(origin) if f"/{folder}/" in n}
    assert len(before) == 2
    rename(two, place, "Web", "web")
    two.write(f"{place}/web/a{end}", text.format("long-key-9"))
    finds(two, "long-key-9")
    two.interactive = not quiet
    for _ in range(2):
        two.push(yes=True)
        two.pull(yes=True)
        assert {n for n in tree(origin) if f"/{folder}/" in n} == before
    one.pull()
    for name in ("a", "b"):
        assert text.format(name).strip()[-3:] in one.read(f"{place}/Web/{name}{end}")
    two.write(f"{place}/web/a{end}", text.format("new"))
    two.push(yes=True)
    one.pull()
    assert "new" in one.read(f"{place}/web/a{end}")
    assert "Web" not in os.listdir(one.home / place)


@one_name
def test_the_other_changes_leave_while_a_folder_waits(pair, origin):  # noqa: F811
    """Without a terminal, plain text in the place of a secret stops the file."""
    one, two = pair
    with_token(one)
    one.write(".claude/rules/Web/a.md", f"Use {TOKEN} here.\n")
    one.write(".claude/rules/Web/b.md", "b\n")
    one.push()
    two.answers = {"hidden": "long-tok-2", "  > ": "s"}
    two.pull()
    rename(two, ".claude/rules", "Web", "web")
    two.write(".claude/rules/web/a.md", "Use hunter-two-x here.\n")
    two.write(".claude/rules/web/c.md", "c\n")
    two.write(".claude/CLAUDE.md", "A new line.\n")
    two.interactive = False
    for _ in range(2):
        two.push(yes=True)
    stored = tree(origin)
    assert b"A new line." in stored["base/claude/CLAUDE.md"]
    assert {n.split("rules/")[1] for n in stored if "/rules/" in n} == {"Web/a.md", "Web/b.md"}
    assert "another file of its folder waits" in two.text
    assert b"hunter-two-x" not in history(origin)
    two.interactive = True
    two.push()
    assert {n.split("rules/")[1] for n in tree(origin) if "/rules/" in n} == {
        "web/a.md",
        "web/b.md",
        "web/c.md",
    }


@two_names
def test_a_deletion_beside_a_second_name_that_waits(linux, origin):  # noqa: F811
    one, _ = linux
    (one.home / ".claude/skills/Tool/SKILL.md").unlink()
    (one.home / ".claude/skills/Tool").rmdir()
    one.write(".claude/skills/tool/SKILL.md", "long-key-9\n")
    finds(one, "long-key-9")
    one.pull()
    one.push()
    assert {n for n in tree(origin) if "/skills/" in n} == {"base/claude/skills/tool/SKILL.md"}


@two_names
def test_a_file_that_moves_to_a_folder_with_a_second_name(box, origin):  # noqa: F811
    """Linux moves one file of `Web` to `web`, and the file waits there."""
    one = box("one", "linux")
    for name in ("a", "b"):
        one.write(f".claude/rules/Web/{name}.md", f"{name}\n")
    one.push()
    (one.home / ".claude/rules/Web/a.md").unlink()
    one.write(".claude/rules/web/a.md", "long-key-9\n")
    finds(one, "long-key-9")
    one.push()
    assert {n.split("rules/")[1] for n in tree(origin) if "/rules/" in n} == {
        "Web/a.md",
        "Web/b.md",
    }


def test_check_searches_each_repository(pair, monkeypatch, capsys):  # noqa: F811
    """An error of one repository does not hide what the search found in the other one."""
    one, _ = pair
    commands(monkeypatch, one)
    item = Item("claude", "a.md", SyncClass.SYNC)
    finding = Finding(cli.HELD, Severity.WARN, item, "held the secret X", "")

    class Broken:
        def held_secrets(self):
            raise SyncError("the private one needs a newer version")

    class Good:
        def held_secrets(self):
            return [finding]

    monkeypatch.setattr(cli, "_engines", lambda: iter([Broken(), Good()]))
    cli.main(["check"])
    text = capsys.readouterr().out
    assert "held the secret X" in text and "the private one needs a newer version" in text


def test_a_machine_that_only_pulls_keeps_no_note(pair):  # noqa: F811
    one, two = start(pair, SHORT)
    for number in range(3):
        one.write(NOTE, f"Use {TOKEN} here, version {number}.\n")
        one.push()
        two.pull()
        assert not (two.home / "state/moved.json").exists()


# Names that end in a number, such as `PASS_1` and `PASS_2`, belong to two secrets.

TWO = "dev:\n  password: {}\nprod:\n  password: {}\n"


def two_numbers(pair, kind: str):  # noqa: F811
    """Machine two has one value for two secrets of one server. Returns also the two names."""
    one, two = pair
    if kind == "args":
        by_hand(one, db=["--token", "long-tok-1", "--api-key", "long-tok-2"])
    else:
        names = {"env": ("PASS_1", "PASS_2"), "earlier": ("PASS", "PASS_2")}[kind]
        servers(one, db={"env": dict(zip(names, ("long-tok-1", "long-tok-2"), strict=True))})
    one.write(NOTE, TWO.format("long-tok-1", "long-tok-2"))
    one.push()
    two.answers = {"hidden": "hunter"}
    two.pull()
    assert two.read(NOTE) == TWO.format("hunter", "hunter")
    return one, two


@pytest.mark.parametrize("kind", ["env", "earlier", "args"])
@pytest.mark.parametrize(
    "new",
    [
        TWO.replace("prod:\n  ", "prod:\n    "),
        TWO.replace("dev:\n  ", "dev:\n    "),
        TWO.replace("  password", "      password"),
    ],
)
def test_another_indentation_keeps_the_right_password(pair, kind, new):  # noqa: F811
    one, two = two_numbers(pair, kind)
    two.write(NOTE, new.format("hunter", "hunter"))
    two.push()
    one.pull()
    assert one.read(NOTE) == new.format("long-tok-1", "long-tok-2")


@pytest.mark.parametrize("kind", ["env", "earlier", "args"])
@pytest.mark.parametrize("spaces", ["", "  "])
def test_a_moved_block_keeps_the_right_password(pair, kind, spaces):  # noqa: F811
    one, two = two_numbers(pair, kind)
    (two.home / NOTE).unlink()
    new = TWO.replace("  password", f"{spaces}  password")
    two.write(OTHER, new.format("hunter", "hunter"))
    two.push()
    one.pull()
    assert one.read(OTHER) == new.format("long-tok-1", "long-tok-2")


@pytest.mark.parametrize("value", ["hunter", SHORT])
@pytest.mark.parametrize("deleted", [False, True])
def test_an_earlier_value_of_a_name_with_a_number(pair, origin, value, deleted):  # noqa: F811
    one, two = pair
    servers(one, db={"env": {"PASS_1": TOKEN}})
    one.write(NOTE, f"Use {TOKEN} here.\nMore text.\n")
    one.push()
    two.answers = {"hidden": value}
    two.pull()
    servers(two, db={"env": {"PASS_1": "long-tok-4"}})
    if deleted:
        one.write(NOTE, "More text.\n")
        one.push()
        two.answers = {"  > ": "l"}
        two.write(NOTE, f"Use {value} here.\nMore text.\nNew text.\n")
        two.pull()
    two.push()
    assert f"Use {value} here." not in history(origin).decode("utf-8", "ignore")
    stored = tree(origin)["base/claude/rules/note.md"].decode()
    assert f"Use {token('DB_PASS_1_2')} here." in stored


def test_a_value_that_a_pull_replaces_and_a_note_still_has(pair, origin):  # noqa: F811
    one, two = pair
    servers(one, db={"env": {"PASS": TOKEN}}, web={"env": {"PASS": TOKEN}})
    one.push()
    servers(two, web={"env": {"PASS": "long-tok-2"}})
    two.write(NOTE, "Use long-tok-2 here.\n")
    two.answers = {"  > ": "r", "hidden": "long-tok-3"}
    two.pull()
    assert two.json(".claude.json")["mcpServers"]["web"]["env"]["PASS"] == "long-tok-3"
    assert two.read(NOTE) == "Use long-tok-2 here.\n"
    two.push()
    assert b"long-tok-2" not in history(origin)
    one.answers = {"hidden": "typed-it"}
    one.pull()
    assert one.read(NOTE) == "Use typed-it here.\n"


@pytest.mark.parametrize(
    ("a", "b", "same"),
    [
        ("KEY", "KEY_2", True),
        ("KEY_1", "KEY_1_2", True),
        ("KEY_1", "KEY_2", False),
        ("KEY", "WORD", False),
    ],
)
def test_two_values_of_one_secret(a, b, same):
    assert _one_secret(f"Use {token(a)}.", f"Use {token(b)}.") is same
    assert not _one_secret(f"Use {token(a)}.", f"Take {token(a)}.")


# Two levels of one path get another case.


@one_name
@pytest.mark.parametrize("quiet", [False, True])
@pytest.mark.parametrize(
    ("old", "new"), [("Web/A.md", "web/a.md"), ("Web/Sub/a.md", "web/sub/a.md")]
)
def test_two_levels_with_new_names_that_wait(pair, origin, old, new, quiet):  # noqa: F811
    one, two = pair
    with_token(one)
    one.write(f".claude/rules/{old}", f"Use {TOKEN} here.\n")
    one.write(".claude/rules/Web/b.md", "b\n")
    one.push()
    two.answers = {"hidden": "long-tok-2", "  > ": "s"}
    two.pull()
    rename(two, ".claude/rules", "Web", "web")
    first, last = old.split("/")[1], new.split("/")[1]
    rename(two, ".claude/rules/web", first, last)
    word = "hunter-two-x" if quiet else "long-key-9"
    two.write(f".claude/rules/{new}", f"Use {word} here.\n")
    finds(two, "long-key-9")
    two.interactive = not quiet
    for _ in range(2):
        two.push(yes=True)
        two.pull(yes=True)
    assert {n.split("rules/")[1] for n in tree(origin) if "/rules/" in n} == {old, "Web/b.md"}
    one.pull()
    assert one.read(f".claude/rules/{old}") == f"Use {TOKEN} here.\n"
    two.write(f".claude/rules/{new}", "Use long-tok-2 here.\n")
    two.push(yes=True)
    assert {n.split("rules/")[1] for n in tree(origin) if "/rules/" in n} == {new, "web/b.md"}


@two_names
def test_two_levels_on_linux_and_a_new_file_of_another_machine(box, origin):  # noqa: F811
    one, two = box("one", "linux"), box("two", "linux")
    names = ("Web/Sub/a.md", "Web/Sub/b.md", "Web/c.md")
    for name in names:
        one.write(f".claude/rules/{name}", f"{name}\n")
    one.push()
    two.pull()
    rename(two, ".claude/rules", "Web", "web")
    rename(two, ".claude/rules/web", "Sub", "sub")
    two.write(".claude/rules/web/c.md", "long-key-9\n")
    finds(two, "long-key-9")
    two.push()
    one.write(".claude/rules/Web/new.md", "new\n")
    one.push()
    for machine in (two, two, one):
        machine.pull()
        machine.push()
    stored = {n.split("rules/")[1] for n in tree(origin) if "/rules/" in n}
    assert stored == {*names, "Web/new.md"}
    for name in names:
        assert one.read(f".claude/rules/{name}") == f"{name}\n"


# 14.16: Linux gives one folder a second name, and a Mac synced files under the first one.


@one_name
@pytest.mark.parametrize("folder", ["skills", "rules"])
@pytest.mark.parametrize("change", ["add", "rename", "both"])
def test_a_second_name_of_a_folder_deletes_no_file(box, origin, folder, change):  # noqa: F811
    mac = box("one", "macos")
    place, main = f".claude/{folder}", "SKILL.md"
    for file in (main, "b.md"):
        mac.write(f"{place}/Tool/{file}", f"{file}\n")
    mac.push()
    name = "Tool"
    if change == "both":
        name = "tool"
        rename(mac, place, "Tool", "tool")
    if change != "add":
        mac.write(f"{place}/{name}/new.md", "new.md\n")
    mac.push()
    # Linux knows only the first two files.
    for file in (main, "b.md") if change != "add" else ():
        add_file(origin, f"base/claude/{folder}/{name}/{file}", None)
        add_file(origin, f"base/claude/{folder}/TOOL/{file}", f"{file}\n")
    if change == "add":
        add_file(origin, f"base/claude/{folder}/TOOL/x.md", "x.md\n")
    before = tree(origin)
    files = {main, "b.md", "x.md" if change == "add" else "new.md"}
    for _ in range(2):
        mac.pull()
        assert os.listdir(mac.home / place) == ["TOOL"]
        assert set(os.listdir(mac.home / place / "TOOL")) == files
        assert "the folder has two names in the repository" in mac.text
        mac.push()
        assert "Nothing to push" in mac.text and tree(origin) == before
    # A change goes to the file that the repository has.
    file = main if change == "add" else "new.md"
    mac.write(f"{place}/TOOL/{file}", "changed\n")
    mac.push()
    assert tree(origin) == {**before, f"base/claude/{folder}/{name}/{file}": b"changed\n"}
    (mac.home / place / "TOOL" / file).unlink()
    result = mac.push()
    assert "two names that differ only in case" in " ".join(result.left.values())
    assert f"base/claude/{folder}/{name}/{file}" in tree(origin)


@one_name
@pytest.mark.parametrize("folder", ["skills", "rules"])
def test_a_folder_in_the_second_name_has_two_names_too(box, origin, folder):  # noqa: F811
    mac, base = box("one", "macos"), f"base/claude/{folder}"
    place = f".claude/{folder}"
    for file in ("SKILL.md", "x.md", "Refs/a.md", "Refs/b.md", "Refs/c.md"):
        mac.write(f"{place}/tool/{file}", f"{file}\n")
    mac.push()
    for old, new in (("tool/SKILL.md", "TOOL/SKILL.md"), ("tool/Refs/b.md", "tool/refs/b.md")):
        add_file(origin, f"{base}/{old}", None)
        add_file(origin, f"{base}/{new}", old.partition("/")[2] + "\n")
    before = tree(origin)
    for _ in range(2):
        assert mac.pull().left == {}
        assert mac.push().left == {} and tree(origin) == before
    for file in ("a.md", "b.md", "c.md"):
        assert mac.read(f"{place}/TOOL/Refs/{file}") == f"Refs/{file}\n"
    add_file(origin, f"{base}/tool/refs/b.md", "from Linux\n")
    mac.pull()
    assert mac.read(f"{place}/TOOL/Refs/b.md") == "from Linux\n"
    mac.write(f"{place}/TOOL/Refs/b.md", "from the Mac\n")
    mac.push()
    assert tree(origin)[f"{base}/tool/refs/b.md"] == b"from the Mac\n"


# 14.23: a pull takes away a value that no push sent.


@pytest.mark.parametrize("synced", [True, False])
@pytest.mark.parametrize("change", ["server", "secret"])
@pytest.mark.parametrize("quiet", [True, False])
def test_a_new_password_whose_setting_goes_away(pair, origin, synced, change, quiet):  # noqa: F811
    one, two = start(pair, TOKEN)
    with_token(two, "long-tok-2")
    if synced:
        two.write(NOTE, "Use long-tok-2 here.\nMore text.\n")
    two.write(".claude/rules/second.md", "Also long-tok-2 there.\n")
    servers(one, **({} if change == "server" else {"db": {"env": {"MODE": "fast"}}}))
    one.push()
    two.pull()
    assert "long-tok-2" not in two.read(".claude.json")
    if quiet:
        silent(two)
    two.push(yes=True)
    assert b"long-tok-2" not in history(origin)
    # Other machines know the old value for the name, so the new value gets a name of its own.
    note = token("DB_TOKEN_2") if synced else token("DB_TOKEN")
    assert (
        tree(origin)["base/claude/rules/second.md"].decode()
        == f"Also {token('DB_TOKEN_2')} there.\n"
    )
    assert tree(origin)[STORED].decode() == f"Use {note} here.\nMore text.\n"
    assert two.engine().secrets.all() == {"DB_TOKEN": TOKEN, "DB_TOKEN_2": "long-tok-2"}
    one.answers = {"hidden": "typed-it"}
    one.pull()
    assert one.read(NOTE) == f"Use {'typed-it' if synced else TOKEN} here.\nMore text.\n"
    assert one.read(".claude/rules/second.md") == "Also typed-it there.\n"


def test_a_new_password_that_no_text_has(pair, origin):  # noqa: F811
    """The old one is in a note, so it keeps its name, and no other machine gets a question."""
    one, two = start(pair, TOKEN)
    with_token(two, "long-tok-2")
    servers(one)
    one.push()
    two.pull()
    assert two.engine().secrets.all() == {"DB_TOKEN": TOKEN, "DB_TOKEN_2": "long-tok-2"}
    assert two.push().written == []
    # Another machine uses the name that waits here, for another secret.
    servers(one, db={"env": {"TOKEN": "long-one-1", "TOKEN_2": "long-one-2"}})
    one.push()
    two.pull()
    assert two.json(".claude.json")["mcpServers"]["db"]["env"]["TOKEN_2"] == "typed-it"
    two.write(".claude/rules/second.md", "Also long-tok-2 there.\n")
    two.push()
    assert b"long-tok-2" not in history(origin)


@pytest.mark.parametrize("guest", [False, True])
def test_a_value_that_a_restore_replaces(pair, origin, guest):  # noqa: F811
    one, two = pair
    servers(one, db={"env": {"PASS": TOKEN}}, web={"env": {"PASS": TOKEN}})
    one.write(".claude/rules/second.md", f"Also {TOKEN} there.\n")
    content = one.engine().export()
    servers(two, web={"env": {"PASS": "long-tok-2"}})
    two.write(NOTE, "Use long-tok-2 here.\n")
    two.answers = {"  > ": "r", "hidden": "long-tok-3"}
    engine = two.engine()
    engine.store.guest = guest
    engine.restore(content)
    assert "long-tok-2" not in two.read(".claude.json")
    assert ("long-tok-2" in engine.secrets.all().values()) is not guest
    if not guest:
        two.push(yes=True)
        assert b"long-tok-2" not in history(origin)


def test_a_value_in_a_text_that_a_restore_brings(pair, origin):  # noqa: F811
    one, two = pair
    with_token(one)
    one.write(NOTE, f"Use {TOKEN} here.\n")
    content = one.engine().export()
    with_token(two, "long-tok-2")
    two.engine().restore(content)
    assert two.read(NOTE) == "Use long-tok-2 here.\n"
    with_token(two, "long-tok-3")
    two.push(yes=True)
    assert b"long-tok-2" not in history(origin)


# The value that a pull takes away must not get a name that has another value elsewhere.


@pytest.mark.parametrize("name", ["TOKEN", "TOKEN_1"])
@pytest.mark.parametrize("when", ["before", "after"])
def test_a_second_server_with_the_new_password(pair, name, when):  # noqa: F811
    one, two = pair
    servers(one, db={"env": {name: TOKEN}})
    one.push()
    two.answers = {"hidden": TOKEN}
    two.pull()
    new = {"env": {name: "long-tok-2"}}
    servers(two, db=new, **({"web": new} if when == "before" else {}))
    servers(one)
    one.push()
    two.pull()
    servers(two, web=new)
    two.push()
    one.answers = {"hidden": "typed-it"}
    one.pull()
    assert one.json(".claude.json")["mcpServers"]["web"]["env"][name] == "typed-it"


def test_a_setting_that_comes_back(pair):  # noqa: F811
    one, two = pair
    with_token(one)
    one.push()
    two.answers = {"hidden": TOKEN}
    two.pull()
    with_token(two, "long-tok-2")
    servers(one)
    one.push()
    two.pull()
    with_token(one)
    one.push()
    two.answers = {"hidden": "typed-it"}
    two.pull()
    assert two.json(".claude.json")["mcpServers"]["db"]["env"]["TOKEN"] == TOKEN


@pytest.mark.parametrize("noted", [True, False])
def test_undo_after_a_pull_that_takes_a_new_password(pair, noted):  # noqa: F811
    """The next pull offers the same change again, and it is no conflict."""
    one, two = pair
    with_token(one)
    if noted:
        one.write(NOTE, f"Use {TOKEN} here.\n")
    one.push()
    two.answers = {"hidden": TOKEN}
    two.pull()
    with_token(two, "long-tok-2")
    servers(one)
    one.push()
    two.answers = {"  > ": "s"}
    for _ in range(2):
        two.pull()
        assert "db" not in two.read(".claude.json") and "both sides" not in two.text
        assert two.engine().secrets.all() == {"DB_TOKEN": TOKEN, "DB_TOKEN_2": "long-tok-2"}
        two.engine().undo()
        assert two.json(".claude.json")["mcpServers"]["db"]["env"]["TOKEN"] == "long-tok-2"


@pytest.mark.parametrize("late", [True, False])
def test_a_restored_value_whose_name_the_repository_uses(box, origin, late):  # noqa: F811
    """The repository uses the name for another secret, so this machine asks for its value."""
    one, three = box("one"), box("three")
    three.settings(model="opus")
    servers(three, db={"env": {"PASS": TOKEN}})
    three.write(NOTE, f"Use {TOKEN} here.\n")
    content = three.engine().export()
    two = box("two")
    two.settings(model="opus")
    one.settings(model="opus")
    one.push()
    if not late:
        two.pull()
    servers(two, db={"env": {"PASS": "long-tok-2"}})
    two.engine().restore(content)
    assert two.engine().secrets.all() == {"DB_PASS": "long-tok-2"}
    one.settings(env={"DB_PASS": "long-one-1"})
    choose(one, "claude/settings.json > env > DB_PASS", SyncClass.SYNC)
    one.push()
    two.answers = {"hidden": "typed-it"}
    two.pull()
    assert two.json(".claude/settings.json")["env"]["DB_PASS"] == "typed-it"
    two.push()
    text = tree(origin)["base/claude/.claude.json"].decode()
    assert token("DB_PASS_2") in text and token("DB_PASS") not in text


def test_a_second_setup_and_a_name_of_the_archive(tmp_path):
    """The archive has the name `DB_PASS_2` for the old password. The new one gets another."""
    one, two = Box(tmp_path / "one"), Box(tmp_path / "two")
    for machine, value in ((one, TOKEN), (two, "long-tok-0")):
        machine.settings(model="opus")
        servers(machine, db={"env": {"PASS": value}})
    one.write(NOTE, f"Use {TOKEN} here.\n")

    def setup():
        engine = two.engine()
        engine.install(engine.open_archive(one.engine().export()), setup=True)

    two.answers = {"  > ": "r", "hidden": "typed-it"}
    setup()
    store = one.engine().secrets
    store.put("DB_PASS", "long-tok-3")
    store.put("DB_PASS_2", TOKEN)
    servers(one)
    servers(two, db={"env": {"PASS": "long-tok-2"}})
    setup()
    stored = two.engine().secrets.all()
    assert "long-tok-2" in stored.values() and stored.get("DB_PASS_2") != "long-tok-2"


def test_a_stop_while_a_pull_writes(pair, origin, monkeypatch):  # noqa: F811
    one, two = start(pair, TOKEN)
    with_token(two, "long-tok-2")
    two.write(".claude/rules/second.md", "Also long-tok-2 there.\n")
    servers(one)
    one.push()

    def stop(*_):
        raise KeyboardInterrupt

    with monkeypatch.context() as patch:
        patch.setattr("aisync.sync.Engine._after_write", stop)
        with pytest.raises(KeyboardInterrupt):
            two.pull()
    assert "long-tok-2" not in two.read(".claude.json")
    two.pull()
    two.push()
    assert b"long-tok-2" not in history(origin)


@pytest.mark.parametrize("known", [True, False])
@pytest.mark.parametrize("when", ["before", "after"])
def test_a_note_and_a_second_server_with_the_new_password(pair, known, when):  # noqa: F811
    """The second server keeps its password on the other machine, or that machine asks."""
    one, two = pair
    env = {"db": {"env": {"PASS": TOKEN}}, "web": {"env": {"PASS": "long-web-1"}}}
    servers(one, **(env if known else {"db": env["db"]}))
    one.write(NOTE, f"Use {TOKEN} here.\n")
    one.push()
    answers = iter(["long-tok-1", "long-web-2"])
    two.answers = {"  > ": "l"}
    engine = two.engine()
    engine.ask_hidden = lambda prompt: next(answers)
    engine.pull()
    new = {"env": {"PASS": "long-tok-2"}}
    web = {"web": {"env": {"PASS": "long-web-2"}}} if known else {}
    servers(two, db=new, **({"web": new} if when == "before" else web))
    two.write(NOTE, "Use long-tok-2 here.\n")
    servers(one, **({"web": env["web"]} if known else {}))
    one.push()
    two.pull()
    servers(two, web=new)
    two.push()
    one.answers = {"hidden": "typed-it", "  > ": "l"}
    one.pull()
    password = one.json(".claude.json")["mcpServers"]["web"]["env"]["PASS"]
    assert password == ("long-web-1" if known else "typed-it")


@pytest.mark.parametrize(("way", "noted"), [("pull", True), ("pull", False), ("restore", False)])
def test_a_new_password_in_a_text_that_arrives(pair, origin, way, noted):  # noqa: F811
    """The store has the older value. Then the user changes the password again."""
    one, two = pair
    with_token(one)
    if noted:
        one.write(NOTE, f"Use {TOKEN} here.\n")
    one.push()
    two.answers = {"hidden": TOKEN, "  > ": "l"}
    two.pull()
    with_token(two, "long-tok-2")
    one.write(".claude/rules/second.md", f"Also {TOKEN} there.\n")
    if way == "pull":
        one.push()
        two.pull()
    else:
        two.engine().restore(one.engine().export())
    assert two.read(".claude/rules/second.md") == "Also long-tok-2 there.\n"
    with_token(two, "long-tok-3")
    two.push(yes=True)
    assert b"long-tok-2" not in history(origin)
    values = [TOKEN, "long-tok-2", "long-tok-3"] if noted else ["long-tok-2", "long-tok-3"]
    assert sorted(two.engine().secrets.all().values()) == values


def test_a_new_name_that_a_setting_here_has(pair, origin):  # noqa: F811
    """No push sent the setting, so only the analysis knows its name."""
    one, two = pair
    with_token(one)
    one.push()
    two.answers = {"hidden": TOKEN, "  > ": "l"}
    two.pull()
    with_token(two, "long-tok-2")
    two.settings(env={"DB_TOKEN_2": "long-other-1"})
    choose(two, "claude/settings.json > env > DB_TOKEN_2", SyncClass.SYNC)
    servers(one)
    one.push()
    two.pull()
    two.push(yes=True)
    two.write(".claude/rules/second.md", "Also long-tok-2 there.\n")
    two.push(yes=True)
    assert b"long-tok-2" not in history(origin) and b"long-other-1" not in history(origin)


# A pull never writes over a stored value.


@pytest.fixture
def renamed(pair):  # noqa: F811
    """Machine two has a new password that no push sent. Then a text with this secret arrives."""
    one, two = pair
    servers(one, db={"env": {"PASS": TOKEN}}, web={"env": {"PASS": "long-web-1"}})
    one.push()
    answers = iter([TOKEN, "long-web-1"])
    engine = two.engine()
    engine.ask_hidden = lambda prompt: next(answers)
    engine.pull()
    two.write(".claude/rules/own.md", f"Mine {TOKEN} here.\n")
    choose(two, "claude/rules/own.md", SyncClass.MACHINE)
    two.answers = one.answers = {"  > ": "l", "hidden": "typed-it"}

    def change(**values):
        servers(two, **{name: {"env": {"PASS": value}} for name, value in values.items()})
        one.write(".claude/rules/new.md", f"Also {TOKEN} there.\n")
        one.push()
        two.pull()
        assert two.read(".claude/rules/new.md") == "Also long-tok-2 there.\n"
        assert two.engine().secrets.get("DB_PASS") == TOKEN

    return one, two, change


def test_the_old_password_in_a_text_that_syncs_later(renamed, origin):  # noqa: F811
    _, two, change = renamed
    change(db="long-tok-2", web="long-web-1")
    choose(two, "claude/rules/own.md", SyncClass.SYNC)
    two.push()
    assert TOKEN.encode() not in history(origin)
    assert b"Mine $" in tree(origin)["base/claude/rules/own.md"]


def test_a_new_server_after_a_text_arrived(renamed):
    one, two, change = renamed
    change(db="long-tok-2", web="long-web-1")
    servers(one, web={"env": {"PASS": "long-web-1"}})
    one.push()
    two.pull()
    servers(two, web={"env": {"PASS": "long-web-1"}}, api={"env": {"PASS": "long-tok-2"}})
    two.push()
    one.pull()
    data = one.json(".claude.json")["mcpServers"]
    assert {n: s["env"]["PASS"] for n, s in data.items()} == {
        "web": "long-web-1",
        "api": "typed-it",
    }


def test_the_second_setting_keeps_its_name(renamed):
    one, two, change = renamed
    change(db="long-tok-2", web="long-tok-2")
    servers(two, db={"env": {"PASS": "long-tok-3"}}, web={"env": {"PASS": "long-tok-2"}})
    two.push()
    one.pull()
    assert one.json(".claude.json")["mcpServers"]["web"]["env"]["PASS"] == "long-web-1"


def test_a_restore_keeps_the_stored_value(pair, origin):  # noqa: F811
    one, two = pair
    with_token(one)
    one.push()
    two.answers = {"hidden": TOKEN, "  > ": "l"}
    two.pull()
    with_token(two, "long-tok-2")
    one.write(".claude/rules/new.md", f"Also {TOKEN} there.\n")
    two.engine().restore(one.engine().export())
    servers(one)
    one.push()
    two.pull()
    one.write(NOTE, f"Use {TOKEN} here.\n")
    one.push()
    two.answers = {"hidden": "typed-it", "  > ": "l"}
    two.pull()
    assert "Another machine uses the name" not in two.text
    assert two.read(NOTE) == f"Use {TOKEN} here.\n"
    two.push()
    assert b"long-tok-2" not in history(origin)


def test_two_names_with_one_value(pair, origin):  # noqa: F811
    """After the push, the name of the repository wins. No name changes for other machines."""
    one, two = pair
    servers(one, db={"env": {"PASS": TOKEN}})
    one.push()
    two.answers = one.answers = {"hidden": TOKEN, "  > ": "l"}
    two.pull()
    servers(two, db={"env": {"PASS": "long-tok-2"}})
    one.write(".claude/rules/new.md", f"Also {TOKEN} there.\n")
    one.push()
    two.pull()
    assert two.push().written == []
    assert two.engine().secrets.all() == {"DB_PASS": "long-tok-2", "DB_PASS_2": "long-tok-2"}
    servers(two, db={"env": {"PASS": "long-tok-2"}}, web={"env": {"PASS": "long-tok-2"}})
    two.push()
    assert "DB_PASS_2" not in tree(origin)["base/claude/.claude.json"].decode()
    assert two.push().written == []


@pytest.mark.parametrize("pushed", [True, False])
@pytest.mark.parametrize("change", ["text", "setting"])
def test_another_machine_gives_the_waiting_name_to_its_old_password(pair, pushed, change):  # noqa: F811
    """The value that waits is not the one of the other machine, so this machine asks."""
    one, two = pair
    servers(one, db={"env": {"PASS": TOKEN}})
    one.push()
    two.answers = {"hidden": TOKEN, "  > ": "r"}
    two.pull()
    servers(two, db={"env": {"PASS": "long-tok-2"}})
    one.write(".claude/rules/new.md", f"Also {TOKEN} there.\n")
    one.push()
    two.pull()
    assert two.engine().secrets.get("DB_PASS_2") == "long-tok-2"
    if pushed:
        two.push()
    servers(two, db={"env": {"PASS": "long-tok-3"}})
    two.write(".claude/rules/new.md", "Also long-tok-3 there.\n")
    if change == "setting":
        servers(one)
        one.push()
    servers(one, db={"env": {"PASS": "long-tok-4"}})
    one.push()
    two.answers = {"hidden": "typed-it", "  > ": "r"}
    two.pull()
    text = two.read(".claude/rules/new.md")
    password = two.json(".claude.json")["mcpServers"]["db"]["env"]["PASS"]
    if change == "text":
        assert (text, password) == ("Also typed-it there.\n", "long-tok-3")
    else:  # the old password keeps the name, and the setting has the new name
        assert (text, password) == ("Also long-tok-3 there.\n", "typed-it")


def test_one_question_for_one_password(pair):  # noqa: F811
    """The waiting name gets the earlier value. A second name brings a second question."""
    one, two = pair
    servers(one, db={"env": {"PASS": TOKEN}})
    one.push()
    two.answers = {"hidden": TOKEN, "  > ": "l"}
    two.pull()
    servers(two, db={"env": {"PASS": "long-tok-2"}})
    one.write(".claude/rules/new.md", f"Also {TOKEN} there.\n")
    one.push()
    two.pull()
    two.push()
    servers(two, db={"env": {"PASS": "long-tok-3"}})
    two.push()
    assert two.engine().secrets.all() == {"DB_PASS": "long-tok-3", "DB_PASS_2": "long-tok-2"}
    two.write(NOTE, "Use long-tok-2 here.\n")
    two.push()
    typed = iter(["typed-it", "typed-again"])
    engine = one.engine()
    engine.ask_hidden = lambda prompt: next(typed)
    engine.pull()
    assert one.read(NOTE) == "Use typed-it here.\n"
    assert one.read(".claude/rules/new.md") == "Also typed-it there.\n"


@pytest.fixture
def waiting(pair):  # noqa: F811
    """Machine two changed its password. Then a text arrived, so the new password has a name that
    waits for a push."""
    one, two = pair
    servers(one, db={"env": {"PASS": TOKEN}})
    one.push()
    two.answers = one.answers = {"hidden": TOKEN, "  > ": "r"}
    two.pull()
    servers(two, db={"env": {"PASS": "long-tok-2"}})
    return one, two


def test_the_same_line_in_two_texts(waiting):
    """The push gives the line in the text of machine two the old name, so the waiting name has
    no place."""
    one, two = waiting
    two.write(".claude/rules/own.md", "New long-tok-2 text.\n")
    one.write(".claude/rules/new.md", f"New {TOKEN} text.\n")
    one.push()
    two.pull()
    two.push()
    one.pull()
    servers(two, db={"env": {"PASS": "long-tok-3"}})
    for name in ("own", "new"):
        two.write(f".claude/rules/{name}.md", "New long-tok-3 text.\n")
    servers(one, db={"env": {"PASS": "long-tok-4"}})
    one.push()
    two.answers = {"hidden": "typed-it", "  > ": "r"}
    two.pull()
    for name in ("own", "new"):
        assert two.read(f".claude/rules/{name}.md") == "New typed-it text.\n"


def test_an_archive_without_a_text_of_the_repository(waiting):
    one, two = waiting
    archive = one.engine().export()
    one.write(".claude/rules/new.md", f"Also {TOKEN} there.\n")
    one.push()
    two.pull()
    servers(two, db={"env": {"PASS": "long-tok-3"}})
    two.write(".claude/rules/new.md", "Also long-tok-3 there.\n")
    two.engine().restore(archive)
    servers(two, db={"env": {"PASS": "long-tok-5"}})
    two.write(".claude/rules/new.md", "Also long-tok-5 there.\n")
    servers(one, db={"env": {"PASS": "long-tok-4"}})
    one.push()
    two.answers = {"hidden": "typed-it", "  > ": "r"}
    two.pull()
    assert two.read(".claude/rules/new.md") == "Also typed-it there.\n"


@pytest.mark.parametrize("pushed", [True, False])
@pytest.mark.parametrize("change", ["old text", "new text", "both have", "server"])
def test_a_push_that_stops_with_a_waiting_name(waiting, origin, monkeypatch, pushed, change):  # noqa: F811
    """The push arrived, so the next pull finds its own name and asks nothing."""
    one, two = waiting
    if change == "old text":
        two.write(".claude/rules/own.md", "Mine long-tok-2 here.\n")
    one.write(".claude/rules/new.md", f"Also {TOKEN} there.\n")
    one.push()
    two.pull()
    if change == "new text":
        two.write(".claude/rules/own.md", "Mine long-tok-2 here.\n")
    if pushed:
        two.push()
    web = {"web": {"env": {"PASS": "long-tok-2"}}} if change == "server" else {}
    servers(two, db={"env": {"PASS": "long-tok-3"}}, **web)
    stopped_push(two, monkeypatch, arrives=True)
    two.answers, two.questions = {}, []
    two.said.clear()
    result = two.pull()
    assert (result.left, two.questions) == ({}, [])
    assert "Another machine uses the name" not in two.text
    two.push()
    assert b"long-tok-2" not in history(origin) and b"long-tok-3" not in history(origin)
    assert set(two.engine().secrets.all().values()) - {TOKEN} == {"long-tok-2", "long-tok-3"}


def test_a_waiting_name_that_a_place_had():
    """The earlier value does not take a name that another place keeps."""
    items = [Item("claude", f"{name}.json", SyncClass.SYNC) for name in "ab"]
    found = [
        Secret(name, item, ("PASS",), value)
        for name, item, value in zip(
            ("DB_PASS", "DB_PASS_2"), items, ("new-1", "new-2"), strict=True
        )
    ]
    known = {"DB_PASS": "old", "DB_PASS_2": "old"}
    before = {(s.item.file, s.key): s.name for s in found}
    result, earlier = unique_names(found, known, known, before, spare={"DB_PASS_2"})
    values = [(s.name, s.value) for s in result] + [(name, "old") for name in earlier.values()]
    assert len({name for name, _ in values}) == len(set(values))


@pytest.mark.parametrize("pushed", [True, False])
@pytest.mark.parametrize("again", [True, False])
@pytest.mark.parametrize("new", ["long-tok-3", "long-tok-2-b"])
def test_a_push_that_does_not_arrive_with_a_waiting_name(waiting, monkeypatch, pushed, again, new):
    """Then the user changes the text, and another machine takes the name at the same place."""
    one, two = waiting
    one.write(".claude/rules/new.md", f"Also {TOKEN} there.\n")
    one.push()
    two.pull()
    if pushed:
        two.push()
    servers(two, db={"env": {"PASS": new}})
    stopped_push(two, monkeypatch)
    two.write(".claude/rules/new.md", f"Also {new} there.\n")
    if again:
        two.write(".claude/rules/plain.md", "Plain text.\n")
        stopped_push(two, monkeypatch)
    servers(one, db={"env": {"PASS": "long-tok-4"}})
    one.push()
    two.answers = {"hidden": "typed-it", "  > ": "r"}
    two.pull()
    assert two.read(".claude/rules/new.md") == "Also typed-it there.\n"


@pytest.mark.parametrize("pushed", [True, False])
def test_a_new_text_with_the_password_of_a_setting(waiting, origin, pushed):  # noqa: F811
    """The setting has the value now, so its name wins, and no machine is asked."""
    one, two = waiting
    one.write(".claude/rules/new.md", f"Also {TOKEN} there.\n")
    one.push()
    two.pull()
    if pushed:
        two.push()
    two.write(".claude/rules/own.md", "Mine long-tok-2 here.\n")
    two.push()
    own = tree(origin)["base/claude/rules/own.md"].decode()
    assert own == "Mine ${aisync:secret:DB_PASS} here.\n"
    one.answers = {"hidden": "typed-it"}
    one.pull()
    assert one.read(".claude/rules/own.md") == f"Mine {TOKEN} here.\n"


@pytest.mark.parametrize("source", ["one", "two"])
@pytest.mark.parametrize("answer", ["l", "r"])
def test_a_restore_while_a_name_waits(waiting, source, answer):
    """The setting has the same name in the archive, so there is no conflict."""
    one, two = waiting
    one.write(".claude/rules/new.md", f"Also {TOKEN} there.\n")
    one.push()
    two.pull()
    archive = (one if source == "one" else two).engine().export()
    two.answers, two.questions = {"hidden": "typed-it", "  > ": answer}, []
    two.engine().restore(archive)
    assert "  > " not in two.questions
    assert two.json(".claude.json")["mcpServers"]["db"]["env"]["PASS"] == "long-tok-2"
    assert two.read(".claude/rules/new.md") == "Also long-tok-2 there.\n"
    two.push()
    one.answers = {}
    one.pull()
    assert one.json(".claude.json")["mcpServers"]["db"]["env"]["PASS"] == TOKEN


def test_a_setting_that_comes_back_while_a_name_waits(waiting):
    """Another machine can have the old password for the old name, so it is asked."""
    one, two = waiting
    one.write(".claude/rules/new.md", f"Also {TOKEN} there.\n")
    one.push()
    two.pull()
    servers(one)
    one.push()
    two.pull()
    servers(two, db={"env": {"PASS": "long-tok-2"}})
    two.push()
    one.answers = {"hidden": "typed-it", "  > ": "r"}
    one.pull()
    assert one.json(".claude.json")["mcpServers"]["db"]["env"]["PASS"] == "typed-it"


@pytest.mark.parametrize("source", ["one", "two"])
def test_a_restore_of_a_setting_with_a_number_in_its_name(pair, source):  # noqa: F811
    """The archive tells which name the setting has."""
    one, two = pair
    place = "claude/settings.json > env > DB_PASS"
    values = {one: (TOKEN, "long-env-1"), two: ("long-tok-2", "long-env-2")}
    for machine in (one, two):
        servers(machine, db={"env": {"PASS": TOKEN}})
        machine.settings(env={"DB_PASS": "long-env-1"})
        choose(machine, place, SyncClass.SYNC)
        machine.answers = {"hidden": "typed-it", "  > ": "l"}
    one.push()
    two.pull()
    servers(two, db={"env": {"PASS": values[two][0]}})
    two.settings(env={"DB_PASS": values[two][1]})
    one.write(".claude/rules/new.md", "Also long-env-1 there.\n")
    one.push()
    two.pull()
    assert "long-env-2" in two.engine().secrets.all().values()
    archive = (one if source == "one" else two).engine().export()
    two.answers, two.questions = {"hidden": "typed-it", "  > ": "r"}, []
    two.engine().restore(archive)
    assert "  > " not in two.questions
    assert two.json(".claude/settings.json")["env"]["DB_PASS"] == "long-env-2"
    assert two.read(".claude/rules/new.md") == "Also long-env-2 there.\n"


def test_the_only_setting_comes_back_while_a_name_waits(waiting):
    """The last sync has no secret then, but the other machine still has the old password."""
    one, two = waiting
    one.write(".claude/rules/new.md", f"Also {TOKEN} there.\n")
    one.push()
    two.pull()
    servers(one)
    (one.home / ".claude/rules/new.md").unlink()
    one.push()
    two.pull()
    servers(two, db={"env": {"PASS": "long-tok-2"}})
    two.push()
    one.answers = {"hidden": "typed-it", "  > ": "r"}
    one.pull()
    assert one.json(".claude.json")["mcpServers"]["db"]["env"]["PASS"] == "typed-it"
