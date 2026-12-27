import random

import pytest

from aisync.merge import merge3
from aisync.policy import needs_approval, refusal, unit_of
from aisync.state import Blob, State, StateError, equal

FILE = "claude/settings.json"


def test_random_merges_do_not_depend_on_the_side():
    make = random.Random(11)  # noqa: S311

    def data(depth=0):
        return {
            k: data(depth + 1)
            if depth < 2 and make.random() < 0.4
            else make.choice([1, True, "x", [1], [2]])
            for k in make.sample("abcd", make.randint(1, 4))
        }

    clean = 0
    for _ in range(3000):
        base, one, two = (State(data={FILE: data()}) for _ in range(3))
        first = merge3(base, one, two, keep="local")
        second = merge3(base, two, one, keep="local")
        assert {c.address for c in first.conflicts} == {c.address for c in second.conflicts}
        if not first.conflicts:
            clean += 1
            assert equal(first.state.get((FILE, ())), second.state.get((FILE, ())))
        # The addresses describe the whole change, so a write of only these keys is enough.
        rebuilt = one.clone()
        for address in first.incoming:
            rebuilt.put(address, first.state.get(address))
        assert equal(rebuilt.get((FILE, ())), first.state.get((FILE, ())))
    assert clean > 100


def test_state_record():
    state = State({"claude/a.png": Blob(b"\0\xff", True)}, {"herdr/config.toml": {"a": [1, "x"]}})
    assert State.load(state.dump()) == state
    with pytest.raises(StateError):
        State.load(b"{}")


@pytest.mark.parametrize(
    "file",
    [
        "claude/../x",
        "claude/skills/a/../../../x",
        "claude//x",
        "claude/C:/x",
        "claude/skills/a\\b",
        "claude/skills/con/x",
        "claude/~",
        "claude/~/../x",
        "claude/.credentials.json",
        "claude/projects/x/y.jsonl",
        "claude/plugins/x",
        "herdr/session.json",
        "unknown/x",
    ],
)
def test_refused_places(file):
    assert refusal((file, ()))


def test_approval_covers_unknown_content():
    assert not needs_approval((FILE, ("model",)), "opus")
    assert not needs_approval(("claude/CLAUDE.md", ()), Blob(b"x"))
    for key in ("hooks", "statusLine", "permissions", "env", "apiKeyHelper", "newKey"):
        assert needs_approval((FILE, (key,)), "x")
    for file in ("claude/statusline.sh", "claude/skills/x/SKILL.md", "herdr-app/mods/x/main.js"):
        assert needs_approval((file, ()), Blob(b"x"))
    assert needs_approval(("claude/CLAUDE.md", ()), Blob(link="/etc"))
    keys = ("herdr-app/keys.json", ("set", "terminal", "f1"))
    assert needs_approval(keys, "send:rm -rf") and not needs_approval(keys, "tab.new")


def test_units():
    assert unit_of(("claude/skills/x/a/b.md", ())) == ("claude/skills/x", ())
    assert unit_of(("claude/.claude.json", ("mcpServers", "a", "env"))) == (
        "claude/.claude.json",
        ("mcpServers", "a"),
    )
