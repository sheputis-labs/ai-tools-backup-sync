"""The commands in the documents exist."""

import re
import shlex
from pathlib import Path

import pytest

from aisync import cli

ROOT = Path(__file__).parent.parent


def commands(text: str) -> list[str]:
    blocks = "\n".join(re.findall(r"^ *```\n(.*?)^ *```", text, re.S | re.M))
    lines = [line.strip() for line in blocks.splitlines()]
    inline = re.findall(
        r"`(aisync [^`]+)`", re.sub(r"^ *```.*?^ *```", "", text, flags=re.S | re.M)
    )
    return [re.split(r"\s{2,}", c)[0] for c in (*lines, *inline) if c.startswith("aisync ")]


@pytest.mark.parametrize("name", ["README.md", "docs/guide.md", "docs/providers.md"])
def test_each_command_in_a_document_is_valid(name, capsys):
    found = commands((ROOT / name).read_text("utf-8"))
    assert len(found) > 5
    known = next(a for a in cli._parser()._actions if a.choices).choices
    for command in found:
        words = shlex.split(command)[1:]
        if len(words) == 1 and words[0] in known:
            continue  # the text only names the command
        try:
            cli._parser().parse_args(words)
        except SystemExit:
            pytest.fail(f"{command}: {capsys.readouterr().err}")
