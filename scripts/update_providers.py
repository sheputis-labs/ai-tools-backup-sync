"""Write the rule tables in docs/providers.md from the adapter files.

Run it after each adapter change: uv run python scripts/update_providers.py
"""

import re
from pathlib import Path

from aisync.adapter import Rule, load_adapter
from aisync.model import SyncClass

FILE = Path(__file__).parent.parent / "docs" / "providers.md"
TEXT = {
    SyncClass.SYNC: "Syncs",
    SyncClass.REINSTALL: "Installed again on each machine",
    SyncClass.ACCOUNT: "Stays local: account, employer, or client",
    SyncClass.MACHINE: "Stays local: this machine only",
    SyncClass.ASK: "You decide first",
    SyncClass.NEVER: "Never syncs",
}


def table(name: str) -> str:
    adapter = load_adapter(name)
    rows = [("/".join(r.match), r) for r in adapter.paths if not r.keys]
    for file, rules in adapter.keys.items():
        rows += [(f"{file} > {' > '.join(r.match)}", r) for r in rules]
    lines = ["| Result | Items |", "|---|---|"]
    for cls, text in TEXT.items():
        items = [_item(place, rule) for place, rule in rows if rule.cls is cls]
        if items:
            lines.append(f"| {text} | {'<br>'.join(items)} |")
    return "\n".join(lines)


def _item(place: str, rule: Rule) -> str:
    code = place.replace("|", "\\|")
    return f"`{code}`" + (f" ({rule.note})" if rule.note else "")


def updated(document: str) -> str:
    return re.sub(
        r"(<!-- rules:([\w-]+) -->\n).*?(<!-- end -->)",
        lambda m: f"{m[1]}{table(m[2])}\n{m[3]}",
        document,
        flags=re.DOTALL,
    )


if __name__ == "__main__":
    FILE.write_text(updated(FILE.read_text("utf-8")), encoding="utf-8", newline="\n")
