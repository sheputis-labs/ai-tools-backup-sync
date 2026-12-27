"""The aisync command."""

import argparse
import json
import sys

from . import __version__
from .doctor import run_checks
from .inventory import TOOLS, collect
from .machine import Machine
from .model import Item, SyncClass


def main(argv: list[str] | None = None) -> int:
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(encoding="utf-8", errors="replace")
    parser = argparse.ArgumentParser(prog="aisync", description=__doc__)
    parser.add_argument("--version", action="version", version=f"aisync {__version__}")
    commands = parser.add_subparsers(dest="command", required=True)
    inventory = commands.add_parser("inventory", help="list the configuration items")
    inventory.add_argument("--json", action="store_true", help="print JSON")
    inventory.add_argument("--all", action="store_true", help="include items that never sync")
    commands.add_parser("doctor", help="check the programs that aisync needs")
    args = parser.parse_args(argv)
    if args.command == "doctor":
        return doctor()
    return show_inventory(as_json=args.json, everything=args.all)


def doctor() -> int:
    checks = run_checks()
    for check in checks:
        state = "ok" if check.ok else ("missing" if check.required else "note")
        print(f"{state:8} {check.name}: {check.detail}")
    return 0 if all(c.ok or not c.required for c in checks) else 1


def show_inventory(*, as_json: bool, everything: bool) -> int:
    tools = collect(Machine.current())
    shown = {
        name: None if items is None else [i for i in items if everything or _visible(i)]
        for name, items in tools.items()
    }
    if as_json:
        data = {n: None if i is None else [x.to_dict() for x in i] for n, i in shown.items()}
        print(json.dumps(data, indent=2))
        return 0
    for name, items in shown.items():
        title = TOOLS[name][0]
        if items is None:
            print(f"{title}: not installed\n")
            continue
        print(title if items else f"{title}: nothing to sync")
        for cls in SyncClass:
            group = [i for i in items if i.cls is cls]
            if group:
                print(f"  {cls} ({len(group)})")
            for item in group:
                print(f"    {_label(item)}")
        print()
    return 0


def _visible(item: Item) -> bool:
    return item.cls is not SyncClass.NEVER


def _label(item: Item) -> str:
    text = " > ".join((item.path, *item.key))
    if item.link_target:
        text += f" -> {item.link_target}"
    return f"{text}  ({item.note})" if item.note else text


if __name__ == "__main__":
    raise SystemExit(main())
