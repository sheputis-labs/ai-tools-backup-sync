"""Turn key problems into findings for the analysis."""

from collections.abc import Iterable, Iterator, Mapping

from .documents import DocumentError, load
from .findings import SYSTEMS, Finding, Severity
from .herdr import app_key_changes
from .inventory import locate
from .keys import Binding, problems, read_bindings
from .machine import Machine
from .model import Item, SyncClass
from .shipped import Shipped
from .store import Store

FILES = {"claude": "keybindings.json", "herdr": "config.toml", "herdr-app": "keys.json"}


def tool_bindings(machine: Machine, items: Iterable[Item]) -> dict[str, tuple[Item, list[Binding]]]:
    """Bindings that a push sends, with one item for each tool."""
    result: dict[str, tuple[Item, list[Binding]]] = {}
    for item in items:
        if item.cls is not SyncClass.SYNC or item.path != FILES[item.tool] or item.error:
            continue
        if item.tool == "herdr" and item.key[:1] != ("keys",):
            continue
        data = _data(machine, item)
        if item.tool == "herdr":
            data = {"keys": {item.key[1]: data.get("keys", {}).get(item.key[1])}}
        _, bindings = result.setdefault(item.tool, (item, []))
        bindings += read_bindings(item.tool, data)
    return result


def _data(machine: Machine, item: Item) -> Mapping:
    file = locate(machine, item)
    if item.tool == "herdr-app":
        return (app_key_changes(file, Shipped(machine)) or {}).get("set", {})
    try:
        return load(file, "toml" if file.suffix == ".toml" else "json").data
    except (DocumentError, OSError):
        return {}


def key_findings(machine: Machine, store: Store, items: list[Item]) -> Iterator[Finding]:
    source = "windows" if machine.os == "wsl" else machine.os
    for tool, (item, bindings) in tool_bindings(machine, items).items():
        for target in SYSTEMS:
            if target == source:
                continue
            for problem in problems(bindings, target, store.keymap(tool, target)):
                yield Finding(
                    "keys",
                    Severity.BLOCK if problem.blocks else Severity.WARN,
                    item,
                    problem.message,
                    f"{target}:{problem.kind}:{'|'.join(problem.bindings)}",
                    targets=(target,),
                    proposal="key map" if problem.kind in ("cmd", "collision") else "literal",
                )
