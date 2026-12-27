"""The inventory of all tools."""

from collections.abc import Callable
from pathlib import Path

from . import claude, extensions, herdr
from .machine import Machine
from .model import Item

TOOLS: dict[str, tuple[str, Callable[[Machine], list[Item] | None]]] = {
    "claude": (claude.ADAPTER.title, claude.inventory),
    "herdr": (herdr.TERMINAL.title, herdr.terminal_inventory),
    "herdr-app": (herdr.APP.title, herdr.app_inventory),
}


def collect(machine: Machine) -> dict[str, list[Item] | None]:
    """Items for each tool. None means that the tool is not installed."""
    return {name: read(machine) for name, (_, read) in TOOLS.items()}


def locate(machine: Machine, item: Item) -> Path:
    """The live file or folder of an item."""
    if item.path.startswith("~/"):
        return machine.home / item.path[2:]
    path = Path(item.path)
    if item.tool == "claude" and item.path.startswith(extensions.AREA + "/"):
        return extensions.live_path(machine, item.path)
    if item.tool == "claude" and item.path.startswith("projects/@home"):
        path = Path(claude.project_folder(item.path, machine))
    if path.is_absolute():
        return path
    if item.tool == "claude":
        if item.path == ".claude.json" and not machine.env.get("CLAUDE_CONFIG_DIR"):
            return machine.home / item.path
        return claude.ADAPTER.folder(machine) / path
    if item.tool == "herdr":
        moved = machine.env.get("HERDR_CONFIG_PATH")
        return machine.expand(moved) if moved else herdr.TERMINAL.folder(machine) / path
    return herdr.APP.folder(machine) / path
