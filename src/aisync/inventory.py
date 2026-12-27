"""The inventory of all tools."""

from collections.abc import Callable

from . import claude, herdr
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
