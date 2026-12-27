"""Herdr (terminal) and the Herdr app. They keep separate folders."""

from collections.abc import Iterator, Mapping
from pathlib import Path

from .adapter import find, load_adapter, walk_file, walk_folder
from .documents import DocumentError, load
from .machine import Machine
from .model import Item, SyncClass

TERMINAL = load_adapter("herdr")
APP = load_adapter("herdr-app")
# Herdr writes these editor support files into mod folders and does not record them.
GENERATED = {".DS_Store", "jsconfig.json", "gpui-kit.d.ts", "herdr.d.ts"}


def terminal_inventory(machine: Machine) -> list[Item] | None:
    moved = machine.env.get("HERDR_CONFIG_PATH")
    if moved:
        # The variable moves one file, so the other files in that folder are not Herdr files.
        file = machine.expand(moved)
        if not file.is_file():
            return None
        return list(_walk_config(file))
    root = TERMINAL.folder(machine)
    return list(walk_folder(TERMINAL, root)) if root.is_dir() else None


def _walk_config(file: Path) -> Iterator[Item]:
    rule = find(TERMINAL.paths, ("config.toml",))
    yield from walk_file(TERMINAL, file, Item("herdr", "config.toml", SyncClass.ASK), rule)


def app_inventory(machine: Machine) -> list[Item] | None:
    root = APP.folder(machine)
    if not root.is_dir():
        return None
    items = [i for i in walk_folder(APP, root) if not i.path.startswith(("mods/", "layouts/"))]
    shipped = _shipped(root)
    for folder in _children(root / "mods"):
        if folder.is_dir():
            items.append(_mod(folder, shipped))
    for file in _children(root / "layouts"):
        if file.suffix == ".json":
            items.append(_layout(file, shipped))
    return sorted(items, key=lambda i: (i.path, i.key))


def _children(folder: Path) -> list[Path]:
    return sorted(folder.iterdir()) if folder.is_dir() else []


def _shipped(root: Path) -> Mapping | None:
    try:
        return load(root / "installed.json", "json").data
    except (DocumentError, OSError):
        return None


def _mod(folder: Path, shipped: Mapping | None) -> Item:
    path = f"mods/{folder.name}"
    if shipped is None:
        cls, note = SyncClass.ASK, "cannot tell if Herdr shipped this mod"
    elif folder.name not in shipped:
        cls, note = SyncClass.SYNC, "not shipped by Herdr"
    elif _hashes(folder) == shipped[folder.name]:
        cls, note = SyncClass.NEVER, "shipped by Herdr, unchanged"
    else:
        cls, note = SyncClass.SYNC, "shipped by Herdr, changed"
    return Item("herdr-app", path, cls, "plugins", (), note, executable=True)


def _layout(file: Path, shipped: Mapping | None) -> Item:
    # Herdr hashes a layout in a form that is not public, so a shipped name stays open.
    if shipped is not None and f"layout:{file.stem}" not in shipped:
        cls, note = SyncClass.SYNC, "not shipped by Herdr"
    else:
        cls, note = SyncClass.ASK, "cannot tell if this shipped layout has changes"
    return Item("herdr-app", f"layouts/{file.name}", cls, "styling", (), note)


def _hashes(folder: Path) -> dict[str, str]:
    files = (f for f in folder.rglob("*") if f.is_file() and f.name not in GENERATED)
    return {f.relative_to(folder).as_posix(): fnv1a(f.read_bytes()) for f in files}


def fnv1a(data: bytes) -> str:
    """64-bit FNV-1a, the hash that Herdr writes to installed.json for mod files."""
    value = 0xCBF29CE484222325
    for byte in data:
        value = ((value ^ byte) * 0x100000001B3) & 0xFFFFFFFFFFFFFFFF
    return f"{value:016x}"
