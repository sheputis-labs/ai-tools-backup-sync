"""Herdr (terminal) and the Herdr app. They keep separate folders."""

from collections.abc import Iterator, Mapping
from dataclasses import replace
from pathlib import Path

from .adapter import find, load_adapter, walk_file, walk_folder
from .documents import DocumentError, load
from .machine import Machine
from .model import Item, SyncClass
from .shipped import Shipped, key_difference

TERMINAL = load_adapter("herdr")
APP = load_adapter("herdr-app")
# Herdr writes these editor support files into mod folders and does not record them.
UNCHANGED = "shipped by Herdr, unchanged"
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
    shipped, record = Shipped(machine), _record(root)
    files = [i for i in items if i.path == "keys.json" or i.path.startswith("themes/")]
    items = [i for i in items if i not in files]
    items += [_shipped_file(i, root / i.path, shipped) for i in files]
    items += [_mod(f, record) for f in _children(root / "mods") if f.is_dir()]
    for file in _children(root / "layouts"):
        if file.suffix == ".json":
            item = Item("herdr-app", f"layouts/{file.name}", SyncClass.ASK, "styling")
            if record is not None and f"layout:{file.stem}" not in record:
                items.append(replace(item, cls=SyncClass.SYNC, note="not shipped by Herdr"))
            else:
                items.append(_shipped_file(item, file, shipped))
    return sorted(items, key=lambda i: (i.path, i.key))


def _shipped_file(item: Item, file: Path, shipped: Shipped) -> Item:
    """The program holds a copy of each file that it ships."""
    same = shipped.contains(file)
    if same is None:
        return replace(item, note="cannot tell if this shipped file has changes")
    if same:
        return replace(item, cls=SyncClass.NEVER, note=UNCHANGED)
    if item.path == "keys.json" and app_key_changes(file, shipped) is None:
        return replace(item, note="cannot compare the keys with the default keys")
    note = "only your changes sync" if item.path == "keys.json" else "made or changed by you"
    return replace(item, cls=SyncClass.SYNC, note=note)


def app_key_changes(file: Path, shipped: Shipped) -> dict | None:
    """The key bindings that differ from the defaults."""
    try:
        live = load(file, "json").data
    except (DocumentError, OSError):
        return None
    default = shipped.default_keys(live)
    return None if default is None else key_difference(default, live)


def _children(folder: Path) -> list[Path]:
    return sorted(folder.iterdir()) if folder.is_dir() else []


def _record(root: Path) -> Mapping | None:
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
        cls, note = SyncClass.NEVER, UNCHANGED
    else:
        cls, note = SyncClass.SYNC, "shipped by Herdr, changed"
    return Item("herdr-app", path, cls, "plugins", (), note, executable=True)


def _hashes(folder: Path) -> dict[str, str]:
    files = (f for f in folder.rglob("*") if f.is_file() and f.name not in GENERATED)
    return {f.relative_to(folder).as_posix(): fnv1a(f.read_bytes()) for f in files}


def fnv1a(data: bytes) -> str:
    """64-bit FNV-1a, the hash that Herdr writes to installed.json for mod files."""
    value = 0xCBF29CE484222325
    for byte in data:
        value = ((value ^ byte) * 0x100000001B3) & 0xFFFFFFFFFFFFFFFF
    return f"{value:016x}"
