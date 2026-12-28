"""Plugins and mods that exist only on this machine.

Claude Code writes a mod to `dev-mods/<session>/<name>`. Only that session can load it, and
Claude Code deletes the folder after some time. So other machines get the source files in one
local marketplace that aisync manages. Two entries in settings.json are enough to load it.

The portable name of such a plugin is `@plugins/<name>`, on each machine.
"""

import json
import re
from collections.abc import Iterator, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, TypeGuard

from .adapter import load_adapter
from .documents import DocumentError, load
from .machine import Machine
from .state import MISSING, Address, State

MARKET = "aisync"
FOLDER = "aisync-plugins"  # in the Claude folder
AREA = "@plugins"
SETTINGS = "claude/settings.json"
ENTRY = {"source": {"source": "directory", "path": f"${{aisync:claude_home}}/{FOLDER}"}}
SYSTEM_FILES = {".DS_Store", "Thumbs.db", "desktop.ini"}
LOCAL_SOURCES = {"directory", "file"}
_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}")


@dataclass
class Found:
    """The plugins with source files on this machine."""

    folders: dict[str, Path] = field(default_factory=dict)
    markets: dict[str, str] = field(default_factory=dict)  # plugins of a local marketplace
    copies: dict[Path, str] = field(default_factory=dict)  # older copies with the same name


def read_json(file: Path) -> Mapping:
    try:
        return load(file, "json").data
    except (DocumentError, OSError):
        return {}


def valid_name(name: object) -> TypeGuard[str]:
    return isinstance(name, str) and bool(_NAME.fullmatch(name)) and ".." not in name


def manifest_name(folder: Path) -> str:
    name = read_json(folder / ".claude-plugin/plugin.json").get("name")
    return name if valid_name(name) else ""


def claude_folder(machine: Machine) -> Path:
    return load_adapter("claude").folder(machine)


def find(machine: Machine) -> Found:
    """The managed folder wins, then a local marketplace, then the newest mod."""
    root = claude_folder(machine)
    found = Found()
    for folder in _children(root / FOLDER):
        if manifest_name(folder) == folder.name:
            found.folders[folder.name] = folder
    for market, name, folder in _local_plugins(machine, read_json(root / "settings.json")):
        if name not in found.folders:
            found.folders[name], found.markets[name] = folder, market
    mods = [m for session in _children(root / "dev-mods") for m in _children(session)]
    for folder in sorted(mods, key=_newest, reverse=True):
        name = manifest_name(folder)
        if name and found.folders.setdefault(name, folder) != folder:
            found.copies[folder] = name
    return found


def damaged(machine: Machine) -> set[str]:
    """Plugins with a folder on this machine, but without a manifest that aisync can read."""
    root = claude_folder(machine)
    managed = (f for f in _children(root / FOLDER) if _has_files(f))
    names = {f.name for f in managed if manifest_name(f) != f.name}
    mods = (m for session in _children(root / "dev-mods") for m in _children(session))
    names |= {m.name for m in mods if not manifest_name(m) and _has_files(m)}
    return names | {
        name
        for _, name, folder in _local_plugins(machine, read_json(root / "settings.json"), False)
        if manifest_name(folder) != name
    }


def _has_files(folder: Path) -> bool:
    """An empty folder is what remains of a deleted plugin. A closed folder is not empty."""
    closed: list[OSError] = []
    walked = folder.walk(on_error=closed.append)
    return any(set(files) - SYSTEM_FILES for _, _, files in walked) or bool(closed)


def _children(folder: Path) -> list[Path]:
    try:
        return sorted(f for f in folder.iterdir() if f.is_dir() and not f.is_symlink())
    except OSError:
        return []


def _newest(folder: Path) -> float:
    newest = 0.0
    for place, names, files in folder.walk():
        names[:] = [n for n in names if n != "node_modules"]
        newest = max([newest, *((place / f).lstat().st_mtime for f in files)])
    return newest


def _local_plugins(
    machine: Machine, settings: Mapping, readable: bool = True
) -> Iterator[tuple[str, str, Path]]:
    markets = settings.get("extraKnownMarketplaces")
    for market, entry in (markets if isinstance(markets, Mapping) else {}).items():
        source = entry.get("source") if isinstance(entry, Mapping) else None
        if market == MARKET or not is_local(source):
            continue
        root = machine.expand(str(source.get("path", "")))
        if source["source"] == "file":
            catalog, root = root, root.parent.parent
        else:
            catalog = root / ".claude-plugin/marketplace.json"
        plugins = read_json(catalog).get("plugins")
        for plugin in plugins if isinstance(plugins, list) else []:
            place = plugin.get("source") if isinstance(plugin, Mapping) else None
            if not isinstance(place, str) or not place.startswith("./") or ".." in place:
                continue  # this plugin has another source, so its files are not here
            folder = root / place
            named = manifest_name(folder) == plugin.get("name") or not readable
            if folder.is_dir() and named:
                yield str(market), str(plugin["name"]), folder


def is_local(source: object) -> TypeGuard[Mapping]:
    return isinstance(source, Mapping) and source.get("source") in LOCAL_SOURCES


def live_path(machine: Machine, path: str) -> Path:
    """The live place of `@plugins/<name>/<file>`."""
    _, name, *rest = path.split("/")
    managed = claude_folder(machine) / FOLDER / name
    return find(machine).folders.get(name, managed).joinpath(*rest)


# The catalog of the managed marketplace.


def catalog_file(root: Path) -> Path:
    return root / FOLDER / ".claude-plugin/marketplace.json"


def listed(machine: Machine) -> set[str]:
    plugins = read_json(catalog_file(claude_folder(machine))).get("plugins")
    entries = plugins if isinstance(plugins, list) else []
    return {str(p.get("name")) for p in entries if isinstance(p, Mapping)}


def catalog(root: Path) -> bytes | None:
    """The catalog for the plugins that are in the managed folder. None without a plugin."""
    names = [f.name for f in _children(root / FOLDER) if manifest_name(f) == f.name]
    if not names:
        return None
    data = {
        "name": MARKET,
        "description": "Self-made plugins and mods. aisync writes this file.",
        "owner": {"name": MARKET},
        "plugins": [{"name": name, "source": f"./{name}"} for name in names],
    }
    return (json.dumps(data, indent=2) + "\n").encode()


# The two entries in settings.json.


def unit(name: str) -> Address:
    return f"claude/{AREA}/{name}", ()


def switch(name: str) -> Address:
    return SETTINGS, ("enabledPlugins", f"{name}@{MARKET}")


MARKET_ADDRESS: Address = (SETTINGS, ("extraKnownMarketplaces", MARKET))


def names_in(state: State) -> set[str]:
    start = f"claude/{AREA}/"
    return {f.split("/")[2] for f in state.files if f.startswith(start)}


def switched(address: Address) -> str:
    """The plugin name, if the address turns a self-made plugin on or off."""
    file, key = address
    if file != SETTINGS or len(key) != 2 or key[0] != "enabledPlugins":
        return ""
    name, _, market = key[1].rpartition("@")
    return name if market == MARKET else ""


def is_entry(address: Address, value: Any) -> bool:
    """True for the two entries in the form that aisync writes. They start no other code."""
    if address == MARKET_ADDRESS:
        return value == ENTRY
    return bool(switched(address)) and isinstance(value, bool)


def declare(state: State, machine: Machine) -> None:
    """Add the entries for each plugin, and remove the entries of plugins that are gone.

    The machine that made a plugin does not need the entries in its live file.
    """
    names, found = names_in(state), find(machine)
    enabled = read_json(claude_folder(machine) / "settings.json").get("enabledPlugins")
    enabled = enabled if isinstance(enabled, Mapping) else {}
    for name in sorted(names):
        if state.get(switch(name)) is MISSING:
            live = enabled.get(f"{name}@{found.markets.get(name, '')}", True)
            state.put(switch(name), live is not False)
    if names and state.get(MARKET_ADDRESS) is MISSING:
        state.put(MARKET_ADDRESS, ENTRY)
    for key in list(state.data.get(SETTINGS, {}).get("enabledPlugins", {})):
        name = switched((SETTINGS, ("enabledPlugins", key)))
        if name and name not in names:
            state.put(switch(name), MISSING)
    if not names:
        state.put(MARKET_ADDRESS, MISSING)


# What an installed plugin needs.


def installed_folder(machine: Machine, plugin: str) -> Path | None:
    """The files of an installed plugin. Claude Code records the place."""
    root = claude_folder(machine)
    name, _, market = plugin.rpartition("@")
    if market == MARKET:
        return root / FOLDER / name
    installs = read_json(root / "plugins/installed_plugins.json").get("plugins")
    entries = installs.get(plugin) if isinstance(installs, Mapping) else None
    for entry in entries if isinstance(entries, list) else []:
        if isinstance(entry, Mapping) and entry.get("scope") == "user":
            return Path(str(entry.get("installPath", "")))
    return None


def can_guard(folder: Path) -> bool:
    """True if the plugin has hooks. A hook can stop an agent."""
    hooks = folder / "hooks"
    return hooks.is_dir() or "hooks" in read_json(folder / ".claude-plugin/plugin.json")


def plugin_commands(folder: Path) -> list[str]:
    """Commands that the plugin starts: language servers, MCP servers, and hooks."""
    manifest = read_json(folder / ".claude-plugin/plugin.json")
    parts: list[Any] = [read_json(folder / n) for n in (".lsp.json", ".mcp.json")]
    parts.append(read_json(folder / "hooks/hooks.json"))
    parts += [manifest.get(n) for n in ("lspServers", "mcpServers", "hooks")]
    return [c for part in parts for c in commands_in(part) if "CLAUDE_PLUGIN_ROOT" not in c]


def commands_in(data: Any) -> Iterator[str]:
    if isinstance(data, Mapping):
        if isinstance(data.get("command"), str):
            yield data["command"]
        for value in data.values():
            yield from commands_in(value)
    elif isinstance(data, list):
        for value in data:
            yield from commands_in(value)


def sensitive_options(folder: Path) -> list[str]:
    """Options that Claude Code keeps in its own credential store."""
    options = read_json(folder / ".claude-plugin/plugin.json").get("userConfig")
    items = options.items() if isinstance(options, Mapping) else ()
    return sorted(k for k, o in items if isinstance(o, Mapping) and o.get("sensitive") is True)
