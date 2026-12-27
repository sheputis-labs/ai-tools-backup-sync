"""Claude Code: imports, scripts, hooks, plugins, and MCP servers."""

import ipaddress
import os
import re
import shlex
from collections.abc import Iterator, Mapping
from dataclasses import replace
from pathlib import Path
from urllib.parse import urlsplit

from . import extensions
from .adapter import find, load_adapter, walk_file, walk_folder
from .documents import DocumentError, load, strings
from .machine import Machine
from .model import Item, SyncClass
from .visibility import address

ADAPTER = load_adapter("claude")
# Marketplaces that each machine has: the official one, the built-in one, and the skills folder.
EVERYWHERE = {"claude-plugins-official", "builtin", "skills-dir"}
HERDR_INSTALL = "herdr integration install claude"
UNCHECKED = "the marketplace is not confirmed as public"
UNDECLARED = "settings.json does not name its marketplace. Run: claude plugin marketplace add"
HERE_ONLY = "a folder on this machine. The source files of its plugins sync on their own"
_CODE = re.compile(r"^(```|~~~).*?^\1[^\n]*$|`[^`\n]*`", re.DOTALL | re.MULTILINE)
_IMPORT = re.compile(r"(?<!\S)@(\S+)")


def inventory(machine: Machine) -> list[Item] | None:
    root = ADAPTER.folder(machine)
    if not root.is_dir():
        return None
    walked = [_portable_project(i, machine) for i in walk_folder(ADAPTER, root)]
    items = {(i.path, i.key): i for i in walked}
    if not machine.env.get("CLAUDE_CONFIG_DIR"):
        items |= _state_file(machine)
    state = root if machine.env.get("CLAUDE_CONFIG_DIR") else machine.home
    if _data(state / ".claude.json").get("mcpServers") == {}:
        items.pop((".claude.json", ("mcpServers",)), None)
    for item in _mcp_servers(state / ".claude.json"):
        items.pop((item.path, ("mcpServers",)), None)
        items[item.path, item.key] = item
    settings = _data(root / "settings.json")
    # An empty table holds no item, and it must not stop new content from a pull.
    for name in ("hooks", "enabledPlugins", "extraKnownMarketplaces", "pluginConfigs"):
        if settings.get(name) == {}:
            items.pop(("settings.json", (name,)), None)
    for item in (*_hooks(settings, machine), *_plugins(settings, machine)):
        items.pop((item.path, item.key[:1]), None)
        items[item.path, item.key] = item
    _self_made(items, machine, root)
    rules = sorted((root / "rules").rglob("*.md")) if (root / "rules").is_dir() else []
    for start in (root / "CLAUDE.md", *rules):
        for file in _imports(machine, start):
            _reference(items, machine, file, "instructions", executable=False)
    for command in _commands(settings):
        for file in script_files(command, machine):
            _reference(items, machine, file, "scripts", executable=True)
    return sorted(items.values(), key=lambda i: (i.path, i.key))


def project_folder(path: str, machine: Machine) -> str:
    """The live folder for `projects/@home-x`."""
    return path.replace("projects/@home", "projects/" + _project_name(machine), 1)


def _project_name(machine: Machine) -> str:
    """Claude Code names a project folder after its path, so the name holds the home path."""
    return re.sub(r"[^A-Za-z0-9]", "-", str(machine.home))


def _portable_project(item: Item, machine: Machine) -> Item:
    start = "projects/" + _project_name(machine)
    if item.path.startswith(start) and item.path[len(start) : len(start) + 1] in ("-", "/", ""):
        return replace(item, path="projects/@home" + item.path[len(start) :])
    return item


def _data(file: Path) -> Mapping:
    try:
        return load(file, "json").data
    except (DocumentError, OSError):
        return {}  # the walk reports the broken file


def _state_file(machine: Machine) -> dict:
    """`.claude.json` is next to the Claude folder, and not in it, by default."""
    file = machine.home / ".claude.json"
    if not file.is_file():
        return {}
    rule = find(ADAPTER.paths, (".claude.json",))
    base = Item("claude", ".claude.json", SyncClass.ASK)
    return {(i.path, i.key): i for i in walk_file(ADAPTER, file, base, rule)}


def _mcp_servers(file: Path) -> Iterator[Item]:
    data = _data(file)
    servers = data.get("mcpServers")
    for name, server in (servers if isinstance(servers, Mapping) else {}).items():
        cls, note = mcp_class(server)
        key = ("mcpServers", name)
        yield Item("claude", ".claude.json", cls, "mcp", key, note, executable=True)
    projects = data.get("projects")
    for path, project in (projects if isinstance(projects, Mapping) else {}).items():
        servers = project.get("mcpServers") if isinstance(project, Mapping) else None
        for name in servers if isinstance(servers, Mapping) else {}:
            key = ("projects", path, "mcpServers", name)
            note = "belongs to one project"
            yield Item("claude", ".claude.json", SyncClass.ACCOUNT, "mcp", key, note, True)


_PRIVATE_NAME = re.compile(
    r"(?<![\w.-])(?:[\w-]+\.)+(?:local|internal|lan|corp|home\.arpa)(?![\w-]|\.\w)", re.I
)
_REMOTE_SHELL = re.compile(r"(?:^|[\s/])(?:ssh|mosh)(?:\.exe)?(?:\s|$)", re.I)


def mcp_class(server: object) -> tuple[SyncClass, str]:
    parts = server if isinstance(server, Mapping) else {}
    addresses, url = list(_addresses(parts)), parts.get("url")
    if isinstance(url, str) and not list(_addresses(url)):
        addresses.append(url)  # a variable, or no `https://`, so nobody can tell the host
    texts = [text for _, text in strings(parts)]
    if any(is_private_host(a) for a in addresses) or any(_PRIVATE_NAME.search(t) for t in texts):
        return SyncClass.ACCOUNT, "private host"
    started = [t for name in ("command", "args") for _, t in strings(parts.get(name))]
    if any(_REMOTE_SHELL.search(t) for t in started):
        return SyncClass.ASK, "runs on another machine"
    if any(_addresses({k: parts[k] for k in ("url", "args", "command") if k in parts})):
        return SyncClass.ASK, "a remote server can belong to a company account"
    return SyncClass.SYNC, ""


def _addresses(value: object) -> Iterator[str]:
    """Web addresses in any value. A server can get one as an argument or a variable."""
    if isinstance(value, str):
        yield from re.findall(r"\b(?:https?|wss?)://[^\s\"'<>]+", value)
    elif isinstance(value, Mapping):
        for child in value.values():
            yield from _addresses(child)
    elif isinstance(value, list):
        for child in value:
            yield from _addresses(child)


def is_private_host(url: str) -> bool:
    try:
        host = urlsplit(url).hostname or ""
    except ValueError:
        return True
    try:
        return not ipaddress.ip_address(host).is_global
    except ValueError:
        private = (".local", ".internal", ".lan", ".corp", ".home.arpa", ".localhost")
        return "." not in host or host.endswith(private)


def _hooks(settings: Mapping, machine: Machine) -> Iterator[Item]:
    for key, hook in _hook_entries(settings):
        owner = any(is_herdr_script(f) for f in script_files(hook.get("command"), machine))
        item = Item("claude", "settings.json", SyncClass.SYNC, "hooks", key, executable=True)
        if owner:
            item = replace(
                item, cls=SyncClass.REINSTALL, note="managed by Herdr", install=HERDR_INSTALL
            )
        yield item


def _hook_entries(settings: Mapping) -> Iterator[tuple[tuple[str, ...], Mapping]]:
    events = settings.get("hooks")
    for event, groups in (events if isinstance(events, Mapping) else {}).items():
        for g, group in enumerate(groups if isinstance(groups, list) else []):
            hooks = group.get("hooks") if isinstance(group, Mapping) else None
            for h, hook in enumerate(hooks if isinstance(hooks, list) else []):
                if isinstance(hook, Mapping):
                    yield ("hooks", event, str(g), "hooks", str(h)), hook


def marketplaces(machine: Machine) -> dict[str, object]:
    """Name and source of each marketplace in settings.json."""
    known = _data(ADAPTER.folder(machine) / "settings.json").get("extraKnownMarketplaces")
    entries = known.items() if isinstance(known, Mapping) else ()
    return {str(n): e.get("source") if isinstance(e, Mapping) else None for n, e in entries}


def _plugins(settings: Mapping, machine: Machine) -> Iterator[Item]:
    """A plugin has the class of its marketplace."""
    known = marketplaces(machine)
    for name in known:
        cls, note = _marketplace_class(name, known, machine)
        yield _plugin_item(("extraKnownMarketplaces", name), cls, note)
    for table in ("enabledPlugins", "pluginConfigs"):
        plugins = settings.get(table)
        for name in plugins if isinstance(plugins, Mapping) else {}:
            cls, note = _marketplace_class(name.rpartition("@")[2], known, machine)
            yield _plugin_item((table, name), cls, note)


def _marketplace_class(
    name: str, known: Mapping[str, object], machine: Machine
) -> tuple[SyncClass, str]:
    if name not in known:
        if name in EVERYWHERE:
            return SyncClass.SYNC, ""
        return SyncClass.ACCOUNT, UNDECLARED
    if name == extensions.MARKET:
        return SyncClass.SYNC, "aisync manages it"
    if extensions.is_local(known[name]):
        return SyncClass.MACHINE, HERE_ONLY
    url = address(known[name])
    if url and machine.public(url):
        return SyncClass.SYNC, ""
    return SyncClass.ACCOUNT, UNCHECKED


def _plugin_item(key: tuple[str, ...], cls: SyncClass, note: str) -> Item:
    return Item("claude", "settings.json", cls, "plugins", key, note, executable=True)


def _self_made(items: dict, machine: Machine, root: Path) -> None:
    """Give each self-made plugin its portable name, `@plugins/<name>`."""
    found = extensions.find(machine)
    for folder, name in found.copies.items():
        path = folder.relative_to(root).as_posix()
        if (path, ()) in items:
            note = f"an older copy of the plugin {name}"
            items[path, ()] = replace(items[path, ()], cls=SyncClass.MACHINE, note=note)
    for name, folder in found.folders.items():
        path = f"{extensions.AREA}/{name}"
        cls, note = SyncClass.SYNC, "self-made, no marketplace has it"
        if name in found.markets:
            cls, note = SyncClass.ASK, f"from the local marketplace {found.markets[name]}"
        elif folder.is_relative_to(root):
            items.pop((folder.relative_to(root).as_posix(), ()), None)
        items[path, ()] = Item("claude", path, cls, "plugins", (), note, executable=True)


def _commands(settings: Mapping) -> Iterator[object]:
    status = settings.get("statusLine")
    if isinstance(status, Mapping):
        yield status.get("command")
    for _, hook in _hook_entries(settings):
        yield hook.get("command")
        yield from hook.get("args") or []
    for name in ("apiKeyHelper", "awsAuthRefresh", "awsCredentialExport", "otelHeadersHelper"):
        yield settings.get(name)


def script_files(command: object, machine: Machine) -> list[Path]:
    """Files that a command names. The command does not run."""
    if not isinstance(command, str):
        return []
    if machine.os == "windows":
        command = command.replace("\\", "/")
    try:
        words = shlex.split(command)
    except ValueError:
        words = command.split()
    paths = (machine.expand(w) for w in words if "/" in w)
    return [p for p in paths if p.is_absolute() and _is_file(p)]


def _is_file(path: Path) -> bool:
    try:
        return path.is_file()
    except (OSError, ValueError):
        return False


def is_herdr_script(file: Path) -> bool:
    try:
        with file.open("rb") as stream:
            return b"HERDR_INTEGRATION_ID=" in stream.read(2048)
    except OSError:
        return False


def _imports(machine: Machine, start: Path) -> list[Path]:
    """Files that `@` imports name, outside code blocks. Loops end by themselves."""
    found: list[Path] = []
    queue = [start]
    while queue:
        source = queue.pop()
        try:
            text = source.read_text(encoding="utf-8-sig")
        except (OSError, UnicodeDecodeError):
            continue
        for name in _IMPORT.findall(_CODE.sub("", text)):
            file = machine.expand(name.rstrip(".,;:)"))
            file = Path(os.path.normpath(source.parent / file))
            if _is_file(file) and file != start and file not in found:
                found.append(file)
                queue.append(file)
    return found


def _reference(items: dict, machine: Machine, file: Path, group: str, *, executable: bool) -> None:
    """Add a file that the configuration names, or improve its unknown entry."""
    inside = _relative(ADAPTER.folder(machine), file)
    if inside is None:
        note = "outside the Claude folder"
        home = _relative(machine.home, file)
        path = f"~/{home}" if home else file.as_posix()
        items[path, ()] = Item("claude", path, SyncClass.ASK, group, (), note, executable)
        return
    owner = next((i for i in items.values() if not i.key and _covers(i.path, inside)), None)
    if owner is not None and owner.cls is not SyncClass.ASK:
        return
    item = Item("claude", inside, SyncClass.SYNC, group, executable=executable)
    if owner is not None and owner.path == inside:
        item = replace(item, link_target=owner.link_target)
    if is_herdr_script(file):
        item = replace(
            item, cls=SyncClass.REINSTALL, note="managed by Herdr", install=HERDR_INSTALL
        )
    items[inside, ()] = item


def _covers(parent: str, path: str) -> bool:
    return path == parent or path.startswith(parent + "/")


def _relative(root: Path, file: Path) -> str | None:
    pairs = ((root, file), (root.resolve(), file.resolve()))
    for base, target in pairs:
        if target.is_relative_to(base):
            return target.relative_to(base).as_posix()
    return None
