"""Settings that a company manages for Claude Code. This module only reads them.

Claude Code enforces them itself. The report tells the user which items have no effect here.
"""

import json
import os
import plistlib
import re
import sys
from collections.abc import Iterator, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from .documents import DocumentError, parse
from .visibility import address as public_address

OFFICIAL = {"source": "github", "repo": "anthropics/claude-plugins-official"}
_CONTROL = {"managedSourcesBehavior", "wslInheritsWindowsSettings"}
_REGISTRY = r"SOFTWARE\Policies\ClaudeCode"
_WINDOWS = "Program Files/ClaudeCode"
_COMPANY = "the settings of the company"


@dataclass(frozen=True)
class Source:
    name: str
    data: Mapping[str, Any] = field(default_factory=dict)
    admin: bool = True  # False for a place that the user can write
    unreadable: bool = False

    @property
    def counts(self) -> bool:
        return bool(self.data.keys() - _CONTROL)


@dataclass(frozen=True)
class Policy:
    """All sources, the highest rank first."""

    sources: tuple[Source, ...] = ()
    only_servers: bool = False  # managed-mcp.json is there, so no other MCP server loads

    def __bool__(self) -> bool:
        return self.only_servers or bool(self.names)

    @property
    def names(self) -> list[str]:
        return [s.name for s in self.sources if s.counts or s.unreadable]

    @property
    def unreadable(self) -> list[str]:
        return [s.name for s in self.sources if s.unreadable]

    @property
    def _admin(self) -> list[Source]:
        return [s for s in self.sources if s.admin]

    @property
    def applied(self) -> list[Source]:
        """Claude Code takes the first source, or joins all if that source says so."""
        for source in self._admin:
            if source.data.get("managedSourcesBehavior") == "merge":
                return [s for s in self._admin if s.counts]
            if source.counts:
                return [source]
        present = any(s.unreadable for s in self._admin)
        return [] if present else [s for s in self.sources if s.counts][:1]

    def values(self, *keys: str) -> list[Any]:
        return [s.data[k] for s in self.applied for k in keys if k in s.data]

    def entries(self, *keys: str) -> list[Any] | None:
        """The joined lists of a key. None if no source has it."""
        found = [v for v in self.values(*keys) if isinstance(v, list)]
        return [entry for value in found for entry in value] if found else None

    def on(self, key: str) -> bool:
        return True in self.values(key)

    def anywhere(self, key: str) -> list[Any]:
        """For the few keys that Claude Code reads from each source of an administrator."""
        return [s.data[key] for s in self._admin if key in s.data]

    def locks(self, surface: str) -> bool:
        return any(
            v is True or (isinstance(v, list) and surface in v)
            for v in self.values("strictPluginOnlyCustomization")
        )

    # What the settings do to one item.

    def market(self, source: Any) -> str:
        """The reason why a marketplace does not work here. Empty if it works."""
        if not isinstance(source, Mapping):
            return ""
        if any(_matches(e, source, block=True) for e in self.entries("blockedMarketplaces") or ()):
            return f"{_COMPANY} block its marketplace"
        allowed = self.entries("strictKnownMarketplaces", "allowedMarketplaces")
        if allowed is not None and not any(_matches(e, source, block=False) for e in allowed):
            return f"{_COMPANY} do not allow its marketplace"
        return ""

    def server(self, name: str, server: Any) -> str:
        if self.only_servers:
            return "the company allows only its own MCP servers"
        if self.locks("mcp"):
            return f"{_COMPANY} allow MCP servers only from plugins"
        if not isinstance(server, Mapping):
            return ""
        denied = [e for v in self.anywhere("deniedMcpServers") if isinstance(v, list) for e in v]
        if any(_server_matches(e, name, server) for e in denied):
            return f"{_COMPANY} block this MCP server"
        allowed = self.entries("allowedMcpServers")
        if allowed is None:
            return ""
        kind = "serverUrl" if server.get("url") else "serverCommand"
        exact = [e for e in allowed if isinstance(e, Mapping) and kind in e]
        if any(_server_matches(e, name, server) for e in exact or allowed):
            return ""
        return f"the list of MCP servers in {_COMPANY} does not have it"

    def effect(self, address: tuple[str, tuple[str, ...]], value: Any) -> str:
        """What the company settings do to an item that aisync still writes."""
        file, key = address
        folder = file.split("/")[1] if "/" in file else ""
        if file == "claude/.claude.json" and key[:1] == ("mcpServers",) and len(key) == 2:
            return self.server(key[1], value)
        if folder in ("skills", "commands") and self.locks("skills"):
            return f"{_COMPANY} turn off your own skills and commands"
        if folder == "agents" and self.locks("agents"):
            return f"{_COMPANY} turn off your own agents"
        if file != "claude/settings.json" or not key:
            return ""
        no_hooks = self.on("allowManagedHooksOnly") or self.on("disableAllHooks")
        if key[0] == "hooks" and (no_hooks or self.locks("hooks")):
            return f"{_COMPANY} turn off your own hooks"
        if key[0] == "statusLine" and no_hooks:
            return f"{_COMPANY} turn off your own status line"
        if key[0] == "permissions" and self.on("allowManagedPermissionRulesOnly"):
            return f"{_COMPANY} ignore your own permission rules"
        if key[0] == "permissions" and self._mode_is_off(value, key):
            return f"{_COMPANY} do not allow this permission mode"
        if key[0] == "model" and self._limits_models(value):
            return f"{_COMPANY} limit the models"
        if any(_overrides(_at(s.data, key), value) for s in self.applied):
            return f"{_COMPANY} have another value, and that value wins"
        return ""

    def _mode_is_off(self, value: Any, key: tuple[str, ...]) -> bool:
        mode = value if key[-1] == "defaultMode" else _at(value, ("defaultMode",))
        name = {"bypassPermissions": "disableBypassPermissionsMode", "auto": "disableAutoMode"}
        if mode not in name:
            return False
        places = ((name[mode],), ("permissions", name[mode]))
        return any(
            _at(s.data, place) in ("disable", True) for s in self.applied for place in places
        )

    def _limits_models(self, model: Any) -> bool:
        allowed = self.entries("availableModels")
        denied = self.entries("deniedModels") or []
        return model in denied or (allowed is not None and model not in allowed)


def _at(data: Any, key: tuple[str, ...]) -> Any:
    for part in key:
        if not isinstance(data, Mapping) or part not in data:
            return None
        data = data[part]
    return data


def _overrides(company: Any, own: Any) -> bool:
    """Lists join, so only single values can win over a value of the user."""
    if isinstance(company, Mapping) and isinstance(own, Mapping):
        return any(_overrides(company[k], own[k]) for k in company.keys() & own.keys())
    simple = (str, int, float, bool)
    return isinstance(company, simple) and isinstance(own, simple) and company != own


def _matches(entry: Any, source: Mapping, *, block: bool) -> bool:
    """The rules of `strictKnownMarketplaces` and `blockedMarketplaces`."""
    if not isinstance(entry, Mapping):
        return False
    kind = entry.get("source")
    if kind == "hostPattern":
        return _search(entry.get("hostPattern"), _host(source))
    if kind == "pathPattern":
        local = source.get("source") in ("file", "directory")
        return local and _search(entry.get("pathPattern"), str(source.get("path", "")))
    fields = ("repo", "url", "ref", "path")
    repo = str(entry.get("repo", ""))
    if block:
        own, other = public_address(dict(entry)), public_address(dict(source))
        if kind == "github" and repo.endswith("/*"):
            same = other.lower().startswith(f"https://github.com/{repo[:-1]}".lower())
        elif own and other:
            same = own.lower() == other.lower()
        else:
            same = all(entry.get(f) == source.get(f) for f in ("source", *fields[:2]))
            same = same and (kind not in ("file", "directory") or entry == source)
        return same and all(f not in entry or entry[f] == source.get(f) for f in fields[2:])
    if kind != source.get("source"):
        return False
    if kind == "github" and repo.endswith("/*"):
        return (
            str(source.get("repo", "")).startswith(repo[:-1])
            and entry.get("ref") == source.get("ref")
            and ("path" not in entry or entry["path"] == source.get("path"))
        )
    return all(entry.get(f) == source.get(f) for f in fields)


def _host(source: Mapping) -> str:
    if source.get("source") == "github":
        return "github.com"
    url = str(source.get("url", ""))
    if "://" not in url:
        found = re.match(r"[^@/\s]+@([^:/\s]+):", url)
        return found[1] if found else ""
    try:
        return urlsplit(url).hostname or ""
    except ValueError:
        return ""


def _search(pattern: Any, text: str) -> bool:
    try:
        return bool(text) and re.search(str(pattern), text) is not None
    except re.error:
        return False


def _server_matches(entry: Any, name: str, server: Mapping) -> bool:
    if not isinstance(entry, Mapping):
        return False
    if "serverName" in entry:
        return entry["serverName"] == name
    if "serverCommand" in entry:
        return entry["serverCommand"] == [server.get("command"), *(server.get("args") or [])]
    return "serverUrl" in entry and _url_matches(str(entry["serverUrl"]), server.get("url"))


_PORTS = {"https": "443", "http": "80"}
_PATTERN = re.compile(r"(\*|[a-z][\w+.-]*)://([^/:]+)(?::(\*|\d+))?(/.*)?", re.I)


def _url_matches(pattern: str, url: Any) -> bool:
    wanted = _PATTERN.fullmatch(pattern)
    if not wanted or not isinstance(url, str):
        return False
    try:
        parts = urlsplit(url)
        default = _PORTS.get(parts.scheme, "")
        port, host = str(parts.port or default), (parts.hostname or "").rstrip(".")
    except ValueError:
        return False
    scheme, name, wanted_port, path = wanted.groups()
    if wanted_port is None:
        wanted_port = "*" if "*" in name else default
    return (
        _wild(scheme.lower(), parts.scheme)
        and _wild(name.lower().rstrip("."), host)
        and _wild(wanted_port, port)
        and (path is None or _wild(path, parts.path or "/"))
    )


def _wild(pattern: str, text: str) -> bool:
    return re.fullmatch(".*".join(map(re.escape, pattern.split("*"))), text) is not None


# Read the sources of this machine.


def read(os_name: str, home: Path, env: Mapping[str, str]) -> Policy:
    moved = env.get("CLAUDE_CONFIG_DIR")
    cached = (Path(moved) if moved else home / ".claude") / "remote-settings.json"
    sources = [*_file("the server of the company", cached)]
    if os_name == "macos":
        root = Path("/Library/Managed Preferences")
        for place in (root / home.name, root):
            sources += _file(
                "a macOS configuration profile", place / "com.anthropic.claudecode.plist"
            )
        folder = Path("/Library/Application Support/ClaudeCode")
    elif os_name == "windows":
        sources += _registry("HKEY_LOCAL_MACHINE")
        folder = Path("C:/") / _WINDOWS
    else:
        folder = Path("/etc/claude-code")
    files = list(folder_sources(folder))
    if os_name == "wsl":
        windows = list(folder_sources(Path("/mnt/c") / _WINDOWS))
        if any(s.data.get("wslInheritsWindowsSettings") in (True, "true") for s in windows):
            files = windows
    sources += files
    if os_name == "windows":
        sources += [Source(s.name, s.data, admin=False) for s in _registry("HKEY_CURRENT_USER")]
    servers = folder / "managed-mcp.json"
    try:
        return Policy(tuple(sources), servers.is_file())
    except OSError:
        hidden = Source(str(servers), unreadable=True)
        return Policy((*sources, hidden), False)


def folder_sources(folder: Path) -> Iterator[Source]:
    """`managed-settings.json` and the files in `managed-settings.d` count as one source."""
    joined: dict[str, Any] = {}
    parts = folder / "managed-settings.d"
    unreadable, more = False, []
    try:
        names = os.listdir(parts) if parts.is_dir() else []  # `glob` hides a closed folder
        more = sorted(parts / n for n in names if n.endswith(".json"))
    except OSError:
        unreadable = True
    for file in (folder / "managed-settings.json", *more):
        for source in _file(str(folder), file):
            unreadable |= source.unreadable
            joined = _join(joined, source.data)
    if joined or unreadable:
        yield Source(str(folder), joined, unreadable=unreadable)


def _join(first: Any, second: Any) -> Any:
    if isinstance(first, Mapping) and isinstance(second, Mapping):
        return {**first, **{k: _join(first[k], v) if k in first else v for k, v in second.items()}}
    if isinstance(first, list) and isinstance(second, list):
        return [*first, *(v for v in second if v not in first)]
    return second


def _file(name: str, file: Path) -> Iterator[Source]:
    try:
        if not file.is_file():
            return
        content = file.read_bytes()
    except OSError:
        yield Source(name, unreadable=True)
        return
    yield _parsed(name, content, plist=file.suffix == ".plist")


def _parsed(name: str, content: bytes, *, plist: bool = False) -> Source:
    try:
        text = "" if plist else content.decode("utf-8-sig")
        data = plistlib.loads(content) if plist else parse(text, "json").data
    except (DocumentError, UnicodeDecodeError, plistlib.InvalidFileException, ValueError):
        return Source(name, unreadable=True)
    # The cache of the server settings has the settings below one more key.
    if isinstance(data, Mapping) and isinstance(data.get("settings"), Mapping):
        data = data["settings"]
    if not isinstance(data, Mapping):
        return Source(name, unreadable=True)
    return Source(name, json.loads(json.dumps(data, default=str)))


def _registry(hive: str) -> Iterator[Source]:
    if sys.platform != "win32":
        return
    import winreg

    try:
        with winreg.OpenKey(getattr(winreg, hive), _REGISTRY) as key:
            value, _ = winreg.QueryValueEx(key, "Settings")
    except FileNotFoundError:
        return
    except OSError:
        yield Source(f"the Windows registry, {hive}", unreadable=True)
        return
    yield _parsed(f"the Windows registry, {hive}", str(value).encode())
