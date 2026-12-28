"""What the repository can write on this machine, and what needs approval first.

Someone who can write to the repository must not get code or credentials onto a machine. So
unknown content counts as executable, and content that never syncs is refused.
"""

import re
import unicodedata
from collections.abc import Iterable, Mapping
from typing import Any

from . import extensions
from .adapter import Rule, find, load_adapter
from .checks import bad_name
from .herdr import is_media
from .model import SyncClass
from .state import MISSING, Address, Blob, State, equal

ADAPTERS = {name: load_adapter(name) for name in ("claude", "herdr", "herdr-app")}
_MEMORY = re.compile(r"claude/(projects/[^/]+/memory|agent-memory)/")
# Settings of the Herdr app that start no program. A new setting needs an approval.
_LOOK = re.compile(
    r"zoom|sounds|theme|colors|appearance|worktrees|pane_scrollbars|minimum_contrast"
    r"|(ui_)?font(_\w+)?|terminal_(line_height|cell_width|scroll_speed|opacity|padding)"
)
_UNITS: dict[tuple[str, ...], int] = {
    ("claude", "skills"): 3,
    ("claude", "agents"): 3,
    ("claude", "commands"): 3,
    ("claude", "workflows"): 3,
    ("claude", "output-styles"): 3,
    ("claude", extensions.AREA): 3,
    ("herdr-app", "mods"): 3,
}
_KEY_UNITS = {
    "claude/settings.json": {
        "hooks": 2,
        "env": 2,
        "enabledPlugins": 2,
        "extraKnownMarketplaces": 2,
        "pluginConfigs": 2,
        "modelSettings": 2,
    },
    "claude/.claude.json": {"mcpServers": 2},
    "herdr/config.toml": {"keys": 2, "terminal": 2},
}


def unit_of(address: Address) -> Address:
    """The item that a user decides about: a whole skill, one hook event, one setting."""
    file, key = address
    if key:
        if file == "claude/keybindings.json":
            return file, key[:2]
        if file == "herdr-app/keys.json":
            return file, key[:3]
        if file.split("/")[1] in ("themes", "layouts"):
            return file, ()
        return file, key[: _KEY_UNITS.get(file, {}).get(key[0], 1)]
    parts = file.split("/")
    return "/".join(parts[: _UNITS.get(tuple(parts[:2]), len(parts))]), ()


def default_class(address: Address) -> SyncClass:
    rule = _rule(address)
    return rule.cls if rule else SyncClass.ASK


GROUPS = ("instructions", "skills", "plugins", "styling", "keys", "settings")
_GROUP_OF = {"memory": "instructions", "mods": "plugins", "layouts": "styling"}
_PLUGIN_KEYS = {"enabledPlugins", "extraKnownMarketplaces", "pluginConfigs"}


def group_of(address: Address) -> str:
    """The group that a user can select, for example with `--only styling`."""
    file, key = address
    parts = file.split("/")
    if parts[1] == "~":
        notes = "instructions" if file.endswith(".md") else "settings"
        return "styling" if is_media(file) else notes
    if key[:1] and key[0] in _PLUGIN_KEYS:
        return "plugins"
    if parts[0] == "herdr-app" and parts[1] in _GROUP_OF:
        return _GROUP_OF[parts[1]]
    rule = _rule(address)
    group = _GROUP_OF.get(rule.group, rule.group) if rule else ""
    return group if group in GROUPS else "settings"


def label(unit: Address) -> str:
    return " > ".join((unit[0], *unit[1]))


# Places in the home folder that hold credentials, or that a shell or a tool reads at start.
_CLOSED = re.compile(
    r"\.(ssh|aws|azure|gnupg|gpg|docker|kube|netrc|npmrc|pypirc|pgpass|git-credentials|gitconfig"
    r"|claude|claude\.json|codex|cursor|password-store|vault-token|terraformrc|bash\w*|zsh\w*"
    r"|profile|z?login|z?logout|inputrc|xinitrc|xprofile|xsession\w*|g?vimrc|vim|emacs\w*|tmux\S*"
    r"|m2|cargo|gradle|npm|gem)"
    r"|\.config/(gh|gcloud|git|herdr|herdr-app|fish|systemd|autostart|op|rclone|nvim|tmux)"
    r"|\.local/(state|share)|_netrc|appdata/(roaming|local/programs)"
    r"|library/(?!sounds$|mobile documents$)[^/]+|documents/powershell"
    r"|documents/windowspowershell"
)
_CREDENTIALS = re.compile(
    r"\.credentials\.json|\.netrc|\.npmrc|\.pypirc|\.pgpass|\.git-credentials|\.env(\..*)?"
    r"|credentials(\.\w+)?|id_(rsa|dsa|ecdsa|ed25519)\w*|.*\.(pem|key|p12|pfx|kdbx)"
)
_SHORT = re.compile(r"~\d+(\.[^/]*)?$")  # `CREDEN~1.JSO` is a second name on Windows


def folded(path: str) -> str:
    """One form for names that are equal on macOS or Windows."""
    return unicodedata.normalize("NFC", unicodedata.normalize("NFC", path).casefold())


def spelling(files: Iterable[str]) -> dict[str, str]:
    """How each file and each folder is written, by its folded name."""
    places = (f.split("/")[:n] for f in sorted(files) for n in range(1, f.count("/") + 2))
    return {folded(place): place for place in map("/".join, places)}


def spelled(file: str, names: Mapping[str, str]) -> str:
    """The name of a file on a machine that already has these names, on macOS or Windows."""
    place = ""
    for part in file.split("/"):
        place = f"{place}/{part}" if place else part
        place = names.get(folded(place), place)
    return place


def _closed(path: str) -> bool:
    parts = folded(path).split("/")
    return bool(_CREDENTIALS.fullmatch(parts[-1])) or any(
        _CLOSED.fullmatch("/".join(parts[:end])) for end in range(1, len(parts) + 1)
    )


def _rule(address: Address) -> Rule | None:
    """The adapter rule for an address, or for the closest folder or table above it."""
    file, key = address
    tool, _, path = file.partition("/")
    adapter = ADAPTERS[tool]
    if key and path in adapter.keys:
        return _first(adapter.keys[path], key)
    return _first(adapter.paths, tuple(path.split("/")))


def _first(rules: tuple[Rule, ...], path: tuple[str, ...]) -> Rule | None:
    for end in range(1, len(path) + 1):
        rule = find(rules, path[:end], container=end < len(path))
        if rule is not None:
            return rule
    return None


def bad_place(path: str) -> bool:
    """True for a path that can leave its folder, or that a system does not allow."""
    return any(p in ("", ".", "..", ".git") or bad_name(p) for p in path.split("/"))


def refusal(address: Address) -> str:
    """The reason why an address of the repository is not valid. Empty if it is valid."""
    file, key = address
    parts = file.split("/")
    if parts[0] not in ADAPTERS or len(parts) < 2:
        return "is not a file of a known tool"
    outside = parts[1] == "~" and len(parts) > 2
    if outside and parts[0] != "claude" and not is_media(file):
        return "is outside the folder of its tool"
    names = parts[2:] if outside else parts[1:]
    if "~" in names or bad_place("/".join(names)) or any(_SHORT.search(n) for n in names):
        return "has a path that is not valid"
    if outside and _closed("/".join(names)):
        return "can hold credentials or start a program"
    if parts[1] == extensions.AREA and not (len(parts) > 3 and extensions.valid_name(parts[2])):
        return "has no valid plugin name"
    if outside or key[:1] == ("mcpServers",):
        return ""
    # macOS and Windows find `.credentials.json` also as `.Credentials.json`.
    for rule in (_rule(address), _rule((f"{parts[0]}/{folded('/'.join(names))}", key))):
        if rule and (rule.cls is SyncClass.NEVER or rule.locked):
            return "never syncs"
    return ""


def needs_approval(address: Address, value: Any) -> bool:
    """True for content that can run code or give more rights to an agent."""
    file, key = address
    if value is MISSING:
        return False
    if isinstance(value, Blob) and (value.executable or value.link):
        return True
    if file == "herdr-app/keys.json":
        return _runs(value)
    if file.startswith(("claude/themes/", "herdr-app/themes/", "herdr-app/layouts/")):
        return False
    if file == "herdr-app/settings.json" and key[:1] and _LOOK.fullmatch(key[0]):
        return False
    if extensions.is_entry(address, value):
        return False  # the plugin itself needed an approval
    if file.split("/")[1] == "~" or key[:1] in (("env",), ("mcpServers",)):
        return True
    if _MEMORY.match(file) and file.endswith(".md"):
        return False  # notes, like CLAUDE.md
    rule = _rule(address)
    return rule is None or rule.cls is not SyncClass.SYNC or rule.executable


def _runs(action: Any) -> bool:
    if isinstance(action, Mapping):
        return "command" in action or any(_runs(v) for v in action.values())
    return isinstance(action, str) and ":" in action  # an argument, for example of `run`


def unit_needs_approval(state: State, unit: Address) -> bool:
    return any(needs_approval((f, unit[1]), v) for f, v in state.under(unit))


_GUARDS = {"permissions", "hooks", "sandbox"}
_GRANTS = {"allow", "additionalDirectories"}  # less of these is stricter


def _lost(old: Any, new: Any) -> bool:
    """True if something of the old value is not in the new one."""
    if equal(old, new):
        return False
    if isinstance(old, Mapping) and isinstance(new, Mapping):
        return any(k not in _GRANTS and _lost(v, new.get(k, MISSING)) for k, v in old.items())
    if isinstance(old, list) and isinstance(new, list):
        return any(not any(equal(a, b) for b in new) for a in old)
    return True


def _mode(value: Any) -> Any:
    return value.get("defaultMode") if isinstance(value, Mapping) else None


def takes_guard_away(old: State, new: State, unit: Address) -> bool:
    """True if the change removes a limit for the agent, or turns a plugin on again.

    A self-made plugin can hold a check, so its removal counts too.
    """
    file, key = unit
    if name := extensions.switched(unit):
        before, after = old.get(unit), new.get(unit)
        if before is True and after is not True:
            return name in extensions.names_in(new)  # without its files, the plugin itself asks
        return before is False and after is True
    if key:
        if file != "claude/settings.json" or key[0] not in _GUARDS:
            return False
        before, after = old.get(unit), new.get(unit)
        if before is MISSING:
            off = isinstance(after, Mapping) and after.get("enabled") is False
            return _mode(after) not in (None, "default", "plan") or (key[0] == "sandbox" and off)
        if equal(before, after) or key[-1] in _GRANTS:
            return False
        # A change of the sandbox or of the mode can remove a limit without a missing entry.
        return key[0] == "sandbox" or _lost(before, after) or _mode(before) != _mode(after)
    gone = {f for f, _ in old.under(unit)} - {f for f, _ in new.under(unit)}
    folder = file.split("/")[1]
    if folder == extensions.AREA and gone and not any(True for _ in new.under(unit)):
        return True
    scripts = folder not in ("skills", "agents", "commands", "workflows", extensions.AREA, "mods")
    return scripts and any(needs_approval((f, ()), old.get((f, ()))) for f in gone)
