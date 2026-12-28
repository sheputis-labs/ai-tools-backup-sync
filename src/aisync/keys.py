"""Key bindings of all tools in one form, key maps, and the checks for a target system.

A binding that uses Cmd works only on macOS. Another system gets it only through a key map
that the user confirmed. Without a map, the binding stays on machines with the same system.
"""

import re
from collections import defaultdict
from collections.abc import Iterable, Iterator, Mapping
from dataclasses import dataclass, field
from typing import Any

from .model import counted

SAME_MODIFIER = {
    "command": "cmd", "super": "cmd", "win": "cmd", "control": "ctrl",
    "opt": "alt", "option": "alt", "meta": "alt",
}  # fmt: skip
MODIFIERS = ("prefix", "ctrl", "alt", "shift", "cmd")
SEPARATOR = {"claude": "+", "herdr": "+", "herdr-app": "-"}
# Claude Code does not let the user change these keys.
CLAUDE_RESERVED = {"ctrl+c", "ctrl+d", "ctrl+m", "ctrl+[", "ctrl+i", "ctrl+h", "capslock"}
CONTROL = {
    "a": "goes to the start of the line",
    "c": "stops a program",
    "d": "ends the input of terminal programs",
    "e": "goes to the end of the line",
    "h": "is Backspace in many terminals",
    "i": "is Tab",
    "j": "is a new line",
    "k": "deletes to the end of the line",
    "l": "clears the screen",
    "m": "is Enter",
    "n": "goes to the next command",
    "p": "goes to the previous command",
    "r": "searches the history",
    "s": "stops the output",
    "u": "deletes the line",
    "w": "deletes a word",
    "z": "pauses a program",
    "[": "is Escape",
}
_SYSTEM = {
    "windows": {
        "alt+f4", "alt+tab", "alt+space", "alt+escape", "ctrl+escape", "ctrl+shift+escape",
        "ctrl+alt+delete",
    },
    "linux": {"alt+f4", "alt+tab", "ctrl+alt+t", "ctrl+alt+delete"}
    | {f"ctrl+alt+f{n}" for n in range(1, 13)},
    "macos": {
        "cmd+tab", "cmd+space", "ctrl+space", "ctrl+up", "ctrl+down", "ctrl+left", "ctrl+right",
        "shift+cmd+3", "shift+cmd+4", "shift+cmd+5", "ctrl+cmd+q", "alt+cmd+escape",
    },
}  # fmt: skip


@dataclass(frozen=True)
class Chord:
    modifiers: frozenset[str]
    key: str

    def text(self, separator: str = "+") -> str:
        return separator.join([*(m for m in MODIFIERS if m in self.modifiers), self.key])


@dataclass(frozen=True)
class Binding:
    tool: str
    section: str
    raw: str  # as in the file
    chords: tuple[Chord, ...]
    action: str

    @property
    def id(self) -> str:
        return f"{self.section} {self.raw}"

    def uses(self, modifier: str) -> bool:
        return any(modifier in c.modifiers for c in self.chords)


@dataclass(frozen=True)
class KeyMap:
    """The new keys of one tool on one system. An empty text leaves the binding out."""

    tool: str
    system: str
    modifiers: Mapping[str, str] = field(default_factory=dict)  # for example cmd = "ctrl+shift"
    keys: Mapping[str, str] = field(default_factory=dict)  # Binding.id to the new key


@dataclass(frozen=True)
class KeyProblem:
    kind: str  # cmd, collision, overlap, reserved, control, altgr
    message: str
    bindings: tuple[str, ...]

    @property
    def blocks(self) -> bool:
        return self.kind == "collision"


def parse_chord(text: str, tool: str) -> Chord:
    separator = SEPARATOR[tool]
    text = text.strip().lower()
    head, found, key = text.rpartition(separator)
    if found and not key:  # the key is the separator: `cmd--` or `ctrl++`
        head, key = text[:-1].removesuffix(separator), separator
    names = [SAME_MODIFIER.get(m, m) for m in head.split(separator) if m]
    key = {"esc": "escape", "return": "enter", "minus": "-", "plus": "+"}.get(key, key)
    return Chord(frozenset(names), key)


def parse_keys(text: str, tool: str) -> tuple[Chord, ...]:
    return tuple(parse_chord(part, tool) for part in text.split())


def read_bindings(tool: str, data: Mapping) -> list[Binding]:
    return list({"claude": _claude, "herdr": _herdr, "herdr-app": _app}[tool](data))


def _binding(tool: str, section: str, raw: Any, action: Any) -> Iterator[Binding]:
    if isinstance(raw, str) and raw.strip() and action is not None:
        yield Binding(tool, section, raw, parse_keys(raw, tool), str(action))


def _claude(data: Mapping) -> Iterator[Binding]:
    blocks = data.get("bindings")
    for block in blocks if isinstance(blocks, list) else []:
        bindings = block.get("bindings") if isinstance(block, Mapping) else None
        for raw, action in (bindings if isinstance(bindings, Mapping) else {}).items():
            yield from _binding("claude", str(block.get("context", "Global")), raw, action)


def _herdr(data: Mapping) -> Iterator[Binding]:
    keys = data.get("keys")
    for name, value in (keys if isinstance(keys, Mapping) else {}).items():
        if name == "command":
            for entry in value if isinstance(value, list) else []:
                yield from _binding("herdr", "keys", entry.get("key"), entry.get("command", ""))
        elif name == "indexed":
            for area, modifiers in value.items() if isinstance(value, Mapping) else ():
                if modifiers:
                    yield from _binding("herdr", "keys", f"{modifiers}+1..9", f"indexed {area}")
        else:
            section = "navigate" if name.startswith("navigate_") else "keys"
            for raw in value if isinstance(value, list) else [value]:
                yield from _binding("herdr", section, raw, name)


def _app(data: Mapping) -> Iterator[Binding]:
    for section, bindings in data.items():
        for raw, action in (bindings if isinstance(bindings, Mapping) else {}).items():
            yield from _binding("herdr-app", str(section), raw, action)


def expand(chords: tuple[Chord, ...]) -> list[tuple[Chord, ...]]:
    """`ctrl+1..9` stands for nine keys."""
    last = chords[-1]
    match = re.fullmatch(r"(\d)\.\.(\d)", last.key)
    if not match:
        return [chords]
    numbers = range(int(match[1]), int(match[2]) + 1)
    return [(*chords[:-1], Chord(last.modifiers, str(n))) for n in numbers]


def translate(binding: Binding, keymap: KeyMap | None) -> tuple[Chord, ...] | None:
    """The keys on the target. None means that the target does not get the binding."""
    if keymap and binding.id in keymap.keys:
        new = keymap.keys[binding.id]
        return parse_keys(new, binding.tool) if new else None
    if keymap and any(binding.uses(m) for m in keymap.modifiers):
        return tuple(_change(c, keymap.modifiers) for c in binding.chords)
    return None if binding.uses("cmd") else binding.chords


def _change(chord: Chord, modifiers: Mapping[str, str]) -> Chord:
    names: set[str] = set()
    for name in chord.modifiers:
        names |= set(modifiers.get(name, name).split("+"))
    return Chord(frozenset(names), chord.key)


def problems(bindings: Iterable[Binding], target: str, keymap: KeyMap | None) -> list[KeyProblem]:
    """Problems of the bindings on a target that is not the source system."""
    target = "windows" if target == "wsl" else target  # WSL uses the Windows keyboard
    found: list[KeyProblem] = []
    no_map: list[str] = []
    places: dict[tuple[str, tuple[Chord, ...]], list[Binding]] = defaultdict(list)
    changed = set()
    for binding in bindings:
        chords = binding.chords if target == "macos" else translate(binding, keymap)
        if chords is None:
            if not (keymap and binding.id in keymap.keys):
                no_map.append(binding.id)
            continue
        if chords != binding.chords:
            changed.add(binding)
        for keys in expand(chords):
            places[binding.section, keys].append(binding)
        found += _single(binding, chords, target, binding in changed)
    if no_map:
        text = f"{counted(len(no_map), 'binding')} with Cmd, which {target} does not have"
        found.insert(0, KeyProblem("cmd", text, tuple(sorted(no_map))))
    return [*found, *_shared(places, changed)]


def _single(binding: Binding, chords, target: str, changed: bool) -> Iterator[KeyProblem]:
    name = f"{binding.raw} ({binding.action})"
    for chord in chords:
        text = chord.text()
        if text in _SYSTEM[target]:
            yield KeyProblem("reserved", f"{name}: {target} uses {text}", (binding.id,))
        if binding.tool == "claude" and text in CLAUDE_RESERVED:
            yield KeyProblem("reserved", f"{name}: Claude Code keeps {text}", (binding.id,))
        elif changed and chord.modifiers == {"ctrl"} and chord.key in CONTROL:
            message = f"{name} becomes {text}, which {CONTROL[chord.key]}"
            yield KeyProblem("control", message, (binding.id,))
        if target == "windows" and {"ctrl", "alt"} <= chord.modifiers and len(chord.key) == 1:
            message = f"{name}: Ctrl+Alt is AltGr on many keyboards and types a character"
            yield KeyProblem("altgr", message, (binding.id,))


def _shared(places: Mapping, changed: set[Binding]) -> Iterator[KeyProblem]:
    seen = set()
    for (section, keys), users in places.items():
        others = places.get(("global", keys), []) if section != "global" else []
        if len({b.action for b in users}) > 1:
            kind, group = "collision", users
        elif others and changed & {*users, *others}:
            kind, group = "overlap", [*users, *others]
        else:
            continue
        ids = tuple(sorted({b.id for b in group}))
        if ids not in seen and changed & set(group):
            seen.add(ids)
            text = " ".join(c.text() for c in keys)
            names = " and ".join(sorted({f"{b.raw} ({b.action})" for b in group}))
            yield KeyProblem(kind, f"{names} both become {text}", ids)


def propose(bindings: list[Binding], target: str) -> KeyMap:
    """A map without collisions, reserved keys, or control letters.

    A binding with no free key is left out.
    """
    tool = bindings[0].tool if bindings else "claude"
    taken = {(b.section, keys) for b in bindings if not b.uses("cmd") for keys in expand(b.chords)}
    sections = {b.section for b in bindings}
    keys: dict[str, str] = {}
    for binding in bindings:
        if not binding.uses("cmd"):
            continue
        keys[binding.id] = ""
        for new in ("ctrl", "ctrl+shift", "ctrl+alt", "alt+shift", "ctrl+alt+shift"):
            chords = tuple(_change(c, {"cmd": new}) for c in binding.chords)
            # A more specific section hides the global one, so a new key must be free in both.
            areas = sections if binding.section == "global" else {binding.section, "global"}
            spots = {(area, k) for area in areas for k in expand(chords)}
            lost = new != "ctrl" and any(
                set(new.split("+")) & c.modifiers for c in binding.chords if "cmd" in c.modifiers
            )
            if lost or spots & taken or list(_single(binding, chords, target, True)):
                continue
            taken |= {(binding.section, k) for k in expand(chords)}
            keys[binding.id] = " ".join(c.text(SEPARATOR[tool]) for c in chords)
            break
    return KeyMap(tool, target, {}, keys)


def map_data(
    tool: str, data: Mapping, target: str, keymap: KeyMap | None
) -> tuple[dict, list[str]]:
    """The key data for a target system, and the bindings that it does not get."""
    skipped: list[str] = []

    def new_key(section: str, raw: Any) -> str | None:
        if not isinstance(raw, str) or not raw.strip():
            return raw
        binding = Binding(tool, section, raw, parse_keys(raw, tool), "")
        chords = binding.chords if target == "macos" else translate(binding, keymap)
        if chords is None:
            skipped.append(binding.id)
            return None
        if chords == binding.chords:
            return raw
        return " ".join(c.text(SEPARATOR[tool]) for c in chords)

    def table(section: str, bindings: Mapping) -> dict:
        pairs = ((new_key(section, raw), action) for raw, action in bindings.items())
        return {raw: action for raw, action in pairs if raw is not None}

    result = dict(data)
    if tool == "herdr-app":
        result = {s: table(s, b) if isinstance(b, Mapping) else b for s, b in data.items()}
    elif tool == "claude":
        result["bindings"] = [
            {**block, "bindings": table(str(block.get("context", "Global")), block["bindings"])}
            for block in data.get("bindings", [])
        ]
    else:
        result["keys"] = _herdr_keys(data.get("keys", {}), new_key)
    return result, skipped


def _herdr_keys(keys: Mapping, new_key) -> dict:
    result: dict[str, Any] = {}
    for name, value in keys.items():
        section = "navigate" if name.startswith("navigate_") else "keys"
        if name == "command":
            entries = [(new_key("keys", e.get("key")), e) for e in value]
            result[name] = [{**e, "key": key} for key, e in entries if key is not None]
        elif name == "indexed":
            pairs = {a: new_key("keys", f"{m}+1..9") if m else m for a, m in value.items()}
            result[name] = {a: m.removesuffix("+1..9") for a, m in pairs.items() if m is not None}
        elif isinstance(value, list):
            result[name] = [k for k in (new_key(section, raw) for raw in value) if k is not None]
        else:
            key = new_key(section, value)
            if key is not None:
                result[name] = key
        # An empty value here would switch the default binding of Herdr off.
        if value and name in result and not result[name]:
            del result[name]
    return result
