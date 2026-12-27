"""Stored decisions, variables, and machine profiles.

`aisync.toml` in the portable repository holds decisions that each machine uses.
`machine.toml` in the state folder holds everything that can name an account, a client, or
this machine. A decision goes to the portable file only if its content is safe there.
"""

import hashlib
import tomllib
from collections.abc import Mapping
from dataclasses import dataclass, field, replace
from pathlib import Path

import tomlkit

from .keys import KeyMap
from .machine import Machine
from .model import Item, SyncClass
from .private import write_private
from .variables import check_name

FORMAT = 1
LOCAL_CLASSES = {SyncClass.MACHINE, SyncClass.ACCOUNT, SyncClass.NEVER, SyncClass.ASK}


class StoreError(ValueError):
    pass


def fingerprint(text: str) -> str:
    return hashlib.sha256(text.encode()).hexdigest()[:16]


@dataclass(frozen=True)
class Decision:
    """Accepts one finding. New content has another fingerprint, so the finding returns."""

    item: str
    key: tuple[str, ...]
    check: str
    evidence: str


@dataclass(frozen=True)
class Choice:
    """The class that the user picked for one item."""

    item: str
    key: tuple[str, ...]
    cls: SyncClass
    role: str = ""
    systems: tuple[str, ...] = ()


@dataclass
class Rules:
    variables: dict[str, str] = field(default_factory=dict)
    roles: list[str] = field(default_factory=list)
    accepted: list[Decision] = field(default_factory=list)
    choices: list[Choice] = field(default_factory=list)
    keymaps: list[KeyMap] = field(default_factory=list)

    @classmethod
    def read(cls, data: Mapping) -> "Rules":
        try:
            return cls(
                dict(data.get("variables", {})),
                list(data.get("roles", [])),
                [
                    Decision(r["item"], tuple(r.get("key", ())), r["check"], r["evidence"])
                    for r in data.get("accept", [])
                ],
                [
                    Choice(
                        r["item"],
                        tuple(r.get("key", ())),
                        SyncClass(r["class"]),
                        r.get("role", ""),
                        tuple(r.get("systems", ())),
                    )
                    for r in data.get("class", [])
                ],
                [
                    KeyMap(
                        r["tool"],
                        r["system"],
                        dict(r.get("modifiers", {})),
                        dict(r.get("keys", {})),
                    )
                    for r in data.get("keymap", [])
                ],
            )
        except (KeyError, TypeError, ValueError, AttributeError) as error:
            raise StoreError(f"a rule is not valid: {error}") from None

    def keyed(self) -> dict[str, dict]:
        """Each rule with a name, so that two versions can merge."""
        return {
            "variables": dict(self.variables),
            "roles": {r: r for r in self.roles},
            "accepted": {d: d for d in self.accepted},
            "choices": {(c.item, c.key): c for c in self.choices},
            "keymaps": {(m.tool, m.system): m for m in self.keymaps},
        }

    @classmethod
    def from_keyed(cls, tables: Mapping[str, dict]) -> "Rules":
        lists = {n: list(tables[n].values()) for n in ("roles", "accepted", "choices", "keymaps")}
        return cls(variables=dict(tables["variables"]), **lists)

    def tables(self) -> dict:
        accepted = [
            {"item": d.item, "key": list(d.key), "check": d.check, "evidence": d.evidence}
            for d in self.accepted
        ]
        choices = [
            {"item": c.item, "key": list(c.key), "class": c.cls.value}
            | ({"role": c.role} if c.role else {})
            | ({"systems": list(c.systems)} if c.systems else {})
            for c in self.choices
        ]
        return {
            "roles": self.roles,
            "variables": self.variables,
            "accept": accepted,
            "class": choices,
            "keymap": [
                {
                    "tool": m.tool,
                    "system": m.system,
                    "modifiers": dict(m.modifiers),
                    "keys": dict(m.keys),
                }
                for m in self.keymaps
            ],
        }


@dataclass
class Store:
    folder: Path
    shared: Rules = field(default_factory=Rules)
    local: Rules = field(default_factory=Rules)
    machine_id: str = ""
    markers: list[str] = field(default_factory=list)

    @property
    def portable(self) -> Path:
        return self.folder / "portable"

    @property
    def private(self) -> Path:
        return self.folder / "private"

    @classmethod
    def open(cls, machine: Machine) -> "Store":
        store = cls(state_folder(machine))
        shared = _read(store.portable / "aisync.toml")
        if shared.get("format", FORMAT) > FORMAT:
            raise StoreError("the repository needs a newer version of aisync")
        local = _read(store.folder / "machine.toml")
        store.shared, store.local = Rules.read(shared), Rules.read(local)
        store.machine_id = local.get("id", "")
        store.markers = list(local.get("markers", []))
        return store

    def save(self) -> None:
        write_private(self.portable / "aisync.toml", self.shared_text())
        head = {"id": self.machine_id, "markers": self.markers}
        _write(self.folder / "machine.toml", head | self.local.tables())

    def merge_shared(self, base: bytes, remote: bytes) -> None:
        """Join the shared rules with those of the repository. A new local answer wins."""
        texts = (_parse(base, "the last rules"), _parse(remote, "aisync.toml in the repository"))
        if texts[1].get("format", FORMAT) > FORMAT:
            raise StoreError("the repository needs a newer version of aisync")
        old, there = (Rules.read(t).keyed() for t in texts)
        here = self.shared.keyed()
        result = {}
        for table, rows in here.items():
            merged = {}
            for name in dict.fromkeys((*there[table], *rows)):
                local, before = rows.get(name), old[table].get(name)
                row = there[table].get(name) if local == before else local
                if row is not None:
                    merged[name] = row
            result[table] = merged
        self.shared = Rules.from_keyed(result)

    def shared_text(self) -> bytes:
        return _dump({"format": FORMAT} | self.shared.tables())

    def variables(self) -> dict[str, str]:
        """The value of this machine wins over the shared default."""
        return self.shared.variables | self.local.variables

    def set_variable(self, name: str, value: str) -> None:
        """Other machines learn the name. They get the value only if it is below home."""
        check_name(name)
        if value.startswith("~/"):
            self.shared.variables.setdefault(name, value)
        else:
            self.shared.variables.setdefault(name, "")
        self.local.variables[name] = value

    def accepts(self, decision: Decision) -> bool:
        return decision in self.shared.accepted or decision in self.local.accepted

    def accept(self, decision: Decision, *, shared: bool) -> None:
        if not self.accepts(decision):
            (self.shared if shared else self.local).accepted.append(decision)

    def keymap(self, tool: str, system: str) -> KeyMap | None:
        maps = (m for m in self.shared.keymaps if (m.tool, m.system) == (tool, system))
        return next(maps, None)

    def confirm(self, keymap: KeyMap) -> None:
        """Confirm a key map. New keys join the map that exists."""
        old = self.keymap(keymap.tool, keymap.system)
        if old:
            self.shared.keymaps.remove(old)
            keymap = replace(keymap, modifiers=old.modifiers, keys={**old.keys, **keymap.keys})
        self.shared.keymaps.append(keymap)

    def choose(
        self, item: Item, cls: SyncClass, role: str = "", systems: tuple[str, ...] = ()
    ) -> None:
        if item.locked:
            raise StoreError("this item can hold credentials, so its class cannot change")
        if role and role not in (*self.shared.roles, *self.local.roles):
            raise StoreError(f"unknown role: {role}")
        for rules in (self.shared, self.local):
            rules.choices = [c for c in rules.choices if (c.item, c.key) != (item.file, item.key)]
        rules = self.local if cls in LOCAL_CLASSES else self.shared
        rules.choices.append(Choice(item.file, item.key, cls, role, systems))

    def apply(self, items: list[Item]) -> list[Item]:
        """Put the choices of the user on the inventory. A local choice wins."""
        choices = {(c.item, c.key): c for rules in (self.shared, self.local) for c in rules.choices}
        result = []
        for item in items:
            choice = choices.get((item.file, item.key))
            if choice and not item.locked:
                item = replace(
                    item,
                    cls=choice.cls,
                    role=choice.role,
                    systems=choice.systems,
                    note="your choice",
                )
            result.append(item)
        return result


def state_folder(machine: Machine) -> Path:
    if machine.env.get("AISYNC_STATE"):
        return Path(machine.env["AISYNC_STATE"])
    if machine.os == "windows":
        base = machine.env.get("LOCALAPPDATA")
        return (Path(base) if base else machine.home / "AppData" / "Local") / "aisync"
    base = machine.env.get("XDG_STATE_HOME")
    return (Path(base) if base else machine.home / ".local" / "state") / "aisync"


def _read(file: Path) -> dict:
    try:
        return _parse(file.read_bytes(), file.name)
    except FileNotFoundError:
        return {}


def _parse(content: bytes, name: str) -> dict:
    try:
        return tomllib.loads(content.decode("utf-8"))
    except (tomllib.TOMLDecodeError, UnicodeDecodeError):
        raise StoreError(f"{name} is not valid TOML") from None


def _dump(tables: Mapping) -> bytes:
    return tomlkit.dumps({k: v for k, v in tables.items() if v not in ({}, [], "")}).encode()


def _write(file: Path, tables: Mapping) -> None:
    write_private(file, _dump(tables))


@dataclass(frozen=True)
class Profile:
    """What aisync knows about a machine. It goes to the private repository only."""

    id: str
    os: str
    roles: tuple[str, ...] = ()
    tools: Mapping[str, str] = field(default_factory=dict)
    programs: tuple[str, ...] = ()

    @classmethod
    def load(cls, file: Path) -> "Profile":
        data = _read(file)
        try:
            return cls(
                data["id"],
                data["os"],
                tuple(data.get("roles", ())),
                dict(data.get("tools", {})),
                tuple(data.get("programs", ())),
            )
        except KeyError as error:
            raise StoreError(f"{file.name} has no value for {error}") from None

    def save(self, folder: Path) -> None:
        tables = {
            "id": self.id,
            "os": self.os,
            "roles": list(self.roles),
            "programs": list(self.programs),
            "tools": dict(self.tools),
        }
        _write(folder / f"{self.id}.toml", tables)
