"""Stored decisions, variables, and machine profiles.

`aisync.toml` in the portable repository holds decisions that each machine uses.
`machine.toml` in the state folder holds everything that can name an account, a client, or
this machine. A decision goes to the portable file only if its content is safe there.
"""

import hashlib
import re
import tomllib
from collections.abc import Mapping
from dataclasses import asdict, dataclass, field, fields, replace
from pathlib import Path

import tomlkit

from .keys import KeyMap
from .machine import Machine
from .model import Item, SyncClass
from .private import write_private
from .state import Address, State
from .variables import check_name, check_value

FORMAT = 1
SYNCED = {"portable": "synced.json", "private": "synced-private.json"}
LOCAL_CLASSES = set(SyncClass) - {SyncClass.SYNC}
# These findings protect one machine, so another machine cannot accept them.
LOCAL_CHECKS = {"secret", "marker", "machine-value", "private-host"}
WAITS = "another machine syncs it. Decide for this machine: aisync resolve"
NAMED = "it was here before a pull that can name it. Decide for this machine: aisync resolve"
# A shared folder is only a proposal, and it can reach a command line.
_SHARED_FOLDER = re.compile(r"~(/[\w@+ -][\w.@+ -]*)*")


YOUR_CHOICE = "your choice"


LOCAL = "machine.toml"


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


@dataclass(frozen=True)
class Connection:
    """The repository that this machine uses. Without an account, it is read-only."""

    url: str
    account: str = ""
    id: int = 0
    name: str = ""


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
    opted: Rules = field(default_factory=Rules)  # rules in the private repository
    connections: dict[str, Connection] = field(default_factory=dict)
    machine_id: str = ""
    markers: list[str] = field(default_factory=list)
    # Items that stay local by default, and that this machine agreed to sync.
    confirmed: set[tuple[str, tuple[str, ...]]] = field(default_factory=set)
    # Files of this machine that sync only because a pull brought a setting that names them.
    named: set[str] = field(default_factory=set)
    met_again: list[Address] = field(default_factory=list)
    guest: bool = False  # only `aisync remove` ends guest mode
    seen: list[bytes] | None = field(default=None, repr=False, compare=False)  # the files on disk

    @property
    def portable(self) -> Path:
        return self.folder / "portable"

    @property
    def private(self) -> Path:
        return self.folder / "private"

    @classmethod
    def open(cls, machine: Machine) -> "Store":
        store = cls(state_folder(machine))
        store.seen = store._on_disk()
        shared, opted = (_read(f / "aisync.toml") for f in (store.portable, store.private))
        _check_format(shared)
        _check_format(opted)
        local = _read(store.folder / LOCAL)
        store.shared, store.local = Rules.read(shared), Rules.read(local)
        store.opted = Rules.read(opted)
        try:
            tables = local.get("connection", {}).items()
            store.connections = {kind: Connection(**c) for kind, c in tables}
        except TypeError:
            raise StoreError("machine.toml has a connection that is not valid") from None
        store.machine_id = local.get("id", "")
        store.markers = list(local.get("markers", []))
        store.confirmed = {
            (r.get("item", ""), tuple(r.get("key", ()))) for r in local.get("confirmed", [])
        }
        store.named = {str(name) for name in local.get("named", [])}
        store.guest = bool(local.get("guest", False))
        return store

    def _on_disk(self) -> list[bytes]:
        files = (f / "aisync.toml" for f in (self.portable, self.private))
        return [f.read_bytes() if f.is_file() else b"" for f in (*files, self.folder / LOCAL)]

    def refresh(self, machine: Machine) -> None:
        """Read the files again if another run changed them after this store read them."""
        if self.seen is None or self.seen == self._on_disk():
            return
        fresh, guest = Store.open(machine), self.guest
        for each in fields(self):
            setattr(self, each.name, getattr(fresh, each.name))
        if guest and not self.guest:  # a dry run does not save guest mode
            self.guest, self.local.roles = True, []

    def save(self) -> None:
        write_private(self.portable / "aisync.toml", self.rules_text(self.shared))
        if self.opted != Rules() or self.private.is_dir():
            write_private(self.private / "aisync.toml", self.rules_text(self.opted, "private"))
        filled = {kind: _filled(c) for kind, c in self.connections.items()}
        connections = {"connection": filled}
        confirmed = [{"item": i, "key": list(k)} for i, k in sorted(self.confirmed)]
        head = {"id": self.machine_id, "markers": self.markers, "confirmed": confirmed}
        head["named"] = sorted(self.named)
        if self.guest:  # nothing here can name an account, a client, or a repository
            head, connections = {"guest": True}, {}
        _write(
            self.folder / LOCAL,
            head | self.local.tables() | connections,
        )
        self._meet_again()
        self.seen = self._on_disk()

    def _meet_again(self) -> None:
        """An item that syncs again has no last version. If the repository does not have it
        now, that is no deletion of this item."""
        for file in (self.folder / name for name in SYNCED.values() if self.met_again):
            if file.is_file():
                base = State.load(file.read_bytes())
                for address in self.met_again:
                    base.take(State(), address)
                write_private(file, base.dump())
        self.met_again = []

    @staticmethod
    def join(here: Rules, base: bytes, remote: bytes) -> Rules:
        """Join the rules of this machine with those of a repository. A new answer here wins."""
        texts = (_parse(base, "the last rules"), _parse(remote, "aisync.toml in the repository"))
        _check_format(texts[1])
        old, there = (Rules.read(t).keyed() for t in texts)
        result = {}
        for table, rows in here.keyed().items():
            merged = {}
            for name in dict.fromkeys((*there[table], *rows)):
                local, before = rows.get(name), old[table].get(name)
                row = there[table].get(name) if local == before else local
                if row is not None:
                    merged[name] = row
            result[table] = merged
        return Rules.from_keyed(result)

    @staticmethod
    def rules_text(rules: Rules, kind: str = "portable") -> bytes:
        return _dump({"format": FORMAT, "kind": kind} | rules.tables())

    def variables(self) -> dict[str, str]:
        """The value of this machine wins over the shared default."""
        shared = {
            name: value if _SHARED_FOLDER.fullmatch(value) else ""
            for name, value in self.shared.variables.items()
        }
        return shared | self.local.variables

    def set_variable(self, name: str, value: str) -> None:
        """Other machines learn the name. They get the value only if it is below home."""
        check_name(name)
        check_value(name, value)
        if value.startswith("~/"):
            self.shared.variables.setdefault(name, value)
        else:
            self.shared.variables.setdefault(name, "")
        self.local.variables[name] = value

    def accepts(self, decision: Decision) -> bool:
        if decision in self.local.accepted:
            return True
        return decision.check not in LOCAL_CHECKS and decision in self.shared.accepted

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
        if cls is SyncClass.SYNC and item.cls is SyncClass.NEVER and item.note != YOUR_CHOICE:
            raise StoreError("this item holds state of the tool, so it never syncs")
        if role and role not in (*self.shared.roles, *self.local.roles, *self.opted.roles):
            raise StoreError(f"unknown role: {role}")
        if cls is SyncClass.SYNC and item.cls is not SyncClass.SYNC:
            self.met_again.append((item.file, item.key))
        if item.note == NAMED and cls is SyncClass.SYNC:
            self.named.discard(item.file)
            return
        if item.note == WAITS:
            # The rule belongs to another machine, so this answer does not change it.
            if cls is SyncClass.SYNC:
                self.confirmed.add((item.file, item.key))
            else:
                self.local.choices.append(Choice(item.file, item.key, cls))
            return
        self._forget(item)
        rules = self.local if cls in LOCAL_CLASSES else self.shared
        rules.choices.append(Choice(item.file, item.key, cls, role, systems))
        if cls is SyncClass.SYNC:
            self.confirmed.add((item.file, item.key))
            return
        # The rules in the repository must not name an item that stays here.
        self.shared.accepted = [
            d
            for d in self.shared.accepted
            if (d.item, d.key[: len(item.key)]) != (item.file, item.key)
        ]

    def profiles(self) -> list["Profile"]:
        """The other machines of the user. The private repository lists them."""
        files = sorted((self.private / "machines").glob("*.toml"))
        return [p for p in map(Profile.load, files) if p.id != self.machine_id]

    def _forget(self, item: Item) -> None:
        self.named.discard(item.file)
        self.confirmed.discard((item.file, item.key))
        for rules in (self.shared, self.local, self.opted):
            rules.choices = [c for c in rules.choices if (c.item, c.key) != (item.file, item.key)]

    def add_role(self, role: str) -> None:
        """This machine gets the items of the role."""
        if not re.fullmatch(r"[a-z0-9][a-z0-9-]{0,30}", role):
            raise StoreError("a role needs lowercase letters, digits, and hyphens")
        if role not in self.local.roles:
            self.local.roles.append(role)

    def opt_in(self, item: Item, role: str) -> None:
        """Send one account item to the private repository, for machines with the role."""
        if item.locked or item.cls is SyncClass.NEVER:
            raise StoreError("this item can hold credentials or state, so it never syncs")
        if item.cls is SyncClass.SYNC and not item.private:
            raise StoreError("this item syncs already")
        if item.key[:1] == ("hooks",):
            raise StoreError("one hook has no fixed name, so it cannot be opted in")
        if item.key[:1] == ("projects",):
            raise StoreError("an MCP server of one project cannot be opted in")
        self.add_role(role)
        if role not in self.opted.roles:
            self.opted.roles.append(role)
        self._forget(item)
        self.opted.choices.append(Choice(item.file, item.key, SyncClass.SYNC, role))
        self.confirmed.add((item.file, item.key))

    def apply(self, items: list[Item]) -> list[Item]:
        """Put the choices of the user on the inventory. A local choice wins.

        A rule from a repository cannot make an item sync that stays local by default. This
        machine must confirm it first.
        """
        choices = {
            (c.item, c.key): c
            for rules in (self.shared, self.opted, self.local)
            for c in rules.choices
        }
        opted = {(c.item, c.key) for c in self.opted.choices}
        result = []
        for item in items:
            choice = choices.get((item.file, item.key))
            if choice is None and item.key[:1] in (("enabledPlugins",), ("pluginConfigs",)):
                # A plugin follows the decision about its marketplace.
                market = item.key[1].rpartition("@")[2]
                choice = choices.get((item.file, ("extraKnownMarketplaces", market)))
            if choice and choice.cls is SyncClass.SYNC and item.cls is SyncClass.NEVER:
                choice = None
            if choice and self._waits(item, choice):
                item = replace(item, cls=SyncClass.ASK, note=WAITS)
            elif not choice and item.cls is SyncClass.SYNC and item.file in self.named:
                item = replace(item, cls=SyncClass.ASK, note=NAMED)
            elif choice and not item.locked:
                item = replace(
                    item,
                    cls=choice.cls,
                    role=choice.role,
                    systems=choice.systems,
                    note=YOUR_CHOICE,
                    private=(choice.item, choice.key) in opted and choice.cls is SyncClass.SYNC,
                )
            result.append(item)
        return _with_owner(result)

    def _waits(self, item: Item, choice: Choice) -> bool:
        if self.guest or choice.cls is not SyncClass.SYNC or item.cls is SyncClass.SYNC:
            return False  # nothing leaves a guest machine, so there is no question
        return not {(choice.item, choice.key), (item.file, item.key)} & self.confirmed


def _with_owner(items: list[Item]) -> list[Item]:
    """A setting for a self-made plugin or a skill names it, so it has the same class."""
    owners = {i.file: i for i in items if not i.key}
    folders = {"aisync": "claude/@plugins/", "skills-dir": "claude/skills/"}
    result = []
    for item in items:
        if item.key[:1] in (("enabledPlugins",), ("pluginConfigs",)):
            name, _, market = item.key[1].rpartition("@")
            owner = owners.get(folders.get(market, "") + name)
            if owner and owner.cls is not SyncClass.SYNC and item.cls is SyncClass.SYNC:
                item = replace(item, cls=owner.cls, note=owner.note)
            elif owner and owner.private:
                item = replace(item, private=True)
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


def _check_format(data: Mapping) -> None:
    if data.get("format", FORMAT) > FORMAT:
        raise StoreError(
            "the repository needs a newer version of aisync. "
            "Run: uv tool upgrade ai-tools-backup-sync"
        )


def rules_kind(content: bytes) -> str:
    return str(_parse(content, "aisync.toml in the repository").get("kind", "portable"))


def _filled(connection: Connection) -> dict:
    return {k: v for k, v in asdict(connection).items() if v}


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
    missing: tuple[str, ...] = ()  # common programs that the machine does not have

    @classmethod
    def load(cls, file: Path) -> "Profile":
        data = _read(file)
        try:
            return cls(
                data["id"],
                data["os"],
                tuple(data.get("roles", ())),
                dict(data.get("tools", {})),
                tuple(data.get("missing", ())),
            )
        except KeyError as error:
            raise StoreError(f"{file.name} has no value for {error}") from None

    def text(self) -> bytes:
        return _dump(
            {
                "id": self.id,
                "os": self.os,
                "roles": list(self.roles),
                "missing": list(self.missing),
                "tools": dict(self.tools),
            }
        )
