"""Shared types. An Item never holds a configuration value, only its location."""

from dataclasses import asdict, dataclass
from enum import StrEnum


def counted(number: int, noun: str) -> str:
    return f"{number} {noun}" if number == 1 else f"{number} {noun}s"


class SyncClass(StrEnum):
    SYNC = "sync"
    MACHINE = "machine"
    ACCOUNT = "account"
    ASK = "ask"
    REINSTALL = "reinstall"
    NEVER = "never"


@dataclass(frozen=True)
class Item:
    tool: str
    path: str  # relative to the tool folder, with forward slashes, or absolute if outside
    cls: SyncClass
    group: str = "settings"
    key: tuple[str, ...] = ()  # key path in a JSON or TOML file, empty for a whole file
    note: str = ""
    executable: bool = False  # runs code on the target, so a pull needs approval
    link_target: str = ""
    install: str = ""  # command that installs a `reinstall` item
    role: str = ""  # only machines with this role get the item
    systems: tuple[str, ...] = ()  # only these operating systems get the item
    locked: bool = False  # can hold credentials, so the class cannot change
    error: str = ""  # the file does not parse
    private: bool = False  # the user opted in, so it goes to the private repository

    @property
    def file(self) -> str:
        return f"{self.tool}/{self.path}"

    @property
    def place(self) -> str:
        return " > ".join((self.file, *self.key))

    def to_dict(self) -> dict:
        return {k: v for k, v in asdict(self).items() if v not in ("", (), False)}
