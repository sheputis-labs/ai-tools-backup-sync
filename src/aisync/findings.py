"""The result of the analysis."""

from dataclasses import dataclass, field
from enum import StrEnum

from .model import Item
from .store import Decision, fingerprint

SYSTEMS = ("macos", "linux", "windows")


class Severity(StrEnum):
    BLOCK = "block"
    WARN = "warn"
    INFO = "info"


@dataclass(frozen=True)
class Finding:
    check: str
    severity: Severity
    item: Item
    message: str
    evidence: str = field(repr=False)  # stays out of output, because it can be sensitive
    where: str = ""  # file in the item, or key below the item
    line: int = 0
    targets: tuple[str, ...] = ()  # empty means each system
    proposal: str = ""
    private: bool = False  # a decision about it stays on this machine
    secret_name: str = ""  # the placeholder that the analysis proposes

    @property
    def decision(self) -> Decision:
        return Decision(self.item.file, self.item.key, self.check, fingerprint(self.evidence))

    @property
    def place(self) -> str:
        text = self.item.place
        if self.where:
            text += f" : {self.where}"
        return f"{text}, line {self.line}" if self.line else text

    def to_dict(self) -> dict:
        return {
            "check": self.check,
            "severity": self.severity.value,
            "item": self.item.file,
            "key": list(self.item.key),
            "where": self.where,
            "line": self.line,
            "targets": list(self.targets or SYSTEMS),
            "message": self.message,
            "proposal": self.proposal,
        }
