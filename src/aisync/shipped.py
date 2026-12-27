"""Files that the Herdr app shipped. The program contains a copy of each default file."""

import json
import mmap
import re
from collections.abc import Mapping
from pathlib import Path

from .machine import Machine

SMALLEST = 32  # a shorter file could occur in the program by chance


class Shipped:
    def __init__(self, machine: Machine):
        found = machine.which("herdr-app")
        self.program = Path(found).resolve() if found else None

    def contains(self, file: Path) -> bool | None:
        """True if the file has no change. None if the program is not available."""
        try:
            content = file.read_bytes()
            if self.program is None or len(content) < SMALLEST:
                return None
            with self.program.open("rb") as stream, _map(stream) as data:
                return data.find(content) >= 0
        except (OSError, ValueError):
            return None

    def default_keys(self, live: Mapping) -> dict | None:
        """The default keys that are closest to the live keys.

        The program holds the defaults of some earlier versions too.
        """
        if self.program is None:
            return None
        best, score = None, 0
        try:
            with self.program.open("rb") as stream, _map(stream) as data:
                for match in re.finditer(rb'\{\s*"global"\s*:\s*\{', data):
                    keys = _object(data[match.start() : match.start() + 20_000])
                    same = _common(keys, live) if keys else 0
                    if same > score:
                        best, score = keys, same
        except (OSError, ValueError):
            return None
        return best


def _map(stream) -> mmap.mmap:
    return mmap.mmap(stream.fileno(), 0, access=mmap.ACCESS_READ)


def _object(data: bytes) -> dict | None:
    try:
        value, _ = json.JSONDecoder().raw_decode(data.decode("utf-8", "ignore"))
    except json.JSONDecodeError:
        return None
    return value if all(isinstance(v, dict) for v in value.values()) else None


def _common(first: Mapping, second: Mapping) -> int:
    pairs = ((s, k, v) for s, table in first.items() for k, v in table.items())
    return sum(
        1 for s, k, v in pairs if isinstance(second.get(s), Mapping) and second[s].get(k) == v
    )


def key_difference(default: Mapping, live: Mapping) -> dict:
    """Only the changes of the user. The defaults of the target stay as they are."""
    result: dict = {"set": {}, "remove": {}}
    for section in dict.fromkeys((*default, *live)):
        old, new = default.get(section, {}), live.get(section, {})
        added = {k: v for k, v in new.items() if k not in old or old[k] != v}
        removed = [k for k in old if k not in new]
        if added:
            result["set"][section] = added
        if removed:
            result["remove"][section] = removed
    return result


def apply_difference(keys: Mapping, difference: Mapping) -> dict:
    result = {section: dict(table) for section, table in keys.items()}
    for section, names in difference.get("remove", {}).items():
        for name in names:
            result.get(section, {}).pop(name, None)
    for section, table in difference.get("set", {}).items():
        result.setdefault(section, {}).update(table)
    return result
