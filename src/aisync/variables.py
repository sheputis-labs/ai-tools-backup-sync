"""Path variables: portable text in the repository, real paths in live files.

Token forms:

- `${aisync:projects}`: the value of the variable.
- `${aisync:projects:real}`: the value with symlinks resolved. A file can hold this spelling.
- `${aisync:back:home/.claude/x}`: a path that had backslashes on Windows. It gets
  backslashes on Windows and forward slashes elsewhere.
- `${aisync:secret:NAME}`: a secret. This module leaves it as it is.
- `${aisync:escape}`: the literal text `${aisync:`.
"""

import os
import re
from collections.abc import Mapping
from typing import Any

from .adapter import load_adapter
from .machine import Machine

PREFIX = "${aisync:"
_TOKEN = re.compile(r"\$\{aisync:([^{}]*)\}")
_NAME = re.compile(r"[a-z][a-z0-9_]*")
RESERVED = {"escape", "back", "secret", "real"}
BUILT_IN = {
    "home": "",
    "claude_home": "claude",
    "herdr_home": "herdr",
    "herdr_app_home": "herdr-app",
}


class VariableError(ValueError):
    pass


class MissingVariables(VariableError):
    def __init__(self, names: set[str]):
        self.names = sorted(names)
        super().__init__("no value on this machine for: " + ", ".join(self.names))


def check_name(name: str) -> None:
    if not _NAME.fullmatch(name) or name in RESERVED or name in BUILT_IN:
        raise VariableError(f"not a valid variable name: {name}")


def check_value(name: str, value: str) -> None:
    """A folder becomes a part of commands, so it must not end a quoted text."""
    if re.search(r"[\"'`$;&|<>*?\x00-\x1f\x7f]", value) or not value.isprintable():
        raise VariableError(f"the folder for {name} has a character that a shell can run")


class Variables:
    def __init__(self, values: Mapping[str, str], *, windows: bool = False):
        self.windows = windows
        self.values = {n: self._clean(n, v) for n, v in values.items()}
        self.real = {n: self._real(v) for n, v in self.values.items()}
        self._forms: dict[str, str] = {}
        self._back: dict[str, str] = {}
        for name, value in self.values.items():
            self._forms.setdefault(value, f"{PREFIX}{name}}}")
            if windows:
                self._back.setdefault(value.replace("/", "\\"), name)
        for name, value in self.real.items():
            self._forms.setdefault(value, f"{PREFIX}{name}:real}}")
        self._pattern = self._compile()

    @classmethod
    def of(cls, machine: Machine, extra: Mapping[str, str] | None = None) -> "Variables":
        """Built-in variables, and the values that this machine uses for the others."""
        values = {
            name: str(load_adapter(tool).folder(machine) if tool else machine.home)
            for name, tool in BUILT_IN.items()
        }
        for name, value in (extra or {}).items():
            check_name(name)
            check_value(name, value)
            values[name] = str(machine.expand(value))
        return cls(values, windows=machine.os == "windows")

    def _slashes(self, value: str) -> str:
        return value.replace("\\", "/") if self.windows or os.name == "nt" else value

    def _real(self, value: str) -> str:
        if os.name == "nt" and value.startswith("/"):
            return value  # not a path of this system, and Windows would add a drive
        return self._slashes(os.path.realpath(value))

    def _clean(self, name: str, value: str) -> str:
        value = self._slashes(value).rstrip("/")
        if not re.match(r"(/|[A-Za-z]:/)[^/]", value):
            raise VariableError(f"{name} must be an absolute path below the top folder")
        return value

    def _compile(self) -> re.Pattern[str]:
        def longest_first(texts: Mapping[str, str]) -> str:
            return "|".join(re.escape(t) for t in sorted(texts, key=len, reverse=True))

        start, end = r"(?<![\w.~-])", r"(?![\w-]|\.\w)"
        pattern = (
            rf"(?P<escape>{re.escape(PREFIX)})|{start}(?P<path>{longest_first(self._forms)}){end}"
        )
        if self._back:
            rest = r"(?P<rest>(?:\\[\w.@+-]*[\w@+-])*)"
            pattern += rf"|{start}(?P<back>{longest_first(self._back)}){end}{rest}"
        return re.compile(pattern)

    def capture(self, text: str) -> str:
        def token(match: re.Match[str]) -> str:
            if match["escape"]:
                return f"{PREFIX}escape}}"
            if match["path"]:
                return self._forms[match["path"]]
            rest = match["rest"].replace("\\", "/")
            return f"{PREFIX}back:{self._back[match['back']]}{rest}}}"

        return self._pattern.sub(token, text)

    def render(self, text: str, secrets: Mapping[str, str] | None = None) -> str:
        """One pass, so a rendered value is never read as a token again."""
        missing: set[str] = set()

        def value(match: re.Match[str]) -> str:
            body = match[1]
            if body == "escape":
                return PREFIX
            if body.startswith("secret:"):
                return (secrets or {}).get(body[7:], match[0])
            if body.startswith("back:"):
                name, slash, rest = body[5:].partition("/")
                if name in self.values:
                    path = self.values[name] + slash + rest
                    return path.replace("/", "\\") if self.windows else path
            else:
                name, _, form = body.partition(":")
                source = {"": self.values, "real": self.real}.get(form, {})
                if name in source:
                    return source[name]
            missing.add(name)
            return match[0]

        result = _TOKEN.sub(value, text)
        if missing:
            raise MissingVariables(missing)
        return result


def without_tokens(text: str) -> str:
    """Portable text for a scan. Each token becomes a mark that is not a path."""

    def mark(match: re.Match[str]) -> str:
        rest = match[1].partition("/")[2] if match[1].startswith("back:") else ""
        return "\N{REPLACEMENT CHARACTER}" + (f"/{rest}" if rest else "")

    return _TOKEN.sub(mark, text)


def map_strings(value: Any, change) -> Any:
    """Apply `change` to each string in JSON or TOML data, keys included."""
    if isinstance(value, str):
        return change(str(value))
    if isinstance(value, Mapping):
        return {change(str(k)): map_strings(v, change) for k, v in value.items()}
    if isinstance(value, list):
        return [map_strings(v, change) for v in value]
    return value
