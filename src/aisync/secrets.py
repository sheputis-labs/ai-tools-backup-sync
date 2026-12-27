"""Find secrets in items, and replace them with named placeholders.

This module never prints a value. A detected secret shows only its name and its length.
"""

import json
import os
import re
import subprocess
import tempfile
from bisect import bisect_right
from collections.abc import Callable, Iterable, Iterator, Mapping
from dataclasses import dataclass, field
from itertools import pairwise
from typing import Any

from .content import Piece
from .model import Item
from .portable import RoundTripError, line_feeds, same
from .variables import PREFIX, Variables, map_strings

SHORTEST_ANYWHERE = 8  # a shorter value is replaced only at its own place
_NAME = re.compile(
    r"token|secret|passw(?:or)?d|passphrase|api[_-]?key|credential|authorization|private[_-]?key"
    r"|access[_-]?key|encryption|signing|(?:^|[_-])(?:auth|pat|pwd|pass|key|salt|pin)(?:$|[_-])",
    re.I,
)
_TOP_FOLDERS = (
    "Users|home|usr|opt|etc|tmp|var|bin|sbin|private|Library|Applications|System|Volumes|mnt"
    "|srv|root|run|dev|nix|data|app"
)
_HARMLESS_HEADERS = {"accept", "content-type", "user-agent", "accept-language", "cache-control"}
_REFERENCE = re.compile(r"\$(?:\{[^}]*\}|\w+)|%\w+%|\$env:\w+")
_SCHEME = re.compile(r"((?:Bearer|Basic|Token)\s+)(\S.*)", re.I | re.S)
_ARGUMENT = re.compile(
    r"--?[\w-]*(?:token|secret|password|passwd|api-?key|apikey|auth)[\w-]*(?:=|\s+)"
    r"(?P<quote>[\"']?)(?P<value>[^\s\"']+)(?P=quote)",
    re.I,
)
_FLAG = re.compile(r"--?[\w-]*(?:token|secret|password|passwd|api-?key|apikey)[\w-]*", re.I)
_URL_USER = re.compile(r"\b[a-z][\w+.-]*://[^/\s:@\"']*:(?P<value>[^/\s@\"']+)@", re.I)
_URL_QUERY = re.compile(
    r"[?&][\w-]*(?:token|secret|password|key|sig(?:nature)?)=(?P<value>[^&\s\"'#]+)", re.I
)
_TOKEN_NAME = re.compile(r"\$\{aisync:secret:([A-Z][A-Z0-9_]*)\}")


@dataclass(frozen=True)
class Secret:
    name: str
    item: Item
    key: tuple[str, ...]
    value: str = field(repr=False)
    source: str = ""

    @property
    def purpose(self) -> str:
        if self.key[:1] == ("mcpServers",) and len(self.key) > 2:
            return f"{self.key[-1]} of the MCP server {self.key[1]}"
        return " > ".join(self.key) or self.item.path


def masked(value: str) -> str:
    return f"*** ({len(value)} characters)"


def secret_name(key: Iterable[str]) -> str:
    """A name from the place, so that each run gives the same name."""
    parts = [p for p in key if p not in ("mcpServers", "env", "headers", "args") and p]
    text = re.sub(r"[^A-Z0-9]+", "_", "_".join(parts).upper()).strip("_") or "SECRET"
    return text if text[0].isalpha() else f"S_{text}"


def check_secret_name(name: str) -> bool:
    return bool(re.fullmatch(r"[A-Z][A-Z0-9_]*", name))


def _part(value: str) -> str | None:
    """The secret part of a value. None for a reference to a variable of the shell."""
    match = _SCHEME.fullmatch(value)
    value = match[2] if match else value
    return None if not value.strip() or _REFERENCE.fullmatch(value) else value


def _harmless(value: str) -> bool:
    """Values in an MCP environment that are plain settings."""
    if _URL_USER.search(value) or _URL_QUERY.search(value):
        return False
    return bool(
        re.fullmatch(r"(?i)true|false|yes|no|on|off|\d{1,6}|[a-z][a-z.-]{0,11}", value)
        or re.match(r"(?:https?://|~/|\.{1,2}/|[A-Za-z]:[\\/])", value)
        or re.match(rf"/(?:{_TOP_FOLDERS})(?:/|$)", value)
    )


def in_value(piece: Piece) -> Iterator[tuple[str, str]]:
    """Secret values in one structured value, each with the reason."""
    name, value = piece.key[-1], piece.text
    server = "mcpServers" in piece.key
    whole = None
    if server and "headers" in piece.key:
        if name.lower() not in _HARMLESS_HEADERS:
            whole = "MCP header"
    elif server and "env" in piece.key:
        if _NAME.search(name) or not _harmless(value):
            whole = "MCP environment"
    elif _NAME.search(name) and " " not in value.strip() and not re.fullmatch(r"\d{1,7}", value):
        whole = "key name"
    # Settings with a command, for example apiKeyHelper, hold a program and not a value.
    if whole and not (name.lower().endswith("helper") or name == "command"):
        part = _part(value)
        if part:
            yield part, whole
        return
    for pattern in (_ARGUMENT, _URL_USER, _URL_QUERY):
        for match in pattern.finditer(value):
            if not _REFERENCE.fullmatch(match["value"]):
                yield match["value"], "argument or URL"


def in_arguments(pieces: list[Piece]) -> Iterator[tuple[Piece, str, str]]:
    """`["--token", "value"]`: the flag and the value are separate list entries."""
    for first, second in pairwise(pieces):
        listed = first.key[:-1] == second.key[:-1] and first.key[-1].isdigit()
        if listed and _FLAG.fullmatch(first.text) and not second.text.startswith("-"):
            part = _part(second.text)
            if part:
                yield second, part, "argument or URL"


class ScanError(RuntimeError):
    """gitleaks is missing or did not work, so nothing can leave this machine."""


Scanner = Callable[[str], list[tuple[int, str, str]]]


def gitleaks(program: str) -> Scanner:
    """Returns the line, the rule, and the value of each hit. The text stays in memory."""

    def scan(text: str) -> list[tuple[int, str, str]]:
        command = [
            program, "stdin", "--no-banner", "--no-color", "--log-level", "fatal", "--exit-code",
            "0", "--ignore-gitleaks-allow", "--report-format", "json", "--report-path", "-",
        ]  # fmt: skip
        try:
            # An empty folder and environment: no local rule file can switch a check off.
            with tempfile.TemporaryDirectory() as folder:
                result = subprocess.run(
                    command, input=text.encode(), capture_output=True, timeout=60, check=False,
                    cwd=folder, env=_clean_environment(),
                )  # fmt: skip
            hits = json.loads(result.stdout or b"null")
        except (OSError, subprocess.TimeoutExpired, ValueError):
            raise ScanError("gitleaks did not finish") from None
        if result.returncode or not isinstance(hits, list | None):
            raise ScanError("gitleaks reported an error")
        return [(h["StartLine"], h["RuleID"], h["Secret"]) for h in hits or []]

    return scan


def _clean_environment() -> dict[str, str]:
    keep = ("PATH", "SYSTEMROOT", "TEMP", "TMP", "TMPDIR", "HOME", "USERPROFILE")
    return {k: v for k, v in os.environ.items() if k.upper() in keep}


def scan_pieces(pieces: list[Piece], texts: list[str], scan: Scanner) -> Iterator[tuple]:
    """Scan all texts in one run. Returns the piece, the line in it, the rule, and the value."""
    starts, lines = [], 1
    for text in texts:
        starts.append(lines)
        lines += text.count("\n") + 2
    for line, rule, value in scan("\n\n".join(texts)):
        number = bisect_right(starts, line) - 1
        yield pieces[number], line - starts[number] + 1, rule, value


@dataclass
class Placeholders:
    """Secret values of this machine and their names."""

    values: Mapping[str, str] = field(repr=False, default_factory=dict)

    def capture(self, text: str, variables: Variables, *, own: Mapping[str, str] = {}) -> str:
        """Portable text. `own` holds secrets of this place, which can be short."""
        anywhere = {n: v for n, v in self.values.items() if len(v) >= SHORTEST_ANYWHERE}
        names = {value: name for name, value in {**anywhere, **own}.items() if value}
        if not names:
            return variables.capture(text)
        options = "|".join(re.escape(v) for v in sorted(names, key=len, reverse=True))
        parts = re.split(f"({options})", text)  # each second part is a secret
        return "".join(
            f"{PREFIX}secret:{names[part]}}}" if number % 2 else variables.capture(part)
            for number, part in enumerate(parts)
        )

    def render(self, text: str, variables: Variables) -> str:
        """Live text for this machine. A name without a value raises MissingSecrets."""
        missing = needed(text) - set(self.values)
        if missing:
            raise MissingSecrets(missing)
        return variables.render(text, self.values)


class MissingSecrets(ValueError):
    def __init__(self, names: set[str]):
        self.names = sorted(names)
        super().__init__("no value on this machine for: " + ", ".join(self.names))


def needed(text: str) -> set[str]:
    """Names of the secrets that a portable text needs."""
    return set(_TOKEN_NAME.findall(text))


def unique_names(
    found: list[Secret], known: Mapping[str, str], in_use: Iterable[str] = ()
) -> list[Secret]:
    """The same value gets one name. Different values never share a name.

    A stored value keeps its stored name. `in_use` holds stored names whose value is still in
    the configuration, so another value cannot take them.
    """
    by_value = {value: name for name, value in known.items()}
    names = set(in_use)
    result = []
    for secret in sorted(found, key=lambda s: (s.item.file, s.key, s.name)):
        name = by_value.get(secret.value)
        if name is None:
            name, number = secret.name, 2
            while name in names:
                name, number = f"{secret.name}_{number}", number + 1
            names.add(name)
            by_value[secret.value] = name
        result.append(Secret(name, secret.item, secret.key, secret.value, secret.source))
    return result


def capture_piece(
    text: str, variables: Variables, known: Placeholders, own: Mapping[str, str]
) -> str:
    """Portable text of one piece. It must return the same text on this machine."""
    text = line_feeds(text)
    portable = known.capture(text, variables, own=own)
    if Placeholders({**known.values, **own}).render(portable, variables) != text:
        raise RoundTripError("the text does not return in the same form")
    return portable


def capture_item(
    value: Any,
    key: tuple[str, ...],
    variables: Variables,
    known: Placeholders,
    found: Iterable[Secret],
) -> Any:
    """Portable form of a structured value, with a placeholder at the place of each secret."""
    places: dict[tuple[str, ...], dict[str, str]] = {}
    for secret in found:
        places.setdefault(secret.key, {})[secret.name] = secret.value

    def change(value: Any, key: tuple[str, ...]) -> Any:
        if isinstance(value, str):
            return capture_piece(value, variables, known, places.get(key, {}))
        if isinstance(value, Mapping):
            pairs = ((capture_piece(k, variables, known, {}), k, v) for k, v in value.items())
            return {new: change(v, (*key, k)) for new, k, v in pairs}
        if isinstance(value, list):
            return [change(v, (*key, str(n))) for n, v in enumerate(value)]
        return value

    unwrap = getattr(value, "unwrap", None)
    value = unwrap() if unwrap else value
    portable = change(value, key)
    values = {**known.values, **{n: v for own in places.values() for n, v in own.items()}}
    back = map_strings(portable, lambda text: Placeholders(values).render(text, variables))
    if not same(back, map_strings(value, line_feeds)):
        raise RoundTripError("the value does not return in the same form")
    return portable


@dataclass
class Scan:
    """The secrets in all items that a push sends."""

    secrets: list[Secret] = field(default_factory=list)  # each one gets a placeholder
    in_text: list[tuple[Piece, int, str, str]] = field(default_factory=list)  # these block
    portable: list[tuple[Piece, str]] = field(default_factory=list)
    broken: list[tuple[Piece, str]] = field(default_factory=list)
    error: str = ""


def scan_items(
    groups: list[tuple[Item, list[Piece]]],
    variables: Variables,
    known: Placeholders,
    accepted: Callable[[Item, str], bool],
    scan: Scanner | None,
) -> Scan:
    result, found = Scan(), []
    for item, pieces in groups:
        for piece, value, source in _structured(pieces):
            if not accepted(item, value):
                found.append(Secret(secret_name(piece.key), item, piece.key, value, source))
    _capture(result, groups, variables, known, _named(found, groups, known.values))
    stored = [v for v in known.values.values() if len(v) >= SHORTEST_ANYWHERE]
    for piece in (p for _, pieces in groups for p in pieces if p.raw):
        for value in (v for v in stored if v in piece.text):
            line = piece.text.count("\n", 0, piece.text.index(value)) + 1
            result.in_text.append((piece, line, "stored secret", value))
    if scan is None:
        result.error = "gitleaks is not installed"
        return result
    try:
        hits = list(
            scan_pieces([p for p, _ in result.portable], [t for _, t in result.portable], scan)
        )
    except ScanError as error:
        result.error = str(error)
        return result
    more = False
    for piece, line, rule, value in hits:
        if PREFIX[2:] in value or accepted(piece.item, value):
            continue
        if piece.structured and value in piece.text:
            more = True
            found.append(Secret(secret_name(piece.key), piece.item, piece.key, value, rule))
        else:
            result.in_text.append((piece, line, rule, value))
    if more:
        _capture(result, groups, variables, known, _named(found, groups, known.values))
    return result


def _named(found: list[Secret], groups, known: Mapping[str, str]) -> list[Secret]:
    texts = [piece.text for _, pieces in groups for piece in pieces]
    in_use = [name for name, value in known.items() if any(value in text for text in texts)]
    return unique_names(found, known, in_use)


def _structured(pieces: list[Piece]) -> Iterator[tuple[Piece, str, str]]:
    with_key = [p for p in pieces if p.structured]
    for piece in with_key:
        for value, source in in_value(piece):
            yield piece, value, source
    yield from in_arguments(with_key)


def _capture(result: Scan, groups, variables, known, secrets: list[Secret]) -> None:
    result.secrets, result.portable, result.broken = secrets, [], []
    places: dict[tuple[str, tuple[str, ...]], dict[str, str]] = {}
    for secret in secrets:
        places.setdefault((secret.item.file, secret.key), {})[secret.name] = secret.value
    for item, pieces in groups:
        for piece in pieces:
            if piece.raw:
                result.portable.append((piece, piece.text))
                continue
            own = places.get((item.file, piece.key), {}) if piece.structured else {}
            try:
                text = capture_piece(piece.text, variables, known, own)
            except RoundTripError as error:
                result.broken.append((piece, str(error)))
            else:
                result.portable.append((piece, text))
