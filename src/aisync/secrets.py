"""Find secrets in items, and replace them with named placeholders.

This module never prints a value. A detected secret shows only its name and its length.
"""

import json
import os
import re
import subprocess
import tempfile
from bisect import bisect_right
from collections import Counter
from collections.abc import Callable, Iterable, Iterator, Mapping
from dataclasses import dataclass, field, replace
from difflib import SequenceMatcher
from itertools import pairwise
from typing import Any

from .content import Piece
from .documents import DocumentError, parse, strings
from .model import Item
from .portable import RoundTripError, line_feeds, same
from .state import State
from .variables import PREFIX, Variables, map_strings

SHORTEST_ANYWHERE = 8  # a shorter value is replaced only at its own place
SHORTEST_WORD = 4  # in a new line of a text that held the secret, a shorter one is a plain word
EARLIER = "earlier value"
LONG = 2000  # lines
_NAME = re.compile(
    r"token|secret|passw(?:or)?d|passphrase|api[_-]?key|credential|authorization|private[_-]?key"
    r"|access[_-]?key|(?:^|[_-])(?:auth|pat|pwd)(?:$|[_-])",
    re.I,
)
# These names can also mean a key of the keyboard, or a table. So the value counts too.
_MAYBE = re.compile(r"encryption|signing|(?:^|[_-])(?:pass|key|salt|pin)$", re.I)
# In a table of environment variables, and in the options of a plugin, the name decides, also
# for a value that is made of plain words, for example `correct-horse`.
_ENV_NAME = re.compile(
    r"encryption|signing|(?:^|[_-])(?:key|salt|pin\d*|login|cookie)$|pwd\d*$|(?<!by)(?<!com)pass\d*$"
    r"|(?:^|[_-])pass[_-](?!thr)",
    re.I,
)
_PLAIN_WORD = re.compile(
    r"true|false|yes|no|on|off|enabled|disabled|none|null|never|always|auto|default|latest", re.I
)
_PASSWORD_NAME = re.compile(r"(?:pin|pass|pwd|passw(?:or)?d|passphrase)[_-]?\d*$", re.I)
_ONE_KEY = (
    r"(?:\S|f\d{1,2}|space|enter|return|tab|esc|escape|(?:arrow[ _-]?)?(?:up|down|left|right)|home"
    r"|end|insert|delete|del|backspace|page[ _-]?(?:up|down)|plus|minus|equals?|comma|period|dot"
    r"|slash|backslash|semicolon|quote|backtick|grave|(?:left|right)?[ _-]?bracket"
    r"|caps[ _-]?lock|print[ _-]?screen"
    r"|num(?:pad)?[ _-]?(?:\d|add|subtract|multiply|divide|decimal|enter))"
)
_MODIFIER = (
    r"(?:ctrl|control|alt|opt|option|cmd|command|shift|super|meta|hyper|prefix|leader|win|mod"
    r"|<\w+>)[ +-]"
)
_KEYBOARD = re.compile(rf"(?:{_MODIFIER})*{_ONE_KEY}(?: (?:{_MODIFIER})*{_ONE_KEY})*", re.I)
# With these names, only a value that is not made of plain words is a secret.
_OTHER_KEY = re.compile(
    r"(?:sort|cache|group|primary|foreign|partition|hot)[_-]?key$"
    r"|(?:^|[_-])pass[_-](?:rate|mode|count|limit)(?:$|[_-])",
    re.I,
)
# In a file with any meaning, `tokenizer` and `password_field` are normal names. So there the
# name must end like this, or the value must hold a long part with letters and digits.
_SURE = re.compile(
    r"(?:passw(?:or)?d|pwd|passphrase|secret|credentials?"
    r"|(?:api|access|private|secret|license)[_-]?key"
    r"|(?:access|auth|bearer|refresh|api)[_-]?token)(?:[_-]?value)?$",
    re.I,
)
# In `{"api_key": {"value": "..."}}`, these names say nothing, so the name above them counts.
_NO_NAME = re.compile(r"value|text|plain|raw|data|content|current|default", re.I)
_RANDOM = re.compile(r"(?=[a-z]*\d)(?=\d*[a-z])[a-z\d]{12,}", re.I)
_CHORD = re.compile(
    r"(?:(?:ctrl|control|alt|opt|option|cmd|command|super|meta|shift|hyper|prefix|leader|win|mod"
    r"|<\w+>)[ +-])+\S{1,12}",
    re.I,
)
_WORD = re.compile(
    r"[a-z]{1,12}|[A-Z]{1,6}|[A-Z][a-z]{1,11}|\d{1,4}|20\d{6}|[A-Za-z]{1,4}\d{1,3}|\d{1,3}[a-z]"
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
    return _switch(value) or (_words(value) and not _holds_login(value))


def _holds_login(value: str) -> bool:
    return bool(_URL_USER.search(value) or _URL_QUERY.search(value))


def _switch(value: str) -> bool:
    """A number, a switch, an address, or a path. These are plain with any name."""
    if _holds_login(value):
        return False
    return bool(
        re.fullmatch(r"\d{1,6}|v?\d+(?:\.\d+)+", value)
        or _PLAIN_WORD.fullmatch(value)
        or re.match(r"(?:https?://|~/|\.{1,2}/|[A-Za-z]:[\\/])", value)
        or re.match(rf"/(?:{_TOP_FOLDERS})(?:/|$)", value)
    )


def _words(value: str) -> bool:
    """`us-east-1` and `gpt-4o` are names. `hunter2abc` and `abcd-1234-efgh` can be secrets."""
    parts = re.split(r"[-._:/]", value)
    sizes = {len(p) for p in parts}
    code = len(parts) > 2 and len(sizes) == 1 and max(sizes) > 3 and re.search(r"\d", value)
    return len(parts) <= 5 and not code and all(_WORD.fullmatch(p) for p in parts)


def _maybe(name: str, value: str) -> bool:
    long = len(value) >= 10 and " " not in value
    return bool(_MAYBE.search(name)) and long and not (_harmless(value) or _CHORD.fullmatch(value))


def _split(name: str) -> str:
    return re.sub(r"(?<=[a-z\d])(?=[A-Z])", "_", name)  # `loginKey` is `login_Key`


def _says_secret(name: str) -> bool:
    name = _split(name)
    return bool(_ENV_NAME.search(name) or _NAME.search(name))


def _name_of(key: tuple[str, ...]) -> str:
    """The last part of a key that is not a place in a list."""
    return next((k for k in reversed(key) if not k.isdigit()), "")


def _in_env(name: str, value: str) -> bool:
    name = _split(name)
    if (_OTHER_KEY.search(name) and _words(value)) or not _says_secret(name):
        return False
    if value.isdecimal():  # a limit of tokens or a time has up to seven digits
        return len(value) > (2 if _PASSWORD_NAME.search(name) else 7)
    return not _switch(value)


def _option(key: tuple[str, ...]) -> tuple[str, ...]:
    """The place of one option of a plugin, or of one of its servers."""
    return key[: 5 if key[2:3] == ("mcpServers",) else 4]


def _in_option(piece: Piece) -> bool:
    """A value in the options of a plugin. An option can hold a key of the keyboard."""
    names = [k for k in piece.key[len(_option(piece.key)) - 1 :] if not k.isdigit()]
    name, value = names[-1] if names else "", piece.text
    if _KEYBOARD.fullmatch(value) and not _PASSWORD_NAME.search(name):
        return False
    if _in_env(name, value):
        return True
    above = next((n for n in reversed(names[:-1]) if _SURE.search(_split(n))), "")
    if not above:
        return False
    if _NO_NAME.fullmatch(name):
        return _in_env(above, value)
    return not (_harmless(value) or value.isdecimal() or " " in value)


def _by_its_value(key: tuple[str, ...]) -> bool:
    """In the environment of a server, the value makes a secret, also with a plain name."""
    return key[2:3] == ("mcpServers",) and not {"env", "headers"}.isdisjoint(key[4:-1])


def in_value(piece: Piece) -> Iterator[tuple[str, str]]:
    """Secret values in one structured value, each with the reason."""
    name, value = piece.key[-1], piece.text
    if piece.number and not piece.sensitive:
        if value.isdecimal() and _in_option(piece):
            yield value, "key name"
        return
    if piece.sensitive:
        if value.strip():
            yield value, "sensitive option"
        return
    # A plugin can leave out the table `mcpServers` in its file.
    server = "mcpServers" in piece.key or piece.name.endswith(".mcp.json")
    whole = None
    if server and "headers" in piece.key:
        if name.lower() not in _HARMLESS_HEADERS:
            whole = "MCP header"
    elif server and "env" in piece.key:
        if _NAME.search(name) or _in_env(name, value) or not _harmless(value):
            whole = "MCP environment"
    elif (
        (piece.key[:1] == ("env",) and _in_env(name, value))
        or (piece.key[:1] == ("pluginConfigs",) and _in_option(piece))
        or (_NAME.search(name) and " " not in value.strip() and not re.fullmatch(r"\d{1,7}", value))
        or _maybe(name, value)
    ):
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


def in_file(piece: Piece) -> Iterator[tuple[Piece, str, str]]:
    """Secret values in a complete JSON or TOML file, for example the `.mcp.json` of a plugin.

    A skill or a theme can use a name like `token` for a plain word, so such a word is fine.
    """
    kind = piece.name.rpartition(".")[2]
    if kind not in ("json", "toml"):
        return
    try:
        data = parse(piece.text, kind).data
    except DocumentError:
        return
    for leaf, value, source in _in_pieces(
        [replace(piece, text=t, key=k) for k, t in strings(data)]
    ):
        plain = _harmless(value) or value.startswith("{")
        likely = _SURE.search(leaf.key[-1]) or _RANDOM.search(value)
        if source != "key name" or (likely and not plain):
            yield leaf, value, source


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
        anywhere = [(n, v) for n, v in self.values.items() if len(v) >= SHORTEST_ANYWHERE]
        # Two secrets can have one value here. Then the name of this place wins.
        names = {value: name for name, value in (*anywhere, *own.items()) if value}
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


def same_names(new: Any, old: Any, known: Mapping[str, str]) -> Any:
    """The portable form `new`, with the names of `old` where only the names differ.

    Two secrets can have one value on this machine, and different values on another one. The
    live text does not tell which secret is at a place, but the last synced state does.
    """
    if isinstance(new, str) and isinstance(old, str):
        if new == old or not needed(new):
            return new
        # Each second part is a name.
        ours, theirs = _TOKEN_NAME.split(new), _TOKEN_NAME.split(old)
        names = zip(ours[1::2], theirs[1::2], strict=False)
        alike = ours[::2] == theirs[::2]
        return old if alike and all(a == b or _one_value(a, b, known) for a, b in names) else new
    if isinstance(new, Mapping) and isinstance(old, Mapping):
        return {k: same_names(v, old.get(k), known) for k, v in new.items()}
    if isinstance(new, list) and isinstance(old, list):
        # An entry can be new or gone, so an equal entry can have another place.
        first, second = ([_shown(entry, known) for entry in side] for side in (new, old))
        places = dict(_pairs(first, second))
        return [
            same_names(entry, old[places[n]], known) if n in places else entry
            for n, entry in enumerate(new)
        ]
    return new


def _shown(value: Any, known: Mapping[str, str]) -> str:
    """The value as this machine has it, to compare two entries of a list."""
    live = map_strings(value, lambda text: _live(text, known))
    return json.dumps(live, sort_keys=True, default=str)


def _live(text: str, known: Mapping[str, str]) -> str:
    return _TOKEN_NAME.sub(lambda match: known.get(match[1], match[0]), text)


def _pairs(first: list[str], second: list[str]) -> Iterator[tuple[int, int]]:
    """The places of equal entries in two lists, in their order. An entry that changed has the
    place of the old entry, if the number of entries there is the same."""
    start, stop = 0, min(len(first), len(second))
    while start < stop and first[start] == second[start]:
        yield start, start
        start += 1
    end = 0
    while end < stop - start and first[-1 - end] == second[-1 - end]:
        end += 1
        yield len(first) - end, len(second) - end
    one, two = first[start : len(first) - end], second[start : len(second) - end]
    # In a long text, lines that occur very often do not help, and they take much time.
    matcher = SequenceMatcher(None, one, two, autojunk=len(two) > LONG)
    for _, i, j, k, m in matcher.get_opcodes():
        if j - i == m - k:
            yield from zip(range(start + i, start + j), range(start + k, start + m), strict=True)


@dataclass
class Lines:
    """The lines with a secret in the texts of the last sync.

    A machine can have a short value for a secret. Nobody can find such a value in a text, so
    only the last synced text tells that it is a secret. `earlier` gives the new name of a
    value that the user replaced at another place.
    """

    known: Mapping[str, str] = field(repr=False)
    earlier: Mapping[str, str] = field(default_factory=dict)
    elsewhere: dict[str, str] = field(repr=False, default_factory=dict)
    held: dict[str, None] = field(default_factory=dict)  # names, in a fixed order

    def add(self, text: str) -> None:
        """A line can move to another file. There, a very short value can be a plain word."""
        for form in self._forms(text):
            self.held |= dict.fromkeys(_names(form))
        for line in text.split("\n"):
            names = needed(line)
            if names and all(len(self.known.get(n, "")) >= SHORTEST_WORD for n in names):
                for form in self._forms(line):
                    self.elsewhere.setdefault(_live(form, self.known), form)

    def _forms(self, line: str) -> list[str]:
        other = _TOKEN_NAME.sub(
            lambda match: f"{PREFIX}secret:{self.earlier.get(match[1], match[1])}}}", line
        )
        return [line] if other == line else [line, other]

    def keep(self, new: str, old: str) -> str:
        """The portable text `new`, with each secret that `old` or another text held."""
        if new == old or not (needed(old) or self.elsewhere):
            return new
        ours, theirs = new.split("\n"), old.split("\n")
        forms: dict[str, list[str]] = {}
        for line in theirs:
            for form in self._forms(line):
                known = forms.setdefault(_live(form, self.known), [])
                if form not in known:
                    known.append(form)
        first = [_live(line, self.known) for line in ours]
        places: dict[int, int] = {}
        if any(len(forms.get(line, ())) > 1 for line in first):
            second = [_live(line, self.known) for line in theirs]
            places = {i: k for i, k in _pairs(first, second) if first[i] == second[k]}
        words = self._words(old)
        for number, line in enumerate(ours):
            found = forms.get(first[number], [])
            if number in places:
                form = theirs[places[number]]
            else:
                # The line moved, or somebody copied it. A line with a secret comes first.
                form = next(filter(needed, found), found[0] if found else "")
            form = form or self.elsewhere.get(first[number], "")
            if not form:
                ours[number] = self._replace(line, words)
            elif needed(form) and not self._only_now(line, form):
                ours[number] = form
        return "\n".join(ours)

    def _only_now(self, line: str, form: str) -> bool:
        """True if a text is a secret in the new line, and was a plain text in the old one."""
        rest = _TOKEN_NAME.sub("", form)
        return any(self.known.get(name, "") in rest for name in needed(line))

    def _words(self, old: str) -> list[tuple[re.Pattern[str], str]]:
        """What to search for in a new line. A value inside a word was inside one before."""
        result = []
        names = [name for form in self._forms(old) for name in _names(form)]
        # A value with letters and digits is no plain word, so it is a secret in each text.
        names += [name for name in self.held if _MIXED.search(self.known.get(name, ""))]
        for name in sorted(dict.fromkeys(names), key=lambda n: -len(self.known.get(n, ""))):
            value = self.known.get(name, "")
            if len(value) < SHORTEST_WORD:
                continue
            token = re.escape(f"{PREFIX}secret:{name}}}")
            left = "" if re.search(rf"[^\W_]{token}", old) else r"(?<![^\W_])"
            right = "" if re.search(rf"{token}[^\W_]", old) else r"(?![^\W_])"
            result.append((re.compile(left + re.escape(value) + right), name))
        return result

    def _replace(self, line: str, words: list[tuple[re.Pattern[str], str]]) -> str:
        for pattern, name in words:
            # Each second part is a token of aisync, and it stays.
            parts = re.split(rf"({re.escape(PREFIX)}[^}}]*}})", line)
            parts[::2] = [
                pattern.sub(lambda _, name=name: f"{PREFIX}secret:{name}}}", part)
                for part in parts[::2]
            ]
            line = "".join(parts)
        return line


def same_lines(new: str, old: str, known: Mapping[str, str]) -> str:
    return Lines(known).keep(new, old)


_MIXED = re.compile(r"[^\W\d_].*\d|\d.*[^\W\d_]", re.DOTALL)


def _word(value: str) -> re.Pattern[str]:
    return re.compile(rf"(?<![^\W_]){re.escape(value)}(?![^\W_])")


def _names(text: str) -> list[str]:
    return _TOKEN_NAME.findall(text)


def replaced_names(old: str, new: str) -> set[str]:
    """Names of the secrets that a text lost. Another secret in the same place is no loss."""
    before, now = Counter(_names(old)), Counter(_names(new))
    lost = before - now
    return set(lost) if lost.total() > (now - before).total() else set()


def plain_now(old: str, new: str) -> set[str]:
    """Names of the secrets in a text whose line changed and holds plain text now."""
    lost = Counter(_names(old)) - Counter(_names(new))
    if not lost:
        return set()
    ours, theirs = new.split("\n"), old.split("\n")
    matcher = SequenceMatcher(None, theirs, ours, autojunk=len(ours) > LONG)
    result = set()
    for kind, i, j, k, m in matcher.get_opcodes():
        if kind != "replace" or not "".join(ours[k:m]).strip():
            continue
        sides = theirs[i:j], ours[k:m]
        if j - i != m - k:
            sides = tuple(["\n".join(side)] for side in sides)
        for before, now in zip(*sides, strict=True):
            result |= lost.keys() & replaced_names(before, now)
    return result


def _one_value(first: str, second: str, known: Mapping[str, str]) -> bool:
    return first in known and known[first] == known.get(second)


def unique_names(
    found: list[Secret],
    known: Mapping[str, str],
    in_use: Iterable[str] = (),
    before: Mapping[tuple[str, tuple[str, ...]], str] = {},
) -> tuple[list[Secret], dict[str, str]]:
    """The same value gets one name. Different values never share a name.

    A stored value keeps its stored name. `in_use` holds stored names whose value is still in
    the configuration, so another value cannot take them. But a place with a new value keeps the
    name that it had `before`. Then the old value gets another name. The second result holds
    the old and the new name of such a value.
    """
    by_value = {value: name for name, value in known.items()}
    names, earlier = set(in_use), {}
    found = sorted(found, key=lambda s: (s.item.file, s.key, s.name))

    def free(name: str, others: set[str]) -> str:
        result, number = name, 2
        while result in others:
            result, number = f"{name}_{number}", number + 1
        return result

    for secret in found:
        name, old = secret.name, known.get(secret.name)
        own = before.get((secret.item.file, secret.key)) == name and name in names
        if own and old != secret.value and secret.value not in by_value and name not in earlier:
            earlier[name] = free(name, {*names, *known})
            names.add(earlier[name])
            by_value |= {secret.value: name, old: earlier[name]}
    result = []
    for secret in found:
        # Two secrets can have one value here, and different values on another machine.
        same = known.get(secret.name) == secret.value and secret.name not in earlier
        name = secret.name if same else by_value.get(secret.value)
        if name is None:
            name = free(secret.name, names)
            names.add(name)
            by_value[secret.value] = name
        result.append(replace(secret, name=name))
    return result, earlier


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
    earlier: dict[str, str] = field(default_factory=dict)  # new names of replaced values
    error: str = ""


def scan_items(
    groups: list[tuple[Item, list[Piece]]],
    variables: Variables,
    known: Placeholders,
    accepted: Callable[[Item, str], bool],
    scan: Scanner | None,
    base: State | None = None,
) -> Scan:
    """`base` is the last synced state. A place that held a secret there still holds one."""
    result, found, base = Scan(), [], base or State()
    stored = [v for v in known.values.values() if len(v) >= SHORTEST_ANYWHERE]
    for item, pieces in groups:
        structured = [p for p in pieces if p.structured]
        hits = list(_in_pieces(structured))
        seen = {(piece.key, value) for piece, value, _ in hits}
        more = [
            *_at_known_places(item, structured, known.values, base),
            *((p, p.text) for p in structured if p.number and p.text in stored),
        ]
        for piece, value in more:
            if (piece.key, value) not in seen:
                seen.add((piece.key, value))
                hits.append((piece, value, "stored secret"))
        for piece, value, source in hits:
            if accepted(item, value):
                continue
            if piece.number:
                result.in_text.append((piece, 0, source, value))
            else:
                found.append(Secret(secret_name(piece.key), item, piece.key, value, source))
        for piece in (p for p in pieces if not p.structured and not p.raw):
            for leaf, value, source in in_file(piece):
                if accepted(item, value):
                    continue
                if len(value) >= SHORTEST_ANYWHERE and value in piece.text:
                    found.append(Secret(secret_name(leaf.key), item, leaf.key, value, source))
                else:  # a short value can also be a part of other words in the file
                    line = piece.text.count("\n", 0, max(piece.text.find(value), 0)) + 1
                    result.in_text.append((piece, line, source, value))
    _capture(result, groups, variables, known, _named(result, found, groups, known.values, base))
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
        if piece.structured and not piece.number and value in piece.text:
            more = True
            found.append(Secret(secret_name(piece.key), piece.item, piece.key, value, rule))
        else:
            result.in_text.append((piece, line, rule, value))
    if more:
        secrets = _named(result, found, groups, known.values, base)
        _capture(result, groups, variables, known, secrets)
    return result


def _before(item: Item, base: State) -> dict[tuple[str, ...], str]:
    """The texts of an item in the last synced state, in portable form."""
    return dict(strings(base.get((item.file, item.key)), item.key)) if item.key else {}


def _whole(text: str) -> str:
    """The name of the secret, if a portable text is nothing else."""
    scheme = _SCHEME.fullmatch(text)
    match = _TOKEN_NAME.fullmatch(scheme[2] if scheme else text)
    return match[1] if match else ""


def _at_known_places(
    item: Item, pieces: list[Piece], known: Mapping[str, str], base: State
) -> Iterator[tuple[Piece, str]]:
    """Only the files of a plugin tell which of its options are sensitive, and they can be
    missing here. So the earlier decision about a place counts too."""
    before = _before(item, base)
    # If the plugin marked a list or a table, each text in it is completely a secret, also with a
    # plain name. Then a new entry is a secret too. An address with a login is no such text.
    texts = {
        k: text
        for k, text in before.items()
        if k[0] == "pluginConfigs" and text and not _by_its_value(k)
    }
    held = {k for k, text in texts.items() if _TOKEN_NAME.fullmatch(text)}
    tables = {_option(k) for k in held if k != _option(k)}
    # In a list, all entries have the same meaning.
    marked = {
        _option(k)
        for k in held
        if k == _option(k) or k[-1].isdigit() or not _says_secret(_name_of(k))
    }
    options = marked - {_option(k) for k in texts.keys() - held}
    for piece in pieces:
        value, text = _part(piece.text), before.get(piece.key, "")
        if not value:
            continue
        option = _option(piece.key)
        in_option = option in (options if piece.key != option else tables)
        if in_option and not _by_its_value(piece.key):
            yield piece, value
            continue
        inside = [known[n] for n in needed(text) if known.get(n) and known[n] in piece.text]
        whole = _whole(text)
        in_list = piece.key[-1].isdigit()  # another entry can have this place now
        if whole and (inside or (whole in known and not in_list)):
            yield piece, value  # also if the user changed the value
        elif inside:
            yield from ((piece, v) for v in inside)
        elif not in_list and text != piece.text and known.get(secret_name(piece.key)) == value:
            yield piece, value


def _named(
    result: Scan, found: list[Secret], groups, known: Mapping[str, str], base: State
) -> list[Secret]:
    here: dict[tuple[str, tuple[str, ...]], list[str]] = {}
    before = {}
    for secret in found:
        place = (secret.item.file, secret.key)
        here.setdefault(place, []).append(secret.value)
        if name := _whole(_before(secret.item, base).get(secret.key, "")):
            before[place] = name
    values = {secret.value for secret in found}
    # A text can move to another file, so each text of the last sync counts.
    moved = {name for blob in base.files.values() for name in needed(blob.text or "")}
    rests = []  # the texts without the secrets that have a place of their own
    for item, pieces in groups:
        for piece in pieces:
            text = piece.text
            for value in here.get((item.file, piece.key), ()) if piece.structured else ():
                text = text.replace(value, "")
            old = set() if piece.structured else needed(_old_text(base, item, piece))
            rests.append((piece, text, old, set() if piece.structured else moved))

    def stands(name: str, value: str) -> Piece | None:
        """Where a stored value is. A short one can also be a part of other words."""
        if len(value) >= SHORTEST_ANYWHERE:
            return next((p for p, text, *_ in rests if value in text), None)
        word, moves = _word(value), len(value) >= SHORTEST_WORD
        for piece, text, old, others in rests:
            if name in (others if moves else old) and word.search(text):
                return piece
        return None

    places = {name: stands(name, value) for name, value in known.items() if value}
    in_use = [n for n, v in known.items() if places.get(n) or v in values]
    secrets, result.earlier = unique_names(found, known, in_use, before)
    listed = {secret.name for secret in secrets}
    kept = [
        Secret(new, places[old].item, places[old].key, known[old], EARLIER)
        for old, new in result.earlier.items()
        if new not in listed and places.get(old)
    ]
    # The old value goes first, so a stop between the two does not lose it.
    first = set(result.earlier.values())
    return [*kept, *sorted(secrets, key=lambda s: s.name not in first)]


def _old_text(base: State, item: Item, piece: Piece) -> str:
    blob = base.files.get(f"{item.file}/{piece.file}" if piece.file else item.file)
    return (blob.text if blob else "") or ""


def _in_pieces(pieces: list[Piece]) -> Iterator[tuple[Piece, str, str]]:
    for piece in pieces:
        for value, source in in_value(piece):
            yield piece, value, source
    yield from in_arguments(pieces)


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
            if piece.structured:
                own = places.get((item.file, piece.key), {})
            else:
                own = {s.name: s.value for s in secrets if s.item == item and s.value in piece.text}
            try:
                text = capture_piece(piece.text, variables, known, own)
            except RoundTripError as error:
                result.broken.append((piece, str(error)))
            else:
                result.portable.append((piece, text))
