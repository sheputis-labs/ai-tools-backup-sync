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
from collections.abc import Callable, Collection, Iterable, Iterator, Mapping
from contextlib import suppress
from dataclasses import dataclass, field, replace
from difflib import SequenceMatcher, get_close_matches
from functools import cached_property, partial
from itertools import islice, pairwise, product, takewhile
from typing import Any

from .content import Piece
from .documents import DocumentError, numbers, parse, strings
from .model import Item
from .portable import RoundTripError, line_feeds, same
from .state import Address, Blob, State
from .variables import PREFIX, MissingVariables, Variables, map_strings

SHORTEST_ANYWHERE = 8  # a shorter value is replaced only at its own place
SHORTEST_WORD = 4  # in a new line of a text that held the secret, a shorter one is a plain word
EARLIER = "earlier value"
LONG = 2000  # lines
MOST_PAIRS = 10_000  # of lines, to search for lines that look alike
_NAME = re.compile(
    r"token|secret|passw(?:or)?d|passphrase|api[_-]?key|credential|authorization|private[_-]?key"
    r"|access[_-]?key|(?:^|[_-])(?:auth|pat|pwd)(?:$|[_-])",
    re.I,
)
# These names can also mean a key of the keyboard, or a table. So the value counts too.
_MAYBE = re.compile(r"encryption|signing|(?:(?:^|[_-])(?:pass|key|salt|pin)$)", re.I)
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
_PASSWORD_NAME = re.compile(
    r"(?:(?<!(?<![a-z])s)pin|(?<!by)(?<!com)pass|pwd|passw(?:or)?d|passphrase)[_-]?\d*$", re.I
)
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
_COUNT = re.compile(
    r"(?:^|[_-])(?:max|min|last|next|num|count|limit|size|length|ttl|time|age|expir\w*)(?:$|[_-])",
    re.I,
)
_LIMIT = re.compile(r"(?:max|min)[_-]", re.I)
_ONE_TIME = re.compile(r"(?:^|[_-])one[_-]?time[_-]?pass$", re.I)
_RANDOM = re.compile(r"(?<![a-z\d])(?=[a-z]*\d)(?=\d*[a-z])[a-z\d]{12,}", re.I)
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
# In the place of a secret, `pa$word` is a password, and only a complete word is a variable.
_ONE_VARIABLE = r"(?:\$\{[A-Za-z_][\w:.-]*\}|\$(?:env:)?[A-Z_][A-Z\d_]*|%[A-Z_][A-Z\d_]*%)"
_VARIABLE = re.compile(rf"(?<![\w$%]){_ONE_VARIABLE}+(?![\w$%])")
_PART = re.compile(rf"\$\{{aisync:[^}}]*\}}|{_ONE_VARIABLE}|\w+|[^\w\s]")
_VARIABLE_PART = re.compile(rf"(?!\$\{{aisync:){_ONE_VARIABLE}").fullmatch
_SCHEME = re.compile(r"((?:Bearer|Basic|Token)\s+)(\S.*)", re.I | re.S)
_ARGUMENT = re.compile(
    r"--?[\w-]*(?:token|secret|password|passwd|api-?key|apikey|auth)[\w-]*(?:=|\s+)"
    r"(?P<quote>[\"']?)(?P<value>[^\s\"']+)(?P=quote)",
    re.I,
)
_FLAG = re.compile(r"--?(?=[\w-]*(?:token|secret|password|passwd|api-?key))[\w-]+", re.I)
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


def _secret_number(piece: Piece) -> bool:
    digits = piece.text.removeprefix("-")
    if not digits.isdecimal():  # `0.75` is a share or a time, with any name
        digits = digits.replace(".", "", 1)
        if len(digits) < 7 or not digits.isdecimal():
            return False
    if piece.key[:1] == ("pluginConfigs",):
        return _in_option(replace(piece, text=digits))
    name = _split(piece.key[-1])
    count = _COUNT.search(name) if name.lower().endswith("pass") else _LIMIT.match(name)
    count = None if _ONE_TIME.search(name) else count
    if _PASSWORD_NAME.search(name) and not count:  # `one_time_password` is no time
        return len(digits) > 3
    if count or _COUNT.search(name):
        return False
    if not {"env", "headers"}.isdisjoint(piece.key[:-1]):
        return _in_env(name, digits)
    return len(digits) > 7 and bool(_SURE.search(name))


def in_value(piece: Piece) -> Iterator[tuple[str, str]]:
    """Secret values in one structured value, each with the reason."""
    name, value = piece.key[-1], piece.text
    if piece.number and not piece.sensitive:
        if _secret_number(piece):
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
    leaves = [replace(piece, text=t, key=k) for k, t in strings(data)]
    leaves += [replace(piece, text=t, key=k, number=True) for k, t in numbers(data)]
    for leaf, value, source in _in_pieces(leaves):
        if leaf.number:
            if len(value) > 5:
                yield leaf, value, source
            continue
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
    return Lines(known).table(new, old)


def _live(text: str, known: Mapping[str, str]) -> str:
    return _TOKEN_NAME.sub(lambda match: known.get(match[1], match[0]), text)


def _pairs(first: list[str], second: list[str]) -> Iterator[tuple[int, int]]:
    """The places of equal entries in two lists, in their order. An entry that changed has the
    place of the old entry, if the number of entries there is the same."""
    for _, i, j, k, m in _changes(first, second):
        if j - i == m - k:
            yield from zip(range(i, j), range(k, m), strict=True)


def _changes(first: list[str], second: list[str]) -> Iterator[tuple[bool, int, int, int, int]]:
    """The equal and the changed parts of two lists, as places in both of them."""
    i = k = 0
    while i < len(first) or k < len(second):
        start = i, k
        while i < len(first) and k < len(second) and first[i] == second[k]:
            i, k = i + 1, k + 1
        if start != (i, k):
            yield True, start[0], i, start[1], k
        if min(len(first) - i, len(second) - k) <= LONG:
            break
        # The matcher takes minutes for a very long text, so search for the next equal lines.
        if not (step := _next_equal(first, second, i, k)):
            break
        yield False, i, i + step[0], k, k + step[1]
        i, k = i + step[0], k + step[1]
    matcher = SequenceMatcher(None, first[i:], second[k:], autojunk=False)
    if max(len(first) - i, len(second) - k) > LONG:
        matcher = SequenceMatcher(None, first[i:], second[k:])  # without very frequent lines
    for kind, a, b, c, d in matcher.get_opcodes():
        yield kind == "equal", i + a, i + b, k + c, k + d


def _next_equal(first: list[str], second: list[str], i: int, k: int) -> tuple[int, int] | None:
    """How many lines to leave out on each side until eight lines are equal."""
    for size in range(1, 200):
        for n in range(size + 1):
            a, b = i + n, k + size - n
            if first[a : a + 8] == second[b : b + 8] and first[a : a + 8]:
                return n, size - n
    return None


@dataclass
class Lines:
    """The lines with a secret in the last synced state.

    A machine can have a short value for a secret. Nobody can find such a value in a text, so
    only the last synced text tells that it is a secret. Two secrets can also have one value on
    this machine, and different values on another one.
    """

    known: Mapping[str, str] = field(repr=False)
    elsewhere: dict[str, str] = field(repr=False, default_factory=dict)
    # The same without the outer spaces: each old line, and its form for this text.
    indented: dict[str, dict[str, str]] = field(repr=False, default_factory=dict)
    held: dict[str, None] = field(default_factory=dict)  # names, in a fixed order

    def add(self, text: str, *, whole: bool = True) -> None:
        """A line can move to another file. There, a very short value can be a plain word.
        `whole` is a complete text. In a setting, a value such as `gpt4o` says little about other
        places, so only a line with the same words counts."""
        if whole:
            self.held |= dict.fromkeys(self._family(_names(text)))
        for line in text.split("\n"):
            names = needed(line)
            if not whole and not _TOKEN_NAME.sub("", line).strip():
                continue
            if names and all(len(self.known.get(n, "")) >= SHORTEST_WORD for n in names):
                words = _TOKEN_NAME.sub("", line).strip()
                for form in self._forms(line):
                    live = _live(form, self.known)
                    self.elsewhere.setdefault(live, form)
                    if words:  # without them, a plain word on a line looks the same
                        forms = self.indented.setdefault(live.strip(), {})
                        forms.setdefault(line.strip(), form.strip())

    def newer(self, base: State, remote: State) -> dict[str, str]:
        """The lines that got only new names in the repository, and that are equal here."""
        found = renamed_lines(base, remote).items()
        return {a: b for a, b in found if _live(a, self.known) == _live(b, self.known)}

    def _forms(self, line: str) -> Iterator[str]:
        """The line, and the line with the names that earlier values got."""
        for names in self._swaps(_names(line)):
            yield _TOKEN_NAME.sub(partial(_renamed, names), line)

    def _swaps(self, names: Iterable[str]) -> Iterator[dict[str, str]]:
        names = list(dict.fromkeys(names))
        for choice in islice(product(*(self._family([name]) for name in names)), 32):
            yield dict(zip(names, choice, strict=True))

    def _family(self, names: Iterable[str]) -> list[str]:
        """The names, and the names that their earlier values got, also in an earlier run."""
        names = list(dict.fromkeys(names))
        # The name of a first value can also end in a number, for example `DB_1` and `DB_1_2`.
        stems = dict.fromkeys(stem for name in names for stem in (name, first_name(name)))
        more = (n for stem in stems for n in (stem, *self._families.get(stem, ())))
        return list(dict.fromkeys([*names, *(n for n in more if n in self.known)]))

    @cached_property
    def _families(self) -> dict[str, list[str]]:
        result: dict[str, list[str]] = {}
        for name in self.known:
            result.setdefault(_NUMBER.sub("", name), []).append(name)
        return result

    def table(self, new: Any, old: Any) -> Any:
        """The structured value `new`, with each secret that `old` held at the same place."""
        if isinstance(new, str):
            return self.keep(new, old if isinstance(old, str) else "")
        if isinstance(new, Mapping):
            old = old if isinstance(old, Mapping) else {}
            return {k: self.table(v, old.get(k)) for k, v in new.items()}
        if isinstance(new, list):
            old = old if isinstance(old, list) else []
            # An entry can be new or gone, so an equal entry can have another place.
            first = [self._shown(entry, {}) for entry in new]
            second = []
            for entry in old:
                names = _names(json.dumps(entry, default=str))
                forms = [self._shown(entry, swap) for swap in self._swaps(names)]
                second.append(next((form for form in forms if form in first), forms[0]))
            places = dict(_pairs(first, second))
            return [
                self.table(entry, old[places[n]] if n in places else None)
                for n, entry in enumerate(new)
            ]
        return new

    def _shown(self, value: Any, names: Mapping[str, str]) -> str:
        """The value as this machine has it, to compare two entries of a list."""

        def live(text: str) -> str:
            return _TOKEN_NAME.sub(
                lambda match: self.known.get(names.get(match[1], match[1]), match[0]), text
            )

        return json.dumps(map_strings(value, live), sort_keys=True, default=str)

    def keep(self, new: str, old: str) -> str:
        """The portable text `new`, with each secret that `old` or another text held."""
        if new == old or not (needed(old) or self.elsewhere or self.held):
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
        moved: dict[str, list[str]] = {}  # the old lines with a secret that changed
        words = self._words(old)
        values = [self.known[name] for _, name in words]
        twice = len(set(values)) < len(values) or needed(new) - needed(old)
        if twice or any(len(forms.get(form, ())) > 1 for form in first):
            second = [_live(line, self.known) for line in theirs]
            places = dict(_pairs(first, second))
            same = set(first)
            for shown, line in zip(second, theirs, strict=True):
                if shown not in same and needed(line):
                    moved.setdefault(shown, []).append(line)
            if len(moved) * len(same.difference(second)) > MOST_PAIRS:
                moved = {}
        looks = _Looks(moved, set(values))
        others = self._from_other_places(first)
        for number, line in enumerate(ours):
            found = forms.get(first[number], [])
            near = theirs[places[number]] if number in places else ""
            if near and _live(near, self.known) == first[number]:
                form = near
            else:
                # The line moved, or somebody copied it. A line with a secret comes first.
                form = next(filter(needed, found), found[0] if found else "")
            form = form or others.get(number, "")
            if not form or self._only_now(line, form):
                # If two secrets have one value, the names of the old line come first.
                # The line that looks like this one says more than the one at its place.
                if alike := looks.choose(first[number], _live(near, self.known)) if moved else "":
                    near = moved[alike][0] if len(moved[alike]) == 1 else near
                line = self._own_names(line, _names(near))
                line = self._replace(line, [*self._words(near, held=False), *words])
                ours[number] = self._any_place(line, first[number])
            elif needed(form):
                ours[number] = form
        return "\n".join(ours)

    def _from_other_places(self, lines: list[str]) -> dict[int, str]:
        """The form of each line that another text held, also with another indentation."""
        result = {}
        same = Counter(line.strip() for line in lines)
        turns: Counter[str] = Counter()
        for number, line in enumerate(lines):
            text = line.strip()
            forms = list(self.indented.get(text, {}).values())
            if forms and len(forms) == same[text]:
                # Two secrets can have one value here. Then the order of the lines tells which.
                result[number] = line.replace(text, forms[turns[text]])
            elif line in self.elsewhere:
                result[number] = self.elsewhere[line]
            turns[text] += 1
        return result

    def _any_place(self, line: str, live: str) -> str:
        """The last try for a line that still has a plain value. `live` is the line as this
        machine has it. A wrong name is better than a leak."""
        form = next(iter(self.indented.get(live.strip(), {}).values()), "")
        more = len(_names(form)) > len(_names(line))
        return live.replace(live.strip(), form) if more else line

    def _own_names(self, line: str, names: list[str]) -> str:
        """The line with the names of the old line, where another name has the same value."""

        def own(match: re.Match[str]) -> str:
            value = self.known.get(match[1])
            same = (n for n in names if value and self.known.get(n) == value)
            return match[0] if match[1] in names else f"{PREFIX}secret:{next(same, match[1])}}}"

        return _TOKEN_NAME.sub(own, line)

    def _only_now(self, line: str, form: str) -> bool:
        """True if a text is a secret in the new line, and was a plain text in the old one."""
        rest = _TOKEN_NAME.sub("", form)
        return bool(needed(form)) and any(self.known.get(n, "") in rest for n in needed(line))

    def _words(self, old: str, *, held: bool = True) -> list[tuple[re.Pattern[str], str]]:
        """What to search for in a new line. A value inside a word was inside one before."""
        result = []
        names = self._family(_names(old))
        # A value with letters and digits is no plain word, so it is a secret in each text.
        more = self.held if held else ()
        names += [name for name in more if _MIXED.search(self.known.get(name, ""))]
        for name in sorted(dict.fromkeys(names), key=lambda n: -len(self.known.get(n, ""))):
            value = self.known.get(name, "")
            if len(value) < SHORTEST_WORD:
                continue
            stem = re.escape(f"{PREFIX}secret:{_NUMBER.sub('', name)}")
            token = rf"{stem}(?:_\d+)?\}}"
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


@dataclass
class _Looks:
    """Finds the old line with a secret that a new line looks like. Equal words say the most. If
    two lines have as many, for example `server a` and `server b` for the new `server c`, the
    line at the same place comes first, and a line that no other new line took."""

    lines: Iterable[str]  # as they are on this machine
    values: set[str] = field(repr=False)
    used: set[str] = field(default_factory=set)

    def choose(self, line: str, place: str) -> str:
        """`place` is the old line at the same place."""
        found = get_close_matches(line, self.lines, 9)
        if len(found) > 1:
            mine = self._parts(line)

            def score(old: str) -> float:
                words = SequenceMatcher(None, self._parts(old), mine, autojunk=False).ratio()
                letters = SequenceMatcher(None, old, line).ratio()
                # All this together counts less than one word of the line.
                rest = letters + (old == place) - (old in self.used)
                return words + rest / (2 * len(mine) or 1)

            found.sort(key=score, reverse=True)
        self.used |= set(found[:1])
        return found[0] if found else ""

    def _parts(self, line: str) -> list[str]:
        """The words. A value of the secrets is the same in all lines, so it counts as one."""
        for value in self.values:
            line = line.replace(value, " \0 ")
        return _PIECE.findall(line)


def same_lines(new: str, old: str, known: Mapping[str, str]) -> str:
    return Lines(known).keep(new, old)


_NUMBER = re.compile(r"_\d+$")
_PIECE = re.compile(r"\w+|[^\w\s]")
_HEADING = re.compile(r"\s*#{1,6}\s")
_MIXED = re.compile(r"[^\W\d_].*\d|\d.*[^\W\d_]", re.DOTALL)


def _word(value: str) -> re.Pattern[str]:
    return re.compile(rf"(?<![^\W_]){re.escape(value)}(?![^\W_])")


def _one_word(line: str) -> bool:
    return sum(bool(re.search(r"\w", part)) for part in line.split()) == 1


def _renamed(names: Mapping[str, str], token: re.Match[str]) -> str:
    return f"{PREFIX}secret:{names[token[1]]}}}"


def _names(text: str) -> list[str]:
    return _TOKEN_NAME.findall(text)


def replaced_names(old: str, new: str) -> set[str]:
    """Names of the secrets that a text lost. Another secret in the same place is no loss, and
    also not the name of a variable. If the text got no new word, the secret is only gone."""
    lost = Counter(_names(old)) - Counter(_names(new))
    if not lost or not _new_words(old, new):
        return set()
    if lost.total() <= (_variables(new) - _variables(old)).total():
        return _beside_variables(old, new) & set(lost)
    return set(lost)


def _beside_variables(old: str, new: str) -> set[str]:
    """Names of the secrets with a plain word in their place. The text got enough variables for
    all secrets, but one can be at another place: `admin:<secret>` and `$USER:hunter2`."""
    theirs, ours = _PART.findall(old), _PART.findall(new)
    if len(theirs) * len(ours) > LONG * LONG:
        return set()
    result: set[str] = set()
    for kind, i, j, k, m in SequenceMatcher(None, theirs, ours, autojunk=False).get_opcodes():
        before, now = "".join(theirs[i:j]), "".join(ours[k:m])
        lost = Counter(_names(before)) - Counter(_names(now))
        if kind == "replace" and lost.total() > sum(map(bool, map(_VARIABLE_PART, ours[k:m]))):
            result |= set(lost) if _new_words(before, now) else set()
    return result


def _variables(text: str) -> Counter[str]:
    return Counter(v for run in _VARIABLE.findall(text) for v in re.findall(_ONE_VARIABLE, run))


def _new_words(old: str, new: str) -> bool:
    words = [Counter(re.findall(r"\w+", _VARIABLE.sub(" ", text))) for text in (new, old)]
    return bool(words[0] - words[1])


def plain_now(old: str, new: str) -> set[str]:
    """Names of the secrets in a text whose line changed and holds plain text now."""
    theirs, ours = old.split("\n"), new.split("\n")
    # A line that only moved is in both texts.
    gone = list((Counter(theirs) - Counter(ours)).elements())
    fresh = [line for line in (Counter(ours) - Counter(theirs)).elements() if line.strip()]
    result: set[str] = set()
    alone: Counter[str] = Counter()
    emptied: dict[str, str] = {}  # lines that only lost the secret, with the new line
    others = [line for line in gone if not needed(line)]
    held = [line for line in gone if needed(line)]
    few = len(held) * (len(fresh) + len(others)) < MOST_PAIRS
    for line in held:
        near = same_but_secret(line, fresh)
        if not near and few:
            near = _nearest(line, fresh)
            near = near if near and _nearest(near, [*others, line]) == line else ""
        if near:
            fresh.remove(near)
            result |= replaced_names(line, near)
            if _new_words(line, near) or needed(near):
                continue
            emptied[line] = near
        alone[line] += 1
    if not alone or not fresh:
        return result
    # No line looks like the old one, so its place in the text counts.
    left = Counter(fresh)
    for equal, i, j, k, m in _changes(theirs, ours):
        before = [] if equal else [line for line in theirs[i:j] if alone[line]]
        now = [line for line in ours[k:m] if left[line]] if before else []
        few = (j - i) * len(now) < MOST_PAIRS
        for line in theirs[i:j] if now and few else ():
            if not needed(line) and (near := _nearest(line, now)):
                now.remove(near)
        for line in before:
            if line not in emptied:
                continue
            # The text can be in the next line now. Another new line says nothing.
            near = emptied[line]
            if near.rstrip().endswith((":", "=")):
                words = now
            else:
                words = [n for n in now if _one_word(n) and not _HEADING.match(n)]
                words += [n for n in _below(near, ours) if left[n] and n not in words]
            result |= _lost(line, words, line if few else "\n".join(theirs[i:j]), few)
        rest = "\n".join(line for line in before if line not in emptied)
        result |= _lost(rest, now, rest if few else "\n".join(theirs[i:j]), few)
    return result


def _indent(line: str) -> int:
    line = line.expandtabs(4)
    return len(line) - len(line.lstrip())


def _below(line: str, lines: list[str]) -> list[str]:
    """The lines that are indented below this line."""
    start = lines.index(line) + 1
    rest = takewhile(lambda n: not n.strip() or _indent(n) > _indent(line), lines[start:])
    return [n for n in rest if n.strip()]


def _lost(old: str, lines: list[str], block: str, few: bool) -> set[str]:
    """In a block with many changed lines, a variable can belong to another line. So there, each
    new word counts."""
    new = "\n".join(lines)
    if few:
        return replaced_names(old, new)
    return needed(old) - needed(new) if _new_words(block, new) else set()


def same_but_secret(line: str, others: Iterable[str]) -> str:
    """The line that is equal, but has another word in the place of each secret."""
    parts = _TOKEN_NAME.split(line.strip())[::2]
    if len(parts) < 2 or len(line) > LONG or not re.search(r"\w", "".join(parts)):
        return ""
    start, end = parts[0], parts[-1]
    for other in others:
        text = other.strip()
        near = text.startswith(start) and text.endswith(end) and len(text) <= LONG
        if near and all(part in text for part in parts) and _has_parts(text, parts):
            return other
    return ""


def _has_parts(text: str, parts: list[str]) -> bool:
    """True if the text is these parts, with one other word between each two of them. It takes
    one step for each character and part, also for a line with hundreds of commas."""
    if len(parts) == 2:
        return len(text[len(parts[0]) : len(text) - len(parts[1])].split(None, 1)) == 1
    ends = {len(parts[0])}
    for part in parts[1:]:
        found, word = set(), False  # `word`: a word goes from an earlier end up to this place
        for place in range(min(ends, default=len(text)), len(text) + 1):
            if word and text.startswith(part, place):
                found.add(place + len(part))
            if place < len(text):
                word = (word or place in ends) and not text[place].isspace()
        ends = found
    return len(text) in ends


def earlier_texts(text: str, gone: Iterable[str]) -> list[str]:
    """The deleted texts with a secret that this new text can come from: most words are equal,
    more than half of the lines are equal, or a line looks like one that held a secret."""

    def lines(text: str) -> dict[str, None]:
        """Many files have a line such as `---`, so it says nothing."""
        found = (line.strip() for line in text.splitlines())
        return {line: None for line in found if len(line) > 3 and re.search(r"\w", line)}

    def words(text: str) -> Counter[str]:
        return Counter(re.findall(r"\w+", _TOKEN_NAME.sub(" ", text)))

    result = []
    mine, many = lines(text), words(text)
    for other in gone:
        theirs, count = lines(other), words(other)
        held = [line for line in theirs if needed(line)]
        new = [line for line in mine if line not in theirs]
        few = len(held) * len(new) < MOST_PAIRS
        if (
            2 * len(mine.keys() & theirs.keys()) > min(len(mine), len(theirs))
            or 2 * (many & count).total() >= 0.7 * (many + count).total() > 0
            or any(same_but_secret(line, new) or (few and _nearest(line, new)) for line in held)
        ):
            result.append(other)
    return result


def _nearest(line: str, others: list[str]) -> str:
    """The line that looks like this one. The secrets do not count."""
    shown = {_TOKEN_NAME.sub("", other): other for other in others[:LONG]}
    found = get_close_matches(_TOKEN_NAME.sub("", line), shown, 1)
    return shown[found[0]] if found else ""


def unique_names(
    found: list[Secret],
    known: Mapping[str, str],
    in_use: Iterable[str] = (),
    before: Mapping[tuple[str, tuple[str, ...]], str] = {},
    foreign: Callable[[Secret, str], bool] = lambda secret, name: False,
    renamed: Mapping[str, str] = {},
    there: Mapping[tuple[str, tuple[str, ...]], str] = {},
    spare: Collection[str] = (),
    placed: Mapping[tuple[str, tuple[str, ...]], str] = {},
) -> tuple[list[Secret], dict[str, str]]:
    """The same value gets one name. Different values never share a name.

    A stored value keeps its stored name. `in_use` holds stored names whose value is still in
    the configuration, so another value cannot take them. A place with a new value keeps the
    name that it had `before`. If the old value is still in use, this counts only for a name that
    comes from this place, and the old value gets another name. The second result holds the old
    and the new name of such a value. `foreign` tells if the repository has a name at other places
    only. Then another machine knows another value for it. `renamed` holds the names that another
    machine already gave to earlier values. `there` holds places whose name is sure. `spare` holds
    names that only this machine knows, so the name of a place wins over them, and also another
    name with the same value. `placed` holds the names in the repository or in an archive. After a
    restore, only they tell the name of a place.
    """
    by_value = {known[name]: name for name in sorted(known, key=lambda name: name not in spare)}
    names, earlier, changed = set(in_use), {}, set()
    waiting = sorted(set(spare) - set(before.values()))
    found = sorted(found, key=lambda s: (s.item.file, s.key, s.name))

    def free(secret: Secret, name: str, others: set[str]) -> str:
        result, number = name, 2
        while result in others or foreign(secret, result):
            result, number = f"{name}_{number}", number + 1
        return result

    for secret in found:
        name = before.get((secret.item.file, secret.key))
        other = by_value.get(secret.value)
        if not name or (other and other not in spare) or name in changed:
            continue
        old = known.get(name)
        if name not in names:
            names.add(name)
            changed.add(name)
            by_value[secret.value] = name
        elif name == secret.name and old is not None:
            changed.add(name)
            new = renamed.get(name, name)
            if new == name or new in names or new in known:
                same = (n for n in waiting if known.get(n) == old)
                new = next(same, "") or free(secret, name, {*names, *known})
            earlier[name] = new
            names.add(earlier[name])
            by_value |= {secret.value: name, old: earlier[name]}
    result = []
    for secret in found:
        place = (secret.item.file, secret.key)
        # Two secrets can have one value here, and different values on another machine.
        same = known.get(secret.name) == secret.value and secret.name not in changed
        name = secret.name if same else by_value.get(secret.value)
        if place in there:
            name = there[place]
            names.add(name)
        elif (
            name in spare
            and (own := placed.get(place, "")) in known
            and own not in {*names, *spare}
        ):
            name = by_value[secret.value] = own
            names.add(name)
        if name is None:
            name = free(secret, secret.name, names)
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
class Other:
    """What this machine syncs with its other repository, and what the repositories hold."""

    groups: list[tuple[Item, list[Piece]]] = field(default_factory=list)
    base: State = field(default_factory=State)
    names: set[str] = field(default_factory=set)  # in both repositories
    remote: State = field(default_factory=State)  # the repository of the items in the scan
    # The old and the new names of values here whose name another machine took.
    freed: dict[str, str] = field(default_factory=dict)
    unsent: set[str] = field(default_factory=set)  # names that no push sent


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
    other: Other | None = None,
) -> Scan:
    """`base` is the last synced state. A place that held a secret there still holds one.
    `other` tells about the items of the other repository."""
    result, found, base, other = Scan(), [], base or State(), other or Other()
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
                if len(value) >= SHORTEST_ANYWHERE and value in piece.text and not leaf.number:
                    found.append(Secret(secret_name(leaf.key), item, leaf.key, value, source))
                else:  # a short value can also be a part of other words in the file
                    line = piece.text.count("\n", 0, max(piece.text.find(value), 0)) + 1
                    place = replace(piece, number=leaf.number)
                    result.in_text.append((place, line, source, value))
    # A secret of the other repository can also be in a text of this one.
    texts = [p.text for _, pieces in groups for p in pieces if not p.raw]
    for item, pieces in other.groups:
        for piece, value, source in _in_pieces([p for p in pieces if p.structured]):
            here = len(value) >= SHORTEST_ANYWHERE and any(value in text for text in texts)
            if here and not piece.number and not accepted(item, value):
                found.append(Secret(secret_name(piece.key), item, piece.key, value, source))
    secrets = _named(result, found, groups, variables, known.values, base, other)
    _capture(result, groups, variables, known, secrets)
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
        secrets = _named(result, found, groups, variables, known.values, base, other)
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
    if any(piece.explained for piece in pieces):
        texts = {}  # the plugin is here, and it marks its options itself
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
    result: Scan,
    found: list[Secret],
    groups,
    variables: Variables,
    known: Mapping[str, str],
    base: State,
    other: Other,
) -> list[Secret]:
    here: dict[tuple[str, tuple[str, ...]], list[str]] = {}
    before, there, placed = {}, {}, {}
    for secret in found:
        place = (secret.item.file, secret.key)
        here.setdefault(place, []).append(secret.value)
        if name := _whole(_before(secret.item, base).get(secret.key, "")):
            before[place] = name
        # The value had this name until another machine took it. If that machine has the same
        # item, the name is right here.
        if name := _whole(_before(secret.item, other.remote).get(secret.key, "")):
            placed[place] = name
        if name in other.freed and known.get(other.freed[name]) == secret.value:
            there[place] = name
    values = {secret.value for secret in found}
    # A text can move to another file, so each file of the last sync counts.
    files = (blob.text or "" for state in (base, other.base) for blob in state.files.values())
    moved = {name for text in files for name in needed(text)}
    lines: dict[str, set[str]] = {}  # each line with a secret and other words, as it is here
    for text in (text for state in (base, other.base) for text in texts_of(state)):
        for line in text.split("\n") if PREFIX in text else ():
            if (names := needed(line)) and _TOKEN_NAME.sub("", line).strip():
                with suppress(MissingVariables):
                    lines.setdefault(variables.render(line, known).strip(), set()).update(names)
    rests = []  # the texts without the secrets that have a place of their own
    for side, state in ((groups, base), (other.groups, other.base)):
        for item, pieces in side:
            hook = item.key[:1] == ("hooks",)
            area = (item.file, item.key[:2] if hook else item.key)
            olds = list(texts_of(state, area)) if item.key else []
            plain = {text for text in olds if not needed(text)}
            held = {name for text in olds for name in needed(text)}
            for piece in pieces:
                text = piece.text
                old = "" if piece.structured else _old_text(state, item, piece)
                if text in plain or text == old:
                    continue  # this place was no secret at the last sync, and it did not change
                for value in here.get((item.file, piece.key), ()) if piece.structured else ():
                    text = text.replace(value, "")
                own = held if piece.structured else needed(old)
                same = {n for line in piece.text.split("\n") for n in lines.get(line.strip(), ())}
                same |= own if piece.structured else own | moved
                rests.append((piece, text, own, same))

    def stands(name: str, value: str) -> Piece | None:
        """Where a stored value is. A short one can also be a part of other words."""
        if len(value) >= SHORTEST_ANYWHERE:
            return next((p for p, text, *_ in rests if value in text), None)
        word, moves = _word(value), len(value) >= SHORTEST_WORD
        for piece, text, own, others in rests:
            if name in (others if moves else own) and word.search(text):
                return piece
        return None

    places = {name: stands(name, value) for name, value in known.items() if value}
    in_use = [n for n, v in known.items() if places.get(n) or v in values]

    def foreign(secret: Secret, name: str) -> bool:
        item = secret.item
        place = (item.file, secret.key if item.key else ())
        texts = (t for s in (base, other.remote) for t in texts_of(s, place))
        return name in other.names and not any(name in needed(text) for text in texts)

    renamed = new_names(base, other.remote)
    spare = {other.freed.get(name, name) for name in other.unsent} - other.names
    names = (before, foreign, renamed, there, spare, placed)
    secrets, result.earlier = unique_names(found, known, in_use, *names)
    listed = {secret.name for secret in secrets}
    kept = [
        Secret(new, piece.item, piece.key, known[old], EARLIER)
        for old, new in result.earlier.items()
        if new not in listed and (piece := places.get(old))
    ]
    # The old value goes first, so a stop between the two does not lose it.
    first = set(result.earlier.values())
    return [*kept, *sorted(secrets, key=lambda s: s.name not in first)]


def texts_of(state: State, area: Address | None = None) -> Iterator[str]:
    """Each text in a state, or in one area of it, in portable form."""
    names = ((name, state.get((name, ()))) for name in state.names())
    for _, value in names if area is None else state.under(area):
        if isinstance(value, Blob):
            yield value.text or ""
        else:
            yield from (text for _, text in strings(value))


def renamed_lines(old: State, new: State) -> dict[str, str]:
    """The lines in which only the names of secrets changed. This is the work of a machine that
    has a new password and keeps the old one in a text."""
    return {a: b for texts in _both_texts(old, new) for a, b in _only_names(*texts)}


def _only_names(before: str, after: str) -> Iterator[tuple[str, str]]:
    """The old and the new form of the lines in which only the names changed."""
    if before == after or not needed(before):
        return
    ours, theirs = before.split("\n"), after.split("\n")
    forms: dict[str, set[str]] = {}
    for line in set(theirs).difference(ours):
        forms.setdefault(_TOKEN_NAME.sub(PREFIX, line), set()).add(line)
    for line in set(ours).difference(theirs):
        found = forms.get(_TOKEN_NAME.sub(PREFIX, line), ()) if needed(line) else ()
        found = [form for form in found if _one_secret(line, form)]
        if len(found) == 1:
            yield line, found[0]


def _one_secret(line: str, other: str) -> bool:
    """True if two lines have the same words, and names of the same secrets. `KEY` and `KEY_2`
    are two values of one secret, but `KEY_1` and `KEY_2` are two secrets."""
    if _TOKEN_NAME.sub(PREFIX, line) != _TOKEN_NAME.sub(PREFIX, other):
        return False
    pairs = zip(_names(line), _names(other), strict=True)
    return all(a == b or a == first_name(b) or first_name(a) == b for a, b in pairs)


def _both_texts(old: State, new: State) -> Iterator[tuple[str, str]]:
    """The texts at one place in two states."""
    for file in old.files.keys() & new.files.keys():
        yield old.files[file].text or "", new.files[file].text or ""
    for file in old.data.keys() & new.data.keys():
        after = dict(strings(new.data[file]))
        yield from ((text, after.get(key, "")) for key, text in strings(old.data[file]))


def new_names(old: State, new: State) -> dict[str, str]:
    """The names that another machine gave to the earlier values of its secrets."""
    pairs: set[tuple[str, str]] = set()
    places: Counter[str] = Counter()
    for before, after in _both_texts(old, new):
        lines = dict(_only_names(before, after))
        for a, b in lines.items():
            pairs |= {(x, y) for x, y in zip(_names(a), _names(b), strict=True) if len(x) < len(y)}
        places.update(n for x in after.split("\n") if x in lines.values() for n in _names(x))
    if not pairs:
        return {}
    # With a second place, the name can belong to a different secret.
    known = {name for text in texts_of(old) for name in needed(text)}
    everywhere = Counter(name for text in texts_of(new) for name in _names(text))
    times = Counter(first for first, _ in pairs)
    sure = {b for _, b in pairs if b not in known and everywhere[b] == places[b]}
    return {a: b for a, b in pairs if b in sure and times[a] == 1}


def first_name(name: str) -> str:
    """`KEY` for `KEY_2`. An earlier value and a second secret get a number."""
    return _NUMBER.sub("", name)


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
