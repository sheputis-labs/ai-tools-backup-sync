"""The checks. Each one reads portable text or values and yields findings."""

import re
from collections import defaultdict
from collections.abc import Iterable, Iterator, Mapping

from .content import Piece
from .findings import Finding, Severity
from .fonts import named_fonts
from .model import Item, SyncClass
from .shell import (
    DIALECT,
    LINUX_ONLY,
    MAC_ONLY,
    SHELLS,
    WINDOWS_ONLY,
    command_programs,
    file_programs,
    front_matter_needs,
    script_programs,
    without_comments,
)
from .variables import without_tokens
from .visibility import private_host

BLOCK, WARN, INFO = Severity.BLOCK, Severity.WARN, Severity.INFO
NOT_MAC, NOT_LINUX, NOT_WINDOWS = ("linux", "windows"), ("macos", "windows"), ("macos", "linux")
_REST = r"[^\s\"'`<>|;,)\]}\N{REPLACEMENT CHARACTER}]*"
_START = r"(?<![\w.~\N{REPLACEMENT CHARACTER}/\\-])"
BUNDLED_FONTS = {"JetBrains Mono", "Geist Mono", "Geist"}  # part of the Herdr app
_EXAMPLE_USERS = {"you", "user", "username", "me", "name", "yourname", "example", "runner"}
_PATHS = (
    ("home", re.compile(rf"{_START}(?:/Users|/home)/(?P<user>[\w.@-]+){_REST}")),
    ("home", re.compile(rf"{_START}[A-Za-z]:[\\/]+Users[\\/]+(?P<user>[\w.@-]+){_REST}")),
    ("brew", re.compile(rf"{_START}(?:/opt/homebrew|/usr/local/(?:bin|opt|Cellar)){_REST}")),
    ("brew", re.compile(rf"{_START}/home/linuxbrew{_REST}")),
    ("application", re.compile(rf"{_START}/(?:Applications|Library|System)/{_REST}")),
    ("temp", re.compile(rf"{_START}/(?:private/|var/folders/){_REST}")),
    ("temp", re.compile(rf"{_START}/tmp(?![\w-]){_REST}")),  # noqa: S108
    ("mount", re.compile(rf"{_START}/(?:Volumes|mnt|media)/{_REST}")),
    ("windows", re.compile(rf"{_START}[A-Za-z]:[\\/](?![\\/])[\w.]{_REST}")),
    ("other", re.compile(rf"{_START}/(?:opt|srv|data)/[\w.]{_REST}")),
    ("etc", re.compile(rf"{_START}/etc/[\w.]{_REST}")),
)
_PATH_TEXT = {
    "home": ("is in the home folder of another user", (), WARN),
    "brew": ("is a Homebrew folder", (), WARN),
    "application": ("exists only on macOS", NOT_MAC, WARN),
    "temp": ("is a temp folder that differs between systems", ("windows",), WARN),
    "mount": ("is a mounted drive", (), WARN),
    "windows": ("is a Windows path", NOT_WINDOWS, WARN),
    "other": ("is a folder that another machine can lack", (), WARN),
    "etc": ("does not exist on Windows", ("windows",), WARN),
}
_LOOPBACK = re.compile(r"(?<![\w.])(?:127\.0\.0\.1|localhost|\[::1\])(?![\w.-])")
_PRIVATE_IP = re.compile(
    r"(?<![\w.])(?:10\.\d{1,3}|192\.168|172\.(?:1[6-9]|2\d|3[01]))\.\d{1,3}\.\d{1,3}(?![\w.])"
)
_DEVICE = re.compile(r"\b[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}\b", re.I)
_BAD_NAME = re.compile(r'[<>:"|?*\\\x00-\x1f]|(?:[ .]$)')
_RESERVED = re.compile(r"(?:con|prn|aux|nul|com\d|lpt\d)(?:\..*)?", re.I)


MEDIA = {
    *(".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico", ".bmp", ".tiff", ".avif", ".icns"),
    *(".mp3", ".wav", ".ogg", ".m4a", ".aiff", ".aif", ".caf", ".flac", ".mp4", ".mov", ".webm"),
}


def _line(text: str, position: int) -> int:
    return text.count("\n", 0, position) + 1


def _at(piece: Piece, position: int) -> dict:
    if piece.structured:
        return {"where": " > ".join(piece.key[len(piece.item.key) :])}
    return {"where": piece.file, "line": _line(piece.text, position)}


def paths(piece: Piece, portable: str) -> Iterator[Finding]:
    """Absolute paths that no variable covers."""
    text = without_tokens(portable)
    taken: list[tuple[int, int]] = []
    seen: set[str] = set()
    for kind, pattern in _PATHS:
        for match in pattern.finditer(text):
            if any(a < match.end() and match.start() < b for a, b in taken):
                continue
            taken.append(match.span())
            path = match[0].rstrip(".:")
            if path in seen:
                continue
            seen.add(path)
            reason, targets, severity = _PATH_TEXT[kind]
            user = (match.groupdict().get("user") or "").lower()
            if user in _EXAMPLE_USERS:
                reason, severity = "looks like an example", INFO
            elif path == "/tmp" and not piece.structured:  # noqa: S108
                severity = INFO
            where = _at(piece, match.start())
            message = f"{path} {reason}"
            proposal = "machine" if kind in ("application", "brew") else "variable"
            proposal = "literal" if kind in ("temp", "etc") else proposal
            yield Finding(
                "path",
                severity,
                piece.item,
                message,
                path,
                **where,
                targets=targets,
                proposal=proposal,
                private=kind == "home" and severity is WARN,
            )


def machine_values(piece: Piece, portable: str, hostname: str) -> Iterator[Finding]:
    """Values that are true for one machine only."""
    text = without_tokens(portable)
    checks = [(_PRIVATE_IP, "a private network address")]
    if piece.structured:
        checks += [(_LOOPBACK, "an address on this machine"), (_DEVICE, "an ID")]
    short = hostname.partition(".")[0]
    if len(short) >= 3 and piece.structured:
        pattern = re.compile(rf"(?<![\w-]){re.escape(short)}(?![\w-])", re.I)
        checks.append((pattern, "the name of this machine"))
    for pattern, reason in checks:
        match = pattern.search(text)
        if match:
            yield Finding(
                "machine-value",
                WARN,
                piece.item,
                f"holds {reason}",
                match[0],
                **_at(piece, match.start()),
                proposal="machine",
                private=True,
            )


def private_hosts(piece: Piece) -> Iterator[Finding]:
    """A command that names a host of one network, for example of an employer."""
    if piece.item.file != "claude/settings.json" or not piece.structured:
        return
    if match := private_host(piece.text):
        where = _at(piece, match.start())
        text = "names a host that only one network knows"
        yield Finding(
            *("private-host", WARN, piece.item, text, match[0].lower()),
            **where,
            proposal="account",
            private=True,
        )


def markers(
    piece: Piece, portable: str, pattern: re.Pattern[str] | None, kinds: Mapping[str, str]
) -> Iterator[Finding]:
    if pattern is None:
        return
    text = without_tokens(portable)
    seen = set()
    for match in pattern.finditer(text):
        where, term = _at(piece, match.start()), match[0].lower()
        if (term, where.get("line")) in seen:
            continue
        seen.add((term, where.get("line")))
        # The evidence is the complete line, so another line with the term is a new finding.
        start, end = text.rfind("\n", 0, match.start()) + 1, text.find("\n", match.end())
        yield Finding(
            "marker",
            BLOCK,
            piece.item,
            f"holds a marker: {kinds[term]}",
            f"{term}\n{text[start : end if end >= 0 else None].strip().lower()}",
            **where,
            proposal="account",
            private=True,
        )


def marker_names(
    item: Item,
    names: Iterable[tuple[str, str]],
    pattern: re.Pattern[str] | None,
    kinds: Mapping[str, str],
) -> Iterator[Finding]:
    """A name of a file, a server, or a link target goes to the repository too."""
    if pattern is None:
        return
    for where, name in names:
        match = pattern.search(re.sub(r"[_\W]+", " ", name)) or pattern.search(name)
        if match:
            text = f"has a marker in a name: {kinds[match[0].lower()]}"
            yield Finding(
                *("marker", BLOCK, item, text, f"name {name.lower()}", where),
                proposal="account",
                private=True,
            )


def encoding(piece: Piece) -> Iterator[Finding]:
    if piece.binary:
        if not piece.file.lower().endswith(tuple(MEDIA)):
            text = "is a binary file, so aisync cannot search it for secrets"
            yield Finding("encoding", WARN, piece.item, text, piece.file, piece.file)
    elif piece.raw:
        text = "is not UTF-8 text, so its paths and secrets cannot change for another machine"
        yield Finding("encoding", WARN, piece.item, text, piece.file, piece.file)


def scripts(piece: Piece) -> Iterator[Finding]:
    """Script types, options, and line endings."""
    if not piece.script:
        return
    name = (piece.file or piece.item.path).lower()
    where = {"where": piece.file}
    if piece.crlf:
        yield Finding(
            "line-endings",
            INFO,
            piece.item,
            "has CRLF line endings, stored with LF",
            "crlf",
            piece.file,
        )
    if not name.endswith((".ps1", ".bat", ".cmd")) and not piece.shell:
        yield from _system_programs(piece.item, file_programs(name, piece.text), where)
        return
    if name.endswith((".ps1", ".bat", ".cmd")):
        if not name.endswith(".ps1"):
            yield Finding(
                "shell",
                WARN,
                piece.item,
                "is a Windows script",
                name,
                piece.file,
                targets=NOT_WINDOWS,
                proposal="limit",
            )
        return
    text = without_comments(piece.text)
    yield from _dialect(piece.item, text, where)
    yield from _system_programs(piece.item, script_programs(piece.text), where)


def commands(item: Item, lines: Iterable[str]) -> Iterator[Finding]:
    for command in lines:
        programs = command_programs(command)
        shells = sorted(programs & SHELLS)
        if shells:
            yield Finding(
                "shell",
                WARN,
                item,
                f"runs {shells[0]}, and Windows needs Git Bash for it",
                shells[0],
                targets=("windows",),
                proposal="limit",
            )
        if item.key[:1] == ("mcpServers",) and programs & {"npx", "npm", "pnpm", "yarn"}:
            yield Finding(
                "shell",
                WARN,
                item,
                "npx can need `cmd /c` on Windows",
                "npx",
                targets=("windows",),
                proposal="limit",
            )
        yield from _dialect(item, command, {})
        yield from _system_programs(item, programs, {})


def _dialect(item: Item, text: str, where: dict) -> Iterator[Finding]:
    for pattern, name, targets in DIALECT:
        match = pattern.search(text)
        if match:
            yield Finding(
                "shell",
                WARN,
                item,
                f"uses `{name}`, which differs there",
                name,
                **where,
                targets=targets,
                proposal="limit",
            )


def _system_programs(item: Item, programs: set[str], where: dict) -> Iterator[Finding]:
    groups = (
        (MAC_ONLY, NOT_MAC, "macOS"),
        (LINUX_ONLY, NOT_LINUX, "Linux"),
        (WINDOWS_ONLY, NOT_WINDOWS, "Windows"),
    )
    for names, targets, system in groups:
        for name in sorted(programs & names):
            yield Finding(
                "shell",
                WARN,
                item,
                f"calls {name}, which exists only on {system}",
                name,
                **where,
                targets=targets,
                proposal="limit",
            )


def programs_of(item: Item, item_pieces: Iterable[Piece], lines: Iterable[str]) -> set[str]:
    """Programs that a target must have. Programs of one system have their own finding."""
    found = set().union(*(command_programs(c) for c in lines)) - SHELLS
    for piece in item_pieces:
        if not piece.key:
            found |= file_programs(piece.name, piece.text) | front_matter(piece)[0]
    return found - MAC_ONLY - LINUX_ONLY - WINDOWS_ONLY


def front_matter(piece: Piece) -> tuple[set[str], set[str]]:
    """Programs and MCP servers that a skill, an agent, or a command names."""
    folders = ("skills/", "agents/", "commands/")
    if piece.key or not piece.name.endswith(".md") or not piece.item.path.startswith(folders):
        return set(), set()
    return front_matter_needs(piece.text)


def server_id(name: str) -> str:
    """Claude Code replaces other characters in the name of a tool."""
    return re.sub(r"[^A-Za-z0-9_-]", "_", name)


def servers(item: Item, item_pieces: Iterable[Piece], known: Mapping[str, Item]) -> list[Finding]:
    """`known` holds the MCP servers of this machine."""
    found = []
    for name in sorted(set().union(*(front_matter(p)[1] for p in item_pieces))):
        server = known.get(name)
        if server is None:
            text = f"names the MCP server {name}, which this machine does not have"
        elif server.cls is not SyncClass.SYNC:
            text = f"names the MCP server {name}, which stays on this machine"
        else:
            continue
        found.append(Finding("mcp-server", WARN, item, text, name, proposal="opt-in", private=True))
    return found


def fonts(item: Item, data: object, available: set[str] | None, system: str) -> list[Finding]:
    names = sorted(named_fonts(data) - BUNDLED_FONTS)
    found = []
    for name in names:
        if available is not None and name.lower() not in available:
            text = f"this machine does not have the font {name}"
            found.append(
                Finding(
                    *("font", WARN, item, text, name),
                    targets=(system,),
                    proposal="install",
                    private=True,
                )
            )
        text = f"needs the font {name} on each machine. Font files do not sync"
        found.append(Finding("font", INFO, item, text, name, proposal="install"))
    return found


def left_out(item: Item, links: list[str], font_files: list[str]) -> Iterator[Finding]:
    if links:
        text = f"holds links that do not sync: {', '.join(links[:5])}"
        yield Finding("link", WARN, item, text, " ".join(links), proposal="literal")
    if font_files:
        text = f"holds {len(font_files)} font files, which do not sync"
        yield Finding("font", INFO, item, text, " ".join(font_files), proposal="install")


def plugin(item: Item, lines: Iterable[str], options: list[str]) -> Iterator[Finding]:
    """Findings for an installed plugin that comes from a marketplace."""
    programs = set().union(*(command_programs(c) for c in lines))
    yield from _system_programs(item, programs, {})
    if options:
        text = (
            f"has options that Claude Code keeps in its own store: {', '.join(options)}. "
            f"On each other machine, run: claude plugin configure {item.key[1]}"
        )
        yield Finding("plugin-option", INFO, item, text, " ".join(options), proposal="literal")


def bad_name(name: str) -> bool:
    """True for a name that Windows does not allow."""
    return bool(_BAD_NAME.search(name) or _RESERVED.fullmatch(name))


def file_names(entries: Iterable[tuple[Item, str]]) -> Iterator[Finding]:
    """Names that Windows does not allow, and names that differ only in case."""
    by_case: dict[str, dict[str, Item]] = defaultdict(dict)
    for item, name in entries:
        full = f"{item.path}/{name}" if name else item.path
        by_case[f"{item.tool}/{full}".lower()][full] = item
        bad = [p for p in full.split("/") if bad_name(p)]
        if bad:
            yield Finding(
                "file-name",
                BLOCK,
                item,
                f"Windows does not allow the name {bad[0]!r}",
                full,
                where=name,
                targets=("windows",),
                proposal="account",
            )
        elif len(full) > 180:
            yield Finding(
                "file-name",
                WARN,
                item,
                "the path can be too long for Windows",
                full,
                where=name,
                targets=("windows",),
                proposal="literal",
            )
    for names in by_case.values():
        if len(names) > 1:
            first, item = sorted(names.items())[0]
            text = "the names differ only in case: " + ", ".join(sorted(names))
            yield Finding(
                "file-name",
                BLOCK,
                item,
                text,
                first,
                targets=("macos", "windows"),
                proposal="account",
            )


def older(first: str, second: str) -> bool:
    """True if the first version is older. Text without numbers is never older."""

    def numbers(text: str) -> list[int]:
        return [int(n) for n in re.findall(r"\d+", text)[:3]]

    a, b = numbers(first), numbers(second)
    return bool(a and b) and a < b
