"""Terms that connect content to an account, an employer, or a client.

The terms come from this machine and stay on it. A finding names the kind of the term and
never the term.
"""

import re
from collections.abc import Iterator, Mapping
from pathlib import Path

from .documents import DocumentError, load
from .machine import Machine

SHORTEST = 3
# Owners of public code that many people use. They say nothing about the user.
PUBLIC_OWNERS = {"anthropics", "openai", "github", "microsoft", "google", "apple", "homebrew"}
# These words are in each repository of aisync, so they cannot be markers.
OWN_WORDS = {"localhost", "aisync", "base", "claude", "herdr", "layers", "settings", "json"}
_REMOTE = re.compile(
    r"^[ \t]*url[ \t]*=[ \t]*(?:\w+://)?(?:[^@/\s]+@)?([^:/\s]+)[:/]+([^:/\s][^/\s]*)/", re.M
)
_EMAIL = re.compile(r"^\s*email\s*=\s*\"?([^\s\"]+@[^\s\"]+)", re.M)
_GH_USER = re.compile(r"^        ([A-Za-z0-9][\w-]*):\s*$|^    user:\s*(\S+)", re.M)


def collect_markers(machine: Machine, extra: list[str]) -> dict[str, str]:
    """Each term in lower case, with its kind."""
    found: dict[str, str] = {}
    pairs = [(term, "your own term") for term in extra]
    pairs += [(email, "email address") for email in _emails(machine)]
    pairs += [(name, "GitHub account") for name in _github_accounts(machine)]
    host = machine.hostname
    pairs += [(name, "host name") for name in (host, host.partition(".")[0])]
    pairs += [(name, "organization in a git remote") for name in _owners(machine)]
    for term, kind in pairs:
        term = term.strip().lower()
        if len(term) >= SHORTEST and term not in PUBLIC_OWNERS | OWN_WORDS:
            found.setdefault(term, kind)
    return found


def marker_pattern(markers: Mapping[str, str]) -> re.Pattern[str] | None:
    if not markers:
        return None
    terms = "|".join(re.escape(t) for t in sorted(markers, key=len, reverse=True))
    return re.compile(rf"(?<![A-Za-z0-9])(?:{terms})(?![A-Za-z0-9])", re.IGNORECASE)


def _text(file: Path) -> str:
    try:
        return file.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return ""


def _emails(machine: Machine) -> list[str]:
    files = (machine.home / ".gitconfig", machine.home / ".config/git/config")
    return [e for file in files for e in _EMAIL.findall(_text(file))]


def _github_accounts(machine: Machine) -> list[str]:
    if machine.env.get("GH_CONFIG_DIR"):
        folder = Path(machine.env["GH_CONFIG_DIR"])
    elif machine.os == "windows":
        folder = machine.expand("%APPDATA%/GitHub CLI")
    else:
        folder = machine.home / ".config/gh"
    return [a or b for a, b in _GH_USER.findall(_text(folder / "hosts.yml"))]


def _owners(machine: Machine) -> Iterator[str]:
    """Owners of the git remotes of the projects that Claude Code knows."""
    moved = machine.env.get("CLAUDE_CONFIG_DIR")
    folder = machine.expand(moved) if moved else machine.home
    try:
        projects = load(folder / ".claude.json", "json").data.get("projects")
    except (DocumentError, OSError):
        return
    for project in projects if isinstance(projects, Mapping) else ():
        for _, owner in _REMOTE.findall(_text(Path(project) / ".git" / "config")):
            yield owner
