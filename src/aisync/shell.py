"""Find the programs that commands and shell scripts call. Nothing runs.

This is a scan and not a shell parser. It can miss a program or name one too many, so its
findings never block.
"""

import re
import shlex
from collections.abc import Mapping
from pathlib import PurePosixPath
from typing import Any

from .model import Item

SHELLS = {"bash", "sh", "zsh", "dash", "ksh", "fish"}


def _words(text: str) -> set[str]:
    return set(text.split())


# Shell words, and tools that macOS, Linux, and Git Bash all have.
COMMON = SHELLS | _words("""
    alias break builtin case cd command continue declare do done echo elif else esac eval exec exit
    export false fi for function getopts hash if in jobs let local mapfile printf pwd read readonly
    return select set shift shopt source test then time trap true type typeset ulimit umask unset
    until wait while awk basename cat chmod cp cut date dirname env expr find grep head hostname id
    kill ln ls mkdir mktemp mv nohup od paste ps readlink rm rmdir sed seq sleep sort stat tail tee
    touch tr uname uniq wc which whoami xargs
""")
MAC_ONLY = _words("""
    afplay caffeinate defaults diskutil ditto dscl launchctl mdfind open osascript pbcopy pbpaste
    plutil pmset say scutil security sw_vers terminal-notifier xcode-select xcodebuild xcrun
""")
LINUX_ONLY = {"apt", "apt-get", "journalctl", "notify-send", "systemctl", "xclip", "xdg-open"}
WINDOWS_ONLY = {"cmd", "cmd.exe", "powershell", "powershell.exe", "wslpath"}
# Options that differ between the BSD tools of macOS and the GNU tools of Linux and Git Bash.
DIALECT = (
    (re.compile(r"\bsed\s+(?:-\w+\s+)*-i\s+(?:''|\"\")"), "sed -i ''", ("linux", "windows")),
    (re.compile(r"\bsed\s+(?:-[nErz]+\s+)*-i\s+(?!''|\"\")\S"), "sed -i", ("macos",)),
    (re.compile(r"\bstat\s+-f\b"), "stat -f", ("linux", "windows")),
    (re.compile(r"\bstat\s+(?:-c|--format)\b"), "stat -c", ("macos",)),
    (re.compile(r"\bdate\s+-(?:v|j)\S*"), "date -v or -j", ("linux", "windows")),
    (re.compile(r"\bdate\s+(?:-d\b|--date)"), "date -d", ("macos",)),
    (re.compile(r"\bgrep\s+-\w*P"), "grep -P", ("macos",)),
    (re.compile(r"\bhostname\s+-\w"), "hostname with an option", ("windows",)),
)
_COMMENT = re.compile(r"(^|\s)#.*")
_QUOTED = re.compile(r"'[^']*'|\"(?:[^\"\\]|\\.)*\"", re.S)
_FUNCTION = re.compile(r"^\s*(?:function\s+)?([\w-]+)\s*\(\s*\)", re.M)
_CALL = re.compile(
    r"(?:^|[|;&(`{]|\b(?:then|do|else|if|elif|while|until|exec|command|sudo|xargs|!)\s)[ \t]*"
    r"(?:\w+=(?:\"[^\"\n]*\"|'[^'\n]*'|[^\s\"'$(]*)[ \t]+)*"
    r"([A-Za-z][\w.+-]*)(?![\w.+-]|\s*[=()]|/)",
    re.M,
)


CODE = {".py": "python3", ".js": "node", ".mjs": "node", ".rb": "ruby", ".pl": "perl"}
_STARTED = re.compile(
    r"\b(?:subprocess\.\w+|Popen|check_output|check_call|execFile(?:Sync)?|execSync|spawn(?:Sync)?"
    r"|os\.system|shutil\.which)\(\s*\[?\s*[rf]?[\"'`]([A-Za-z][\w.+-]*)"
)
_FRONT = re.compile(r"---[^\S\n]*\n(.*?)\n---[^\S\n]*(?:\n|$)", re.S)
_SERVERS = re.compile(r"^mcpServers:[ \t]*((?:.*)(?:\n[ \t]*-[ \t]*[\w-]+[ \t]*$)*)", re.M)


def _runs_in_quotes(match: re.Match[str]) -> str:
    """Inside double quotes, only the text in $( ) runs. Pipes there are plain text."""
    inner = re.findall(r"\$\([^)]*\)", match[0]) if match[0][0] == '"' else []
    return " ".join(inner) or '""'


def without_comments(script: str) -> str:
    return _COMMENT.sub(r"\1", script)


def script_programs(script: str) -> set[str]:
    text = without_comments(script)
    own = set(_FUNCTION.findall(text))
    text = re.sub(r"\\\n", " ", text)
    text = _QUOTED.sub(_runs_in_quotes, text)
    return {name for name in _CALL.findall(text) if name not in COMMON and name not in own}


def interpreter(text: str) -> str:
    """The program in the first line, for example `python3` in `#!/usr/bin/env python3`."""
    if not text.startswith("#!"):
        return ""
    words = text[2:].split("\n", 1)[0].split()
    if words and words[0].endswith("/env"):
        words = [w for w in words[1:] if not w.startswith("-") and "=" not in w]
    return PurePosixPath(words[0]).name if words else ""


def is_shell(name: str, program: str) -> bool:
    return program in SHELLS or (not program and name.endswith((".sh", ".bash", ".zsh")))


def file_programs(name: str, text: str) -> set[str]:
    """Programs that a script file needs, with its interpreter."""
    program = interpreter(text)
    if is_shell(name, program):
        return script_programs(text)
    suffix = PurePosixPath(name).suffix
    if not program and "scripts/" in name:
        program = CODE.get(suffix, "")
    if not program and suffix not in CODE:
        return set()
    return ({program} | set(_STARTED.findall(text))) - COMMON - {""}


def front_matter_needs(text: str) -> tuple[set[str], set[str]]:
    """Programs and MCP servers that the first block of a skill or an agent names."""
    match = _FRONT.match(text)
    if not match:
        return set(), set()
    lines = [x for x in match[1].splitlines() if not x.lower().startswith("disallowed")]
    block = "\n".join(lines)
    listed = _SERVERS.search(block)
    servers = set(re.findall(r"\w[\w-]*", listed[1])) if listed else set()
    servers |= {s for s in re.findall(r"\bmcp__([\w-]+?)(?:__|\b)", block)}
    programs = set(re.findall(r"\bBash\(\s*([A-Za-z][\w.+-]*)", block))
    # A server of a plugin comes with the plugin.
    return programs - COMMON, {s for s in servers if not s.startswith("plugin_")}


def command_programs(command: str) -> set[str]:
    """Programs in one command line, with the shell if one is named."""
    command = re.sub(r"(?<![\w])[A-Za-z]:(?=[\\/])", "", command)  # the drive of a Windows path
    found = script_programs(command)
    try:
        words = shlex.split(command, posix=True)
    except ValueError:
        words = command.split()
    if words and "/" not in words[0]:
        first = PurePosixPath(words[0]).name
        if first in SHELLS or first not in COMMON:
            found.add(first)
    return {f for f in found if re.fullmatch(r"[\w.+-]+", f) and "=" not in f}


def commands_of(item: Item, value: Any) -> list[str]:
    """Commands that a structured item runs."""
    if not item.executable:
        return []
    if isinstance(value, str):
        # Plugin state is a boolean, and permission rules are not commands.
        return [value] if item.key[0] != "permissions" else []
    if not isinstance(value, Mapping):
        return []
    command = value.get("command")
    if item.key[0] in ("permissions", "enabledPlugins", "extraKnownMarketplaces"):
        return []
    return [command] if isinstance(command, str) else []
