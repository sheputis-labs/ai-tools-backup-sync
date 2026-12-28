"""Find out if a plugin marketplace is public. An unknown answer counts as private.

The check asks the host of the marketplace without any sign-in. The answers stay in the state
folder, so all other commands work without a network.
"""

import json
import os
import re
import subprocess
import tempfile
from collections.abc import Callable, Iterable, Mapping
from concurrent.futures import ThreadPoolExecutor
from datetime import date, timedelta
from pathlib import Path
from typing import Any

from .private import write_private
from .programs import required

# Hosts that only one network knows. `host.docker.internal` is the same on each machine.
PRIVATE_NAME = re.compile(
    r"(?<![\w.-])(?!host\.docker\.)(?:[\w-]+\.)+"
    r"(?:local|localdomain|internal|intra|intranet|lan|corp|home\.arpa)(?![\w-]|\.\w)",
    re.I,
)

PRIVATE_IP = re.compile(
    r"(?<![\w.])(?:10(?:\.\d{1,3}){3}|192\.168(?:\.\d{1,3}){2}"
    r"|172\.(?:1[6-9]|2\d|3[01])(?:\.\d{1,3}){2}|169\.254(?:\.\d{1,3}){2}"
    r"|100\.(?:6[4-9]|[7-9]\d|1[01]\d|12[0-7])(?:\.\d{1,3}){2})(?![\w.]|-[a-z])"
    r"|(?<![\w:.])f[cd][\da-f]{2}:[\da-f:]*:[\da-f]*(?![\w:])",
    re.I,
)


def private_host(text: str) -> re.Match[str] | None:
    """A name or an address of one network, in any text."""
    return PRIVATE_NAME.search(text) or PRIVATE_IP.search(text)


# A server in a company network can answer without a sign-in too, so only these hosts count.
HOSTS = {"github.com", "gitlab.com", "bitbucket.org", "codeberg.org"}
_REPO = re.compile(r"[\w.-]+/[\w.-]+")
_URL = re.compile(
    r"(?:(?:https://|ssh://git@)(?P<host>[\w.-]+)/|git@(?P<short>[\w.-]+):)"
    r"(?P<path>[\w./~-]+?)(?:\.git)?/?"
)
_NO_ACCESS = re.compile(
    rb"could not read Username|Authentication failed|not found|terminal prompts disabled"
    rb"|error: 40[134]",
    re.I,
)

Ask = Callable[[str], bool | None]
LONGEST = timedelta(days=30)  # an old answer without a new one does not count


def address(source: object) -> str:
    """The web address of a marketplace on a public host. Empty for all others."""
    if not isinstance(source, Mapping) or source.get("headers") or source.get("headersHelper"):
        return ""
    if source.get("source") == "github":
        repo = str(source.get("repo", ""))
        valid = _REPO.fullmatch(repo) and ".." not in repo
        return f"https://github.com/{repo.removesuffix('.git')}" if valid else ""
    if source.get("source") != "git":
        return ""
    match = _URL.fullmatch(str(source.get("url", "")))
    if match is None:
        return ""
    host = (match["host"] or match["short"]).lower()
    if host not in HOSTS or ".." in match["path"]:
        return ""
    return f"https://{host}/{match['path']}"


def ask_host(url: str) -> bool | None:
    """True if anybody can read the repository. None if the host gives no answer."""
    with tempfile.TemporaryDirectory() as empty:
        # An empty home folder holds no credential helper and no .netrc file.
        env = {k: v for k, v in os.environ.items() if not k.startswith(("GIT_", "GCM_"))}
        env |= {"HOME": empty, "USERPROFILE": empty, "XDG_CONFIG_HOME": empty, "LC_ALL": "C"}
        env |= {"GIT_TERMINAL_PROMPT": "0", "GIT_CONFIG_NOSYSTEM": "1", "GCM_INTERACTIVE": "never"}
        options = ["-c", "credential.helper=", "-c", "core.askPass=", "-c", "protocol.allow=never"]
        ask = ["-c", "protocol.https.allow=always", "ls-remote", url, "HEAD"]
        try:
            command = [required("git"), *options, *ask]
            done = subprocess.run(
                command, env=env, cwd=empty, capture_output=True, timeout=15, check=False,
                stdin=subprocess.DEVNULL,
            )  # fmt: skip
        except (OSError, subprocess.TimeoutExpired):
            return None
    if done.returncode == 0:
        return True
    return False if _NO_ACCESS.search(done.stderr) else None


class PublicList:
    """Addresses that were public at the last check. A call tells if an address is one."""

    def __init__(self, file: Path):
        self.file = file
        try:
            data = json.loads(file.read_text("utf-8"))
            self.checked: dict[str, str] = {str(k): str(v) for k, v in data.items()}
        except (OSError, ValueError, AttributeError):
            self.checked = {}

    def __call__(self, url: str) -> bool:
        try:
            return date.today() - date.fromisoformat(self.checked[url]) <= LONGEST
        except (KeyError, ValueError):
            return False

    def refresh(self, urls: Iterable[str], ask: Ask | None = None) -> None:
        """Ask again one time each day. Without an answer, the last answer stays."""
        today = date.today().isoformat()
        open_urls = sorted({u for u in urls if u and self.checked.get(u) != today})
        if not open_urls:
            return
        with ThreadPoolExecutor(max_workers=8) as pool:
            answers: list[Any] = list(pool.map(ask or ask_host, open_urls))
        before = dict(self.checked)
        for url, public in zip(open_urls, answers, strict=True):
            if public:
                self.checked[url] = today
            elif public is False:
                self.checked.pop(url, None)
        if self.checked != before:
            write_private(self.file, json.dumps(self.checked, indent=1).encode())
