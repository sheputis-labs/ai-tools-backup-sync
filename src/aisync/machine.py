"""The machine that is examined. Tests build one with a fake home folder."""

import os
import platform
import sys
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from functools import cache
from pathlib import Path

from .fonts import installed
from .managed import Policy
from .managed import read as read_policy
from .programs import find


def current_os() -> str:
    if sys.platform == "win32":
        return "windows"
    if sys.platform == "darwin":
        return "macos"
    return "wsl" if "microsoft" in platform.release().lower() else "linux"


@dataclass(frozen=True)
class Machine:
    os: str
    home: Path
    env: Mapping[str, str] = field(default_factory=dict)
    hostname: str = ""
    which: Callable[[str], str | None] = lambda name: None
    public: Callable[[str], bool] = lambda url: False  # the address is known as public
    fonts: Callable[[], set[str] | None] = lambda: None  # None means that it cannot tell
    managed: Callable[[], Policy] = Policy  # settings of a company

    @classmethod
    def current(cls) -> "Machine":
        system, home, env = current_os(), Path.home(), dict(os.environ)
        found = cache(lambda: installed(system, home, env))
        policy = cache(lambda: read_policy(system, home, env))
        return cls(system, home, env, platform.node(), find, fonts=found, managed=policy)

    def expand(self, text: str) -> Path:
        """Expand `~`, the home variables, and %APPDATA% without a shell."""
        appdata = self.env.get("APPDATA") or str(self.home / "AppData" / "Roaming")
        text = text.replace("%APPDATA%", appdata)
        for name in ("${HOME}", "$HOME", "$env:USERPROFILE", "%USERPROFILE%"):
            if text.startswith(name):
                text = "~" + text[len(name) :]
        if text == "~" or text.startswith(("~/", "~\\")):
            return self.home / text[2:].replace("\\", "/")
        return Path(text)
