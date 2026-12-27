"""The machine that is examined. Tests build one with a fake home folder."""

import os
import platform
import shutil
import sys
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from pathlib import Path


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

    @classmethod
    def current(cls) -> "Machine":
        return cls(current_os(), Path.home(), dict(os.environ), platform.node(), shutil.which)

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
