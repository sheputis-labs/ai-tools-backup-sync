"""Find a program. The folder where the user works must not supply one."""

import os
import shutil


def find(name: str) -> str | None:
    """The full path. Without it, Windows starts a `git.exe` from the current folder first."""
    if os.name == "nt":
        os.environ["NODEFAULTCURRENTDIRECTORYINEXEPATH"] = "1"
    folders = [p for p in os.environ.get("PATH", os.defpath).split(os.pathsep) if os.path.isabs(p)]
    return shutil.which(name, path=os.pathsep.join(folders)) if folders else None


def required(name: str) -> str:
    found = find(name)
    if found is None:
        raise FileNotFoundError(name)
    return found
