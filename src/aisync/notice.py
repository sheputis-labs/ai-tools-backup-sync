"""One line at the start of a Claude Code session, for the hook of the plugin.

The line comes from the last fetch, so the session never waits for the network. A separate
process gets the next state. Nothing here changes a file of a tool.
"""

import os
import subprocess
import sys
from collections.abc import Iterable
from datetime import datetime, timedelta
from pathlib import Path

from .repository import Repository
from .sync import Engine

FRESH = timedelta(minutes=15)


def text(engines: Iterable[Engine]) -> str:
    """Empty if there is nothing to do."""
    count = {"pull": 0, "push": 0, "conflicts": 0}
    for engine in engines:
        if engine.repository.connected and not engine.store.guest:
            changes = engine.changes(engine.view(keep="local"))
            count = {name: count[name] + len(changes[name]) for name in count}
    parts = [f"{_items(count[n])} to {n}" for n in ("pull", "push") if count[n]]
    if count["conflicts"]:
        parts.append(f"{_items(count['conflicts'])} with changes on both sides")
    if not parts:
        return ""
    # A conflict needs a pull too, and a push must come after it.
    command = "pull" if count["pull"] or count["conflicts"] else "push"
    return f"aisync: {', '.join(parts)}. Use /aisync:{command}, or run aisync {command}."


def _items(count: int) -> str:
    return "1 item" if count == 1 else f"{count} items"


def is_old(repository: Repository) -> bool:
    last = repository.last_fetch
    return repository.connected and (last is None or datetime.now() - last > FRESH)


def fetch_later(folder: Path) -> subprocess.Popen:
    """Start `aisync notice --fetch`, and do not wait. The session can end before it.

    The session runs in any project, also in a foreign one. So Python must not load modules
    from the current folder, and the process works in the state folder.
    """
    options: dict = {"start_new_session": True}
    if sys.platform == "win32":
        flags = subprocess.CREATE_NEW_PROCESS_GROUP | subprocess.CREATE_NO_WINDOW
        options = {"creationflags": flags}
    code = "import sys; from aisync.cli import main; sys.exit(main())"
    return subprocess.Popen(
        [sys.executable, "-I", "-c", code, "notice", "--fetch"],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        cwd=folder,
        env=os.environ | {"SSH_ASKPASS_REQUIRE": "never"},
        **options,
    )
