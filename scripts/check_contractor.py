"""Set up a workstation of a company as a guest, and remove everything again.

This runs the installed program, and not the Python code. All content is invented.
Usage: python scripts/check_contractor.py PATH_OF_AISYNC
"""

import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

from aisync.archive import Archive

RULES = 'format = 1\nkind = "portable"\n'
STATUS = {"type": "command", "command": "${aisync:claude_home}/status.sh"}
SERVER = {"command": "node", "args": ["db.js"], "env": {"DB_TOKEN": "${aisync:secret:DB_TOKEN}"}}
SETTINGS = {"model": "opus", "tui": "fullscreen", "statusLine": STATUS}
PORTABLE = {
    "aisync.toml": RULES,
    "base/files.json": json.dumps({"executable": ["claude/status.sh"]}),
    "base/claude/CLAUDE.md": "My own rules\n",
    "base/claude/status.sh": "#!/bin/sh\necho mine\n",
    "base/claude/skills/mine/SKILL.md": "My skill\n",
    "base/claude/themes/mine.json": '{"name": "mine"}\n',
    "base/claude/settings.json": json.dumps(SETTINGS),
    "base/claude/.claude.json": json.dumps({"mcpServers": {"db": SERVER}}),
}
COMPANY = {
    ".claude/CLAUDE.md": "Rules of the company\n",
    ".claude/settings.json": '{\n    "model": "sonnet"\n}',
    ".claude.json": '{"oauthAccount": {"id": "FAKE-client"}, "numStartups": 3}',
}
ANSWERS = (  # the part of a question, and the answer to it
    ("Apply this plan?", "y"),
    ("Write it on this machine?", "y"),
    ("Value (empty to skip)", "FAKE-value-for-the-client"),
    ("the text can show a secret", "y"),
    ("Remove all of this?", "y"),
)


def content(home: Path) -> dict[str, tuple]:
    result = {}
    for path in sorted(home.rglob("*")):
        name = path.relative_to(home).as_posix()
        mode = 0 if os.name == "nt" else path.stat().st_mode & 0o777
        result[name] = ("folder",) if path.is_dir() else (path.read_bytes(), mode)
    return result


def difference(before: dict, after: dict) -> str:
    names = sorted({*before, *after})
    lines = [f"{n}: {before.get(n)} -> {after.get(n)}" for n in names]
    return "\n".join(t for n, t in zip(names, lines, strict=True) if before.get(n) != after.get(n))


class Workstation:
    def __init__(self, home: Path, program: str):
        self.home, self.program = home, program
        home.mkdir()
        local = {
            "LOCALAPPDATA": str(home / "AppData/Local"),
            "APPDATA": str(home / "AppData/Roaming"),
        }
        known = ("AISYNC_", "AI_AGENT", "CLAUDE", "HERDR_", "XDG_")
        self.env = {k: v for k, v in os.environ.items() if not k.startswith(known)}
        self.env |= {"HOME": str(home), "USERPROFILE": str(home)}
        # The keychain belongs to the real user, so the secrets go to a private file here.
        self.env["PYTHON_KEYRING_BACKEND"] = "keyring.backends.null.Keyring"
        self.env |= local if os.name == "nt" else {}

    def run(self, *args: str) -> tuple[int, str]:
        """Without a terminal."""
        done = subprocess.run(
            [self.program, *args], env=self.env, capture_output=True, stdin=subprocess.DEVNULL,
            text=True, encoding="utf-8", timeout=120, check=False,
        )  # fmt: skip
        return done.returncode, done.stdout + done.stderr

    def talk(self, *args: str) -> tuple[int, str]:
        """In a terminal, with the answers of a user. Windows has no such terminal in Python."""
        if sys.platform == "win32":
            raise NotImplementedError
        import pty
        import select

        child, terminal = pty.fork()
        if child == 0:
            os.execve(self.program, [self.program, *args], self.env)  # noqa: S606
        text, seen, end = "", 0, time.monotonic() + 60
        while time.monotonic() < end:
            if not select.select([terminal], [], [], 1)[0]:
                continue
            try:
                part = os.read(terminal, 65536)
            except OSError:  # Linux reports the end like this
                break
            if not part:
                break
            text += part.decode("utf-8", "replace")
            last = text[seen:].rpartition("\n")[2]
            answer = next((a for question, a in ANSWERS if question in last), None)
            if last == "  > ":  # only two texts can be joined, and not two settings
                answer = "b" if "    b  keep both" in text[seen:] else "l"
            if answer is not None:
                seen = len(text)
                os.write(terminal, f"{answer}\n".encode())
        else:
            os.kill(child, 9)
        return os.waitstatus_to_exitcode(os.waitpid(child, 0)[1]), text


def expect(condition: object, text: str, output: str = "") -> None:
    print(("ok      " if condition else "FAILED  ") + text)
    if not condition:
        print(output[-4000:])
        raise SystemExit(1)


def contractor(machine: Workstation, archive: Path) -> None:
    """The company has its own configuration, and the user answers each question."""
    home, terminal = machine.home, os.name != "nt"
    for name, text in COMPANY.items():
        (home / name).parent.mkdir(exist_ok=True)
        (home / name).write_bytes(text.encode())
    before = content(home)

    options = () if terminal else ("--yes",)
    act = machine.talk if terminal else machine.run
    code, output = act("setup", str(archive), "--guest", *options)
    expect("Guest mode" in output and "Next steps" in output, "the setup ran", output)
    expect(code == (0 if terminal else 1), "the exit code is correct", output)
    expect((home / ".claude/themes/mine.json").is_file(), "the theme is there")
    settings = json.loads((home / ".claude/settings.json").read_text("utf-8"))
    rules = (home / ".claude/CLAUDE.md").read_text("utf-8")
    account = json.loads((home / ".claude.json").read_text("utf-8"))
    expect(account["oauthAccount"] == {"id": "FAKE-client"}, "the account of the company stays")
    if terminal:
        expect(rules == "Rules of the company\n\nMy own rules\n", "both rule files are joined")
        expect((home / ".claude/skills/mine/SKILL.md").is_file(), "the skill is there")
        script = f"{home.as_posix()}/.claude/status.sh"
        expect(settings["statusLine"]["command"] == script, "the status line has the new path")
        expect(os.access(script, os.X_OK), "the script can run")
        values = account["mcpServers"]["db"]["env"].values()
        expect("FAKE-value-for-the-client" in values, "the server has the value of this machine")
    else:
        expect(rules == "Rules of the company\n", "without a terminal, the rules stay")
        expect(not (home / ".claude/skills/mine").exists(), "without a terminal, no code arrives")

    for command in (["push"], ["pull"], ["init"], ["export", str(home / "x.zip")]):
        code, output = machine.run(*command)
        expect(code == 2 and "guest mode" in output, f"a guest cannot run {command[0]}", output)
    code, output = act("remove", *options)
    expect(code == 0, "the removal ran", output)
    changes = difference(before, content(home))
    expect(not changes, "the home folder is the same as before", changes)


def clean_machine(machine: Workstation, repository: Path) -> None:
    """A new machine without any configuration, and a repository in place of an archive."""
    code, output = machine.run("setup", repository.as_uri(), "--guest", "--yes")
    expect((machine.home / ".claude/CLAUDE.md").is_file(), "a repository works too", output)
    expect("needs your approval" in output and code == 1, "code waits for an approval", output)
    first = content(machine.home / ".claude")
    machine.run("setup", repository.as_uri(), "--guest", "--yes")
    expect(content(machine.home / ".claude") == first, "a second setup changes nothing")
    only = machine.run("setup", repository.as_uri(), "--guest", "--dry-run", "--only", "styling")
    expect("skills/mine" not in only[1], "a group limits the setup", only[1])
    code, output = machine.run("remove", "--yes")
    expect(code == 0, "the second removal ran", output)
    changes = difference({}, content(machine.home))
    expect(not changes, "the home folder is empty again", changes)


def main() -> None:
    program = shutil.which(sys.argv[1])
    if program is None:
        raise SystemExit(f"there is no program {sys.argv[1]}")
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as name:
        folder = Path(name).resolve()
        archive = folder / "setup.zip"
        tree = {n: c.encode() for n, c in PORTABLE.items()}
        archive.write_bytes(Archive("macos", {}, ["DB_TOKEN"], tree).pack())
        contractor(Workstation(folder / "contractor", program), archive)

        source = folder / "source"
        for file, text in tree.items():
            (source / file).parent.mkdir(parents=True, exist_ok=True)
            (source / file).write_bytes(text)
        git = ["git", "-C", str(source), "-c", "user.name=x", "-c", "user.email=x@localhost"]
        git += ["-c", "core.autocrlf=false", "-c", "commit.gpgsign=false"]
        for command in (["init", "-q", "-b", "main"], ["add", "-A"], ["commit", "-q", "-m", "x"]):
            subprocess.run([*git, *command], check=True)
        clean_machine(Workstation(folder / "clean", program), source)
    print("The contractor case works on this system.")


if __name__ == "__main__":
    main()
