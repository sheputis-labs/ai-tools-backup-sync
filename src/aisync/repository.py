"""Git access to one configuration repository.

The commit of the last fetch is always the only state of the clone: a push that fails goes
back to it. Content is read from git objects, so nothing in the repository can write a file
outside the clone.
"""

import os
import re
import subprocess
import tempfile
from collections.abc import Callable, Mapping
from datetime import datetime
from pathlib import Path

from .programs import required

Tree = dict[str, bytes]
BRANCH = "main"
FETCHED = ".git/aisync-fetched"  # git changes its own file also if a fetch fails
REMOTE = f"refs/remotes/origin/{BRANCH}"
_SAFE = (
    f"core.hooksPath={os.devnull}",
    "core.autocrlf=false",
    "core.safecrlf=false",
    "core.symlinks=false",
    "core.fsmonitor=false",
    "commit.gpgSign=false",
    "gc.auto=0",  # no git process in the background after a command of aisync
    "maintenance.auto=false",
    "protocol.ext.allow=never",
    "user.name=aisync",
    "user.email=aisync@localhost",
)


class RepositoryError(RuntimeError):
    pass


class BehindError(RepositoryError):
    def __init__(self):
        super().__init__("the repository has newer changes. Run: aisync pull")


class Repository:
    def __init__(self, folder: Path, access: Callable[[], dict[str, str]] | None = None):
        self.folder = folder
        self.access = access  # gives git the credential for a transfer
        self.limit = 120  # seconds for one git command

    @property
    def connected(self) -> bool:
        return (self.folder / ".git").is_dir()

    def _run(self, *args: str, data: bytes | None = None) -> subprocess.CompletedProcess:
        try:
            program = required("git")
        except FileNotFoundError:
            raise RepositoryError("git is not installed") from None
        command = [program, *(part for option in _SAFE for part in ("-c", option)), *args]
        env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
        for name in ("GIT_SSH_COMMAND", "GIT_SSH"):
            if name in os.environ:
                env[name] = os.environ[name]
        env |= {"GIT_TERMINAL_PROMPT": "0", "LC_ALL": "C"}
        if self.access and args[0] in ("fetch", "push"):
            env |= self.access()
        try:
            return subprocess.run(
                command, cwd=self.folder, env=env, input=data, capture_output=True,
                timeout=self.limit, check=False,
            )  # fmt: skip
        except subprocess.TimeoutExpired:
            raise RepositoryError(f"git {args[0]} did not finish") from None

    def git(self, *args: str, data: bytes | None = None) -> bytes:
        result = self._run(*args, data=data)
        if result.returncode:
            raise RepositoryError(f"git {args[0]} failed: {_reason(result.stderr)}")
        return result.stdout

    def connect(self, url: str) -> None:
        self.folder.mkdir(parents=True, exist_ok=True, mode=0o700)
        self.git("init", "-q", "-b", BRANCH)
        self.git("remote", "add", "origin", url)

    def _commit(self, name: str) -> str:
        result = self._run("rev-parse", "--verify", "-q", f"{name}^{{commit}}")
        return result.stdout.decode().strip() if result.returncode == 0 else ""

    @property
    def head(self) -> str:
        return self._commit("HEAD")

    @property
    def remote_head(self) -> str:
        return self._commit(REMOTE)

    def fetch(self) -> None:
        result = self._run("fetch", "--no-tags", "origin", f"refs/heads/{BRANCH}:{REMOTE}")
        if result.returncode == 0:
            (self.folder / FETCHED).touch()
            return
        if b"couldn't find remote ref" in result.stderr and not self.remote_head:
            (self.folder / FETCHED).touch()
            return  # a new repository without a commit
        if b"non-fast-forward" in result.stderr:
            raise RepositoryError("the history of the repository was changed. Nothing was written")
        raise RepositoryError(f"git fetch failed: {_reason(result.stderr)}")

    @property
    def last_fetch(self) -> datetime | None:
        try:
            return datetime.fromtimestamp((self.folder / FETCHED).stat().st_mtime)
        except OSError:
            return None

    def tree(self, commit: str) -> Tree:
        """All regular files of a commit."""
        if not commit:
            return {}
        names, ids = [], []
        for entry in self.git("ls-tree", "-r", "-z", commit).split(b"\0"):
            head, _, name = entry.partition(b"\t")
            fields = head.split()
            if len(fields) == 3 and fields[0] in (b"100644", b"100755"):
                names.append(name.decode("utf-8", "surrogateescape"))
                ids.append(fields[2])
        output = self.git("cat-file", "--batch", data=b"\n".join(ids) + b"\n") if ids else b""
        tree, position = {}, 0
        for name in names:
            line = output.index(b"\n", position)
            size = int(output[position:line].split()[2])
            tree[name] = output[line + 1 : line + 1 + size]
            position = line + size + 2
        return tree

    def advance(self) -> None:
        """Make the clone equal to the last fetch."""
        if self.remote_head:
            self.git("reset", "-q", "--hard", REMOTE)

    def publish(self, new: Mapping[str, bytes], message: str) -> None:
        """Commit and push a complete tree. If the push fails, the clone goes back."""
        if self.head != self.remote_head:
            raise BehindError
        old = self.tree(self.head)
        try:
            self._stage(new)
            self.git("commit", "-q", "--no-verify", "-m", message)
            if self.tree("HEAD") != dict(new):
                raise RepositoryError("the commit does not hold the expected files")
            for name in old.keys() - new.keys():
                (self.folder / name).unlink(missing_ok=True)
            self.git("reset", "-q", "--hard", "HEAD")
            result = self._run("push", "-q", "origin", f"HEAD:refs/heads/{BRANCH}")
            if result.returncode:
                if b"rejected" in result.stderr or b"fetch first" in result.stderr:
                    raise BehindError
                raise RepositoryError(f"git push failed: {_reason(result.stderr)}")
            self.git("update-ref", REMOTE, "HEAD")
            (self.folder / FETCHED).touch()
        except BaseException:
            self._go_back()
            raise

    def _stage(self, new: Mapping[str, bytes]) -> None:
        """Fill the index without the files of the clone. On macOS and Windows, two names that
        differ only in case are one file, but in the repository they are two."""
        with tempfile.TemporaryDirectory(dir=self.folder / ".git") as folder:
            files = [Path(folder, str(number)) for number in range(len(new))]
            for file, content in zip(files, new.values(), strict=True):
                file.write_bytes(content)
            paths = "\n".join(file.as_posix() for file in files) + "\n"
            command = ("hash-object", "-w", "--no-filters", "--stdin-paths")
            ids = self.git(*command, data=paths.encode()).split()
        rows = [
            b"100644 " + number + b"\t" + name.encode("utf-8", "surrogateescape")
            for number, name in zip(ids, new, strict=True)
        ]
        self.git("read-tree", "--empty")
        self.git("update-index", "-z", "--index-info", data=b"\0".join(rows) + b"\0")

    def _go_back(self) -> None:
        if self.remote_head:
            self.git("reset", "-q", "--hard", REMOTE)
        elif self.head:
            self.git("update-ref", "-d", "HEAD")
            self.git("rm", "-r", "-q", "--cached", ".")


def _reason(output: bytes) -> str:
    """The first line of an error, without credentials in a web address."""
    lines = [line for line in output.decode("utf-8", "replace").splitlines() if line.strip()]
    first = next(
        (x for x in lines if x.startswith(("fatal:", "error:"))), lines[0] if lines else ""
    )
    return re.sub(r"//[^/@\s]+@", "//***@", first)
