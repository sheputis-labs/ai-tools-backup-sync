"""Archive files: a zip with the repository layout and a manifest with checksums.

A full archive is the same zip, encrypted in the age format. `age -d` opens it.
"""

import hashlib
import io
import json
import zipfile
from collections.abc import Callable
from dataclasses import dataclass, field

from . import vault as vaults
from .policy import bad_place
from .repository import Tree

FORMAT = 1
MANIFEST = "manifest.json"
LARGEST = 512 * 1024 * 1024  # a small zip can unpack to a very large size
VAULT = "vault/secrets.age"


class ArchiveError(ValueError):
    pass


@dataclass
class Archive:
    os: str
    tools: dict[str, str] = field(default_factory=dict)
    secrets: list[str] = field(default_factory=list)  # names, never values
    portable: Tree = field(default_factory=dict)
    account: Tree = field(default_factory=dict)  # only in a full archive
    vault: bytes = b""

    def _files(self) -> Tree:
        files = {f"portable/{n}": c for n, c in self.portable.items()}
        files |= {f"account/{n}": c for n, c in self.account.items()}
        return files | ({VAULT: self.vault} if self.vault else {})

    def pack(self) -> bytes:
        files = self._files()
        manifest = {
            "format": FORMAT,
            "os": self.os,
            "tools": self.tools,
            "secrets": sorted(self.secrets),
            "files": {name: _digest(content) for name, content in sorted(files.items())},
        }
        output = io.BytesIO()
        with zipfile.ZipFile(output, "w", zipfile.ZIP_DEFLATED) as pack:
            for name, content in {MANIFEST: _json(manifest), **files}.items():
                pack.writestr(zipfile.ZipInfo(name, (1980, 1, 1, 0, 0, 0)), content)
        return output.getvalue()


def unpack(content: bytes) -> Archive:
    """Check everything before any file is used."""
    try:
        with zipfile.ZipFile(io.BytesIO(content)) as pack:
            entries = pack.infolist()
            if sum(e.file_size for e in entries) > LARGEST:
                raise ArchiveError("the archive is too large")
            names = [e.filename for e in entries]
            if len(set(names)) != len(names):
                raise ArchiveError("the archive holds a name twice")
            for name in names:
                if bad_place(name):
                    raise ArchiveError(f"the archive has an entry that is not valid: {name!r}")
            files = {name: pack.read(name) for name in names}
        manifest = json.loads(files.pop(MANIFEST))
        sums, version = dict(manifest["files"]), int(manifest["format"])
        archive = Archive(str(manifest["os"]), dict(manifest["tools"]), list(manifest["secrets"]))
    except ArchiveError:
        raise
    except NotImplementedError:
        raise ArchiveError("the archive uses a method that aisync does not know") from None
    except (zipfile.BadZipFile, KeyError, ValueError, TypeError, EOFError, OSError, RuntimeError):
        raise ArchiveError("this is not an aisync archive, or it is damaged") from None
    if version > FORMAT:
        raise ArchiveError("the archive needs a newer version of aisync")
    if set(sums) != set(files):
        raise ArchiveError("the archive does not hold the files of its manifest")
    for name, data in files.items():
        if _digest(data) != sums[name]:
            raise ArchiveError(f"the checksum of {name} is wrong")
        area, _, rest = name.partition("/")
        if name == VAULT:
            archive.vault = data
        elif area in ("portable", "account"):
            getattr(archive, area)[rest] = data
        else:
            raise ArchiveError(f"the archive has an entry that is not valid: {name!r}")
    return archive


def is_encrypted(content: bytes) -> bool:
    return content.startswith(b"age-encryption.org/")


def decrypt(content: bytes, ask: Callable[[str], str]) -> bytes:
    for left in range(vaults.TRIES - 1, -1, -1):
        try:
            return vaults.decrypt(content, ask("Password of the archive: "))
        except vaults.WrongPassword:
            if not left:
                raise ArchiveError("the password does not open the archive") from None
    raise AssertionError  # pragma: no cover


def _digest(content: bytes) -> str:
    return hashlib.sha256(content).hexdigest()


def _json(data: dict) -> bytes:
    return (json.dumps(data, indent=2, ensure_ascii=False) + "\n").encode()
