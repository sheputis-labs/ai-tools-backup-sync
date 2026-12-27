"""Files that only the user can read."""

import os
import subprocess
import tempfile
from pathlib import Path

from .programs import required


def write_private(file: Path, content: bytes) -> None:
    """Replace the file in one step. The content is never readable for other users."""
    file.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    handle, name = tempfile.mkstemp(dir=file.parent, prefix=".aisync-")  # mode 0600
    try:
        if os.name == "nt":
            restrict(name)
        with os.fdopen(handle, "wb") as stream:
            stream.write(content)
        os.replace(name, file)
    except BaseException:
        Path(name).unlink(missing_ok=True)
        raise


def restrict(name: str) -> None:
    """Remove the inherited access list, and allow this account only."""
    user = f"{os.environ.get('USERDOMAIN', '.')}\\{os.environ['USERNAME']}"
    command = [required("icacls"), name, "/inheritance:r", "/grant:r", f"{user}:F"]
    result = subprocess.run(command, capture_output=True, timeout=30, check=False)
    if result.returncode:
        raise PermissionError("cannot limit the access to a private file")
