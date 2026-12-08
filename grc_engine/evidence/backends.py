"""Write-once storage backends for evidence files.

The local backend writes every object exactly once (``O_CREAT | O_EXCL``), fsyncs
it, and then makes it read-only (``0440``). Object keys are generated internally
from UUIDs and validated against a strict pattern, and resolved paths must stay
inside the root directory, so user input can never influence the path.

For production, an object-storage backend with WORM retention (S3 Object Lock in
compliance mode or Azure immutable blob policies) can implement the same protocol.
"""

from __future__ import annotations

import contextlib
import hashlib
import io
import os
import re
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import BinaryIO, Protocol

_KEY_RE = re.compile(
    r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"  # project id
    r"(/[0-9]{4}/[0-9]{2}/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"  # date/item
    r"/(record\.json|raw\.[a-z0-9]{1,8}))?$"
)
_CHUNK = 1024 * 1024
FILE_MODE = 0o440
DIR_MODE = 0o750


class EvidenceStorageError(RuntimeError):
    """Storage-level failure (invalid key, object exists, I/O error)."""


@dataclass(frozen=True, slots=True)
class StoredObject:
    key: str
    sha256: str
    size_bytes: int


class EvidenceBackend(Protocol):
    """Write-once object storage for evidence."""

    def write_new(self, key: str, data: bytes | BinaryIO) -> StoredObject:
        """Store a NEW object; fail if ``key`` already exists. Returns its SHA-256."""
        ...

    def open(self, key: str) -> BinaryIO:
        """Open an object for reading."""
        ...

    def exists(self, key: str) -> bool: ...

    def iter_keys(self, prefix: str) -> Iterator[str]:
        """All object keys under ``prefix`` (a project id)."""
        ...


def validate_key(key: str) -> str:
    """Ensure ``key`` matches the internal layout; raise otherwise."""
    if not _KEY_RE.fullmatch(key):
        raise EvidenceStorageError("invalid evidence object key")
    return key


class LocalFilesystemBackend:
    """Evidence on a local/mounted filesystem outside the web root."""

    def __init__(self, root: Path) -> None:
        self.root = root.resolve()

    def _path(self, key: str) -> Path:
        validate_key(key)
        path = (self.root / key).resolve()
        if not path.is_relative_to(self.root):  # defence in depth; regex already prevents
            raise EvidenceStorageError("evidence key escapes storage root")
        return path

    def write_new(self, key: str, data: bytes | BinaryIO) -> StoredObject:
        path = self._path(key)
        path.parent.mkdir(mode=DIR_MODE, parents=True, exist_ok=True)
        stream: BinaryIO = io.BytesIO(data) if isinstance(data, bytes) else data
        digest = hashlib.sha256()
        size = 0
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
        try:
            fd = os.open(path, flags, 0o640)
        except FileExistsError as exc:
            raise EvidenceStorageError(f"evidence object already exists: {key}") from exc
        try:
            with os.fdopen(fd, "wb") as fh:
                while chunk := stream.read(_CHUNK):
                    digest.update(chunk)
                    size += len(chunk)
                    fh.write(chunk)
                fh.flush()
                os.fsync(fh.fileno())
            path.chmod(FILE_MODE)
            self._fsync_dir(path.parent)
        except BaseException:
            with contextlib.suppress(OSError):
                path.chmod(0o640)
                path.unlink()
            raise
        return StoredObject(key=key, sha256=digest.hexdigest(), size_bytes=size)

    def open(self, key: str) -> BinaryIO:
        return self._path(key).open("rb")

    def exists(self, key: str) -> bool:
        return self._path(key).is_file()

    def iter_keys(self, prefix: str) -> Iterator[str]:
        base = self._path(prefix)
        if not base.is_dir():
            return
        for p in sorted(base.rglob("*")):
            if p.is_file() and not p.is_symlink():
                yield p.relative_to(self.root).as_posix()

    @staticmethod
    def _fsync_dir(directory: Path) -> None:
        if os.name != "posix":  # pragma: no cover
            return
        fd = os.open(directory, os.O_RDONLY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
