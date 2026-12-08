from __future__ import annotations

import io
import stat
import uuid
from pathlib import Path

import pytest

from grc_engine.crypto import sha256_hex
from grc_engine.evidence.backends import (
    EvidenceStorageError,
    LocalFilesystemBackend,
    validate_key,
)

PID = uuid.UUID("11111111-1111-4111-8111-111111111111")
EID = uuid.UUID("22222222-2222-4222-8222-222222222222")
KEY = f"{PID}/2026/12/{EID}/record.json"


def test_write_once_read_only(tmp_path: Path) -> None:
    be = LocalFilesystemBackend(tmp_path)
    obj = be.write_new(KEY, b"hello")
    assert obj.sha256 == sha256_hex(b"hello") and obj.size_bytes == 5
    mode = stat.S_IMODE((tmp_path / KEY).stat().st_mode)
    assert mode == 0o440
    with be.open(KEY) as fh:
        assert fh.read() == b"hello"
    with pytest.raises(EvidenceStorageError, match="already exists"):
        be.write_new(KEY, b"overwrite")


def test_stream_write(tmp_path: Path) -> None:
    be = LocalFilesystemBackend(tmp_path)
    data = b"x" * (3 * 1024 * 1024 + 7)
    obj = be.write_new(f"{PID}/2026/12/{EID}/raw.pdf", io.BytesIO(data))
    assert obj.size_bytes == len(data) and obj.sha256 == sha256_hex(data)


@pytest.mark.parametrize(
    "key",
    [
        "../etc/passwd",
        f"{PID}/../../x",
        f"{PID}/2026/12/{EID}/record.json/../../x",
        f"{PID}/2026/12/{EID}/evil.sh",
        f"{PID}/2026/12/{EID}/raw.TOOLONGEXT",
        "/abs/path",
        f"{PID}/2026/12/not-a-uuid/record.json",
    ],
)
def test_invalid_keys_rejected(tmp_path: Path, key: str) -> None:
    be = LocalFilesystemBackend(tmp_path)
    with pytest.raises(EvidenceStorageError):
        be.write_new(key, b"x")
    with pytest.raises(EvidenceStorageError):
        validate_key(key)


def test_iter_keys_and_exists(tmp_path: Path) -> None:
    be = LocalFilesystemBackend(tmp_path)
    be.write_new(KEY, b"a")
    raw = f"{PID}/2026/12/{EID}/raw.json"
    be.write_new(raw, b"b")
    assert be.exists(KEY)
    assert sorted(be.iter_keys(str(PID))) == sorted([KEY, raw])
    other = "33333333-3333-4333-8333-333333333333"
    assert list(be.iter_keys(other)) == []


def test_partial_write_cleaned_up(tmp_path: Path) -> None:
    class Boom(io.RawIOBase):
        def read(self, n: int = -1) -> bytes:
            raise OSError("disk error")

    be = LocalFilesystemBackend(tmp_path)
    with pytest.raises(OSError, match="disk error"):
        be.write_new(KEY, Boom())  # type: ignore[arg-type]
    assert not be.exists(KEY)
