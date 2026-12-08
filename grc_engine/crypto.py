"""Cryptographic primitives used across grc-engine.

* Argon2id for passwords, access keys and recovery codes (one-way).
* AES-256-GCM for TOTP secrets (must be reversible to verify codes).
* CSPRNG token generation and constant-time comparison helpers.
* Canonical JSON + SHA-256 for evidence and audit hash chains.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import json
import secrets
from collections.abc import Iterable
from datetime import date, datetime
from decimal import Decimal
from enum import Enum
from pathlib import PurePath
from typing import Any, BinaryIO
from uuid import UUID

from argon2 import PasswordHasher, Type
from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from grc_engine.config import Argon2Config

GENESIS_HASH = "0" * 64
_HASH_CHUNK = 1024 * 1024

# --------------------------------------------------------------------------- Argon2id


class SecretHasher:
    """Argon2id hashing with a pre-computed dummy hash for constant-time misses.

    Use :meth:`verify_or_dummy` when the stored hash may not exist (unknown user or
    no active key): it performs a full Argon2 verification either way so response
    timing does not reveal whether the account exists.
    """

    def __init__(self, cfg: Argon2Config | None = None) -> None:
        cfg = cfg or Argon2Config()
        self._ph = PasswordHasher(
            time_cost=cfg.time_cost,
            memory_cost=cfg.memory_cost_kib,
            parallelism=cfg.parallelism,
            hash_len=32,
            salt_len=16,
            type=Type.ID,
        )
        self._dummy_hash = self._ph.hash(secrets.token_urlsafe(32))

    def hash(self, secret: str) -> str:
        """Return an Argon2id PHC string for ``secret``."""
        return self._ph.hash(secret)

    def verify(self, stored_hash: str, secret: str) -> bool:
        """Verify ``secret`` against ``stored_hash``; never raises on mismatch."""
        try:
            return self._ph.verify(stored_hash, secret)
        except (VerifyMismatchError, VerificationError, InvalidHashError):
            return False

    def verify_or_dummy(self, stored_hash: str | None, secret: str) -> bool:
        """Verify against ``stored_hash`` or, if None, burn equivalent time and fail."""
        if stored_hash is None:
            self.verify(self._dummy_hash, secret)
            return False
        return self.verify(stored_hash, secret)

    def needs_rehash(self, stored_hash: str) -> bool:
        """True if ``stored_hash`` uses outdated parameters."""
        try:
            return self._ph.check_needs_rehash(stored_hash)
        except InvalidHashError:
            return True


# --------------------------------------------------------------------------- AES-GCM


class EncryptionKeyError(ValueError):
    """The configured symmetric key is missing or malformed."""


class FieldCipher:
    """AES-256-GCM for small secrets stored in the DB (e.g. TOTP seeds).

    Ciphertext format: ``v1.<base64url(nonce || ciphertext || tag)>``. The
    ``associated_data`` (e.g. the owning row's UUID) binds a ciphertext to its row, so
    copying it to another row makes decryption fail.
    """

    VERSION = "v1"

    def __init__(self, key_b64: str) -> None:
        try:
            key = base64.urlsafe_b64decode(key_b64.encode("ascii"))
        except (binascii.Error, ValueError) as exc:
            raise EncryptionKeyError("encryption key is not valid base64url") from exc
        if len(key) != 32:
            raise EncryptionKeyError("encryption key must decode to exactly 32 bytes")
        self._aead = AESGCM(key)

    @staticmethod
    def generate_key() -> str:
        """Return a new random base64url-encoded 256-bit key."""
        return base64.urlsafe_b64encode(AESGCM.generate_key(bit_length=256)).decode("ascii")

    def encrypt(self, plaintext: str, associated_data: str) -> str:
        nonce = secrets.token_bytes(12)
        ct = self._aead.encrypt(nonce, plaintext.encode("utf-8"), associated_data.encode())
        return f"{self.VERSION}.{base64.urlsafe_b64encode(nonce + ct).decode('ascii')}"

    def decrypt(self, token: str, associated_data: str) -> str:
        version, _, body = token.partition(".")
        if version != self.VERSION or not body:
            raise ValueError("unsupported ciphertext format")
        raw = base64.urlsafe_b64decode(body.encode("ascii"))
        return self._aead.decrypt(raw[:12], raw[12:], associated_data.encode()).decode("utf-8")


# --------------------------------------------------------------------------- tokens


def generate_token(nbytes: int = 32) -> str:
    """URL-safe random token with ``nbytes`` bytes of entropy (min 16)."""
    if nbytes < 16:
        raise ValueError("tokens must carry at least 128 bits of entropy")
    return secrets.token_urlsafe(nbytes)


def constant_time_equals(a: str | bytes, b: str | bytes) -> bool:
    """Constant-time comparison for strings or bytes."""
    a_b = a.encode() if isinstance(a, str) else a
    b_b = b.encode() if isinstance(b, str) else b
    return hmac.compare_digest(a_b, b_b)


def sha256_hex(data: bytes | str) -> str:
    """Hex SHA-256 of ``data`` (strings are UTF-8 encoded)."""
    return hashlib.sha256(data.encode("utf-8") if isinstance(data, str) else data).hexdigest()


def sha256_stream(stream: BinaryIO) -> tuple[str, int]:
    """Hash a binary stream in chunks; return ``(hex_digest, size_bytes)``."""
    h = hashlib.sha256()
    size = 0
    while chunk := stream.read(_HASH_CHUNK):
        h.update(chunk)
        size += len(chunk)
    return h.hexdigest(), size


# --------------------------------------------------------------------------- canonical JSON


def _json_default(obj: Any) -> Any:
    if isinstance(obj, datetime):
        if obj.tzinfo is None:
            raise ValueError("naive datetimes are not allowed in canonical JSON")
        return obj.isoformat()
    if isinstance(obj, date):
        return obj.isoformat()
    if isinstance(obj, UUID | Decimal | PurePath):
        return str(obj)
    if isinstance(obj, Enum):
        return obj.value
    if isinstance(obj, set | frozenset):
        return sorted(obj)
    model_dump = getattr(obj, "model_dump", None)
    if callable(model_dump):
        return model_dump(mode="json")
    raise TypeError(f"object of type {type(obj).__name__} is not JSON serialisable")


def canonical_json(obj: Any) -> bytes:
    """Deterministic JSON encoding (sorted keys, no whitespace, UTF-8)."""
    return json.dumps(
        obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=_json_default
    ).encode("utf-8")


def chain_hash(prev_hash: str, fields: Iterable[tuple[str, Any]]) -> str:
    """Hash-chain link: ``sha256(canonical_json({"prev": prev_hash, **fields}))``."""
    payload = {"prev": prev_hash, **dict(fields)}
    return sha256_hex(canonical_json(payload))
