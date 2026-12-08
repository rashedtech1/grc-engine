from __future__ import annotations

import io
from datetime import UTC, datetime
from uuid import UUID

import pytest

from grc_engine.config import Argon2Config
from grc_engine.crypto import (
    EncryptionKeyError,
    FieldCipher,
    SecretHasher,
    canonical_json,
    chain_hash,
    constant_time_equals,
    generate_token,
    sha256_hex,
    sha256_stream,
)

FAST = Argon2Config(time_cost=2, memory_cost_kib=19456, parallelism=1)


@pytest.fixture(scope="module")
def hasher() -> SecretHasher:
    return SecretHasher(FAST)


def test_argon2id_hash_and_verify(hasher: SecretHasher) -> None:
    h = hasher.hash("correct horse battery staple")
    assert h.startswith("$argon2id$")
    assert hasher.verify(h, "correct horse battery staple")
    assert not hasher.verify(h, "wrong")


def test_verify_never_raises_on_garbage(hasher: SecretHasher) -> None:
    assert not hasher.verify("not-a-hash", "x")


def test_verify_or_dummy_fails_without_hash(hasher: SecretHasher) -> None:
    assert hasher.verify_or_dummy(None, "anything") is False
    h = hasher.hash("k")
    assert hasher.verify_or_dummy(h, "k") is True


def test_needs_rehash_detects_weaker_params(hasher: SecretHasher) -> None:
    stronger = SecretHasher(Argon2Config(time_cost=3, memory_cost_kib=19456, parallelism=1))
    assert stronger.needs_rehash(hasher.hash("x"))
    assert stronger.needs_rehash("garbage")


def test_field_cipher_roundtrip_and_binding() -> None:
    cipher = FieldCipher(FieldCipher.generate_key())
    token = cipher.encrypt("JBSWY3DPEHPK3PXP", associated_data="user-1")
    assert token.startswith("v1.")
    assert "JBSWY3DP" not in token
    assert cipher.decrypt(token, "user-1") == "JBSWY3DPEHPK3PXP"
    with pytest.raises(Exception):  # noqa: B017 - InvalidTag
        cipher.decrypt(token, "user-2")  # ciphertext moved to another row


def test_field_cipher_nonce_is_random() -> None:
    cipher = FieldCipher(FieldCipher.generate_key())
    assert cipher.encrypt("s", "a") != cipher.encrypt("s", "a")


@pytest.mark.parametrize("key", ["", "abc", "!!!!", "QUJD"])
def test_field_cipher_rejects_bad_keys(key: str) -> None:
    with pytest.raises(EncryptionKeyError):
        FieldCipher(key)


def test_field_cipher_rejects_unknown_version() -> None:
    cipher = FieldCipher(FieldCipher.generate_key())
    with pytest.raises(ValueError, match="unsupported"):
        cipher.decrypt("v0.AAAA", "a")


def test_tokens_have_min_entropy() -> None:
    assert len(generate_token(32)) >= 43
    assert generate_token() != generate_token()
    with pytest.raises(ValueError, match="128 bits"):
        generate_token(8)


def test_constant_time_equals() -> None:
    assert constant_time_equals("abc", "abc")
    assert constant_time_equals(b"abc", "abc")
    assert not constant_time_equals("abc", "abd")


def test_canonical_json_is_deterministic() -> None:
    ts = datetime(2026, 1, 2, 3, 4, 5, tzinfo=UTC)
    a = canonical_json({"b": 1, "a": [ts, UUID(int=1)], "s": {3, 1}})
    b = canonical_json({"s": {1, 3}, "a": [ts, UUID(int=1)], "b": 1})
    assert a == b
    assert (
        a
        == b'{"a":["2026-01-02T03:04:05+00:00","00000000-0000-0000-0000-000000000001"],"b":1,"s":[1,3]}'
    )


def test_canonical_json_rejects_naive_datetime_and_unknown_types() -> None:
    with pytest.raises(ValueError, match="naive"):
        canonical_json({"t": datetime(2026, 1, 1)})  # noqa: DTZ001
    with pytest.raises(TypeError):
        canonical_json({"x": object()})


def test_sha256_helpers() -> None:
    assert sha256_hex("abc") == sha256_hex(b"abc")
    digest, size = sha256_stream(io.BytesIO(b"abc"))
    assert digest == sha256_hex(b"abc") and size == 3


def test_chain_hash_depends_on_prev_and_fields() -> None:
    h1 = chain_hash("0" * 64, [("a", 1)])
    assert h1 != chain_hash("1" * 64, [("a", 1)])
    assert h1 != chain_hash("0" * 64, [("a", 2)])
    assert h1 == chain_hash("0" * 64, [("a", 1)])
