from __future__ import annotations

from grc_engine.logging import REDACTED, scrub_mapping, scrub_sensitive


def test_scrubs_sensitive_keys_recursively() -> None:
    event = {
        "event": "login",
        "password": "p",
        "nested": {"api_key": "k", "ok": 1, "items": [{"Authorization": "Bearer x"}]},
        "access_key_id": "AKIA",
        "session_id": "s",
        "user": "alice",
    }
    out = scrub_sensitive(None, "info", dict(event))
    assert out["password"] == REDACTED
    assert out["nested"]["api_key"] == REDACTED
    assert out["nested"]["items"][0]["Authorization"] == REDACTED
    assert out["access_key_id"] == REDACTED
    assert out["session_id"] == REDACTED
    assert out["user"] == "alice"
    assert out["nested"]["ok"] == 1


def test_scrub_depth_limited() -> None:
    deep: dict[str, object] = {}
    cur = deep
    for _ in range(20):
        nxt: dict[str, object] = {}
        cur["a"] = nxt
        cur = nxt
    out = scrub_mapping(deep)
    assert "[TRUNCATED]" in repr(out)
