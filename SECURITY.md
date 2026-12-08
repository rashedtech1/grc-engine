# Security

## Reporting a vulnerability

Please report suspected vulnerabilities privately to the maintainers. Do not open a
public issue. Include reproduction steps and the affected version.

## Security controls implemented in Phase 1

| Control | Where |
|---|---|
| Secrets only via env / Azure Key Vault / AWS Secrets Manager; the YAML loader rejects literal secrets | `grc_engine/secrets.py`, `grc_engine/config.py` |
| Production guards: HTTPS base URL, CAPTCHA enabled, SMTP TLS | `Settings._production_guards` |
| Argon2id for passwords, access keys and recovery codes; dummy-hash verification for constant-time misses | `grc_engine/crypto.py` |
| AES-256-GCM, bound to the owning row, for TOTP seeds | `FieldCipher` |
| Hardened YAML loading: no aliases or tags; size, depth and file-count limits; no symlinks | `grc_engine/frameworks/loader.py` |
| Cross-project isolation enforced by composite foreign keys in the database | `grc_engine/db/models/_helpers.py` |
| Append-only audit and evidence: triggers block UPDATE, DELETE and TRUNCATE (even for superusers unless the triggers are disabled); the runtime role has INSERT/SELECT only | migration `0001` |
| Tamper evidence: SHA-256 hash chains over evidence (per project) and audit (global); `grc-engine verify` | `grc_engine/evidence/` |
| Write-once evidence files (`O_EXCL`, `0440`); object keys generated internally, with no user-controlled paths | `grc_engine/evidence/backends.py` |
| Secret scrubbing in logs and audit details | `grc_engine/logging.py` |
| Containers: non-root, read-only rootfs, `no-new-privileges`, all capabilities dropped, internal backend network, TLS 1.2+ at Caddy | `compose.yaml`, `docker/` |

Later phases add the portal controls: CSP with nonces, CSRF, sessions, MFA, rate limiting,
upload scanning and RBAC. The STRIDE threat model and the production hardening guide
arrive in Phase 8.
