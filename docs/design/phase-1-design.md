# grc-engine — Phase 1 Design (for approval)

Status: **APPROVED 2026-12-08** (all defaults in §8 accepted, including the 19-check catalogue). Phase 1 implemented.

Contents
1. Folder tree
2. Framework pack YAML schema + ISO 27001:2022 example
3. Normalized resource models
4. Database schema
5. Admin dashboard wireframe
6. Sequence diagrams: admin login, assignee access-key flows
7. ISO 27001:2022 starter pack (15 controls) and check catalogue
8. Phase 1 scope and design decisions to confirm

---

## 1. Folder tree

```
grc-engine/
├── pyproject.toml                 # deps, ruff, mypy, bandit, pytest, coverage config
├── README.md  CONTRIBUTING.md  SECURITY.md  LICENSE
├── .env.example                   # names only, never values
├── compose.yaml                   # app, worker, beat, postgres, redis, clamav, caddy, migrate
├── compose.dev.yaml               # + mailpit, hot reload, exposed debug ports
├── compose.mail.yaml              # optional send-only Postfix/OpenDKIM (docker-mailserver)
├── docker/
│   ├── app.Dockerfile             # multi-stage, non-root uid 10001, read-only rootfs
│   ├── caddy/Caddyfile            # TLS 1.2+/1.3, HSTS, request size limits
│   ├── postgres/init/             # creates grc_owner (migrations) + grc_app (runtime) roles
│   └── clamav/clamd.conf
├── config/
│   ├── grc-engine.example.yaml    # all tunables (timeouts, reminder cadence, key TTL …)
│   └── redaction.yaml             # field redaction rules for reports
├── alembic.ini
├── migrations/                    # Alembic env + versions/
├── grc_engine/
│   ├── __init__.py  __main__.py
│   ├── cli.py                     # Typer root app (sub-apps below)
│   ├── config.py                  # pydantic-settings: YAML + env, secret:// refs
│   ├── secrets.py                 # SecretProvider: env/.env, Azure Key Vault, AWS SM
│   ├── logging.py                 # structlog JSON, secret scrubbing processor
│   ├── crypto.py                  # Argon2id hasher, AES-GCM for TOTP secrets, token utils
│   ├── db/
│   │   ├── base.py  session.py    # SQLAlchemy 2 engine/session, naming conventions
│   │   ├── models/                # ORM: identity.py, frameworks.py, projects.py,
│   │   │                          #      questionnaire.py, evidence.py, audit.py, mail.py
│   │   └── repositories/          # ProjectScopedRepository (project_id mandatory)
│   ├── schemas/                   # Pydantic I/O schemas (never ORM binding)
│   │   └── framework_pack.py      # pack schema (§2) + JSON-Schema export
│   ├── frameworks/
│   │   ├── loader.py              # safe_load, size limits, schema validation, sha256
│   │   ├── crosswalk.yaml
│   │   ├── iso27001_2022/
│   │   │   ├── framework.yaml  controls.yaml  checks.yaml
│   │   │   └── questionnaires/{access_control,logging_monitoring,cryptography,
│   │   │                       network_security,vulnerability_mgmt,backup}.yaml
│   │   ├── gdpr/ hipaa_security/ pci_dss_v4/ soc2_tsc/ nist_csf_2/   # Phase 6
│   │   └── custom/
│   ├── projects/
│   │   ├── generator.py           # pack -> project copy (controls, groups, checks, SoA)
│   │   └── cloning.py             # Phase 4
│   ├── providers/
│   │   ├── base.py  registry.py   # Provider ABC + entry-point plugin registry
│   │   ├── models.py              # normalized models (§3)
│   │   ├── azure.py aws.py        # Phase 2
│   │   └── gcp.py digitalocean.py oci.py kubernetes.py   # Phase 7
│   ├── collectors/ wazuh.py github.py                    # Phase 6
│   ├── checks/
│   │   ├── base.py                # CheckResult, @check registry
│   │   └── identity.py storage.py crypto.py logging_.py network.py
│   │       monitoring.py vulnerability.py backup.py      # Phase 2
│   ├── evidence/
│   │   ├── store.py               # append-only writer, hash chain
│   │   ├── backends.py            # LocalFS (0440, O_EXCL); S3 Object Lock / Azure immutable later
│   │   └── verify.py              # re-hash + chain verification
│   ├── evaluator.py               # Phase 3
│   ├── portal/                    # Phase 4–5 (layout exactly as in the brief)
│   │   ├── app.py  dependencies.py (authz: require_project_role / require_assignment)
│   │   ├── middleware/ security_headers.py csrf.py ip_allowlist.py request_id.py
│   │   ├── admin/ assignee/ auth/ uploads.py audit_log.py
│   │   ├── templates/  static/ (htmx, chart.js, altcha widget — vendored, SRI-pinned)
│   ├── mail/ sender.py templates/
│   ├── scheduler/ celery_app.py jobs.py
│   ├── gdpr/ reports/ notify.py   # later phases
│   └── testing/fixtures/          # provider fixtures for --mock
└── tests/
    ├── unit/  (frameworks, evidence, crypto, models, generator, …)
    ├── integration/ (Postgres via testcontainers)
    └── e2e/ (Playwright, Phase 4+)
```

---

## 2. Framework pack YAML schema

A pack is one folder. All files are loaded with `yaml.safe_load`. Each file can be at most 1 MiB, nesting depth is limited, and the folder can hold at most 200 files. Each file is validated against the Pydantic models below; `grc-engine framework validate` also exports them as JSON Schema. The loader rejects unknown keys (`extra="forbid"`). It also checks cross-references: every `control_refs` entry must exist, every `check_id` must be registered, and IDs must be unique. The pack's SHA-256 is the hash of its canonicalised contents, and it is recorded on every project created from the pack.

```python
# grc_engine/schemas/framework_pack.py (abridged)
Ref = Annotated[str, StringConstraints(pattern=r"^[A-Za-z0-9][A-Za-z0-9._()\-]{0,63}$")]
ShortTxt = Annotated[str, StringConstraints(min_length=1, max_length=300)]
LongTxt = Annotated[str, StringConstraints(max_length=4000)]


class FrameworkMeta(StrictModel):  # framework.yaml
    schema_version: Literal[1]
    key: Ref  # "iso27001"
    name: ShortTxt
    version: Ref  # "2022"
    pack_version: SemVer  # "1.0.0" — bump on any pack change
    authority: ShortTxt
    description: LongTxt = ""
    license_note: LongTxt  # states that titles are paraphrased
    domains: list[Domain]  # id + title, used for grouping


class Control(StrictModel):  # controls.yaml -> controls: [...]
    ref: Ref  # "A.8.5"
    title: ShortTxt  # own-words short title
    domain: Ref
    summary: LongTxt = ""  # own words; admins may paste licensed text per project
    evaluation: Literal["automated", "manual", "hybrid"]
    tags: list[Ref] = []


class CheckMapping(StrictModel):  # checks.yaml -> mappings: [...]
    control: Ref
    checks: list[CheckRef]  # check_id + params
    aggregation: Literal["all", "any"] = "all"


class CheckRef(StrictModel):
    check_id: Ref  # must exist in checks registry
    params: dict[str, int | float | str | bool | list[int] | list[str]] = {}


class Question(StrictModel):
    ref: Ref
    type: Literal["text", "long_text", "yes_no", "single_choice", "multi_choice", "date"]
    text: ShortTxt
    help: LongTxt = ""
    required: bool = True
    options: list[ShortTxt] = []  # required for *_choice, forbidden otherwise
    control_refs: list[Ref]  # min 1


class EvidenceRequest(StrictModel):
    ref: Ref
    title: ShortTxt
    description: LongTxt = ""
    allowed_types: list[Literal["pdf", "png", "jpg", "docx", "xlsx", "csv", "txt", "json", "zip"]]
    max_files: int = Field(5, ge=1, le=50)
    max_file_mb: int = Field(25, ge=1, le=100)
    required: bool = True
    control_refs: list[Ref]


class QuestionGroup(StrictModel):  # questionnaires/*.yaml (one group per file)
    ref: Ref
    title: ShortTxt
    domain: Ref
    description: LongTxt = ""
    mode: Literal["shared", "individual"] = "shared"
    default_due_days: int = Field(21, ge=1, le=365)
    sensitive: bool = False  # => email OTP required at assignee login
    questions: list[Question]
    evidence_requests: list[EvidenceRequest] = []
```

### ISO 27001:2022 example (2 controls, 1 group)

Titles and questions are paraphrased in my own words. No text from the standard is copied.

```yaml
# frameworks/iso27001_2022/framework.yaml
schema_version: 1
key: iso27001
name: ISO/IEC 27001
version: "2022"
pack_version: 1.0.0
authority: ISO/IEC
description: Information security management system — Annex A control set.
license_note: >
  Control identifiers only; titles and questions are original paraphrases.
  The standard's text is copyrighted. Licensed text may be added per project.
domains:
  - { id: org,  title: Organisational controls }
  - { id: tech, title: Technological controls }
```

```yaml
# frameworks/iso27001_2022/controls.yaml
controls:
  - ref: A.8.5
    title: Strong authentication for systems and users
    domain: tech
    summary: Users and services prove their identity using methods that fit the risk, such as MFA.
    evaluation: hybrid
    tags: [identity, mfa]
  - ref: A.8.15
    title: Activity logs are produced, protected and kept
    domain: tech
    summary: Security-relevant events are recorded, the logs are tamper-protected and they are kept long enough.
    evaluation: hybrid
    tags: [logging]
```

```yaml
# frameworks/iso27001_2022/checks.yaml
mappings:
  - control: A.8.5
    aggregation: all
    checks:
      - { check_id: iam.mfa_human_users }
      - { check_id: iam.privileged_mfa }
  - control: A.8.15
    aggregation: all
    checks:
      - { check_id: logging.audit_trail_coverage }
      - { check_id: logging.retention_minimum, params: { min_days: 365 } }
```

```yaml
# frameworks/iso27001_2022/questionnaires/access_control.yaml
ref: QG-ACCESS
title: Access Control & Authentication
domain: tech
description: How people and services sign in to your systems, and how that is enforced.
mode: shared
default_due_days: 21
sensitive: false
questions:
  - ref: Q-ACC-01
    type: yes_no
    text: Is MFA required for every workforce account that can reach company systems?
    control_refs: [A.8.5]
  - ref: Q-ACC-02
    type: multi_choice
    text: Which MFA methods are allowed?
    options: [Authenticator app, FIDO2 / passkey, Hardware token, SMS, Phone call]
    control_refs: [A.8.5]
  - ref: Q-ACC-03
    type: long_text
    text: Describe how exceptions to MFA (e.g. break-glass accounts) are approved and monitored.
    required: false
    control_refs: [A.8.5]
  - ref: Q-ACC-04
    type: date
    text: When were centrally collected security logs last reviewed?
    control_refs: [A.8.15]
evidence_requests:
  - ref: E-ACC-01
    title: Authentication policy
    description: The current approved policy covering passwords, MFA and exceptions.
    allowed_types: [pdf, docx]
    max_files: 3
    control_refs: [A.8.5]
  - ref: E-ACC-02
    title: Log review record
    description: A sample log review (ticket, report or signed checklist) from the last quarter.
    allowed_types: [pdf, png, xlsx, csv]
    control_refs: [A.8.15]
```

---

## 3. Normalized resource models

Providers return only these models, and checks read only these models, so adding a provider never touches a check. Fields that are `None` mean the provider could not supply the data. Checks treat `None` as NO_DATA, never as a pass. Fields marked `sensitive=True` are redacted in reports according to `redaction.yaml`.

```python
# grc_engine/providers/models.py (abridged)
class ProviderKind(StrEnum): AZURE="azure"; AWS="aws"; GCP="gcp"; DIGITALOCEAN="digitalocean"; OCI="oci"; KUBERNETES="kubernetes"; WAZUH="wazuh"; GITHUB="github"

class ResourceRef(FrozenModel):
    provider: ProviderKind
    account_id: str            # AWS account / Azure subscription|tenant / GCP project|org / DO team / k8s cluster
    account_name: str | None
    region: str | None         # "global" for global services
    resource_id: str           # provider-native ID / ARN / resource URI
    raw_ref: str               # "<evidence_item_id>#<json-pointer>" into raw evidence

class NormalizedResource(FrozenModel):
    kind: ClassVar[str]
    ref: ResourceRef
    name: str
    tags: dict[str, str] = {}
    collected_at: datetime

class MfaStatus(FrozenModel):
    enabled: bool | None
    enforced_by: Literal["per_user","conditional_access","security_defaults","org_policy","idp","none"] | None
    methods: list[Literal["totp","fido2","push","sms","voice","hardware","email","unknown"]] = []
    phishing_resistant: bool | None = None

class IdentityUser(NormalizedResource):            kind="identity_user"
    principal_name: str = Field(json_schema_extra={"sensitive": True})
    user_type: Literal["human","service","root","guest"]
    enabled: bool
    interactive_login: bool | None      # console / password sign-in capable
    mfa: MfaStatus
    is_privileged: bool                  # derived from PrivilegedRole bindings
    last_sign_in: datetime | None
    created_at: datetime | None

class CredentialKey(NormalizedResource):           kind="credential_key"   # AWS access key, GCP SA key, Azure SP secret/cert
    owner_principal: str = Field(json_schema_extra={"sensitive": True})
    key_type: Literal["access_key","service_account_key","client_secret","certificate","api_token"]
    active: bool
    created_at: datetime | None
    last_used_at: datetime | None
    expires_at: datetime | None

class PasswordPolicy(NormalizedResource):          kind="password_policy"
    min_length: int | None; max_age_days: int | None; reuse_prevention: int | None
    lockout_threshold: int | None; breached_password_check: bool | None

class PrivilegedRole(NormalizedResource):          kind="privileged_role"   # one binding
    role_name: str                       # "Owner", "AdministratorAccess", "roles/owner", "cluster-admin"
    role_tier: Literal["owner","admin","security_admin","user_access_admin","editor"]
    scope: str                           # subscription / account / org / folder / namespace
    principal_id: str = Field(json_schema_extra={"sensitive": True})
    principal_type: Literal["user","group","service","unknown"]
    standing: bool = True                # False if JIT/PIM-eligible only

class EncryptionConfig(FrozenModel):
    at_rest_enabled: bool | None
    key_management: Literal["provider_managed","customer_managed","customer_supplied","none"] | None
    kms_key_ref: str | None = None
    in_transit_enforced: bool | None = None
    min_tls_version: str | None = None

class StorageBucket(NormalizedResource):           kind="storage_bucket"   # S3, Blob account/container, GCS, Spaces, OCI bucket
    public_access: Literal["blocked","private","public_read","public_write","unknown"]
    account_level_block: bool | None     # S3 BPA / allowBlobPublicAccess=false / GCS PAP
    uniform_access: bool | None
    versioning: bool | None
    encryption: EncryptionConfig
    access_logging: bool | None

class KmsKey(NormalizedResource):                  kind="kms_key"          # KMS key, Key Vault key, Cloud KMS key
    key_manager: Literal["customer","provider"]
    state: Literal["enabled","disabled","pending_deletion","unknown"]
    rotation_enabled: bool | None
    rotation_period_days: int | None
    purge_protection: bool | None        # Key Vault soft-delete/purge, KMS deletion window
    vault_public_network: bool | None

class NetworkRule(NormalizedResource):             kind="network_rule"     # SG / NSG / VPC firewall / DO firewall / NetworkPolicy
    direction: Literal["ingress","egress"]
    action: Literal["allow","deny"]
    protocol: Literal["tcp","udp","icmp","any"]
    port_ranges: list[tuple[int, int]]   # [(0, 65535)] for any
    sources: list[str]                   # CIDRs / tags; "0.0.0.0/0", "::/0", "Internet"
    attached_to: list[str]
    priority: int | None
    @computed_field
    def internet_exposed(self) -> bool: ...

class LogConfig(NormalizedResource):               kind="log_config"       # CloudTrail, Activity Log diag setting, Audit Logs, k8s audit
    log_category: Literal["control_plane_audit","data_access","sign_in","network_flow","workload"]
    enabled: bool
    covers_all_regions: bool | None
    covers_scope: str                    # account / subscription / org
    retention_days: int | None           # None = unknown, -1 = indefinite
    integrity_protected: bool | None     # log file validation / immutable storage
    destination: str | None

class ComputeInstance(NormalizedResource):         kind="compute_instance"
    state: str; os_family: Literal["linux","windows","other"] | None
    public_ips: list[str]
    disk_encryption: EncryptionConfig
    security_agent: bool | None          # Defender/SSM/Wazuh agent present
    imds_v2_enforced: bool | None

class DatabaseInstance(NormalizedResource):        kind="database_instance"
    engine: str; engine_version: str | None
    publicly_accessible: bool | None
    allowed_sources: list[str]           # trusted sources / firewall rules
    encryption: EncryptionConfig
    backup_enabled: bool | None
    backup_retention_days: int | None
    geo_redundant_backup: bool | None

class SecurityServiceStatus(NormalizedResource):   kind="security_service"  # GuardDuty, Defender plans, SCC, Security Hub, Config, Cloud Guard
    service: Literal["threat_detection","posture_management","config_recording","vuln_scanning"]
    product: str                         # "GuardDuty", "Defender for Servers", …
    enabled: bool
    coverage: str | None                 # "all regions", "Standard tier", …

class SecurityFinding(NormalizedResource):         kind="security_finding"
    source: str                          # "SecurityHub", "Defender", "SCC", "Wazuh", "Dependabot"
    severity: Literal["critical","high","medium","low","info"]
    status: Literal["open","resolved","suppressed"]
    title: str
    cve_ids: list[str] = []
    compliance_tags: list[str] = []      # e.g. "pci_dss_10.2.1", "gdpr_IV_35.7.d"
    first_seen: datetime | None
    resource: str | None                 # affected resource ID

class CollectionError(FrozenModel):
    provider: ProviderKind; account_id: str | None; operation: str
    error_type: Literal["auth","permission","throttled","timeout","api","parse"]
    message: str                         # redacted, no secrets / tokens
    occurred_at: datetime

class CollectionResult(FrozenModel):
    provider: ProviderKind; account_id: str
    collector_version: str
    started_at: datetime; finished_at: datetime
    resources: list[NormalizedResource]
    errors: list[CollectionError]
```

`Provider` ABC (Phase 2): `authenticate() -> AuthStatus`, `list_accounts() -> list[AccountRef]`, `collect(account, kinds) -> CollectionResult`. Registration goes through entry points (`grc_engine.providers`), so a new provider is one file plus fixtures.

---

## 4. Database schema (PostgreSQL)

**Conventions.** All PKs are UUIDv4 (`gen_random_uuid()`), except `audit_log` and `evidence_items`, which use a `bigserial seq` for ordering plus a `uuid id`. `created_at`/`updated_at` are `timestamptz`. Emails and usernames are `citext`. Enums are Postgres enums.

**Project isolation.** Every project-scoped table has `project_id NOT NULL`, and every child table references its parent through a **composite FK `(project_id, parent_id)`** to the parent's `UNIQUE (project_id, id)`. As a result, a question can never belong to a group in another project, even if a code path forgets a filter. A central `ProjectScopedRepository` requires `project_id` on every query.

**DB roles.** `grc_owner` runs migrations. `grc_app` is the runtime role and has only `INSERT, SELECT` on `audit_log`, `evidence_items` and `evidence_control_links`. Triggers also raise on UPDATE/DELETE for those tables, as defence in depth.

### Identity & access
| table | key columns |
|---|---|
| `admin_users` | id, username citext UQ, email citext UQ, display_name, password_hash, password_changed_at, totp_secret_enc (AES-GCM), totp_enrolled_at, totp_last_step bigint (replay guard), is_super_admin bool, is_active, must_enroll_totp bool, locked_until, failed_login_count, last_login_at, oidc_subject UQ NULL |
| `admin_password_history` | id, admin_user_id FK, password_hash, created_at — last 5 checked |
| `admin_recovery_codes` | id, admin_user_id FK, code_hash (argon2), created_at, used_at |
| `admin_password_reset_tokens` | id (= token jti), admin_user_id FK, token_hash, expires_at, used_at, requested_ip |
| `project_role_assignments` | id, project_id FK, admin_user_id FK, role enum(PROJECT_ADMIN, REVIEWER, AUDITOR), granted_by, granted_at — UQ(project_id, admin_user_id, role) |
| `project_owners` | project_id FK, admin_user_id FK — PK(project_id, admin_user_id) |
| `assignees` | id, email citext UQ (NFKC + lower), display_name, locked_until, created_at, last_login_at |
| `access_keys` | id, assignee_id FK, key_hash (argon2id), status enum(ACTIVE, REVOKED, EXPIRED), created_at, expires_at, revoked_at, revoke_reason enum(REPLACED, EXPIRED, ADMIN, LOCKOUT) — **partial UQ(assignee_id) WHERE status='ACTIVE'** |
| `email_otp_challenges` | id, assignee_id FK, code_hash, expires_at, attempts, consumed_at |
| `session_records` | id, session_id_hash UQ, principal_type enum(ADMIN, ASSIGNEE), principal_id, created_at, last_seen_at, absolute_expires_at, revoked_at, revoke_reason, ip inet, user_agent — durable index. **Redis is authoritative for live sessions** (`sess:{sha256(id)}`, plus the set `principal_sessions:{type}:{id}` for revoke-all) |

### Frameworks
| table | key columns |
|---|---|
| `frameworks` | id, key UQ ("iso27001"), name, authority, is_custom, created_by NULL, created_at |
| `framework_versions` | id, framework_id FK, version ("2022"), pack_version (semver), pack_sha256, source enum(BUILTIN, IMPORTED, CUSTOM), status enum(ACTIVE, DEPRECATED), definition jsonb (full validated pack), loaded_at — UQ(framework_id, version, pack_version) |
| `framework_controls` | id, framework_version_id FK, control_ref, title, domain, sort_order — UQ(framework_version_id, control_ref) (catalogue for browsing and crosswalk) |
| `crosswalk_mappings` | id, from_framework_key, from_control_ref, to_framework_key, to_control_ref, relationship enum(EQUIVALENT, SUBSET, SUPERSET, RELATED), source_version — (Phase 6 data, table created now) |

### Projects & questionnaire (all `project_id`-scoped)
| table | key columns |
|---|---|
| `projects` | id, name, framework_version_id FK, pack_version_used, pack_sha256_used, period_label, year, description, status enum(DRAFT, ACTIVE, IN_REVIEW, COMPLETED, ARCHIVED), start_date, target_audit_date, cloned_from_project_id NULL, created_by, created_at, updated_at, archived_at, settings jsonb (validated) |
| `project_scopes` | id, project_id, provider enum, account_ref, display_name, connection_profile (name of a config profile — never credentials), enabled — UQ(project_id, provider, account_ref) |
| `project_controls` | id, project_id, source_control_ref NULL (NULL = admin-added), control_ref, title, domain, summary, licensed_text NULL, evaluation enum, applicability enum(APPLICABLE, NOT_APPLICABLE), na_justification, na_set_by, na_set_at, owner_admin_id NULL, sort_order — UQ(project_id, control_ref); **CHECK (applicability='APPLICABLE' OR length(na_justification) >= 20)** |
| `project_control_checks` | id, project_id, project_control_id, check_id, params jsonb, aggregation, enabled — composite FK |
| `question_groups` | id, project_id, source_group_ref NULL, title, domain, description, mode enum(SHARED, INDIVIDUAL), default_due_days, requires_email_otp, sort_order, is_active |
| `questions` | id, project_id, group_id, source_ref, qtype enum, text, help, required, options jsonb, sort_order, is_active |
| `evidence_requests` | id, project_id, group_id, source_ref, title, description, allowed_types text[], max_files, max_file_mb, required, sort_order, is_active |
| `question_control_links` | project_id, question_id, project_control_id — PK triple, composite FKs |
| `evidence_request_control_links` | project_id, evidence_request_id, project_control_id |
| `response_sets` | id, project_id, group_id, mode, assignment_id NULL (set for INDIVIDUAL), status enum(OPEN, SUBMITTED, ACCEPTED, CHANGES_REQUESTED), submitted_at, submitted_by, locked bool — SHARED: one per group, INDIVIDUAL: one per assignment |
| `assignments` | id, project_id, group_id, assignee_id, response_set_id, public_ref (32-byte random, UQ — link reference, not a credential), status enum(NOT_STARTED, IN_PROGRESS, SUBMITTED, ACCEPTED, CHANGES_REQUESTED, CANCELLED), due_date, assigned_by, assigned_at, notified_at, started_at, submitted_at, reviewed_at, cancelled_at, start_reminder_count, last_start_reminder_at, escalated_at — UQ(group_id, assignee_id) |
| `answers` | id, project_id, response_set_id, question_id, value jsonb (validated per qtype), revision int, is_current, answered_by (assignee_id), answered_at, imported_from_answer_id NULL, needs_reconfirmation bool — append-only revisions give attribution in shared mode |
| `uploaded_files` | id, project_id, response_set_id, evidence_request_id, uploaded_by, original_name (sanitised, display only), storage_key (random), size_bytes, mime_detected, sha256, scan_status enum(PENDING, CLEAN, INFECTED, ERROR), scan_detail, scanned_at, uploaded_at, withdrawn_at |
| `reviews` | id, project_id, response_set_id, reviewer_id, decision enum(ACCEPTED, CHANGES_REQUESTED), comment, created_at |
| `reminders` | id, project_id, assignment_id, kind enum(START, DUE, ESCALATION), reminder_date date, outbound_email_id, created_at — **UQ(assignment_id, kind, reminder_date)** makes the hourly job idempotent |
| `outbound_emails` | id, project_id NULL, template, recipient citext, status enum(QUEUED, SENT, FAILED), attempts, last_error, created_at, sent_at — bodies are **not** stored |

### Evidence, runs & evaluation
| table | key columns |
|---|---|
| `collection_runs` | id, project_id, trigger enum(MANUAL, SCHEDULED, CLI), triggered_by, started_at, finished_at, status enum(RUNNING, SUCCESS, PARTIAL, FAILED), summary jsonb |
| `collection_errors` | id, project_id, run_id, provider, account_ref, operation, error_type, message, occurred_at |
| `evidence_items` | seq bigserial, id uuid UQ, project_id, run_id NULL, kind enum(AUTOMATED, ANSWER, FILE, REUSED), source ("aws:iam", "portal:answer"), collector_version, provider NULL, account_ref NULL, collected_at, submitted_by, record_path, record_sha256, raw_path NULL, raw_sha256 NULL, size_bytes, reused_from_evidence_id NULL, prev_item_hash, item_hash — **append-only, per-project hash chain** |
| `evidence_control_links` | id, project_id, evidence_id, project_control_id, link_type enum(CHECK, ANSWER, FILE, REUSE), linked_by, linked_at — append-only |
| `evidence_reuse_log` | id, target_project_id, target_control_id, source_evidence_id, crosswalk_mapping_id, confirmed_by, confirmed_at |
| `check_results` | id, project_id, run_id, project_control_id, check_id, status enum(PASS, FAIL, NO_DATA, ERROR, NOT_APPLICABLE), reason, data jsonb (redacted), evidence_id, evaluated_at |
| `evaluation_runs` | id, project_id, collection_run_id NULL, started_at, finished_at |
| `control_evaluations` | id, project_id, evaluation_run_id, project_control_id, status enum(PASS, FAIL, PARTIAL, MANUAL, NOT_APPLICABLE), automated_status, manual_status, reason, evaluated_at |

### Audit
| table | key columns |
|---|---|
| `audit_log` | seq bigserial, id uuid, occurred_at, actor_type enum(ADMIN, ASSIGNEE, SYSTEM, CLI, ANONYMOUS), actor_id NULL, actor_label, ip inet, request_id, action (e.g. `auth.admin.login.failed`), outcome enum(SUCCESS, FAILURE, DENIED), project_id NULL, target_type, target_id, details jsonb (scrubbed), prev_hash, entry_hash — append-only global hash chain; `grc-engine verify` checks it; mirrored to syslog → Wazuh |

GDPR registers (RoPA, breach log, DPIA) arrive in Phase 6, and drift snapshots arrive in Phase 8, each with its own migration.

### Evidence store layout
```
<EVIDENCE_ROOT>/<project_id>/<yyyy>/<mm>/<evidence_id>/record.json   # canonical JSON (sorted keys)
                                                       /raw.<ext>      # raw API dump / uploaded file
```
Files are written with `O_CREAT|O_EXCL`, fsync'd and then chmod `0440`. They are never overwritten. `item_hash = sha256(prev_item_hash ‖ record_sha256 ‖ raw_sha256 ‖ id ‖ collected_at)`. `verify` re-hashes every file, recomputes the chain and reports MISSING, MODIFIED or CHAIN_BROKEN. The backend interface allows S3 Object Lock or Azure immutable blob storage later.

---

## 5. Admin dashboard wireframe

```
┌──────────────────────────────────────────────────────────────────────────────────────┐
│ grc-engine   Dashboard  Frameworks  Users  Audit log          j.doe (SUPER_ADMIN) ⏻ │
├──────────────────────────────────────────────────────────────────────────────────────┤
│ [Search projects…]  Framework ▾  Year ▾  Status ▾  Owner ▾  ☐ Show archived [+ New] │
├──────────────────────────────────────────────────────────────────────────────────────┤
│ ┌─────────────────────────────────┐ ┌─────────────────────────────────┐              │
│ │ ISO 27001 – 2026        [ACTIVE]│ │ GDPR – 2026          [IN_REVIEW]│   …cards in  │
│ │ ISO/IEC 27001:2022 · FY2026     │ │ GDPR (EU 2016/679) · 2026       │   a responsive│
│ │ Progress ███████████░░░░  68 %  │ │ Progress ██████████████░  91 %  │   grid (3/2/1 │
│ │ Controls ▇▇▇▇▇▇▅▅▃▂░            │ │ Controls ▇▇▇▇▇▇▇▇▇▅░            │   columns)   │
│ │  ●Pass 52 ●Fail 6 ●Partial 9    │ │  ●Pass 30 ●Fail 1 ●Partial 2    │              │
│ │  ●Manual 18 ●N/A 8              │ │  ●Manual 4 ●N/A 3               │              │
│ │ Questionnaires 24 assigned      │ │ Questionnaires 12 assigned      │              │
│ │  3 not started · 7 in progress  │ │  0 · 1 · 2 submitted · 9 acc.   │              │
│ │  6 submitted · 8 accepted       │ │                                 │              │
│ │ ⚠ 4 overdue   ⏱ 41 days to audit│ │ ✓ 0 overdue   ⏱ 9 days to audit │              │
│ │ Last collection: 2h ago PARTIAL │ │ Last collection: 1d ago SUCCESS │              │
│ │ [Open] [Edit] [Clone] [▶ Collect]│ │ [Open] [Edit] [Clone] [▶ Collect]│             │
│ │ [Reports ▾] [Archive]           │ │ [Reports ▾] [Archive]           │              │
│ └─────────────────────────────────┘ └─────────────────────────────────┘              │
└──────────────────────────────────────────────────────────────────────────────────────┘
```
- Overall progress % = (controls evaluated as PASS or N/A, plus controls whose required manual items are ACCEPTED) ÷ applicable controls. The evaluator defines the exact formula in Phase 3.
- Control breakdown is a stacked bar by default, with a donut available. It uses locally served Chart.js with a text legend, colour-blind-safe and not colour-only.
- Cards show only the actions the user's role allows. Archive needs re-authentication. ARCHIVED cards are greyed out and offer Open and Reports only.
- Filters use HTMX `hx-get` with query params and a server-rendered partial, so no inline JS is needed.
- Project detail tabs: Overview · Controls · Question & Evidence Groups · Assignments · Automated Checks · Evidence · Reports · Settings · Activity.

---

## 6. Sequence diagrams

### 6.1 Admin login (password + CAPTCHA, then TOTP)

```mermaid
sequenceDiagram
  autonumber
  actor A as Admin browser
  participant P as Caddy → Portal
  participant R as Redis
  participant DB as Postgres
  participant W as Worker (mail)
  A->>P: GET /admin/login
  P->>P: IP allow-list check (if configured)
  P->>R: create anon session (CSRF token), store ALTCHA challenge salt
  P-->>A: form + CSRF token + ALTCHA challenge (HMAC-signed)
  A->>A: solve proof-of-work
  A->>P: POST /admin/login {username, password, altcha, csrf}
  P->>P: verify CSRF, input schema (lengths)
  P->>R: rate-limit check ip + sha256(username) (sliding window)
  alt limit exceeded
    P-->>A: 429 generic "Too many attempts, try later" (+ progressive delay)
  end
  P->>P: verify ALTCHA signature/expiry; R: mark payload used (anti-replay)
  P->>DB: SELECT admin by username
  P->>P: argon2 verify (real hash, or dummy hash if user absent)
  alt invalid OR locked OR inactive
    P->>R: INCR fail counters (ip, username); compute backoff
    opt failures ≥ N (default 5)
      P->>DB: locked_until = now + 15 min
      P->>W: enqueue lockout alert → owner + SUPER_ADMINs
    end
    P->>DB: audit auth.admin.login.failed / .locked
    P-->>A: "Invalid username or password" (same page, same timing)
  else valid
    P->>R: destroy anon session; new session id, state=PASSWORD_VERIFIED (TTL 5 min)
    P->>DB: audit auth.admin.password.ok
    P-->>A: 303 → /admin/mfa (or /admin/mfa/enroll if not enrolled)
  end
  opt first login: enrolment
    P-->>A: QR (rendered server-side as SVG) + secret; user confirms a code
    P->>DB: store totp_secret_enc, 10 recovery codes (argon2) shown once
  end
  A->>P: POST /admin/mfa {code | recovery_code, csrf}
  P->>R: rate-limit (session + username)
  P->>P: decrypt secret, pyotp verify (±1 step), step > totp_last_step (anti-replay)
  alt ok
    P->>DB: update totp_last_step, reset failures, last_login_at; audit auth.admin.login.success
    P->>R: rotate session id → state=AUTHENTICATED, idle 15 min, absolute 8 h; add to principal set
    P-->>A: Set-Cookie __Host-grc_admin (Secure, HttpOnly, SameSite=Strict); 303 → /admin
  else fail
    P->>R: INCR fail counter (counts toward lockout)
    P->>DB: audit auth.admin.mfa.failed
    P-->>A: "Invalid code"
  end
```

Sensitive actions such as archive, role changes, evidence export and framework edits call `require_recent_auth(max_age=5 min)`, which prompts for password and TOTP again.

### 6.2 Assignee: generate access key

```mermaid
sequenceDiagram
  autonumber
  actor U as Assignee browser
  participant P as Portal
  participant R as Redis
  participant Q as Celery worker
  participant DB as Postgres
  participant M as SMTP
  U->>P: GET /portal (or /portal/a/{public_ref} from email — ref only pre-selects redirect target)
  P-->>U: two options: "Generate access key" | "Log in with access key"
  U->>P: POST /portal/key {email, altcha, csrf}
  P->>P: CSRF, schema, normalise email (NFKC, lower), verify ALTCHA
  P->>R: rate limits: 3/email/h, 10/IP/h
  alt within limits
    P->>Q: enqueue issue_access_key(email, request_meta)   %% no DB lookup in request path
  else exceeded
    P->>DB: audit key.request.ratelimited (no enqueue)
  end
  P-->>U: ALWAYS "If this email has assignments, a key has been sent." (same template, constant timing)
  Q->>DB: assignee with ≥1 non-cancelled assignment in an ACTIVE project?
  alt none
    Q->>DB: audit key.request.no_match (email hashed)
  else found
    Q->>Q: key = "gak_" + secrets.token_urlsafe(32)
    Q->>DB: TX: UPDATE access_keys SET status=REVOKED(REPLACED) WHERE ACTIVE; INSERT argon2id(key), expires_at=now+90d
    Q->>R: delete all sessions in principal_sessions:assignee:{id}
    Q->>DB: revoke session_records; audit key.issued (+ key.revoked)
    Q->>M: send email (key, expiry date, do-not-share warning only) — key never persisted or logged
  end
```

### 6.3 Assignee: log in with access key

```mermaid
sequenceDiagram
  autonumber
  actor U as Assignee browser
  participant P as Portal
  participant R as Redis
  participant DB as Postgres
  participant W as Worker
  U->>P: POST /portal/login {email, key, altcha, csrf}
  P->>P: CSRF, schema (key charset/length), verify ALTCHA (anti-replay in Redis)
  P->>R: rate limits per IP + per sha256(email); progressive delay
  P->>DB: assignee by email → ACTIVE access_key (status=ACTIVE AND expires_at > now)
  P->>P: argon2 verify (real hash, or dummy hash if none) — constant time
  alt invalid / expired / locked
    P->>R: INCR failures; on N → lock email 15 min
    opt repeated lockouts (e.g. 3 in 24 h)
      P->>W: alert SUPER_ADMINs / project admins
    end
    P->>DB: audit auth.assignee.login.failed (reason internal only)
    P-->>U: "Invalid email or access key"
  else valid
    P->>R: new session id (rotate), principal=assignee, idle 30 min, absolute 8 h
    opt any assigned group requires_email_otp
      P->>W: send 6-digit OTP (10 min, 5 attempts); session state=OTP_PENDING
      U->>P: POST /portal/otp {code}
    end
    P->>DB: audit auth.assignee.login.success; last_login_at
    P-->>U: Set-Cookie __Host-grc_sess; 303 → /portal/assignments (or the ref'd assignment if owned)
  end
  Note over U,P: Logout → DELETE session in Redis + set, clear cookie, show the two options again
```

---

## 7. ISO 27001:2022 starter pack — 15 automatable controls

| Control | Own-words short title | Checks (Phase 2) |
|---|---|---|
| A.5.15 | Access is granted on business need | `iam.privileged_role_sprawl`, `storage.public_access_blocked` |
| A.5.17 | Sign-in secrets are managed safely | `iam.password_policy`, `iam.credential_key_age` |
| A.5.18 | Access rights are reviewed and removed | `iam.inactive_accounts` |
| A.5.23 | Cloud services are used securely | `posture.config_monitoring_enabled` |
| A.8.2 | Admin rights are limited and protected | `iam.privileged_mfa`, `iam.root_account_protected`, `iam.privileged_role_sprawl` |
| A.8.3 | Access to information is restricted | `storage.public_access_blocked` |
| A.8.5 | Strong authentication for systems and users | `iam.mfa_human_users`, `iam.privileged_mfa` |
| A.8.8 | Technical weaknesses are found and fixed | `vuln.critical_findings_sla` |
| A.8.9 | Configurations are defined and monitored | `posture.config_monitoring_enabled` |
| A.8.13 | Backups are taken and kept | `backup.database_backups` |
| A.8.15 | Activity logs are produced, protected and kept | `logging.audit_trail_coverage`, `logging.retention_minimum` |
| A.8.16 | Systems are watched for suspicious activity | `monitoring.threat_detection_enabled` |
| A.8.20 | Networks are secured | `network.admin_ports_exposed`, `network.unrestricted_ingress` |
| A.8.22 | Networks are segmented | `network.unrestricted_ingress`, `network.databases_not_public` |
| A.8.24 | Cryptography is used and keys are managed | `crypto.encryption_at_rest`, `crypto.kms_key_rotation` |

**Check catalogue: 19 checks.** That is four more than "15 checks", because some controls need two distinct checks, such as logging coverage and retention: `iam.mfa_human_users, iam.privileged_mfa, iam.root_account_protected, iam.password_policy, iam.credential_key_age, iam.inactive_accounts, iam.privileged_role_sprawl, storage.public_access_blocked, crypto.encryption_at_rest, crypto.kms_key_rotation, logging.audit_trail_coverage, logging.retention_minimum, network.admin_ports_exposed, network.unrestricted_ingress, network.databases_not_public, monitoring.threat_detection_enabled, vuln.critical_findings_sla, posture.config_monitoring_enabled, backup.database_backups`. To get exactly 15, these could be merged: `databases_not_public` into `unrestricted_ingress`, `privileged_role_sprawl` into `privileged_mfa`, `root_account_protected` into `privileged_mfa`, and `credential_key_age` into `password_policy`.

Question groups: Access Control & Authentication, Logging & Monitoring, Cryptography & Key Management, Network Security, Vulnerability & Configuration Management, Backup & Retention. Together they cover all 15 controls with 4–8 questions and 1–3 evidence requests each.

---

## 8. Phase 1 scope and decisions to confirm

**Phase 1 delivers:** repo skeleton and pyproject; Docker Compose with app, worker, beat, Postgres, Redis, Mailpit (dev), ClamAV, Caddy and a one-shot migrate service. Only Caddy publishes ports, the backend network is `internal: true`, and app containers run non-root with a read-only rootfs. Also: config and secret providers; Pydantic pack schema plus loader/validator; the full ORM plus the initial Alembic migration, including DB roles and append-only triggers; the evidence store with `verify`; the ISO 27001:2022 pack; normalized models; CLI `init`, `framework list|validate`, `verify`; and unit tests for the loader, schema, evidence store, hash chain and models.

**Defaults I chose — please confirm or override:**
1. **Celery + Celery Beat** rather than RQ, for mature retries, scheduling and rate limits.
2. **Caddy** as the reverse proxy, for automatic TLS and simple modern defaults.
3. **Shared-mode semantics.** "Start" and start reminders are per person (per assignment). Submit, review and lock act on the group's shared `response_set` and move all its assignments together.
4. **Key issuance runs in a worker.** The request path does no DB lookup, which gives constant timing. The plaintext key lives only in worker memory until it is emailed. If sending fails, the retry issues a fresh key.
5. **TOTP secrets are encrypted** with AES-256-GCM, using a key from the secret store. They cannot be hashed because they must be readable. The `cryptography` package is added to the stack.
6. **Isolation uses composite FKs plus a central repository and dependency.** Postgres row-level security can be added later as an extra layer.
7. **Evidence uses local filesystem storage** first, behind a backend interface. Immutable S3 or Blob storage can be added later.
8. **Check catalogue:** 19 fine-grained checks as listed in §7, or trimmed to exactly 15.
9. **Layout:** the package sits at the repo root (`grc_engine/`), as in your brief, not in a `src/` layout.
