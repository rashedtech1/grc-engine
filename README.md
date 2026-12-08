# grc-engine

**Continuous, multi-cloud, multi-framework compliance and audit-evidence automation.**

grc-engine reads your cloud accounts (AWS, Azure, GCP, DigitalOcean, Kubernetes; read-only),
checks them against compliance frameworks (ISO 27001, GDPR, HIPAA, PCI DSS v4, SOC 2,
NIST CSF 2.0 or your own), collects answers and evidence from people through a secure
portal, and stores everything as tamper-evident audit evidence.

> **Project status: Phase 1 of 8 (foundation) is complete.**
> Working now: database, framework packs, projects, tamper-evident evidence store and
> audit log, configuration and secrets, CLI, and the Docker stack.
> Not built yet: cloud collectors and checks (Phase 2), reports (Phase 3), the admin and
> assignee portals (Phases 4–5), more frameworks and providers, drift detection and the
> rest (Phases 6–8).
> See [Roadmap](#roadmap).

---

## Contents

1. [Features](#features)
2. [How it fits together](#how-it-fits-together)
3. [Repository layout](#repository-layout)
4. [Requirements](#requirements)
5. [Scripts: which one, where and when](#scripts-which-one-where-and-when)
6. [Option A: Run with Docker (recommended)](#option-a-run-with-docker-recommended)
7. [Option B: Run locally without Docker](#option-b-run-locally-without-docker)
8. [Configuration](#configuration)
9. [Going to production](#going-to-production)
10. [CLI reference](#cli-reference)
11. [Working with framework packs](#working-with-framework-packs)
12. [Evidence and tamper detection](#evidence-and-tamper-detection)
13. [Development and testing](#development-and-testing)
14. [Troubleshooting](#troubleshooting)
15. [Security](#security)
16. [Roadmap](#roadmap)
17. [Copyright of standards](#copyright-of-standards)

---

## Features

| Area | What you get today |
|---|---|
| **Framework packs** | Frameworks are folders of YAML, checked against a strict schema. The loader is hardened: no YAML aliases or tags, no symlinks, and limits on size, depth and file count. Ships with an **ISO/IEC 27001:2022** starter pack: 15 controls, 24 check mappings over 19 automated checks, 6 question groups, 26 questions and 14 evidence requests |
| **Projects** | A project, such as "ISO 27001 – 2026", gets its **own copy** of the pack's controls, checks, questions and evidence requests. Later pack changes never alter an audit in progress |
| **Database** | PostgreSQL, 39 tables and Alembic migrations. Isolation between projects is enforced **by the database itself**, using composite foreign keys |
| **Evidence store** | Write-once files with a SHA-256 hash of every object and a per-project **hash chain**. `grc-engine verify` detects files or records that were modified, deleted or added |
| **Audit log** | Append-only and hash-chained. Secrets are scrubbed before writing. Entries are also sent to structured logs or syslog, for example to Wazuh |
| **Secrets** | Read only from environment variables, Azure Key Vault or AWS Secrets Manager. A secret typed into the config file is **refused** |
| **Containers** | Caddy (automatic HTTPS), app, worker, scheduler, PostgreSQL, Redis and ClamAV. Every container is non-root with a read-only filesystem, and the backend network has no internet access |

## How it fits together

```mermaid
flowchart LR
    U[Browser] -->|HTTPS :443| C[Caddy<br/>TLS, security headers]
    C --> A[app<br/>FastAPI portal]
    subgraph backend [backend network, no internet]
        A --> P[(PostgreSQL)]
        A --> R[(Redis)]
        W[worker<br/>Celery] --> P
        W --> R
        B[beat<br/>scheduler] --> R
        A --> AV[ClamAV]
        M[migrate<br/>runs once] --> P
    end
    W -->|egress| CLOUD[Cloud APIs, SMTP]
    A --- E[(evidence volume<br/>write-once files)]
```

* **migrate** runs `grc-engine init` once at start-up, as the database **owner** (`grc_owner`).
* **app, worker and beat** connect as the restricted runtime role (`grc_app`). It
  **cannot UPDATE, DELETE or TRUNCATE** audit-log or evidence rows.
* Only **Caddy** publishes ports (80 and 443).

## Repository layout

```
grc-engine/
├── README.md                  ← you are here
├── CONTRIBUTING.md            how to add frameworks, checks, providers, migrations
├── SECURITY.md                security controls and vulnerability reporting
├── pyproject.toml             package, dependencies and tool settings (ruff, mypy, bandit, pytest)
├── alembic.ini                Alembic settings (no credentials inside)
├── compose.yaml               Docker stack (production)
├── compose.dev.yaml           development overlay: Mailpit, Postgres published on localhost
├── .env.example               template for .env (secrets; never commit .env)
├── config/
│   ├── grc-engine.example.yaml   template for config/grc-engine.yaml (no secrets)
│   └── redaction.yaml            fields hidden in reports
├── scripts/                   helper scripts (see next section)
├── docker/
│   ├── app.Dockerfile            application image (non-root, multi-stage)
│   ├── caddy/Caddyfile           reverse proxy, TLS and security headers
│   ├── postgres/init/10-roles.sh creates grc_owner, grc_app and the grc database
│   └── clamav/clamd.conf         antivirus for uploads
├── grc_engine/                Python package
│   ├── cli.py                    `grc-engine` command
│   ├── config.py, secrets.py     settings and secret:// references
│   ├── crypto.py                 Argon2id, AES-GCM, hash chains
│   ├── audit.py                  append-only audit log
│   ├── db/                       SQLAlchemy models, session, migrations runner
│   ├── migrations/               Alembic migrations
│   ├── frameworks/               pack loader plus built-in packs (iso27001_2022/)
│   ├── schemas/                  pack schema (Pydantic)
│   ├── projects/                 project generator
│   ├── evidence/                 evidence store, hash chain, verifier
│   ├── providers/                normalized cloud resource models
│   ├── portal/                   web portal (health endpoints in Phase 1)
│   └── scheduler/                Celery app and jobs
├── tests/                     unit and integration tests (151 tests, 97% coverage)
├── docs/design/               approved design documents
└── .github/                   CI workflow and Dependabot
```

## Requirements

| To… | You need |
|---|---|
| Run with Docker (Option A) | Linux server or VM, **Docker Engine 24+** with the **Compose plugin**, 2 vCPU, **4 GB RAM** (ClamAV alone uses about 1.5 GB), 20 GB disk |
| Run locally (Option B) | **Python 3.12+**, **PostgreSQL 15+**, `sudo` rights for the one-time database setup. Redis is optional in Phase 1 |
| Develop and test | Python 3.12+. For the database tests, either the PostgreSQL server binaries (`initdb` / `pg_ctl`, for example `apt install postgresql`) or any PostgreSQL you can create databases on |
| Public HTTPS | A DNS name pointing at the server, with ports **80 and 443** reachable (Caddy obtains a Let's Encrypt certificate automatically) |

## Scripts: which one, where and when

All scripts live in `scripts/`. **Run them from the repository root**; they also work
from any other folder, because each one changes to the root first. None of them needs root,
except `local-postgres.sh`, which uses `sudo` once.

| Script | Run it when | What it does |
|---|---|---|
| `scripts/bootstrap-env.sh [--domain HOST]` | **First, on every new machine** (Docker or local) | Creates `.env` with strong random passwords and keys (mode `600`), and `config/grc-engine.yaml` from the example. Never overwrites existing files unless you pass `--force` |
| `scripts/stack.sh [--dev] up` | Option A: start the Docker stack | Checks `.env` and the config exist, then builds and starts everything. `--dev` adds Mailpit and publishes Postgres on `127.0.0.1:5432` |
| `scripts/stack.sh [--dev] ps \| logs \| restart \| down \| destroy \| cli …` | Option A: day-to-day | Status, logs, restarts, stopping (`down` keeps data, `destroy` deletes it after asking you to confirm), and running the CLI inside the container |
| `scripts/setup-dev.sh [--cloud]` | Option B, and development: once | Creates `.venv` and installs grc-engine with the dev tools. `--cloud` also installs the Azure Key Vault and AWS Secrets Manager clients |
| `scripts/local-postgres.sh` | Option B: once, after `bootstrap-env.sh` | Creates the `grc` database and the `grc_owner` / `grc_app` roles on your local PostgreSQL, using the passwords from `.env`. It runs the same SQL as the Docker container |
| `scripts/grc.sh <command>` | Option B: every CLI command | Runs `grc-engine` with settings from `.env`, storing data under `./var/`. Uses the owner role **only** for `init` |
| `scripts/check.sh [--fast]` | Before every commit or pull request | Runs ruff, mypy, bandit, pip-audit and the tests with coverage: the same checks as CI |

> Never run `bootstrap-env.sh --force` on a machine whose database already exists. It
> creates new passwords that no longer match the database, and a new TOTP encryption key
> that can no longer decrypt the TOTP secrets already stored.

---

## Option A: Run with Docker (recommended)

### A1. Get the code and create your secrets

```bash
git clone https://github.com/<your-account>/grc-engine.git
cd grc-engine

# localhost for a trial; your real DNS name for a server:
scripts/bootstrap-env.sh --domain localhost
```

This creates two files. **Neither file is committed to git** (both are listed in `.gitignore`):

| File | Contains | Edit it? |
|---|---|---|
| `.env` | Passwords and keys (generated), `GRC_DOMAIN`, `GRC_SMTP_PASSWORD` (empty) | Set `GRC_SMTP_PASSWORD` for production; leave the rest |
| `config/grc-engine.yaml` | All non-secret settings | For production, at least the `mail:` section (see [Configuration](#configuration)) |

### A2. Start: development or trial

```bash
scripts/stack.sh --dev up
scripts/stack.sh --dev ps          # wait until "migrate" has exited (0) and "app" is healthy
```

The development overlay runs in **development mode** and catches all outgoing email in
**Mailpit** at <http://127.0.0.1:8025>. No real SMTP server is needed.

Check it:

```bash
curl -k https://localhost/healthz              # {"status":"ok"}
```

Your browser will warn about the certificate: for `localhost`, Caddy uses its own local CA.

### A3. Start: production

1. Point a DNS record, for example `grc.example.com`, at the server and open ports 80 and 443.
2. Run `scripts/bootstrap-env.sh --domain grc.example.com`.
3. Edit `config/grc-engine.yaml`: set `mail.host`, `mail.port`, `mail.username` and
   `mail.from_address`.
4. Edit `.env`: set `GRC_SMTP_PASSWORD`. Production mode **refuses to start** without
   working SMTP TLS settings.
5. Start the stack and check it:

```bash
scripts/stack.sh up
scripts/stack.sh ps
curl https://grc.example.com/healthz
```

Work through the [production checklist](#going-to-production) before you store real data.

### A4. Use the CLI inside the stack

```bash
scripts/stack.sh cli framework list
scripts/stack.sh cli project create --name "ISO 27001 - 2026" \
    --framework iso27001 --version 2022 --year 2026
scripts/stack.sh cli project list
scripts/stack.sh cli verify
```

(Add `--dev` straight after `stack.sh` if you started the dev stack, for example
`scripts/stack.sh --dev cli project list`.)

### A5. Stop, update, remove

```bash
scripts/stack.sh down                 # stop; data volumes are kept
git pull && scripts/stack.sh up       # update: rebuilds the image; "migrate" upgrades the schema
scripts/stack.sh destroy              # stop and DELETE all data (asks for confirmation)
```

### What runs in the stack

| Service | Purpose | Network |
|---|---|---|
| `caddy` | HTTPS, security headers, reverse proxy. **The only service with published ports** | frontend |
| `app` | Web portal (`grc-engine portal serve`) | frontend, backend |
| `migrate` | Runs `grc-engine init` once (schema and packs), then exits | backend |
| `worker` | Celery background jobs (cloud collection, mail) | backend, egress |
| `beat` | Celery scheduler | backend |
| `postgres` | Database. Volume `pgdata` | backend |
| `redis` | Job queue. Volume `redisdata` | backend |
| `clamav` | Virus scanning of uploads. Needs 3–5 minutes to download signatures on first start | backend, egress |
| `mailpit` | **Dev only**: catches email | backend, frontend |

Data volumes: `pgdata`, `evidence`, `uploads`, `redisdata`, `clamav-db`, `caddy-data`
and `caddy-config`.

---

## Option B: Run locally without Docker

Use this for development or a quick look. Tested on Debian, Ubuntu and Kali.

```bash
# 1. System packages (Debian/Ubuntu)
sudo apt install python3 python3-venv postgresql
sudo systemctl start postgresql

# 2. Python environment
scripts/setup-dev.sh

# 3. Secrets and config
scripts/bootstrap-env.sh

# 4. Database and roles (one time; asks for your sudo password)
scripts/local-postgres.sh

# 5. Create the schema and load framework packs
scripts/grc.sh init

# 6. Use it
scripts/grc.sh framework list
scripts/grc.sh project create --name "ISO 27001 - 2026" --framework iso27001 --version 2022 --year 2026
scripts/grc.sh project list
scripts/grc.sh verify
scripts/grc.sh portal serve          # then open http://127.0.0.1:8000/healthz
```

How `scripts/grc.sh` behaves:

* Loads `.env` and builds the database URLs from `GRC_DB_APP_PASSWORD` and `GRC_DB_OWNER_PASSWORD`.
* Uses **development mode**, which allows plain HTTP on `127.0.0.1`.
* Stores evidence and uploads under `./var/`.
* If `GRC_SMTP_PASSWORD` is empty, sends mail to `localhost:1025`, where a local Mailpit
  would catch it.

You can change its defaults with these environment variables:

| Variable | Default | Use |
|---|---|---|
| `GRC_DB_HOST`, `GRC_DB_PORT`, `GRC_DB_NAME` | `localhost`, `5432`, `grc` | A different PostgreSQL |
| `GRC_LOCAL_REDIS_URL` | `redis://localhost:6379/0` | A different Redis |
| `GRC_LOCAL_ENVIRONMENT` | `development` | `production`, to test the production guards |
| `GRC_LOCAL_BASE_URL` | `http://127.0.0.1:8000` | The portal's external URL |

**Hybrid mode:** `scripts/stack.sh --dev up` publishes PostgreSQL on `127.0.0.1:5432`,
so `scripts/grc.sh` and your IDE can run against the Docker database.

---

## Configuration

### Where settings come from

From lowest to highest priority; a later source wins:

1. Built-in defaults: secure, and enough for a trial.
2. **`config/grc-engine.yaml`**, or the file named in `GRC_CONFIG`.
3. **`.env`** in the current directory.
4. **Environment variables** `GRC_<SECTION>__<KEY>` (two underscores), for example
   `GRC_REMINDERS__FIRST_START_REMINDER_AFTER_DAYS=5` or `GRC_ADMIN_AUTH__SESSION_IDLE_MINUTES=10`.

Setting a variable to `null` clears an optional value, for example `GRC_MAIL__USERNAME=null`.
Unknown keys are rejected, so a typo produces an error rather than being silently ignored.

### Secrets: never in the YAML

Every secret field accepts **only a reference**:

| Reference | Reads from | Typical use |
|---|---|---|
| `secret://env/NAME` | Environment variable `NAME` (Docker passes `.env` values in) | Docker and development |
| `secret://azure-keyvault/<vault>/<secret-name>` | Azure Key Vault, through managed identity or `DefaultAzureCredential` | Production on Azure (`pip install 'grc-engine[azure-secrets]'`) |
| `secret://aws-sm/<region>/<secret-id>` | AWS Secrets Manager, through the instance role or the default credential chain | Production on AWS (`pip install 'grc-engine[aws-secrets]'`) |

Secret fields: `database.url`, `database.migration_url`, `redis.url`, `captcha.hmac_key`,
`captcha.secret_key`, `mail.password`, `keys.session_signing_key`, `keys.token_signing_key`
and `keys.totp_encryption_key`. If one of these holds a literal value in the YAML,
**loading fails on purpose**.

### What `.env` holds

| Variable | Used by | Notes |
|---|---|---|
| `GRC_DOMAIN` | Caddy, base URL | `localhost` or your DNS name |
| `GRC_APP__ENVIRONMENT` | app | `production` (the dev overlay and `grc.sh` switch to `development`) |
| `POSTGRES_PASSWORD` | postgres | Bootstrap superuser; used only on first start |
| `GRC_DB_OWNER_PASSWORD` | migrate | Owner role; used for migrations only |
| `GRC_DB_APP_PASSWORD` | app, worker, beat | Restricted runtime role |
| `GRC_REDIS_PASSWORD` | redis, app, worker | |
| `GRC_ALTCHA_HMAC_KEY` | app | CAPTCHA (ALTCHA, self-hosted, no third party) |
| `GRC_SESSION_SIGNING_KEY`, `GRC_TOKEN_SIGNING_KEY` | app | Session and token signing |
| `GRC_TOTP_ENCRYPTION_KEY` | app | AES-256 key for TOTP secrets. **Back it up**: if you lose it, every admin must enroll TOTP again |
| `GRC_SMTP_PASSWORD` | worker | Empty is allowed only in development |

Generate a single value by hand like this:
`python3 -c "import secrets; print(secrets.token_urlsafe(32))"`.

### Main settings in `config/grc-engine.yaml`

Every value is documented in [`config/grc-engine.example.yaml`](config/grc-engine.example.yaml).
The most important ones:

| Section | Key settings (defaults) |
|---|---|
| `app` | `environment` (production), `base_url`, `instance_name` |
| `evidence` | `root` (`/var/lib/grc-engine/evidence`) |
| `uploads` | `max_file_mb` (25), ClamAV host and port |
| `admin_auth` | Session idle 15 min, absolute session 8 h, re-authentication 5 min, `ip_allowlist`, lockout (5 failures in 15 min locks for 15 min) |
| `assignee_auth` | Access-key lifetime 90 days, session idle 30 min, at most 3 key requests per email per hour |
| `reminders` | First reminder after 3 days, then every 24 h; due-date reminders 7 and 1 days before; escalation after 5 reminders |
| `captcha` | `provider`: `altcha` (default), `turnstile` or `hcaptcha`. It cannot be disabled in production |
| `mail` | SMTP host, port, `security`: `starttls` or `tls` (`none` only in development), from-address |
| `logging` | `level`, `json_output`, optional `syslog_host` for SIEM or Wazuh forwarding |

### Production guards

In `production` mode, grc-engine **refuses to start** when any of these is true:

* `app.base_url` does not begin with `https://`.
* The CAPTCHA is disabled.
* `mail.security` is `none`.

---

## Going to production

- [ ] A real domain in `GRC_DOMAIN`; ports 80 and 443 open, and **no other port** open to the internet.
- [ ] `config/grc-engine.yaml`: the `mail:` section set; `GRC_SMTP_PASSWORD` set in `.env`.
- [ ] `admin_auth.ip_allowlist` restricted to your office or VPN ranges, if possible.
- [ ] `.env` is mode `600` and owned by the deploying user. It is backed up **separately** from the data backups.
- [ ] Better still, keep secrets in Azure Key Vault or AWS Secrets Manager and change the
  references in the YAML (`secret://azure-keyvault/...` or `secret://aws-sm/...`).
- [ ] **Backups** of the database and the evidence volume.
  - Database: `docker compose exec postgres pg_dump -U postgres -Fc grc > grc-$(date +%F).dump`
  - Evidence: back up the `grc-engine_evidence` volume.
  - Keep the copies immutable or offsite, and test a restore. Afterwards, run `grc-engine verify`.
- [ ] Logs forwarded to your SIEM: `logging.syslog_host`.
- [ ] Run `grc-engine verify` on a schedule, for example a daily cron job; it exits with code `2` on tampering.
- [ ] Host patching, plus Dependabot pull requests reviewed and merged.

## CLI reference

How to run the CLI: inside Docker, use `scripts/stack.sh cli …`; locally, use `scripts/grc.sh …`.
With `.venv` activated and the environment set up yourself, call `grc-engine …` directly.

| Command | What it does |
|---|---|
| `grc-engine --version` | Shows the version |
| `grc-engine init [--write-config PATH] [--skip-migrations]` | Migrates the database to the latest schema, loads the built-in framework packs and creates the evidence folder. Safe to run repeatedly |
| `grc-engine framework list [--path DIR]` | Lists the packs in a folder (default: the built-in packs) |
| `grc-engine framework validate PATH` | Checks a pack folder and reports **every** error at once |
| `grc-engine framework import PATH` | Validates a custom pack and loads it into the database |
| `grc-engine framework export KEY VERSION DEST [--pack-version V]` | Writes a stored pack back out as YAML |
| `grc-engine project list` | Lists projects |
| `grc-engine project create --name N --framework KEY --version V --year Y [--period P] [--description D]` | Creates a project with its own copy of the pack |
| `grc-engine verify [--project UUID]` | Re-hashes all evidence and checks both hash chains. Exit code **0** = intact, **2** = tampering found |
| `grc-engine portal serve [--host 127.0.0.1] [--port 8000] [--workers 2]` | Runs the web portal |

Every CLI action is recorded in the audit log.

## Working with framework packs

A framework is one folder of YAML:

```
my_framework_1/
├── framework.yaml       key, name, version, pack_version (semver), domains
├── controls.yaml        controls: ref, title (your own words), domain, evaluation
├── checks.yaml          which automated checks support each control, with parameters
└── questionnaires/
    └── access.yaml      one question group: questions plus evidence requests
```

```bash
grc-engine framework export iso27001 2022 ./my_framework_1    # use ISO as a template
# edit the files: change key, name and pack_version, then the controls and questions
grc-engine framework validate ./my_framework_1
grc-engine framework import ./my_framework_1
```

A loaded pack version **cannot be changed**. To change it, bump `pack_version`.
Existing projects keep the version they were created from. The full guide is in
[CONTRIBUTING.md](CONTRIBUTING.md#adding-a-framework-one-folder-of-yaml).

## Evidence and tamper detection

* Every evidence item is stored as **write-once** files: `record.json`, plus the raw file
  if there is one, with read-only permissions.
* Its SHA-256 hash is recorded in the database, and each item's hash includes the
  previous item's hash, forming a **chain**. The audit log has its own chain.
* The database blocks UPDATE, DELETE and TRUNCATE on these tables. The app's database role
  only has INSERT and SELECT rights on them.
* `grc-engine verify` reports `MODIFIED_FILE`, `MISSING_FILE`, `ITEM_HASH_MISMATCH`,
  `CHAIN_BROKEN`, `AUDIT_CHAIN_BROKEN`, and `ORPHAN_FILE` (a warning only).

## Development and testing

```bash
scripts/setup-dev.sh          # once
. .venv/bin/activate          # optional: puts grc-engine, pytest etc. on PATH
scripts/check.sh              # everything CI runs
scripts/check.sh --fast       # skip pip-audit and coverage
pytest tests/unit -q          # unit tests only (no database needed)
```

Database tests start a **throw-away PostgreSQL** automatically if `initdb` and `pg_ctl`
are installed (`apt install postgresql`). Alternatively, set `GRC_TEST_DATABASE_URL`, for example
`postgresql+psycopg://postgres:pw@localhost:5432/postgres`, to a server where you can
create databases. Without either, those tests are skipped.

**Continuous integration** (`.github/workflows/ci.yml`) runs on every push and pull request:

1. **quality**: ruff, mypy (strict), bandit, pip-audit and pytest with coverage, against PostgreSQL 17.
2. **docker**: builds the image, starts the stack, waits for `https://localhost/healthz`,
   runs the CLI inside the container, and confirms `/readyz` is not public.

Dependabot (`.github/dependabot.yml`) opens weekly pull requests to update Python packages,
GitHub Actions and Docker base images.

## Troubleshooting

| Symptom | Cause and fix |
|---|---|
| `.env not found. Run scripts/bootstrap-env.sh first.` | Run `scripts/bootstrap-env.sh` |
| `required variable … is missing a value: set in .env` | `.env` is missing a value. Compare it with `.env.example` |
| `… must be a secret:// reference, never a literal value` | You put a secret in the YAML. Move it to `.env` and use `secret://env/NAME` |
| `environment variable GRC_SMTP_PASSWORD is not set` | Production mode needs SMTP. Set it in `.env`, or use `--dev` for a trial |
| `app.base_url must use https in production` | Set `GRC_DOMAIN`, or use development mode |
| `password authentication failed for user "grc_app"` | The passwords in `.env` don't match the database, often after `bootstrap-env.sh --force`. Restore the old `.env`, or for a throw-away install run `scripts/stack.sh destroy` |
| `migrate` exits with an error | Run `scripts/stack.sh logs migrate`. The database must be healthy first; check with `scripts/stack.sh ps` |
| `clamav` is `unhealthy` for several minutes | Normal on first start, while it downloads virus signatures |
| Browser certificate warning on `localhost` | Expected: Caddy's local CA. For a real domain, Caddy gets a Let's Encrypt certificate automatically |
| `Python 3.12 or newer is required` | Install Python 3.12 or newer, or point `PYTHON=/path/to/python3.12` at it before `scripts/setup-dev.sh` |
| `verify` exits with `2` | Evidence or audit records were changed outside grc-engine. Don't delete anything: keep the output, restore from backup, and investigate |

## Security

* The cloud collectors are **read-only** by design: they only need reader or auditor roles.
* The server never fetches URLs supplied by users, which prevents SSRF.
* Request data is checked by explicit input schemas and never bound directly to database
  models, which prevents mass assignment.
* Secrets are never logged; the logger scrubs them.
* Emails never contain sensitive answers.

Details are in [SECURITY.md](SECURITY.md), and the target standard is **OWASP ASVS Level 2**.
To report a vulnerability, contact the maintainers privately rather than opening a public issue.

## Roadmap

| Phase | Scope | Status |
|---|---|---|
| 1 | Foundation: schema, framework packs, projects, evidence store, audit log, config, CLI, Docker | ✅ Done |
| 2 | Provider interface; Azure and AWS collectors; 19 checks; `--mock` mode with fixtures | Next |
| 3 | Evaluation engine and reports (Excel, PDF, HTML), evidence packages | Planned |
| 4 | Admin portal: login with CAPTCHA and TOTP, RBAC, project dashboard, project cloning | Planned |
| 5 | Assignee portal: access keys, questionnaires, uploads with antivirus, reviews, email and reminders | Planned |
| 6 | More frameworks (GDPR, HIPAA, PCI DSS v4, SOC 2, NIST CSF 2.0), crosswalks, GDPR registers, Wazuh and GitHub collectors | Planned |
| 7 | GCP, DigitalOcean, OCI and Kubernetes providers | Planned |
| 8 | Drift detection, CI hardening, threat model, production hardening guide, final docs | Planned |

## Copyright of standards

ISO/IEC 27001, PCI DSS, SOC 2 and similar standards are copyrighted. The packs in this
repository contain **only requirement identifiers and short titles and questions written
in our own words**. They never contain the standards' own text. Organisations that hold a
licence can add the official wording to their own projects (`project_controls.licensed_text`).

## License

No license has been chosen yet. Until a `LICENSE` file is added, all rights are reserved
by the author.
