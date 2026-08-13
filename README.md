# MFA Auth API

REST authentication API with **TOTP-based MFA (RFC 6238)**, compatible with Google
Authenticator, Microsoft Authenticator, Authy, 1Password, Bitwarden, Aegis and any
other standard TOTP app.

**Stack:** Python 3.13, FastAPI, Pydantic v2, SQLAlchemy 2.0 async (asyncpg),
Alembic, PostgreSQL 16, Redis 7, PyJWT, pyotp, Fernet/MultiFernet, structlog,
uv, ruff, mypy (strict).

## Overview

- Registration and login with **Argon2id** hashing and an NIST 800-63B aligned
  password policy.
- **TOTP MFA** with the secret encrypted at rest (Fernet with key rotation via
  MultiFernet), per-timestep replay protection and a Base64 QR code.
- **10 single-use recovery codes**, stored only as peppered HMAC-SHA256 digests.
- **JWTs** (15 min access / 7 day refresh) signed with separate secrets, refresh
  rotation, reuse detection (revokes everything via `token_version`) and a
  per-`jti` blacklist in Redis.
- **Rate limiting** in Redis (fixed window) with `Retry-After`, per route.
- **Audit trail** in the database (`auth_events`) plus structured JSON logs with
  a `request_id` on every response.
- Standardized errors: `{"error": {"code", "message"}, "request_id"}`, never a
  stack trace.

## Architecture

Clean architecture with a single dependency direction:
**routes → services → repositories → models**. Routes never touch the ORM;
services know nothing about FastAPI.

```mermaid
flowchart TB
    subgraph Client
        C[curl / SPA / mobile app]
    end
    subgraph Middlewares
        SH[SecurityHeaders] --> RID[RequestID + 500 handler]
    end
    subgraph API["api/v1 (FastAPI)"]
        A[auth.py] & U[users.py] & M[mfa.py] & H[health.py]
        D[deps.py / Depends]
    end
    subgraph Services
        AS[AuthService] & MS[MfaService] & TS[TokenService]
    end
    subgraph Repositories
        UR[UserRepository] & MR[MfaRepository] & ER[AuthEventRepository]
    end
    subgraph Infra
        PG[(PostgreSQL 16)]
        RD[(Redis 7)]
    end
    C --> SH
    RID --> API
    API --> D --> Services
    Services --> Repositories --> PG
    AS & MS & TS -->|MFA sessions, jti blacklist, rate limits| RD
```

Redis holds **all volatile state**: rate limit counters, the token blacklist
(`jti` with a TTL equal to the token's remaining lifetime) and the MFA login
sessions (opaque, single-use, 5 minute TTL, 5 attempts).

## Local setup (uv)

Prerequisites: [uv](https://docs.astral.sh/uv/) and Docker (for Postgres/Redis).

```bash
cp .env.example .env
docker compose up -d db redis   # dependencies only
uv sync                          # uv resolves Python 3.13 for you
make migrate                     # alembic upgrade head
make run                         # uvicorn app.main:app --reload
```

- Swagger: <http://localhost:8000/docs> / Redoc: <http://localhost:8000/redoc>
- Health: <http://localhost:8000/health>

## Running with Docker (everything in containers)

```bash
cp .env.example .env
docker compose up --build
```

The API only starts once Postgres and Redis are healthy; the entrypoint runs
`alembic upgrade head` before uvicorn. The image `HEALTHCHECK` polls `/health`.

## Migrations

```bash
make migrate                                       # apply everything
uv run alembic revision --autogenerate -m "..."    # new migration
uv run alembic downgrade -1                        # undo the latest one
```

## Deploying

The image is self-contained (the entrypoint runs migrations before uvicorn), so
any container platform with a managed Postgres and Redis works. PaaS-style
`DATABASE_URL` values (`postgres://...`) are normalized automatically.

Example with [Fly.io](https://fly.io):

```bash
fly launch --no-deploy                 # creates the app and a fly.toml
# In fly.toml, point the build at the Dockerfile and expose port 8000:
#   [build]
#     dockerfile = "docker/Dockerfile"
#   [http_service]
#     internal_port = 8000
fly postgres create && fly postgres attach <pg-app-name>   # sets DATABASE_URL
fly redis create                                           # Upstash; copy the URL
fly secrets set REDIS_URL=redis://default:...@fly-....upstash.io:6379
fly secrets set SECRET_KEY=... JWT_SECRET=... JWT_REFRESH_SECRET=... FERNET_KEYS=...
fly deploy
curl https://<app-name>.fly.dev/health
```

On Render, create a Web Service from the repo (runtime Docker, dockerfile path
`docker/Dockerfile`, health check path `/health`), add a managed Postgres and a
Key Value instance, and set the same environment variables. Behind any proxy,
run uvicorn with `--proxy-headers --forwarded-allow-ips=<proxy-ips>` so rate
limiting sees the real client IP (see [docs/security.md](docs/security.md)).

## Environment variables

Every variable ships with a working example in [.env.example](.env.example);
`config.py` validates everything at startup and fails fast with a clear message.

| Variable | Default | Description |
| --- | --- | --- |
| `APP_NAME` | `MFA Auth API` | Display name and otpauth URI issuer. |
| `APP_ENV` | `dev` | `dev` \| `test` \| `prod`. |
| `DEBUG` | `false` | SQL echo and debug mode. |
| `DATABASE_URL` | - | Required; `postgresql+asyncpg://user:pass@host:5432/db`. |
| `REDIS_URL` | - | Required; e.g. `redis://localhost:6379/0`. |
| `SECRET_KEY` | - | 32+ chars; derives the recovery code pepper. |
| `JWT_SECRET` / `JWT_REFRESH_SECRET` | - | 32+ chars, **must differ** (HS256). |
| `JWT_ACCESS_EXPIRE_MINUTES` | `15` | Access token lifetime. |
| `JWT_REFRESH_EXPIRE_DAYS` | `7` | Refresh token lifetime. |
| `FERNET_KEYS` | - | One or more comma-separated keys; the first encrypts, all decrypt. |
| `CORS_ORIGINS` | empty | Comma-separated origins; empty disables CORS. |
| `LOG_LEVEL` | `INFO` | JSON log level. |
| `MFA_SESSION_TTL_SECONDS` | `300` | MFA challenge session TTL. |
| `MFA_SESSION_MAX_ATTEMPTS` | `5` | Wrong codes before the session is invalidated. |
| `RATE_LIMIT_REGISTER_LIMIT` / `_WINDOW_SECONDS` | `3` / `3600` | `/auth/register`, per IP. |
| `RATE_LIMIT_LOGIN_LIMIT` / `_WINDOW_SECONDS` / `_BLOCK_SECONDS` | `5` / `900` / `900` | `/auth/login`, per IP+email; blocks when exceeded. |
| `RATE_LIMIT_MFA_LOGIN_IP_LIMIT` / `_WINDOW_SECONDS` | `10` / `60` | `/mfa/login`, per IP. |
| `RATE_LIMIT_ENABLE_LIMIT` / `_WINDOW_SECONDS` | `5` / `900` | `/mfa/enable`, per user. |
| `RATE_LIMIT_VERIFY_ENABLE_LIMIT` / `_WINDOW_SECONDS` | `5` / `900` | `/mfa/verify-enable`, per user. |
| `RATE_LIMIT_RECOVERY_LIMIT` / `_WINDOW_SECONDS` | `3` / `3600` | `/mfa/recovery`, per IP+email. |
| `RATE_LIMIT_DISABLE_LIMIT` / `_WINDOW_SECONDS` | `5` / `900` | `/mfa/disable`, per user. |
| `RATE_LIMIT_REGENERATE_LIMIT` / `_WINDOW_SECONDS` | `5` / `900` | `/mfa/recovery/regenerate`, per user. |
| `RATE_LIMIT_PASSWORD_CHANGE_LIMIT` / `_WINDOW_SECONDS` | `5` / `900` | `/users/me/password`, per user. |

Generating secrets:

```bash
python -c "import secrets; print(secrets.token_urlsafe(48))"                          # SECRET_KEY / JWT_*
python -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())"  # FERNET_KEYS
```

Zero-downtime Fernet key rotation: generate a new key and put it **before** the
old one in `FERNET_KEYS` (`new,old`). New writes use the new key while old
ciphertexts remain readable.

## Full flow with curl

Requirements: the API running (`make run`) and `jq` installed. The
[scripts/generate_totp.py](scripts/generate_totp.py) script stands in for the
authenticator app.

```bash
BASE=http://localhost:8000/api/v1

# 1) Register
curl -s -X POST $BASE/auth/register -H 'Content-Type: application/json' \
  -d '{"email":"ada@example.com","username":"ada_lovelace","password":"correct-horse-battery-staple"}' | jq

# 2) Login (MFA still disabled -> JWT pair)
LOGIN=$(curl -s -X POST $BASE/auth/login -H 'Content-Type: application/json' \
  -d '{"email":"ada@example.com","password":"correct-horse-battery-staple"}')
ACCESS=$(echo "$LOGIN" | jq -r .access_token)

# 3) Enable MFA (the ONLY response where the secret appears in plaintext)
ENABLE=$(curl -s -X POST $BASE/mfa/enable -H "Authorization: Bearer $ACCESS")
SECRET=$(echo "$ENABLE" | jq -r .secret)
echo "$ENABLE" | jq -r .otpauth_uri

# 4) Confirm enrollment and save the recovery codes (shown exactly once)
CODE=$(uv run python scripts/generate_totp.py "$SECRET")
curl -s -X POST $BASE/mfa/verify-enable -H "Authorization: Bearer $ACCESS" \
  -H 'Content-Type: application/json' -d "{\"code\":\"$CODE\"}" \
  | jq -r '.recovery_codes[]' | tee recovery_codes.txt

# 5) Log in with MFA (wait for the next 30s window: a code is never valid twice)
sleep 30
CHALLENGE=$(curl -s -X POST $BASE/auth/login -H 'Content-Type: application/json' \
  -d '{"email":"ada@example.com","password":"correct-horse-battery-staple"}')
SESSION=$(echo "$CHALLENGE" | jq -r .session_token)
CODE=$(uv run python scripts/generate_totp.py "$SECRET")
TOKENS=$(curl -s -X POST $BASE/mfa/login -H 'Content-Type: application/json' \
  -d "{\"session_token\":\"$SESSION\",\"code\":\"$CODE\"}")
ACCESS=$(echo "$TOKENS" | jq -r .access_token)
REFRESH=$(echo "$TOKENS" | jq -r .refresh_token)
curl -s $BASE/users/me -H "Authorization: Bearer $ACCESS" | jq

# 6) Refresh (rotation: the old refresh is revoked; reusing it kills every token)
TOKENS=$(curl -s -X POST $BASE/auth/refresh -H 'Content-Type: application/json' \
  -d "{\"refresh_token\":\"$REFRESH\"}")
ACCESS=$(echo "$TOKENS" | jq -r .access_token)
REFRESH=$(echo "$TOKENS" | jq -r .refresh_token)

# 7) Logout (revokes the current pair)
curl -s -o /dev/null -w '%{http_code}\n' -X POST $BASE/auth/logout \
  -H "Authorization: Bearer $ACCESS" -H 'Content-Type: application/json' \
  -d "{\"refresh_token\":\"$REFRESH\"}"          # -> 204

# 8) Recovery (lost the authenticator: use a recovery code instead of TOTP)
CHALLENGE=$(curl -s -X POST $BASE/auth/login -H 'Content-Type: application/json' \
  -d '{"email":"ada@example.com","password":"correct-horse-battery-staple"}')
SESSION=$(echo "$CHALLENGE" | jq -r .session_token)
RECOVERY_CODE=$(head -n1 recovery_codes.txt)
curl -s -X POST $BASE/mfa/recovery -H 'Content-Type: application/json' \
  -d "{\"session_token\":\"$SESSION\",\"recovery_code\":\"$RECOVERY_CODE\"}" | jq
# -> JWTs + recovery_codes_remaining: 9
```

Other useful endpoints: `GET $BASE/users/me/security-events?page=1&size=20`
(paginated audit trail), `GET $BASE/mfa/status`,
`POST $BASE/mfa/recovery/regenerate` and `POST $BASE/mfa/disable` (the last two
take `{"password": ..., "code": ...}`), and `POST $BASE/users/me/password`
(`{"current_password", "new_password"}`; changing the password revokes every
token on every device).

## TOTP compatibility

The default is **SHA1, 6 digits, 30s**, the most widely supported combination.
`POST /mfa/enable` accepts `{"algorithm": "SHA256"|"SHA512", "digits": 8,
"period": 60}`, but beware: several apps (Google Authenticator among them)
silently ignore non-default algorithm/digits and generate wrong codes. Stick to
SHA1/6/30 unless you know the user's app supports more. Validation tolerates one
period of clock drift (`valid_window=1`) and rejects any code from an
already-used timestep (replay protection).

## Tests, lint and type checking

```bash
make test    # pytest + coverage (90% gate)
make lint    # ruff check + ruff format --check
make type    # mypy --strict
make fmt     # format and autofix
```

By default the test suite runs on **SQLite (aiosqlite)** plus **fakeredis** and
works on any machine. To run against a real PostgreSQL (same as CI):

```bash
docker compose -f docker-compose.test.yml up -d
TEST_DATABASE_URL=postgresql+asyncpg://postgres:postgres@localhost:5433/test_auth make test
```

## Documentation

The [docs/](docs/) folder (in Portuguese) goes deeper than this README:

- [docs/architecture.md](docs/architecture.md): layers, auth flows, data model,
  Redis state and the project trade-offs.
- [docs/api.md](docs/api.md): full endpoint reference, error codes and rate
  limits.
- [docs/security.md](docs/security.md): security model and deployment notes.

## Security highlights

Details in [docs/security.md](docs/security.md):

- TOTP secret **always encrypted** (Fernet/MultiFernet), decrypted only at
  validation time, never logged and never returned after enrollment.
- Replay protection via `last_used_timestep`; T-1/T/T+1 window compared with
  `hmac.compare_digest`.
- Opaque MFA session (`secrets.token_urlsafe(32)`), single-use, 5 minute TTL,
  5 attempts.
- Refresh rotation with reuse detection: presenting an already-rotated refresh
  bumps `token_version` and kills **every** token of that user.
- Login enumeration resistance: always `401 invalid_credentials`, with a dummy
  Argon2 verification when the user does not exist (constant-ish timing).
- Recovery codes stored only as HMAC-SHA256 digests peppered with a key derived
  from `SECRET_KEY`.
- Never logged: passwords, TOTP codes, recovery codes, secrets, full tokens (at
  most the first 8 chars of a `jti`).
- Security headers on every response; `Cache-Control: no-store` on auth/MFA
  routes.

## Troubleshooting

| Symptom | Likely cause / fix |
| --- | --- |
| Startup fails: `DATABASE_URL deve usar o driver postgresql+asyncpg` | Use the `postgresql+asyncpg://` scheme in the URL. |
| Startup fails: `FERNET_KEYS contém chave inválida` | Generate the key with `Fernet.generate_key()` (see `.env.example`). |
| `401 invalid_mfa_code` with a "correct" code | Clock drift over one period, or the code was already used (replay protection). Wait for the next 30s window. |
| `401 invalid_session` on `/mfa/login` | The session expired (5 min), was already consumed or ran out of attempts; log in again. |
| `429` with `Retry-After` | Route rate limit (table above); wait the header value. |
| `503` on `/health` | Postgres or Redis is down; the body tells you which one. |
| Port 5432/6379/8000 already in use | Stop the conflicting local service or remap ports in `docker-compose.yml`. |
| Authenticator app generates wrong codes with SHA256/8 digits | The app ignores non-default parameters; re-enroll with SHA1/6/30. |
| Tests against a real Postgres | `docker compose -f docker-compose.test.yml up -d` plus `TEST_DATABASE_URL=...` (see the tests section). |

## Project layout

```text
app/
  main.py                      # create_app: middlewares, handlers, routes, lifespan
  api/deps.py                  # dependency injection (Depends)
  api/v1/{auth,mfa,users,health,router}.py
  core/{config,security,jwt,totp,crypto,rate_limit,exceptions,logging}.py
  database/{connection,base,models}.py
  repositories/{user,mfa,auth_event}_repository.py
  services/{auth,mfa,token}_service.py
  schemas/{auth,mfa,users,common}.py
  middleware/{request_id,security_headers}.py
alembic/                       # async migrations
docker/                        # multi-stage Dockerfile + entrypoint
scripts/generate_totp.py       # TOTP code generator for the curl flow
tests/                         # pytest suite (90%+ coverage)
docs/                          # architecture, API reference and security notes
.github/workflows/ci.yml       # lint -> type -> test (postgres:16 + redis:7)
```

## License

[MIT](LICENSE).
