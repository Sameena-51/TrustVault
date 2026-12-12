# TrustVault

**Secure, private-by-default document sharing with granular permissions, immediate revocation, and a tamper-evident PostgreSQL audit ledger.**

---

## Overview & Problem Statement

Standard file-sharing tools frequently rely on guessable public links, client-side permission claims embedded in long-lived tokens, or cascading database foreign keys that silently erase audit records when documents or users are deleted.

TrustVault addresses those failure modes through server-side enforcement at every boundary:

- **Private-by-default storage:** Uploaded files are validated by magic bytes and stored outside all web-served directories under server-generated UUIDv4 keys (`storage/private/`). No public file URLs exist.
- **Zero-trust client posture:** Sessions use opaque tokens stored as SHA-256 digests in PostgreSQL (`sessions`), delivered strictly via `HttpOnly` cookies with `SameSite=lax` (and `Secure` over HTTPS) plus CSRF Origin and custom-header checks on every state-changing request. No auth tokens or permission claims are kept in `localStorage` or `sessionStorage`.
- **Independent view & download access:** Owners share files only with verified registered accounts using independent `can_view` and `can_download` permissions (`View only`, `Download only`, or `View & Download`).
- **Immediate revocation:** Every `/view`, `/download`, metadata, and sharing request verifies live PostgreSQL permission rows inside transactions (`WHERE is_active = TRUE`). Revoking access takes effect immediately on subsequent requests.
- **Tamper-evident append-only audit ledger:** Security events (`signup`, `login`, `login_failed`, `logout`, `upload`, `share`, `permission_update`, `revoke`, `view`, `download`, `delete`) are appended atomically inside database transactions through a `SECURITY DEFINER` PostgreSQL function (`public.append_audit_log()`) linked in a SHA-256 hash chain and retained with identity snapshots even after document deletion.

---

## Main Features

- **Authentication & Stateful Sessions:** Account registration and login (`bcryptjs` cost >= 12, 12–128 char / <= 72 UTF-8 byte boundary enforcement), IP and email-scoped rate limiting, generic failure responses preventing account enumeration, reload restoration via `/api/auth/me`, and session revocation on logout.
- **Validated Private Uploads:** Supports only PDF, PNG, JPEG, and strict UTF-8 plain text (`.txt`) with magic-byte signature verification, MIME/extension agreement, filename sanitization, HTML/SVG/XML/executable rejection, atomic staging-to-private promotion, and SHA-256 content checksums.
- **Owner-Controlled Sharing & History Preservation:** Privacy-safe exact-email recipient lookup, granular `canView`/`canDownload` toggles, transactional permission supersession preserving immutable grant history (`trg_document_permissions_history_guard`), and one-click revocation.
- **Permission-Gated Content Streaming:** Separate `/view` (`inline`, `X-Content-Type-Options: nosniff`, `Cache-Control: no-store`) and `/download` (`attachment`) streaming paths enforced independently on the server.
- **Audit Ledger & Cryptographic Chain Verification:** Owner/admin-scoped audit filtering and server-side ledger verification (`public.verify_audit_chain()` via `GET /api/audit-logs/verify`).
- **Responsive Enterprise UI:** 10-screen React + Vite SPA (`Login`, `Signup`, `Dashboard`, `My Documents`, `Shared With Me`, `Upload Document`, `Document Details`, `Sharing & Permissions`, `Audit Logs`, `Account / Session Security`) with accessible keyboard/focus traps and safe `blob:` preview lifecycle management.

---

## Architecture Overview

```text
React + Vite SPA (http://localhost:5173)
   │  HttpOnly session cookie + x-csrf-protection + Origin
   ▼
Express 5 REST API (127.0.0.1:4000)
   ├── Security middleware: Helmet, strict single-origin CORS, CSRF origin + header check, rate limiters
   ├── Auth & Sessions: bcryptjs, SHA-256 hashed session tokens in PostgreSQL
   ├── Validation & Storage: magic-byte + UTF-8 inspection -> staging -> atomic UUIDv4 file store
   ├── Authorization: owner guards + live PostgreSQL DocumentAccessService verification
   └── Audit Ledger: parameterized repository -> public.append_audit_log() + verify_audit_chain()
   │
   ▼
PostgreSQL 19 (trustvault_db, least-privilege role: trustvault_app)
   ├── Core tables: users, sessions, documents, document_permissions
   └── Audit tables: audit_logs (SELECT only for trustvault_app), audit_chain_state (singleton FOR UPDATE lock)
```

For full design details, schema rationale, and threat analysis, see [ARCHITECTURE.md](./ARCHITECTURE.md), [DATABASE.md](./DATABASE.md), and [THREATS.md](./THREATS.md).

---

## Technology Stack

| Layer | Technologies |
| :--- | :--- |
| **Frontend** | React 19, Vite 6, React Router 7, Lucide icons, custom CSS design tokens |
| **Frontend Testing** | Vitest, React Testing Library, `jsdom`, `@testing-library/user-event` |
| **Backend** | Node.js (>= 22), Express 5, `pg`, `bcryptjs`, `helmet`, `cors`, `multer` 2.5.0 |
| **Backend Testing** | Node.js built-in test runner (`node:test`), `supertest` |
| **Database** | PostgreSQL 19 (`pgcrypto`, PL/pgSQL triggers, `SECURITY DEFINER` audit append) |

---

## Project Directory Structure

```text
TrustVault/
├── .gitignore
├── vercel.json                   # Root-level Vercel /api/:path* proxy + SPA fallback
├── README.md
├── ARCHITECTURE.md
├── DATABASE.md
├── ROADMAP.md
├── THREATS.md
├── backend/
│   ├── .env.example
│   ├── package.json
│   ├── package-lock.json
│   ├── storage/
│   │   └── private/.gitkeep      # Private file root (excluded from Git; never statically served)
│   ├── src/
│   │   ├── app.js                # Express app composition
│   │   ├── server.js             # Config bootstrap & graceful shutdown
│   │   ├── config/env.js         # Fail-closed environment validation
│   │   ├── db/
│   │   │   ├── pool.js                  # Parameterized query & transaction helpers
│   │   │   ├── security_roles.sql       # Self-hosted DBA-only least-privilege role & function ownership hardening
│   │   │   ├── security_roles_managed.sql # Managed non-superuser PostgreSQL (e.g., Neon Free) runtime hardening
│   │   │   ├── migrations/              # Forward SQL migrations (001–004)
│   │   │   └── rollbacks/               # Dev-only rollback scripts (004–001)
│   │   ├── middleware/           # requireAuth, csrfProtection, rateLimiter, security, errorHandler, requestLogger
│   │   ├── repositories/         # Parameterized PostgreSQL data access (auth, document, permission, audit)
│   │   ├── routes/               # auth, documents, permissions, audit, health routes
│   │   ├── services/             # storage, session, password, document, permission, access, content, auditChain
│   │   └── utils/                # fileValidation, logger, appError
│   └── tests/                    # Offline backend unit & HTTP contract suites (*.test.js)
└── frontend/
    ├── .env.example
    ├── index.html
    ├── vercel.json               # Vercel /api/:path* proxy + SPA client-routing fallback rewrite
    ├── package.json
    ├── package-lock.json
    ├── vite.config.js            # Dev server (localhost:5173) & /api proxy to 127.0.0.1:4000
    └── src/
        ├── App.jsx
        ├── main.jsx
        ├── components/           # Layout, dialogs, PasswordField, viewer modal, badges, feedback states
        ├── context/              # AuthContext, ToastContext
        ├── hooks/                # useDocumentTransfer, useModalFocusTrap
        ├── pages/                # 10 authenticated & public screens
        ├── services/apiClient.js # Credentialed HTTP/XHR wrapper + CSRF header injection
        ├── styles/               # tokens.css & app.css (Deep Navy / Indigo / Violet theme)
        ├── tests/                # Vitest unit & component tests
        └── utils/                # Client validation mirrors & display/filename formatters
```

---

## Environment Variable Setup

Never create or commit `.env` files containing real passwords or environment secrets. Use the provided templates:

```bash
cp backend/.env.example backend/.env
cp frontend/.env.example frontend/.env
```

### Key Backend Variables (`backend/.env.example`)
- `NODE_ENV=development`, `HOST=127.0.0.1`, `PORT=4000`
- `FRONTEND_ORIGIN=http://localhost:5173` (exact non-wildcard origin for CORS and CSRF validation)
- `PGHOST=127.0.0.1`, `PGPORT=5432`, `PGDATABASE=trustvault_db`, `PGUSER=trustvault_app`
- `PGPASSWORD=...` (strong local password matching the provisioned `trustvault_app` PostgreSQL role)
- `COOKIE_SECURE=false` for local `http://localhost:5173` development (`COOKIE_SECURE=true` is mandatory when `NODE_ENV=production`). For Vercel + Render `$0` deployment using the same-origin `/api/*` rewrite in `vercel.json` / `frontend/vercel.json`, keep `COOKIE_SAME_SITE=lax` and `COOKIE_SECURE=true` so session cookies remain first-party (`SameSite=Lax`, `HttpOnly`, `Secure`) in both standard and Incognito browsers. (Direct cross-origin browser requests without a same-origin proxy would require `COOKIE_SAME_SITE=none`, `COOKIE_SECURE=true`, and `TRUST_PROXY=1`, which remains subject to third-party cookie blocking in Incognito/Safari.)
- `STORAGE_DRIVER=local` by default (`PRIVATE_STORAGE_DIR=storage/private`, strictly outside `frontend/`, `public/`, `dist/`, `src/`, and `tests/`). For ephemeral containers such as Render Free, set `STORAGE_DRIVER=s3` with `STORAGE_S3_ENDPOINT`, `STORAGE_S3_REGION`, `STORAGE_S3_BUCKET`, `STORAGE_S3_ACCESS_KEY_ID`, `STORAGE_S3_SECRET_ACCESS_KEY`, optional `STORAGE_S3_KEY_PREFIX`, and `STORAGE_S3_FORCE_PATH_STYLE=true` targeting a strictly **private** Backblaze B2 S3-compatible bucket.

### Key Frontend Variables (`frontend/.env.example`)
- `VITE_API_BASE_URL=` (leave empty in development to route `/api` through Vite's same-origin proxy cleanly)
- `VITE_CSRF_HEADER_NAME=x-csrf-protection`
- `VITE_MAX_DOCUMENT_SIZE_BYTES=10485760`

---

## PostgreSQL Setup & Migrations

> **DBA-Only Security Role Warning:**
> PostgreSQL roles (`trustvault_app`, `trustvault_audit_owner`) are **cluster-wide**, not isolated per database.
> 1. Never run migrations (`001`–`004`) or `backend/src/db/security_roles.sql` as `trustvault_app`.
> 2. Run `security_roles.sql` strictly as a PostgreSQL superuser / DBA **only** after creating `trustvault_app` with a strong secret (`LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS`) and applying migrations `001`–`004`.
> 3. Do **not** execute `backend/src/db/rollbacks/004_rollback_audit_logs_and_chain_state.sql` in shared or production environments; it destroys audit ledger history and fails closed unless explicitly unlocked for dev teardown.

1. Create the target database and least-privilege runtime role as DBA (`postgres`):
   ```sql
   CREATE DATABASE trustvault_db WITH ENCODING 'UTF8';
   CREATE ROLE trustvault_app LOGIN PASSWORD '<STRONG_LOCAL_PASSWORD>'
       NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
   ```
2. Apply ordered forward migrations against `trustvault_db` with `ON_ERROR_STOP=1`:
   ```bash
   psql -h 127.0.0.1 -p 5432 -U postgres -d trustvault_db -v ON_ERROR_STOP=1 -f backend/src/db/migrations/001_init_extensions_and_migrations.sql
   psql -h 127.0.0.1 -p 5432 -U postgres -d trustvault_db -v ON_ERROR_STOP=1 -f backend/src/db/migrations/002_create_users_and_sessions.sql
   psql -h 127.0.0.1 -p 5432 -U postgres -d trustvault_db -v ON_ERROR_STOP=1 -f backend/src/db/migrations/003_create_documents_and_permissions.sql
   psql -h 127.0.0.1 -p 5432 -U postgres -d trustvault_db -v ON_ERROR_STOP=1 -f backend/src/db/migrations/004_create_audit_logs_and_chain_state.sql
   ```
3. Apply least-privilege role & function ownership hardening as DBA (`postgres`) on self-hosted PostgreSQL 19:
   ```bash
   psql -h 127.0.0.1 -p 5432 -U postgres -d trustvault_db -v ON_ERROR_STOP=1 -f backend/src/db/security_roles.sql
   ```
4. **Managed PostgreSQL Alternative (Neon Free / non-superuser PaaS):**
   - Managed providers without `SUPERUSER` (such as Neon Free) cannot run unmodified `security_roles.sql` because PostgreSQL 16+ `CREATEROLE` automatically creates `pg_auth_members` entries for the creating DBA role, tripping the strict `pg_auth_members` superuser guard.
   - Apply `001`–`004` as the Neon database owner/DBA role, provision `trustvault_app` (`NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS`), and execute [security_roles_managed.sql](./backend/src/db/security_roles_managed.sql) instead (preserving `trustvault_app` least-privilege grants cleanly).
   - **Honest DBA Threat Limitation:** Under `security_roles_managed.sql`, the Neon DBA role retains ownership of schema objects and `SECURITY DEFINER` `public.append_audit_log()` rather than isolated `NOLOGIN` role `trustvault_audit_owner`. Consequently, a compromised Neon DBA/console credential can bypass triggers or mutate `audit_logs`, whereas the running Express app (`trustvault_app`) retains identical `SELECT`-only isolation on audit tables.

---

## Local Setup & Run Commands

1. **Install dependencies:**
   ```bash
   cd backend && npm install
   cd ../frontend && npm install
   ```
2. **Start the Express backend** (expects `backend/.env` and initialized `trustvault_db`):
   ```bash
   cd backend
   npm start
   ```
   API listens on `http://127.0.0.1:4000` (`/api/health`).
3. **Start the Vite React frontend:**
   ```bash
   cd frontend
   npm run dev
   ```
   UI serves at `http://localhost:5173` and proxies `/api` requests to `http://127.0.0.1:4000` preserving the browser `Origin` header.

---

## Tests & Production Build

- **Backend offline unit/contract test suite** (uses isolated fakes; does not connect to PostgreSQL):
  ```bash
  cd backend
  node --test --test-concurrency=1
  ```
- **Frontend unit & component tests** (Vitest + React Testing Library + `jsdom`):
  ```bash
  cd frontend
  npm test
  ```
- **Frontend production bundle:**
  ```bash
  cd frontend
  npm run build
  ```

---

## Security Guarantees (G1–G5) Verified Against Implementation

| Guarantee | Verification Basis |
| :--- | :--- |
| **G1 — No unauthorized access** | Offline backend tests (`116/116`) + isolated disposable PostgreSQL 19 E2E browser & HTTP verification (production cloud auth verified live; document endpoints await final Neon `public.documents` / `public.document_permissions` grants): unauthenticated callers receive `401 AUTH_REQUIRED`; non-owners without active permissions receive `403 FORBIDDEN`; private files never have static URLs. |
| **G2 — Immediate revocation** | Verified in offline suites + isolated disposable PostgreSQL 19 + Chromium workflows (production cloud document/sharing flows await final Neon table grants): revoking active access (`DELETE /api/documents/:id/permissions/:userId`) immediately blocks subsequent `/view`, `/download`, and `/shared` access with `403 FORBIDDEN`. |
| **G3 — Independent View & Download rights** | Verified server-side (offline + isolated disposable PG19): `View only` grants allow `/view` (`200`) and deny `/download` (`403`); `Download only` grants allow `/download` (`200`) and deny `/view` (`403`). |
| **G4 — Owner-only management** | Verified server-side (offline + isolated disposable PG19): recipients receive `403 FORBIDDEN` on share, permission update, revoke, delete, and owner-detail/audit document queries; owners retain lifecycle management. |
| **G5 — Tamper-evident append-only audit trail** | Verified in offline suites + isolated disposable PostgreSQL 19 + live production `POST/GET` registration/login/logout audit appending and `GET /api/audit-logs/verify` (`200 OK`, `valid: true` on Neon `trustvault_db`): all audited actions append once via `public.append_audit_log()`, `trustvault_app` is blocked from direct `INSERT`/`UPDATE`/`DELETE` (`42501`), triggers preserve chain integrity across deletions, and `public.verify_audit_chain()` validates contiguous SHA-256 sequences. |

---

## Known Limitations & Production Requirements

1. **Managed Cloud DB Role Boundary (`security_roles_managed.sql` vs `security_roles.sql`):** `backend/src/config/env.js` and `backend/src/db/pool.js` enforce `PGDATABASE=trustvault_db` and `PGUSER=trustvault_app`. On managed non-superuser PostgreSQL providers (such as Neon Free), use `security_roles_managed.sql` so `trustvault_app` retains least privilege (`SELECT`-only audit tables, no `DELETE` on `document_permissions`), while recognizing that the Neon DBA/owner role owns `append_audit_log()` instead of an isolated `NOLOGIN` `trustvault_audit_owner`.
2. **Ephemeral Containers vs Private Object Storage (`STORAGE_DRIVER=s3`):** Default `STORAGE_DRIVER=local` stores files on local disk (`PRIVATE_STORAGE_DIR`), which is ephemeral on free PaaS hosts such as Render Free. Enable `STORAGE_DRIVER=s3` with a **strictly private** Backblaze B2 bucket (and backend-only Express streaming) so files persist cleanly without exposing public or presigned storage URLs. Local `_staging` remains transient during multipart uploads and is cleaned on completion/failure.
3. **In-Memory Rate Limiters & Cleanup Queue:** Auth/upload/audit rate limiters and storage `pendingCleanupRecords` are process-local in memory; multi-instance deployments or container restarts reset in-memory counters/queues and require external orphan reconciliation.
4. **DBA/Root Trust Boundary & External Audit Shipping:** Database-level triggers protect against application-role tampering (`trustvault_app`), not a compromised PostgreSQL superuser, managed-DB DBA credential, or host root account; production compliance requires off-host WORM/SIEM audit shipping.
5. **Vercel Same-Origin Proxy & CORS Headers:** `backend/src/middleware/security.js` enforces exact-origin CORS matching (`FRONTEND_ORIGIN`), `Cross-Origin-Resource-Policy: cross-origin`, and exposes `Content-Disposition` and `Retry-After`. Both [vercel.json](./vercel.json) and [frontend/vercel.json](./frontend/vercel.json) proxy `/api/:path*` to Render so `https://trust-dgsh.vercel.app` transmits session cookies first-party (`SameSite=Lax`, `HttpOnly`, `Secure`). Direct cross-origin browser calls without proxy rewrites would instead require `COOKIE_SAME_SITE=none` and third-party cookies enabled in the browser.
6. **Free-Tier Quotas & Cold Starts ($0 Architecture):** Vercel Hobby (personal non-commercial terms), Render Free (15-minute idle spin-down with `~30–60s` cold starts), Neon Free (`0.5 GB` storage, scale-to-zero idle wake), and Backblaze B2 Free (`10 GB` storage, free egress capped at `3x` average monthly stored volume) carry free-tier capacity/dormancy limits unsuitable for high-throughput commercial workloads.
7. **Structured Application Logs for HTTP 403:** Access-denied HTTP `403` events are emitted via the structured backend logger (`ACCESS_DENIED`) rather than written into the transactional database audit chain.
8. **Deployment & Verification Status:** Offline backend (`116/116` tests, including `10/10` reverse-proxy integration tests, `52/52` backend syntax checks) and frontend (`20/20` Vitest tests, Vite production build) pass locally. On live production (`https://trust-dgsh.vercel.app` + Render + Neon `trustvault_db`), SPA routes (`/login` `200`), same-origin `/api/health` (`200`), signup/login/session restoration/logout with HttpOnly `SameSite=Lax` cookies, and `GET /api/audit-logs/verify` (`valid: true`) are verified working. Document upload/listing/sharing and audit-log listing await applying the remaining `security_roles_managed.sql` least-privilege `GRANT` statements on `public.documents` and `public.document_permissions` for `trustvault_app` on Neon `trustvault_db`.
