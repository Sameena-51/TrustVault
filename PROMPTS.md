# TrustVault — Development & Prompt Governance Log

This file maintains an honest, phase-by-phase record of architecture decisions, security reviews, and development progression across the TrustVault build. No secrets, passwords, or fabricated test outcomes are recorded here.

---

## Phase 1 — Planning and Architecture

- **Date:** 2026-12-06
- **Scope:** Inspect the repository workspace and establish finalized architecture documentation, phased roadmap, and initial threat model without implementing application code or executing database operations.
- **Workspace Inspection Result:** The repository workspace was confirmed present and empty (not yet initialized as a Git repository).
- **Decisions Recorded:**
  - Stack locked: React + Vite + JavaScript + Tailwind CSS + shadcn/ui (Frontend); Node.js + Express.js modular REST API (Backend); PostgreSQL `trustvault_db` (Database); `bcrypt` + server-side PostgreSQL sessions + `HttpOnly` cookies (Auth); `multer` + private non-public storage (Files).
  - Security Guarantees G1–G5 mapped to concrete enforcement mechanisms and automated verification plans.
  - Database schema plan finalized (`users`, `documents`, `document_permissions`, `sessions`, `audit_logs`, `audit_chain_state`), including audit preservation across deletions and explicit limits of DB-level tamper protection.
  - Strict naming conventions (`camelCase`, `PascalCase`, `UPPER_SNAKE_CASE`, `snake_case`) and 10 required UI screens documented.
- **Artifacts Created:**
  - `ARCHITECTURE.md`
  - `ROADMAP.md`
  - `THREATS.md`
  - `PROMPTS.md`
- **Next Step:** Wait for user instruction to begin **Phase 2 — Database Design and Migrations**.


---

## Phase 2 — Database Design and Migrations

- **Date:** 2026-12-06
- **Scope:** Inspect existing repository and Phase 1 docs, then design and stage PostgreSQL schema, ordered migrations, rollback scripts, least-privilege role template, database documentation, and integrity test plan for `trustvault_db` without connecting to PostgreSQL or running migrations.
- **Decisions Recorded:**
  - Modeled 6 core tables (`users`, `sessions`, `documents`, `document_permissions`, `audit_logs`, `audit_chain_state`) plus `schema_migrations` operational metadata, all strictly in `snake_case` with UUID primary keys.
  - Designed `document_permissions` with `is_active`, `granted_at`, `revoked_at`, `revoked_by_user_id`, and a partial unique index `uq_document_permissions_active_grant` (`WHERE is_active = TRUE`) to preserve full revocation and re-sharing history while enforcing single active grants per `(document_id, grantee_user_id)`.
  - Designed `audit_logs` without cascading FK actions (`ON DELETE CASCADE` or `ON DELETE SET NULL`) so deletions never erase history or mutate hashed identity columns; paired with immutable identity snapshots and `BEFORE INSERT/UPDATE/DELETE/TRUNCATE` triggers.
  - Stored `sessions.session_token_hash` (SHA-256 hex) rather than raw session tokens and enforced `documents.visibility = 'private'` with zero document content in PostgreSQL.
  - Documented explicit schema-vs-backend enforcement boundaries for `G1`–`G5` and privileged DBA limitations.
- **Artifacts Created / Updated:**
  - `DATABASE.md`
  - `backend/src/db/migrations/001_init_extensions_and_migrations.sql`
  - `backend/src/db/migrations/002_create_users_and_sessions.sql`
  - `backend/src/db/migrations/003_create_documents_and_permissions.sql`
  - `backend/src/db/migrations/004_create_audit_logs_and_chain_state.sql`
  - `backend/src/db/rollbacks/004_rollback_audit_logs_and_chain_state.sql`
  - `backend/src/db/rollbacks/003_rollback_documents_and_permissions.sql`
  - `backend/src/db/rollbacks/002_rollback_users_and_sessions.sql`
  - `backend/src/db/rollbacks/001_rollback_extensions_and_migrations.sql`
  - `backend/src/db/security_roles.sql`
  - `THREATS.md` (updated with Phase 2 DB refinements)
  - `PROMPTS.md` (updated with Phase 2 record)
- **Verification Status:** *(Historical 2026-12-06 snapshot)* PostgreSQL was not connected and migrations/tests were not executed yet at staging time; superseded by `CP-0`–`CP-5` records below.
- **Next Step:** Stop for Phase 2 review before executing migrations or starting Phase 3.


---

## Phase 2 Security Corrections (P0–P2)

- **Date:** 2026-12-06
- **Scope:** Implemented P0 (audit-chain privilege isolation & atomic append), P1 (deterministic canonical hash contract & DB-side append/verify functions), and P2 (permission history immutability, regex/storage_key tightening, rollback documentation) across Phase 2 SQL and documentation files without connecting to PostgreSQL or executing migrations.
- **Decisions Recorded:**
  - Removed all `UPDATE` privileges on `audit_chain_state` and direct `INSERT` privileges on `audit_logs` from `trustvault_app`.
  - Introduced `public.append_audit_log()` (`SECURITY DEFINER`, initially drafted with `SET search_path = pg_catalog, public`, later hardened to `pg_catalog, pg_temp` in `004_create_audit_logs_and_chain_state.sql`, owned by `NOLOGIN`/`NOSUPERUSER` `trustvault_audit_owner`) which locks `audit_chain_state`, generates `created_at`, `sequence_number`, `previous_hash`, and `entry_hash`, inserts into `audit_logs` first, and updates `audit_chain_state` second.
  - Added `public.canonical_jsonb()`, `public.compute_audit_entry_hash()`, and `public.verify_audit_chain()` using `pg_catalog.sha256`, `host(ip_address)`, and UTC microsecond formatting.
  - Added `guard_document_permissions_history()` trigger and updated `chk_document_permissions_lifecycle_state`, `chk_users_email_normalized` (`[^@[:space:]]`), and `chk_documents_storage_key_safe` (UUID regex).
- **Artifacts Modified:**
  - `backend/src/db/migrations/001_init_extensions_and_migrations.sql`
  - `backend/src/db/migrations/002_create_users_and_sessions.sql`
  - `backend/src/db/migrations/003_create_documents_and_permissions.sql`
  - `backend/src/db/migrations/004_create_audit_logs_and_chain_state.sql`
  - `backend/src/db/rollbacks/003_rollback_documents_and_permissions.sql`
  - `backend/src/db/rollbacks/004_rollback_audit_logs_and_chain_state.sql`
  - `backend/src/db/security_roles.sql`
  - `DATABASE.md`
  - `THREATS.md`
  - `PROMPTS.md`
- **Verification Status:** *(Historical 2026-12-06 snapshot)* Not yet executed against PostgreSQL at P0–P2 review time; superseded by `CP-0`–`CP-5` records below.
- **Next Step:** Wait for Phase 2 final review before executing migrations or starting Phase 3.


---

## Phase 2 Final Review Corrections (6 Targeted Fixes)

- **Date:** 2026-12-06
- **Scope:** Applied only the six targeted security & correctness fixes from the Final Focused Phase 2 Security Review without connecting to PostgreSQL, executing SQL/tests, modifying Phase 1 files, or committing to Git.
- **Changes Applied:**
  1. Removed `DELETE` (and `TRUNCATE`) privilege on `public.document_permissions` from `trustvault_app` in `security_roles.sql` while preserving revocation (`UPDATE` `is_active = FALSE`) and re-sharing (`INSERT`).
  2. Hardened `public.append_audit_log()` `search_path` to `pg_catalog, pg_temp` in `004_create_audit_logs_and_chain_state.sql` with all non-catalog references schema-qualified.
  3. Updated `security_roles.sql` to create `trustvault_audit_owner` idempotently (`NOLOGIN NOSUPERUSER`), assert `trustvault_app` pre-existence, and document DBA/superuser execution prerequisites.
  4. Added session-setting confirmation guard (`trustvault.confirm_dev_audit_drop = 'YES_DROP_DEV_AUDIT'`) to `004_rollback_audit_logs_and_chain_state.sql`.
  5. Updated rollback scripts `002`–`004` to clean their `public.schema_migrations` records safely when `public.schema_migrations` exists.
  6. Added `DB-20` through `DB-25` to `DATABASE.md` and restored missing negative tests (`chk_document_permissions_not_self_grant`, `chk_document_permissions_at_least_one_right`, `chk_sessions_revoked_after_creation`).
- **Verification Status:** *(Historical 2026-12-06 snapshot)* All tests `DB-01` through `DB-25` were not yet executed at final design review time; superseded by `CP-0`–`CP-5` records below.
- **Next Step:** Execute approved Phase 2 database verification and documentation reconciliation.


---

## Phase 2 Execution & CP-5 Documentation Reconciliation

- **Date:** 2026-12-08
- **Scope:** Reconcile documentation (`DATABASE.md`, `THREATS.md`, `PROMPTS.md`, `ARCHITECTURE.md`, `ROADMAP.md`) with verified `CP-0`–`CP-3` outcomes and `CP-4` evidence without altering migrations, SQL, backend code, roles, grants, or database objects and without marking Phase 2 complete or `CP-4` `PASS`.
- **Verified CP-0 / CP-1 / CP-2 / Role Provisioning Evidence:**
  - `CP-0A` / `CP-0B` (`PASS`): `postgresql-x64-19` running; `trustvault_db` (`UTF8`) owned by `postgres`.
  - `CP-1` (`PASS`): Forward migrations `001`–`004` applied cleanly and tracked in `schema_migrations`.
  - `CP-2` (`PASS`): `DB-26` (6 unsafe `trustvault_audit_owner` flags), `DB-27` (6 unsafe `trustvault_app` flags), `DB-28a` (5 inward-membership cases: `DB28A_FINAL_VERIFIED|role_count=0|append_audit_owner=postgres`), and `DB-29` (7 outward-membership cases: `DB-29 ALL 7 OUTWARD MEMBERSHIP CASES PASSED AND CLEANUP VERIFIED.`) passed and cleaned up.
  - Permanent `security_roles.sql` Provisioning (`PASS`): `trustvault_app` (`LOGIN`), `trustvault_audit_owner` (`NOLOGIN`), `0` memberships, `append_audit_log()` owned by `trustvault_audit_owner` with `search_path = pg_catalog, pg_temp`.
  - `DB-28b` (`PASS` on PostgreSQL evidence): Genuine `trustvault_app` session received `ERROR: 42501: permission denied to set role "trustvault_audit_owner"` and preserved clean post-state; separately documented PowerShell wrapper parsing defect in `db28b_reviewed.ps1` (`true` vs `psql` `t` boolean formatting).
- **Verified CP-3 Reversible Test Outcomes & Fixes:**
  - `DB-01` (`PASS`), reversible app suite (`DB-03`–`DB-14`, `DB-15_APP`, `DB-16_APP`, `DB-17`, `DB-20`, `DB-21`, `DB-24` — `PASS`), and reversible `postgres` suite (`DB-15_PG_TRUNCATE`, `DB-16_PG`, `DB-25A`, `DB-25B` — `PASS`).
  - **DB-11 Expectation Correction:** Initial `DB-11` run stopped on `fk_documents_owner` because migration `003` intentionally specifies `ON DELETE RESTRICT` (`confdeltype = 'r'`, raising SQLSTATE `23001` `restrict_violation`) while `DATABASE.md` and the app test expected `23503`. Verified live baseline cleanup and updated expectation to `23001`; re-execution passed.
  - `DB-15` Status remains **`PARTIAL`**: `trustvault_app` `INSERT`/`UPDATE`/`DELETE`/`TRUNCATE` (`42501`) and `postgres` `TRUNCATE` (`42501`) passed, while `postgres` row-level `UPDATE`/`DELETE` remains pending `>= 1` `audit_logs` row.
- **CP-4 Status — `INCOMPLETE`:**
  - Applied SQL `ORDER BY` fix in `cp4_catalog_verification.ps1` Checks `05`–`07` (`ORDER BY con.conrelid::regclass::text`), after which all 22 read-only catalog checks executed cleanly (`CP-4 ALL 22 READ-ONLY CATALOG CHECKS EXECUTED CLEANLY.`).
  - User-provided CP-4 summary (`7` tables, `68` columns, `13` PK/FK with `ON DELETE RESTRICT`, `28` `CHECK`, `5` `UNIQUE`, `25` indexes, `8` enabled triggers, `8` functions, `append_audit_log` owner `trustvault_audit_owner` / `search_path = pg_catalog, pg_temp`, `0` protected memberships, `0` leaked temp roles, singleton genesis row, `verify_audit_chain() valid=true`, `append_audit_log`/`verify_audit_chain` excluded from `PUBLIC EXECUTE`, RLS disabled by design) reconciles with `001`–`004` and `security_roles.sql`.
  - **Why CP-4 remains `INCOMPLETE`:** Verbatim raw row-level output was not archived for Checks `04`, `05`, `06`, `08`, `15`, `21` and Check `13` (`rolinherit`).
- **Pending Work, Limitations & Boundaries:**
  - **Approval-gated DB tests still `PENDING`:** `DB-02`, `DB-15` owner row-level `UPDATE`/`DELETE`, `DB-18`, `DB-19`, `DB-22` (unprivileged role `EXECUTE` rejection on `append_audit_log` and `verify_audit_chain` — distinct from the 6 helper/trigger functions retaining default `PUBLIC EXECUTE` in Check 16), and `DB-23`.
  - **Optional `PUBLIC EXECUTE` note:** Six helper/trigger functions retain default `PUBLIC EXECUTE` (`canonical_jsonb`, `compute_audit_entry_hash`, plus the 4 non-directly-callable trigger functions); not modified and low risk today because `PUBLIC` has no `USAGE` on schema `public`.
  - **Phase 2 is NOT complete**, and backend runtime enforcement for **G1–G4** (especially server-side owner checks before `trustvault_app` `DELETE` on `users`/`sessions`/`documents`) has not started (Phases 3–8).


---

## CP-4 Final Documentation Reconciliation (Superseding Note)

- **Date:** 2026-12-08
- **Scope:** Superseding update recording `CP-4` as `ACCEPTED` while preserving all earlier historical snapshots (`2026-12-06` and initial `2026-12-08` `CP-5` entries) unchanged.
- **CP-4 Acceptance Evidence:**
  - All 22 catalog checks executed cleanly (`CP-4 ALL 22 READ-ONLY CATALOG CHECKS EXECUTED CLEANLY.`) and reconciled against `001`–`004` and `security_roles.sql`.
  - Subsequent raw evidence recovery (`cp4_raw_evidence_recovery.ps1`) was reviewed during the project workflow (`db = trustvault_db`, `session_user = postgres`, `current_user = postgres`, timestamp `2026-12-08 11:02:26.799511+05:30`), covering Check `04` (`68` columns), Check `05` (`13` PK/FK constraints), Check `06` (`28` `CHECK` constraints), Check `08` (`25` indexes), Check `13` (`2` role rows; `rolinherit = true` for both roles, harmless with `0` memberships in Check `14`), Check `15` (`27` ACL rows), and Check `21` (`7` dependency groups).
  - **Evidence Archival Limitation:** Verbatim raw console output is not persistently archived in the accessible workspace (recorded strictly as an evidence archival limitation, not a failed or unexecuted checkpoint).
- **Historical Open Status at CP-4 Reconciliation (Superseded Below):**
  - `DB-15` was `PARTIAL` and `DB-02`, `DB-18`, `DB-19`, `DB-22`, and `DB-23` were `PENDING` at CP-4 acceptance time.
  - Backend runtime enforcement for `G1`–`G4` is NOT implemented yet (Phases 3–8).
  - Phase 2 was **IN PROGRESS** pending execution of `DB-02`, `DB-15`, `DB-18`, `DB-19`, `DB-22`, and `DB-23`.


---

## Phase 2 Verification & Closure Documentation Reconciliation (Superseding Note)

- **Date:** 2026-12-08
- **Scope:** Record verified outcomes for `DB-02`, `DB-15`, `DB-18`, `DB-19`, `DB-22`, and `DB-23` plus read-only Phase 2 closure state without inventing missing console transcripts, running SQL/tests, dropping disposable DBs, or starting Phase 3.
- **User-Confirmed Earlier Executions (`DB-02`, `DB-15`, `DB-18`, `DB-19`):**
  - `DB-02` (`PASS`, `db02_disposable_rollback_reapply.ps1`, `SHA-256 = 91A5B8A3195771D4AB8C377E001986B692A6D66C85C5E0421D794E6DDF537A3F`), `DB-15` (`PASS`, superseding `PARTIAL`, `db15_audit_row_update_delete.ps1`, `SHA-256 = 7C59C724226BF58859D716F91A3E2DE57C2C3D1529C405B5A1680B177BCB0776`), `DB-18` (`PASS`, `db18_concurrent_audit_node_parity.ps1`, `SHA-256 = 24ED8302A66D9773D3DB548BDA01A5202FC55AC39C43BEAFD91CCC4D2D30CABF`, `DB18_END|STATUS=PASS|FAILED_STEP=|EXIT_CODE=0`), and `DB-19` (`PASS`, `db19_audit_retention_after_delete.ps1`, `SHA-256 = 8C65F4632845B71CCB8C9A6F79974A139CB4F67BD31490C5A1B9B809D457C57C`) were confirmed passed in earlier runs (verbatim console logs not archived in the repository).
- **Directly Observed Execution Evidence (`DB-22`, `DB-23`):**
  - `DB-22` (`PASS`): Executed `db22_unprivileged_execute_denial.ps1` (`SHA-256 = 35B309D27B261A3409F6D2F1AF6B234C5A33F6AFB141AF1FDE938D54BD57BEF7`) after `-w` preflight; observed `DB22_EXECUTE_DENIED_PASS|append_sqlstate=42501|verify_sqlstate=42501`, `DB22_ROLE_DEP_ZERO_OK`, `DROP ROLE`, `DB22_STATUS=PASS|temp_role_removed=true|protected_roles_unchanged=true|disposable_db_preserved=true`, and `DB22_END|STATUS=PASS|FAILED_STEP=|EXIT_CODE=0`.
  - `DB-23` (`PASS`): Executed `db23_tamper_detection_disposable.ps1` (`SHA-256 = 041C83AA6715A767E344077115978280F56304B5DF8B9EC887B6CC2FF52C9DD5`); observed `DB23_SCENARIO_1_PASS|seq=2|reason=entry_hash_mismatch`, `DB23_SCENARIO_2_PASS|seq=3|reason=previous_hash_mismatch`, `DB23_SCENARIO_3_PASS|seq=2|reason=chain_state_tail_mismatch`, `DB23_RECOVERY_PASS|enabled_triggers=8|chain_valid=true|checked=3`, `DB23_STEP4_PRESERVED_ZERO_SESSIONS_OK|db=trustvault_db23_disposable_20261208`, matching pre/post `DB23_PRIMARY|0|0|0000000000000000000000000000000000000000000000000000000000000000|true`, and `DB23_END|STATUS=PASS|FAILED_STEP=|EXIT_CODE=0`.
- **Cluster, Primary DB & Repository Preservation Status:**
  - Read-only closure verification confirmed **5 preserved disposable databases** (`trustvault_db02_disposable_20261208`, `trustvault_db18_disposable_20261208`, `trustvault_db19_disposable_20261208`, `trustvault_db22_disposable_20261208`, `trustvault_db23_disposable_20261208`) plus **1 primary database** (`trustvault_db`), zero manual `DROP DATABASE` executions, `TEMP_ROLE_EXISTS=false`, `trustvault_db` unchanged (`audit_logs=0`, `tail_seq=0`, `verify_audit_chain()=(true, 0)`, `8/8` triggers `'O'`), `G1`–`G4` runtime deferred to Phases 3–8, Phase 3 not started, and existing Git edits plus untracked `backend/` preserved.


---

## Phases 3–9 — Backend API, Security Enforcement, Audit Chain & React Frontend (`2026-12-08` to `2026-12-09`)

> **Honesty Note:** The Phases 3–10 entries below are concise reconstructed summaries based on committed repository history, phase review records, and executed test outputs rather than verbatim raw prompt transcripts.

- **Scope:** Implemented full Express 5 backend + React 19 / Vite 6 frontend sequentially across Phases 3–9 (`master` `30eaa73`, released on `public-release` starting at `570b836`).
- **Delivered Architecture & Controls:**
  - **Phase 3 (Foundation):** Fail-closed `env.js` config loader, `pg` parameterized pool/transaction helper (`pool.js`), Helmet headers, exact-origin credentialed CORS, structured JSON logging redacting secrets/cookies/URLs, uniform `AppError` / Multer error handling, `/api/health`.
  - **Phase 4 (Auth & Sessions):** `bcryptjs` (cost >= 12, 72-byte UTF-8 boundary check), fixed-window IP + email rate limiting, opaque 32-byte server-side sessions hashed via SHA-256 into `public.sessions`, `HttpOnly` cookie auth, exact `Origin` + `x-csrf-protection` CSRF middleware, fail-closed `extractSingleSessionCookie()`.
  - **Phase 5 (Private Uploads & Storage):** Magic-byte + strict UTF-8 inspection (`fileValidation.js`), HTML/SVG/JS/executable rejection, Windows reserved-device filename blocking, atomic no-overwrite promotion from `_staging` (`storage.service.js`), owner-only metadata and post-commit cleanup.
  - **Phase 6 (Sharing & Permissions):** Transactional `PermissionService` with document-first row locking, privacy-safe recipient lookup, independent `canView` / `canDownload` flags (including download-only), historical grant supersession preserving immutable history (`trg_document_permissions_history_guard`), immediate revocation.
  - **Phase 7 (View / Download Streaming):** Server-side `DocumentAccessService` verifying live PostgreSQL permission rows on every `/view` (`inline`) and `/download` (`attachment`) stream with `Cache-Control: no-store` and `X-Content-Type-Options: nosniff`.
  - **Phase 8 (Audit Chain & Live PostgreSQL 19 Verification):** Shared transactional `audit.repository.js` invoking `SECURITY DEFINER public.append_audit_log()`, owner/admin scoped ledger queries (`GET /api/audit-logs`), live tamper-detection verification (`GET /api/audit-logs/verify`), and disposable PostgreSQL 19 G1–G5 integration verification.
  - **Phase 9 (React 19 + Vite 6 UI & Isolated E2E Integration):** 10 accessible screens (`Login`, `Signup`, `Dashboard`, `My Documents`, `Shared With Me`, `Upload Document`, `Document Details`, `Sharing`, `Audit Logs`, `Settings`), offline Vitest suite, Vite production build, and local isolated Express + Vite + PostgreSQL integration verification.


---

## Phase 10 — Public Release, Managed Cloud `$0` Deployment & Root-Cause Fixes (`2026-12-10` to `2026-12-11`)

- **Commits on `public-release`:**
  - `570b836` (`feat: release TrustVault secure document sharing platform`): Initial clean 106-file release branch preserving `master` at `30eaa73`.
  - `4f748f3` (`feat: add $0 cloud deployment support for Vercel, Render, Neon, and Backblaze B2`): Added S3-compatible private storage driver (Backblaze B2), `security_roles_managed.sql` (non-superuser Neon least-privilege hardening), CORS `Content-Disposition` / `Retry-After` exposed headers, and `frontend/vercel.json`.
  - `b19daeb` (`fix: resolve Vercel-Render CORS/CORP, API routing, SPA fallback, and session cookie feedback`): Set Helmet `Cross-Origin-Resource-Policy: cross-origin`, aligned health-check timeout to DB connect timeout, added root `vercel.json`, and checked `/api/auth/me` after login before transitioning routes.
  - `0396060` (`fix: deploy same-origin authenticated API proxy`): Identified cross-site cookie blocking (`SameSite=Lax` default in `env.js` and third-party cookie rejection in Incognito/Safari between `vercel.app` and `onrender.com`), added `/api/:path*` reverse-proxy rewrite to `vercel.json` & `frontend/vercel.json`, switched `trust-dgsh.vercel.app` `apiClient.js` default to same-origin `''`, fixed `AuthContext.jsx` to throw `ApiError` so `COOKIE_NOT_RETAINED` surfaces cleanly instead of a generic credential fallback, and verified via an in-process HTTP reverse-proxy integration test (`10/10` PASS).
- **Verified Local & Live State (`2026-12-12`):**
  - Offline backend sequential tests: `116/116` PASS (`52/52` backend JS syntax checks PASS).
  - Frontend Vitest: `20/20` PASS; Vite production build: PASS (`11.02s`).
  - Live Vercel (`https://trust-dgsh.vercel.app`) & Render (`https://trustvault-3-z5a0.onrender.com`): `/login` (`200 OK`), `/api/health` (`200 OK`, `database: up`), `/api/auth/register` (`201`), `/api/auth/login` (`200` with first-party `HttpOnly` cookie via same-origin Vercel rewrite), `/api/auth/me` (`200`), `/api/audit-logs/verify` (`200`, `valid: true`), and `/api/auth/logout` (`200`) are verified working live. Updated `App.jsx` loading copy to neutral `"Verifying active session..."` across routes.
  - **Open Production Database Grant Gap:** Live browser testing confirmed `POST/GET /api/documents`, `GET /api/documents/shared`, and `GET /api/audit-logs` return `500 DATABASE_ERROR` because `trustvault_app` on Neon `trustvault_db` still lacks the `security_roles_managed.sql` table `GRANT`s on `public.documents` (`SELECT, INSERT, UPDATE, DELETE`) and `public.document_permissions` (`SELECT, INSERT, UPDATE`); production G1–G4 document-sharing live verification awaits DB owner execution of that least-privilege grant patch on Neon.


---

## Snovasys Challenge — AI Reflection & Human Verification Record

1. **AI Usage:**
   - Used AI coding assistance across planning (`ARCHITECTURE.md`, `ROADMAP.md`, `THREATS.md`), PostgreSQL 19 migration/trigger/role design, modular Express 5 services/repositories/routes, React 19 UI components, test authoring (unit, HTTP contract, reverse-proxy integration, Vitest), and deployment root-cause debugging.
2. **Prompting Approach:**
   - Enforced strict phased execution (Inspect -> Design -> Implement -> Test -> Independent Read-Only Review -> Remediation -> Closure) with explicit security invariants (`G1`–`G5`), fail-closed constraints, and prohibitions against mocking away real validation or modifying accepted code silently.
3. **Concrete AI Mistakes Observed:**
   - **Test-expectation mismatch (`DB-11`):** Initial Phase 2 documentation expected SQLSTATE `23503` on owner deletion despite `003` specifying `ON DELETE RESTRICT` (`23001`).
   - **FileHandle & fixture bugs (Phase 5 remediation):** `storage.service.js` `createWriteStream({ autoClose: false })` leaked Node `FileHandle` (`DEP0137`), and a plain-text NUL-byte test fixture used reserved Windows filename `nul.txt`, hitting the reserved-name check (`400`) before NUL-byte check (`415`).
   - **Exception type mismatch in `AuthContext.jsx` (`b19daeb`):** Threw plain `Error` for cookie non-retention while `LoginPage.jsx` passed caught errors through `formatFriendlyApiError()`, which returned `"Unable to sign in with those credentials."` for non-`ApiError` instances (caught by `authAndRoutes.test.jsx`).
   - **PostgreSQL `pg_get_triggerdef()` event-order assumption (Neon 004 recovery review):** Initial recovery postcheck pattern `%BEFORE %UPDATE%DELETE%...` assumed declaration order rather than PostgreSQL's canonical bitmask output order (`BEFORE DELETE OR UPDATE`), which would have rolled back recovery on PostgreSQL 18.7.
4. **How Mistakes Were Detected:**
   - Offline sequential test runs (`node --test --test-concurrency=1`, `vitest run`), Node `--trace-warnings`, independent read-only review subagents, static SQL catalog verification before execution, and live `curl.exe` inspection of Vercel/Render headers and compiled assets.
5. **How Mistakes Were Corrected:**
   - Updated `DB-11` test/docs to `23001`; switched `createWriteStream()` to default auto-close and separated `nul-byte.txt` vs reserved-name fixtures; changed `AuthContext.jsx` to throw `new ApiError(..., { status: 401, code: 'COOKIE_NOT_RETAINED' })`; rewrote trigger postchecks to assert each event keyword independently; and added same-origin `/api/:path*` Vercel proxy rewrites (`0396060`) after live probing confirmed stale Vercel deployment & cross-site cookie friction.
6. **Human Verification & Security Decisions:**
   - Human review explicitly required read-only security audits before acceptance, prohibited `SUPERUSER` or broad `GRANT`/`ON CONFLICT DO NOTHING` shortcuts on Neon, mandated `security_roles_managed.sql` least-privilege separation, chose Option A same-origin `/api/*` proxy over weakening `SameSite` or browser cookie security, and required dashboard login gating rather than bypassing cloud auth.
