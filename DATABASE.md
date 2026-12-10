# TrustVault — Database Design, Migration Strategy & Integrity Test Plan

**Database:** `trustvault_db` (PostgreSQL)
**Status:** Migrations `001`–`004` and `security_roles.sql` verified against PostgreSQL 19 (constraints, triggers, least-privilege ACL isolation, concurrent serialization, canonical SHA-256 hash parity, and tamper-detection recovery verified).

---

## 1. Reviewed Schema Overview

All domain tables use `UUID` primary keys (`gen_random_uuid()`), `TIMESTAMPTZ` UTC-aware timestamps, strict `snake_case` naming, and explicit `CHECK` / `FOREIGN KEY` / `UNIQUE` constraints. **Zero document file bytes are stored in PostgreSQL.**

### Core Tables (6) + Migration Metadata (1)

| Table | Purpose | Key Constraints & Design Highlights |
| :--- | :--- | :--- |
| `users` | Registered user accounts | Normalized lowercase unique `email` (`^[^@[:space:]]+@[^@[:space:]]+\.[^@[:space:]]+$`); bcrypt-format `password_hash` check (`$2a$`/`$2b$`/`$2y$`); `role IN ('user', 'admin')`; `is_active` flag. |
| `sessions` | Server-side session state | Stores `session_token_hash` (SHA-256 hex digest of cookie token, never raw secret); `ON DELETE CASCADE` to `users`; `revoked_at` for explicit logout/invalidation; partial index on active tokens. |
| `documents` | Private-by-default document metadata | `owner_id` FK (`ON DELETE RESTRICT` so disk files are never orphaned); `visibility = 'private'` enforced by `CHECK`; strict UUID-based `storage_key` regex (`^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}(\.[a-z0-9]{1,16})?$`); `size_bytes > 0`; `sha256_checksum` hex check; **no content column**. |
| `document_permissions` | Granular sharing ACL + immutable permission history | Independent `can_view` and `can_download` booleans; lifecycle state requiring `revoke_reason IS NULL` when `is_active = TRUE`; `guard_document_permissions_history()` trigger blocks in-place edits of `can_view`/`can_download` or mutations of revoked rows; `trustvault_app` holds `SELECT, INSERT, UPDATE` only (no `DELETE`/`TRUNCATE`); partial unique index `uq_document_permissions_active_grant` on `(document_id, grantee_user_id) WHERE is_active = TRUE`. |
| `audit_logs` | Append-only, hash-linked security event ledger | Monotonic `sequence_number`; `previous_hash` + `entry_hash` (64-char SHA-256 hex); nullable unlinked `actor_user_id`, `document_id`, `target_user_id` paired with immutable identity snapshots; runtime role `trustvault_app` has `SELECT` only (no direct `INSERT`); writes occur exclusively via `public.append_audit_log()`; triggers block `UPDATE`, `DELETE`, `TRUNCATE` and enforce chain-head & hash validity on `INSERT`. |
| `audit_chain_state` | Singleton chain head & concurrency lock | Enforced singleton `id = 1`; deterministic genesis anchor (`REPEAT('0', 64)`); runtime role `trustvault_app` has `SELECT` only (zero `UPDATE` privileges); `guard_audit_chain_state()` prevents `DELETE`/`TRUNCATE`/genesis mutation, enforces `+1` sequence advances, and requires a matching `audit_logs` row. |
| `schema_migrations` | Operational migration ledger | Records applied migration versions (`version`, `description`, `applied_at`); inaccessible to `trustvault_app`. |

---

## 2. Key Architectural & Relational Decisions

### 2.1 Why `audit_logs` Uses Unlinked Historical UUIDs + Snapshots (No Cascade)
- If `audit_logs.actor_user_id` or `audit_logs.document_id` used `ON DELETE CASCADE`, deleting a user or document would destroy audit history—violating **G5**.
- `ON DELETE SET NULL` is equally incompatible with a hash-chained append-only table: PostgreSQL executes `UPDATE audit_logs SET ... = NULL` on parent deletion, which would either be blocked by the `BEFORE UPDATE` immutability trigger or mutate hashed fields and invalidate `entry_hash`.
- **Solution:** Store `actor_user_id`, `document_id`, and `target_user_id` as plain historical `UUID` columns without cascading FK actions, paired with immutable snapshots (`actor_email_snapshot`, `actor_name_snapshot`, `document_title_snapshot`, `document_filename_snapshot`, `target_email_snapshot`). Deleting a document or user leaves `audit_logs` completely untouched and keeps the cryptographic hash chain verifiable.

### 2.2 Permission History, Modification, Revocation, and Re-sharing
- **Grant:** Inserts a new row with `is_active = TRUE` and `revoked_at`, `revoked_by_user_id`, `revoke_reason` all `NULL`.
- **Revoke:** Updates the active row strictly to `is_active = FALSE`, `revoked_at = NOW()`, `revoked_by_user_id = actorId`, and optional `revoke_reason`.
- **Permission Change (Modification):** Changing `can_view` or `can_download` on an active share **cannot** mutate the existing row in place (`trg_document_permissions_history_guard` blocks in-place permission edits and any edits to historical rows). Instead, inside a single transaction, the backend supersedes the active row (`is_active = FALSE, revoked_at = NOW(), revoked_by_user_id = actorId, revoke_reason = 'superseded'`) and inserts a new active row (`is_active = TRUE`) with the updated rights.
- **Re-sharing:** After revocation, re-sharing inserts a new `is_active = TRUE` row while all previous revoked/superseded rows remain intact. `uq_document_permissions_active_grant` (`WHERE is_active = TRUE`) guarantees at most one active grant per `(document_id, grantee_user_id)` at any time.

### 2.3 Authoritative Audit Append & Deterministic Hash Chain (P0 & P1)

#### Privilege Separation (`backend/src/db/security_roles.sql`)
- **Execution Prerequisite:** `security_roles.sql` must be executed inside its `BEGIN; ... COMMIT;` transaction by a **PostgreSQL superuser / DBA** after `trustvault_app` has been provisioned with a vault password; it idempotently creates `trustvault_audit_owner`, validates all attributes of both `trustvault_audit_owner` and `trustvault_app`, runs cycle-safe recursive `pg_catalog.pg_auth_members` isolation checks before any `GRANT` or `ALTER FUNCTION`, and transfers `append_audit_log()` ownership.
- **`trustvault_app` (Runtime Role, `LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS`):**
  - Validated in `pg_catalog.pg_roles` (`rolcanlogin = TRUE` and all five privilege flags `FALSE`).
  - Full CRUD (`SELECT, INSERT, UPDATE, DELETE`) on `users`, `sessions`, `documents`.
  - **`SELECT, INSERT, UPDATE` ONLY** on `document_permissions` (zero `DELETE`/`TRUNCATE` privileges so historical permissions cannot be erased directly).
  - **`SELECT` ONLY** on `audit_logs` and `audit_chain_state` (zero `INSERT`, `UPDATE`, `DELETE`, `TRUNCATE`, `TRIGGER`, or `ALTER` privileges).
  - `EXECUTE` granted on `public.append_audit_log(...)` and `public.verify_audit_chain()` (with `PUBLIC` execute revoked on both).
  - Zero privileges on `schema_migrations`.
- **`trustvault_audit_owner` (Function Owner Role, `NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS`):**
  - Validated in `pg_catalog.pg_roles` (all six flags `FALSE`).
  - Owns `public.append_audit_log(...)` (`SECURITY DEFINER SET search_path = pg_catalog, pg_temp`).
  - Holds ONLY `SELECT, INSERT` on `audit_logs` and `SELECT, UPDATE (last_sequence_number, last_entry_hash, updated_at)` on `audit_chain_state`, plus zero privileges on operational tables or `schema_migrations`.
- **Role-Membership Isolation Policy:**
  - Zero roles may hold direct or indirect membership into `trustvault_audit_owner` (regardless of `INHERIT`, `SET`, or `ADMIN` options), preventing `SET ROLE` or privilege inheritance escalation.
  - Neither `trustvault_audit_owner` nor `trustvault_app` may hold direct or indirect membership in any other role.
  - **Operational Governance Note:** Provisioning-time checks in `security_roles.sql` verify isolation at setup time, but cannot automatically block subsequent DBA/superuser `ALTER ROLE` or `GRANT <role>` commands; future DBA/superuser role-membership changes must adhere to this same isolation policy.

#### Atomic Transaction & Serialization Flow (`public.append_audit_log()`)
1. Locks the singleton row (`SELECT last_sequence_number, last_entry_hash FROM public.audit_chain_state WHERE id = 1 FOR UPDATE`), serializing concurrent audit appends.
2. Generates `v_id := pg_catalog.gen_random_uuid()`, `v_sequence_number := v_last_seq + 1`, `v_previous_hash := v_last_hash`, and `v_created_at := pg_catalog.date_trunc('microsecond', pg_catalog.clock_timestamp())`.
3. Computes `v_entry_hash` via `public.compute_audit_entry_hash(...)`.
4. Inserts into `public.audit_logs` **first** (verified by `trg_audit_logs_append_only_row` before insert). If any constraint check fails, the statement aborts and `audit_chain_state` is never modified.
5. Advances `public.audit_chain_state` **second** (`last_sequence_number = v_sequence_number`, `last_entry_hash = v_entry_hash`, `updated_at = v_created_at`), verified by `trg_audit_chain_state_guard` which confirms a matching `(sequence_number, entry_hash)` row exists in `public.audit_logs`.

#### Canonical Hash Payload & Normalization Contract
`public.compute_audit_entry_hash(...)` computes lowercase 64-char hex `SHA-256` (`pg_catalog.sha256` over UTF-8 bytes) of `public.canonical_jsonb(...)` applied to:
```json
{
  "v": 1,
  "id": "<UUID text>",
  "sequence_number": 1,
  "created_at_utc": "YYYY-MM-DDTHH24:MI:SS.USZ",
  "actor_user_id": "<UUID text or null>",
  "actor_email_snapshot": "<string or null>",
  "actor_name_snapshot": "<string or null>",
  "action": "<action>",
  "status": "<status>",
  "document_id": "<UUID text or null>",
  "document_title_snapshot": "<string or null>",
  "document_filename_snapshot": "<string or null>",
  "target_user_id": "<UUID text or null>",
  "target_email_snapshot": "<string or null>",
  "ip_address": "<host(ip_address) text or null>",
  "user_agent": "<string or null>",
  "metadata": { "...": "canonical_jsonb()" },
  "previous_hash": "<64-char hex>"
}
```
- **Deterministic `created_at`:** Generated once in PostgreSQL at microsecond precision (`date_trunc('microsecond', clock_timestamp())`) and formatted in UTC via `to_char(created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"')`.
- **Deterministic `metadata JSONB`:** Serialized recursively by `public.canonical_jsonb()` with keys sorted lexicographically (`ORDER BY k COLLATE "C"`) and zero extraneous whitespace.
- **Deterministic `ip_address INET`:** Normalized via `pg_catalog.host(ip_address)` (stripping `/32` or `/128` netmask suffixes).
- **Independent Verification:**
  - **In-DB verification:** `SELECT * FROM public.verify_audit_chain();` traverses `audit_logs` in ascending `sequence_number` order, asserting contiguous sequences `1..N`, `previous_hash` linkage from `genesis_hash`, recomputed `entry_hash` equality, and `audit_chain_state` tail agreement.
  - **External / Node.js verification:** Read rows with `to_char(created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"') AS created_at_utc`, `host(ip_address) AS ip_address_host`, and `metadata`, serialize the exact canonical JSON object with lexicographically sorted keys (`UTF-8` byte order, compact `,` and `:`), and compare `crypto.createHash('sha256').update(payload, 'utf8').digest('hex')` against `entry_hash` and `previous_hash`.

---

## 3. Mapping Schema Decisions to Security Guarantees (G1–G5) & Backend Boundaries

| Guarantee | What the Schema Enforces | What **Requires Backend Enforcement** (Schema Alone Cannot Guarantee) |
| :--- | :--- | :--- |
| **G1 — No unauthorized access** | Normalized unique `users.email`; bcrypt-format `password_hash` check; `sessions` hashed token, expiry & revocation columns; `visibility = 'private'` check; UUID `storage_key` check; no file bytes in DB. | Authenticating cookies against `sessions` on every request; running `bcrypt.compare`; rejecting unauthenticated (`401`) or unauthorized (`403`) requests; storing/streaming files outside web root; preventing path traversal and MIME sniffing in Express. |
| **G2 — Immediate revocation** | Partial unique index on active grants; `is_active` + `revoked_at` lifecycle check; immutable permission history trigger; `sessions.revoked_at` for instant session termination. | Never caching permissions in client cookies/JWTs; querying live `document_permissions` (`WHERE is_active = TRUE`) on **every** view/download/metadata request; updating `is_active = FALSE` immediately on revoke. |
| **G3 — View/download permission enforcement** | Separate `can_view` and `can_download` boolean columns with `CHECK (can_view = TRUE OR can_download = TRUE)`. | Routing `/view` and `/download` through distinct `verifyDocumentAccess(..., 'view')` vs `verifyDocumentAccess(..., 'download')` checks; enforcing `Content-Disposition: inline` vs `attachment` headers server-side. |
| **G4 — Owner-only document management & sharing** | `documents.owner_id` FK (`ON DELETE RESTRICT`); `chk_document_permissions_not_self_grant`. | Checking `document.owner_id === requesterId` before allowing share, permission update, revoke, metadata edit, or delete; schema cannot verify `granted_by_user_id = documents.owner_id` without HTTP context. |
| **G5 — Complete, append-only, tamper-evident audit trail** | Single `SECURITY DEFINER` entry point `append_audit_log()`; `trustvault_app` denied direct `INSERT`/`UPDATE`/`DELETE`/`TRUNCATE` on `audit_logs` and `audit_chain_state`; `BEFORE INSERT/UPDATE/DELETE/TRUNCATE` triggers; `guard_audit_chain_state()` verifying matching `audit_logs` row; canonical SHA-256 verification; non-cascading identity snapshots. | Ensuring every controller/service invokes `append_audit_log()` inside transactions for `login`, `upload`, `share`, `revoke`, `view`, `download`; enforcing owner/admin scoping on audit reads; exposing verification checks. |

---

## 4. Privileged Database Administrator & Same-DB Chain Limitations

1. **PostgreSQL Superuser / Host Root Compromise:** A PostgreSQL superuser (`postgres`) or OS root user can disable triggers (`ALTER TABLE ... DISABLE TRIGGER ALL`), modify `audit_logs`, recompute hashes, and rewrite `audit_chain_state` cleanly.
2. **Database Backup Rollback:** Restoring an older database backup produces an internally valid chain up to the snapshot time while erasing subsequent events.
3. **Mitigations & Residual Risk (Including Managed PostgreSQL):**
   - On self-hosted PostgreSQL 19 (`backend/src/db/security_roles.sql`), runtime backend runs strictly as `trustvault_app` (`NOSUPERUSER`, `SELECT`-only on `audit_logs` and `audit_chain_state`), while `append_audit_log()` is owned by locked `NOLOGIN` role `trustvault_audit_owner`.
   - On non-superuser managed PostgreSQL providers such as **Neon Free** (`backend/src/db/security_roles_managed.sql`), true `SUPERUSER` is unavailable and PostgreSQL 16+ `CREATEROLE` automatically creates downward `ADMIN` entries in `pg_auth_members`. In that environment, the Neon DBA/database-owner role owns `append_audit_log()` rather than `trustvault_audit_owner`; `trustvault_app` preserves identical runtime least-privilege isolation (`SELECT`-only audit access, zero outward role memberships), while any compromise of the Neon DBA/dashboard credential directly threatens triggers and audit history.
   - True tamper-resistance against a rogue DBA requires external append-only anchors (off-host WORM log shipping, SIEM streaming, or external cryptographic timestamp anchoring) outside `trustvault_db`.

---

## 5. Migration & Rollback Strategy

### 5.1 Ordered Forward Migrations (`backend/src/db/migrations/`)
1. `001_init_extensions_and_migrations.sql` — Installs `pgcrypto`, creates `public.set_updated_at()` (`SET search_path = pg_catalog, public`), and creates `schema_migrations`.
2. `002_create_users_and_sessions.sql` — Creates `users` and `sessions` with POSIX email validation (`[^@[:space:]]`), bcrypt format check, and session indexes.
3. `003_create_documents_and_permissions.sql` — Creates `documents` (UUID `storage_key` check, private-only) and `document_permissions` (strict lifecycle check requiring `revoke_reason IS NULL` on active rows, `guard_document_permissions_history()` blocking in-place edits, active partial unique index).
4. `004_create_audit_logs_and_chain_state.sql` — Creates `audit_chain_state`, `audit_logs`, `canonical_jsonb()`, `compute_audit_entry_hash()`, `guard_audit_chain_state()`, `enforce_audit_logs_append_only()`, `append_audit_log()`, and `verify_audit_chain()`.
5. *(Post-migration role hardening)* `backend/src/db/security_roles.sql` — Executed by PostgreSQL superuser/DBA to configure `trustvault_audit_owner` and `trustvault_app`.

### 5.2 Migration Tracking & Rollback Safety
- **Forward Migration Tracking:** Each migration runs inside a single transaction (`BEGIN; ... INSERT INTO public.schema_migrations (version, description) VALUES (...); COMMIT;`) using version IDs `'001'`–`'004'` executed by the privileged migration role (never `trustvault_app`).
- **Rollback Ordering (`backend/src/db/rollbacks/`):** `004` -> `003` -> `002` -> `001`.
- **Production Rollback Prohibition & SQL Guard:** Rolling back `004` destroys audit evidence and is **strictly forbidden in production**. `004_rollback_audit_logs_and_chain_state.sql` blocks execution by default unless the session explicitly sets `SET trustvault.confirm_dev_audit_drop = 'YES_DROP_DEV_AUDIT';`. Production schema fixes must use forward-only migrations (`005_...`), and the Phase 3+ migration runner must refuse any rollback command when `NODE_ENV=production`. Rollback scripts `002`–`004` safely clean their corresponding `public.schema_migrations` records during dev teardown.

---

## 6. Schema & Integrity Test Matrix

All 29 database verification cases (`DB-01`–`DB-29`) and catalog privilege checks passed against PostgreSQL 19 (using isolated disposable databases where destructive or tamper-recovery testing was required).

### 6.1 Schema, Migration & Privilege Boundary Tests
| Test ID | Objective | Expected Result |
| :--- | :--- | :--- |
| **DB-01** | **PASS.** Apply `001`–`004` + `security_roles.sql` on empty database. | All 6 core tables + `schema_migrations` exist; `audit_chain_state` has 1 genesis row; `verify_audit_chain()` returns `(TRUE, 0, NULL, NULL)`. |
| **DB-02** | **PASS.** Execute dev rollbacks `004`–`001` on disposable DB, then re-apply `001`–`004`. | Zero leftover tables/triggers/functions after rollback; clean re-application succeeds. |

### 6.2 `users` & `sessions` Constraint Tests
| Test ID | Test Case | Expected SQLSTATE / Outcome |
| :--- | :--- | :--- |
| **DB-03** | **PASS.** Insert user with uppercase/padded email or whitespace (`Alice@Example.com `, `a b@c.com`). | Rejected by `chk_users_email_normalized` (`23514`). |
| **DB-04** | **PASS.** Insert duplicate normalized email (`alice@example.com`). | Rejected by `uq_users_email` (`23505`). |
| **DB-05** | **PASS.** Insert plaintext/non-bcrypt password (`password123`). | Rejected by `chk_users_password_bcrypt` (`23514`). |
| **DB-06** | **PASS.** Insert session with non-hex token hash or `expires_at <= created_at`. | Rejected by `23514`. |
| **DB-07** | **PASS.** Delete user with active sessions (no owned documents). | Cascade deletes user's `sessions` rows cleanly. |

### 6.3 `documents` & `document_permissions` Constraint & History Tests
| Test ID | Test Case | Expected SQLSTATE / Outcome |
| :--- | :--- | :--- |
| **DB-08** | **PASS.** Insert document with `visibility = 'public'`. | Rejected by `chk_documents_private_only` (`23514`). |
| **DB-09** | **PASS.** Insert document with invalid `storage_key` (`../secret.pdf`, `a/b`, `-`, `not-a-uuid`). | Rejected by `chk_documents_storage_key_safe` (`23514`). |
| **DB-10** | **PASS.** Insert document with `size_bytes <= 0` or invalid `sha256_checksum`. | Rejected by `23514`. |
| **DB-11** | **PASS.** Attempt to delete user who owns a document. | Rejected by `fk_documents_owner` (`23001` `restrict_violation`, expected for `ON DELETE RESTRICT`). |
| **DB-12** | **PASS.** Insert duplicate active permission for `(document_id, grantee_user_id)`, or active permission with non-null `revoke_reason`. | Rejected by `uq_document_permissions_active_grant` (`23505`) / `chk_document_permissions_lifecycle_state` (`23514`). |
| **DB-13** | **PASS.** Attempt in-place `UPDATE` of `can_view`/`can_download` on active permission row, or `UPDATE` on historical `is_active = FALSE` row. | Rejected by `trg_document_permissions_history_guard` (`42501`). |
| **DB-14** | **PASS.** Supersede/revoke active row (`is_active = FALSE, revoked_at = NOW(), revoked_by_user_id = owner, revoke_reason = 'superseded'`) and insert new `is_active = TRUE` row (both for permission change and re-sharing). | Succeeds; full permission history preserved in `document_permissions`. |

### 6.4 `audit_logs`, `audit_chain_state`, Concurrency & Privilege-Denial Tests
| Test ID | Test Case | Expected SQLSTATE / Outcome |
| :--- | :--- | :--- |
| **DB-15** | **PASS.** As `trustvault_app` AND as migration owner, attempt `UPDATE`, `DELETE`, or `TRUNCATE` on `audit_logs`; as `trustvault_app`, attempt direct `INSERT INTO audit_logs`. | `trustvault_app` rejected with `42501` (permission denied on `INSERT`/`UPDATE`/`DELETE`/`TRUNCATE`); migration owner rejected by `enforce_audit_logs_append_only` (`42501`). |
| **DB-16** | **PASS.** As `trustvault_app`, attempt `UPDATE`/`DELETE`/`TRUNCATE` on `audit_chain_state`; as migration owner, attempt `DELETE`/`TRUNCATE`, genesis tamper, `+2` jump, or orphan `UPDATE` with nonexistent `(sequence_number, entry_hash)`. | `trustvault_app` rejected (`42501` permission denied); owner rejected by `guard_audit_chain_state` (`42501` / `23514`). |
| **DB-17** | **PASS.** Call `append_audit_log('invalid_action', 'success')` and verify `audit_chain_state` after constraint failure. | Call fails (`23514`); `audit_chain_state.last_sequence_number` remains unchanged. |
| **DB-18** | **PASS.** Concurrent `append_audit_log()` calls from parallel workers (`trustvault_app`), including nested `metadata` JSONB with unsorted keys and `INET` `ip_address`. | All commit cleanly; contiguous `sequence_number` `1..N`; `verify_audit_chain()` returns `(TRUE, N, NULL, NULL)` and external canonical JSON SHA-256 recomputation matches 100%. |
| **DB-19** | **PASS.** Append `upload`/`share`/`view` audit rows via `append_audit_log()`, then delete document `D` and grantee user `U`. | `audit_logs` retains all rows + identity snapshots intact; `verify_audit_chain()` returns `(TRUE, ...)`. |

### 6.5 Extended Security, Role-Boundary & Tamper-Detection Tests (`DB-20`–`DB-29`)
| Test ID | Test Case | Expected SQLSTATE / Outcome |
| :--- | :--- | :--- |
| **DB-20** | **PASS.** As `trustvault_app`, attempt direct `DELETE FROM public.document_permissions`; separately test `DELETE FROM public.documents` owned by user. | Direct `DELETE FROM public.document_permissions` rejected (`42501`); parent `DELETE FROM public.documents` cascades cleanly without orphan permission rows. |
| **DB-21** | **PASS.** As `trustvault_app`, attempt `SELECT`, `INSERT`, `UPDATE`, and `DELETE` on `public.schema_migrations`. | All operations rejected (`42501` permission denied). |
| **DB-22** | **PASS.** As an unprivileged role without explicit `GRANT EXECUTE`, attempt `public.append_audit_log(...)` and `public.verify_audit_chain()`. | Rejected (`42501` permission denied for function), both without and with schema `USAGE`; `trustvault_app` `verify_audit_chain()` verified allowed. |
| **DB-23** | **PASS.** Simulate DB-level tampering on a disposable database, re-enable triggers, and run `public.verify_audit_chain()`. | Detects `entry_hash_mismatch`, `previous_hash_mismatch`, and `chain_state_tail_mismatch`; verifies chain tamper detection and clean recovery. |
| **DB-24** | **PASS.** Insert `document_permissions` with `grantee_user_id = granted_by_user_id` (`chk_document_permissions_not_self_grant`) or `can_view = FALSE AND can_download = FALSE` (`chk_document_permissions_at_least_one_right`), and insert `sessions` with `revoked_at < created_at` (`chk_sessions_revoked_after_creation`). | All rejected (`23514`). |
| **DB-25** | **PASS.** As a privileged role with `INSERT` on `audit_logs`, attempt direct `INSERT` with a forged `entry_hash`; separately run `004_rollback_audit_logs_and_chain_state.sql` without setting `trustvault.confirm_dev_audit_drop`. | Forged `entry_hash` rejected by `enforce_audit_logs_append_only` (`23514`); unconfirmed `004_rollback` aborted (`42501`). |
| **DB-26** | **PASS.** Pre-create an unsafe `trustvault_audit_owner` role in a disposable test DB (setting any of `rolcanlogin`, `rolsuper`, `rolcreatedb`, `rolcreaterole`, `rolreplication`, `rolbypassrls` to `TRUE`), then execute `security_roles.sql`. | Fails with SQLSTATE `42501` (`Unsafe pre-existing role trustvault_audit_owner detected`); unsafe role is neither silently accepted nor automatically modified, and `append_audit_log()` ownership is not transferred. |
| **DB-27** | **PASS.** Pre-create `trustvault_app` in a disposable test DB with each unsafe attribute in turn (`rolcanlogin = FALSE`, `rolsuper = TRUE`, `rolcreatedb = TRUE`, `rolcreaterole = TRUE`, `rolreplication = TRUE`, `rolbypassrls = TRUE`), then execute `security_roles.sql`. | Fails with SQLSTATE `42501` (`Unsafe role trustvault_app detected`); transaction rolls back without altering the role, applying grants, or transferring `append_audit_log()` ownership. |
| **DB-28** | **PASS.** Test direct and multi-hop indirect membership into `trustvault_audit_owner` before executing `security_roles.sql`; separately, execute `SET ROLE trustvault_audit_owner;` as `trustvault_app`. | `security_roles.sql` fails with SQLSTATE `42501` on direct and indirect memberships without applying grants; `SET ROLE trustvault_audit_owner;` as `trustvault_app` fails with SQLSTATE `42501`. |
| **DB-29** | **PASS.** Grant another role directly or indirectly to `trustvault_audit_owner` or `trustvault_app`, then execute `security_roles.sql`. | `security_roles.sql` fails with SQLSTATE `42501` (`Unsafe role memberships held by protected roles`); transaction rolls back cleanly. |
