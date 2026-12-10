# TrustVault — Threat Model & Security Analysis

**Document Status:** Living Document (Initialized in Phase 1; updated with Phase 2 DB Hardening, CP-4/CP-5 & Post-DB-23 Closure Reconciliation)
**Scope:** Threat identification and architectural mitigations mapped to Guarantees G1–G5.

---

## 1. Security Guarantees Baseline

- **G1:** No unauthorized access.
- **G2:** Immediate revocation.
- **G3:** View/download permission enforcement.
- **G4:** Owner-only document management and sharing controls.
- **G5:** Complete, append-only, tamper-evident audit trail.

---

## 2. Threat Register (Phase 1 Baseline)

| ID | Threat | Affected Assets / Guarantees | Planned Mitigation | Target Phase |
| :--- | :--- | :--- | :--- | :--- |
| **T-01** | **Broken Object-Level Authorization (IDOR)** — Authenticated user guesses or enumerates another user's `documentId` to view, download, inspect metadata, or read audit logs. | Documents, Metadata, Audit Logs (G1, G4) | Use UUIDv4 identifiers; enforce `DocumentAccessService.verifyDocumentAccess()` and owner checks on every endpoint against PostgreSQL state. | Phase 5, 7, 8 |
| **T-02** | **Stale Permission / Revocation Lag** — Revoked user retains access because permissions were cached in a JWT, cookie, or in-memory map. | Documents, Access Control (G2) | Store permissions solely in PostgreSQL `document_permissions`; query live database state on every protected request; avoid embedding permissions in cookies/tokens. | Phase 4, 7 |
| **T-03** | **View-Only Download Bypass** — User with `can_view = true, can_download = false` calls the download endpoint directly or tricks the server via query parameters. | Document Content (G3) | Separate `/view` and `/download` authorization checks (`requestedPermission`); enforce `can_download` strictly server-side before streaming attachment. | Phase 7 |
| **T-04** | **Privilege Escalation by Recipient** — A user with `view` and `download` permissions attempts to re-share, modify permissions, revoke others, or delete the document. | Document Ownership & ACLs (G4) | Strictly verify `document.owner_id === currentUser.id` on share, permission update, revoke, and delete endpoints. | Phase 5, 6, 7 |
| **T-05** | **Direct File URL / Path Traversal Exposure** — Uploaded files placed under static web directories or saved using attacker-controlled filenames (`../../`). | Private Storage (G1) | Store uploads outside any public/static directory using server-generated UUID `storage_key`; never expose raw paths or static mounts; validate/sanitize download headers. | Phase 5 |
| **T-06** | **MIME Sniffing / Stored XSS via Document Preview** — Malicious HTML/SVG uploaded and rendered inline executes scripts under application origin. | User Sessions, Browser Origin (G1) | Enforce `X-Content-Type-Options: nosniff`, restrict/validate allowed MIME types, serve previews with safe headers/CSP or sandboxed rendering. | Phase 5, 7 |
| **T-07** | **Session Hijacking, Fixation, or CSRF** — Stolen cookies via JS, session fixation across login, or cross-site state-changing requests. | Sessions, Accounts (G1) | `HttpOnly` + `SameSite` + `Secure` (HTTPS) cookies, session regeneration on login, strict CORS origin allowlist, CSRF protection strategy for cookie-auth endpoints. | Phase 3, 4 |
| **T-08** | **Credential Brute Force & Enumeration** — Automated password guessing or user enumeration via signup/login error messages. | User Accounts (G1) | `bcrypt` password hashing, rate limiting on auth endpoints, generic login failure messages (`Invalid credentials`). | Phase 4 |
| **T-09** | **Audit Log Deletion via Cascade** — Deleting a document or user cascades and erases historical audit records. | Audit Trail (G5) | Do not use `ON DELETE CASCADE` on `audit_logs` foreign keys; keep actor/document IDs nullable with immutable snapshot columns (`actor_email_snapshot`, `document_title_snapshot`). | Phase 2, 8 |
| **T-10** | **Audit Chain Race Conditions & Silent Tampering** — Concurrent requests create forked/broken hash chains, or rows are modified/deleted. | Audit Integrity (G5) | Serialize appends with `SELECT ... FOR UPDATE` on `audit_chain_state`; link `previous_hash` -> `entry_hash` via SHA-256; block app-role `UPDATE`/`DELETE` via DB triggers and least-privilege DB roles; provide verification check. | Phase 2, 8 |

---

## 3. Limits of Database-Level Tamper Protection

While `audit_logs` and `audit_chain_state` provide strong **tamper-evidence** and **application-layer append-only enforcement**, database-level controls have inherent boundaries that must be acknowledged honestly:

1. **PostgreSQL Superuser / Host Root Compromise:** A user with `postgres` superuser privileges or root access on the host OS can disable `BEFORE UPDATE OR DELETE` triggers, truncate `audit_logs`, and recompute a consistent SHA-256 hash chain in `audit_logs` and `audit_chain_state`.
2. **Database Backup Rollback:** If an attacker with infrastructure access restores an older database snapshot, the restored chain will remain internally valid up to that snapshot time, hiding events after the snapshot.
3. **Architectural Mitigations:**
   - Run the Node.js backend as the least-privilege role `trustvault_app`, which holds **`SELECT` only** on `audit_logs` and `audit_chain_state` (zero `INSERT`, `UPDATE`, `DELETE`, `TRUNCATE`, `REFERENCES`, or `TRIGGER` table privileges). `trustvault_app` does not own protected tables or schema `public`, has no `CREATE` privilege on that schema, and cannot alter or drop protected objects because it does not own them or hold elevated privileges.
   - Route all audit writes exclusively through `SECURITY DEFINER` `public.append_audit_log()` (`SET search_path = pg_catalog, pg_temp`), owned by isolated `NOLOGIN`/`NOSUPERUSER` role `trustvault_audit_owner` on self-hosted PostgreSQL (`security_roles.sql`) or by the managed DBA/owner role on non-superuser managed PostgreSQL (`security_roles_managed.sql`, where Neon DBA credential compromise can bypass in-DB guards even while runtime `trustvault_app` retains strict `SELECT`-only isolation).
   - Document that achieving tamper-**resistance** against a rogue DBA or managed database platform administrator requires external append-only storage (WORM log shipping, off-host syslog/SIEM, or external cryptographic anchoring), which sits beyond a single PostgreSQL instance.

---

## 4. Phase 2 Database Design Refinements

- **Raw Session Token Exposure in DB Mitigated:** `sessions.session_token_hash` stores only a 64-char SHA-256 hex digest (`chk_sessions_token_hash_hex`), preventing passive DB read compromises from yielding live session cookies.
- **Plaintext Password Storage Guard:** `users.password_hash` enforces bcrypt modular crypt format (`chk_users_password_bcrypt`) and `users.email` enforces normalized lowercase trimmed uniqueness (`chk_users_email_normalized`).
- **Hash-Chain Breakage via `ON DELETE SET NULL` Avoided:** `audit_logs` omits both `ON DELETE CASCADE` and `ON DELETE SET NULL` foreign key actions on `actor_user_id`, `document_id`, and `target_user_id`, ensuring deleting users or documents neither triggers `BEFORE UPDATE` failures nor invalidates `entry_hash` via silent `NULL` mutations.
- **Chain Head Rollback & `TRUNCATE` Blocked (Database Layer):** `enforce_audit_logs_append_only` and `guard_audit_chain_state` block `UPDATE`, `DELETE`, and `TRUNCATE` on `audit_logs`, block `DELETE`/`TRUNCATE`/genesis mutation on `audit_chain_state`, and require strict `+1` monotonic sequence increments.
- **Least-Privilege Runtime Role & Isolated Append Owner:** `backend/src/db/security_roles.sql` restricts `trustvault_app` to `SELECT`-only on `audit_logs` and `audit_chain_state` (zero `INSERT`/`UPDATE`/`DELETE`/`TRUNCATE` privileges) and `SELECT, INSERT, UPDATE`-only on `document_permissions` (zero `DELETE`/`TRUNCATE` privileges). All audit writes occur exclusively through `public.append_audit_log()` (`SECURITY DEFINER`, `SET search_path = pg_catalog, pg_temp`), owned by a `NOLOGIN`, `NOSUPERUSER` role (`trustvault_audit_owner`) holding minimal privileges solely on `audit_logs` and `audit_chain_state`.
- **Direct Chain-State Manipulation & Hash Mismatch Mitigated:** `guard_audit_chain_state()` requires any chain-head update to match an existing row in `audit_logs`; `enforce_audit_logs_append_only()` validates `entry_hash` via `compute_audit_entry_hash()`; `canonical_jsonb()`, `host(ip_address)`, and DB-generated UTC microsecond `created_at` eliminate pre/post-insert hash drift.
- **Permission History Immutability & Deletion Prevention:** `guard_document_permissions_history()` blocks in-place mutation of `can_view`/`can_download` and blocks edits to historical rows, forcing permission changes to supersede the prior grant (`is_active = FALSE, revoke_reason = 'superseded'`), while revoking `DELETE`/`TRUNCATE` on `document_permissions` from `trustvault_app` prevents erasing grant/revocation history directly.
- **Accidental Audit Rollback Guard:** `004_rollback_audit_logs_and_chain_state.sql` aborts by default unless `trustvault.confirm_dev_audit_drop = 'YES_DROP_DEV_AUDIT'` is explicitly set in the session.
- **Orphaned Disk File Prevention:** `documents.owner_id` uses `ON DELETE RESTRICT` so user deletion cannot silently leave unreferenced private files on disk.
- **Schema vs. Backend Boundary Recognized:** Database constraints cannot identify HTTP callers, enforce `verifyDocumentAccess()`, or guarantee all endpoints call `append_audit_log()`; these remain mandatory backend responsibilities in Phases 3–8. Same-database hash chains remain bounded against a compromised PostgreSQL superuser or OS root.
- **Database Verification Summary (PostgreSQL 19):** Schema migration (`001`–`004` + `security_roles.sql`), least-privilege ACL/role isolation (`DB-26`–`DB-29`, `DB-22`), immutable permission history guards (`DB-12`–`DB-14`), concurrent hash-chain parity (`DB-18`), post-deletion audit retention (`DB-19`), and hash-chain tamper detection (`DB-23`) all verified cleanly. In `Check 16`, `append_audit_log()` and `verify_audit_chain()` exclude `PUBLIC EXECUTE` as designed, while default `PUBLIC EXECUTE` remains on helper/trigger functions (harmless since trigger functions cannot be invoked directly and `PUBLIC` lacks schema `USAGE`). Runtime `G1`–`G5` enforcement is implemented and verified across backend Express routes and PostgreSQL 19 integration tests.

---

## 5. Verification Highlights

- **Privilege Isolation:** Unprivileged roles without explicit `GRANT EXECUTE` are denied execution (`42501`) on `public.append_audit_log()` and `public.verify_audit_chain()`; `trustvault_app` cannot `SET ROLE trustvault_audit_owner` or issue direct `INSERT`/`UPDATE`/`DELETE`/`TRUNCATE` against `audit_logs` or `audit_chain_state`.
- **Tamper Detection:** `public.verify_audit_chain()` detects forged `entry_hash`, broken `previous_hash` links, and `audit_chain_state` tail mismatches cleanly across sequential audit rows.
