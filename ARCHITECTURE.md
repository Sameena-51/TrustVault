# TrustVault — System Architecture

**Project:** TrustVault — Secure Document Sharing System
**Status:** Architecture implemented across Phases 1–10 (Backend + PostgreSQL + React Frontend + `$0` Vercel/Render/Neon/B2 adapters; auth, same-origin session cookies, and audit-chain integrity verification verified live; final document/permission DB grants pending execution on Neon `trustvault_db`)

> **Design Note:** Every requirement in this architecture enforces server-side fail-closed authorization, private-by-default document storage, immutable permission history, and transactional append-only SHA-256 audit logging in PostgreSQL (`trustvault_db`).

---

## 1. Architectural Goals & Principles

TrustVault is designed as a security-first, private-by-default document sharing platform. Every architectural choice enforces fail-closed server-side authorization, complete auditability, and strict separation between private file storage and web-accessible assets.

Core engineering principles:
- **Zero-trust client boundary:** The React frontend is an untrusted presentation layer. Every protected action is authenticated and authorized on the Express backend against PostgreSQL state.
- **Private-by-default storage:** Uploaded documents reside outside any public/static web directory and have no public URLs. All reads and downloads stream through authorized API endpoints.
- **Immediate consistency for access control:** Permission grants and revocations take effect immediately because every view/download/manage request verifies current database state inside a transaction-safe read/check flow rather than relying on cached client claims or long-lived stateless tokens.
- **Tamper-evident accountability:** Security-relevant events (`login`, `upload`, `share`, `revoke`, `view`, `download`, plus failed/denied attempts where appropriate) are recorded in an append-only, hash-linked PostgreSQL audit log that survives deletion of related application records.

---

## 2. Technology Stack

| Layer | Technology | Purpose |
| :--- | :--- | :--- |
| Frontend | React 19, Vite 6, React Router 7, CSS Design Tokens, Lucide | Enterprise cybersecurity dashboard UI |
| Backend | Node.js, Express.js | Modular REST API, auth, authorization, file streaming, audit chain |
| Database | PostgreSQL (`trustvault_db`) | Relational data, server-side sessions, permissions, hash-linked audit logs |
| Authentication | `bcrypt`, server-side PostgreSQL sessions, `HttpOnly` cookies | Password hashing and stateful session management (`SameSite` + `Secure` in HTTPS) |
| File Handling | `multer`, Node `fs` streaming | Multipart upload processing into private storage outside public root |
| Version Control | Git and GitHub | Genuine incremental commit history across development phases |

---

## 3. Official Functional Requirements Mapping

1. **User signup and login** — Account registration with validated inputs, `bcrypt`-hashed passwords, and credential verification.
2. **Secure server-side session management** — Session records stored in PostgreSQL `sessions` table, referenced by opaque session cookie (`HttpOnly`, `SameSite`, `Secure` when served over HTTPS), with expiration and logout invalidation.
3. **Private-by-default document uploads** — `multer` processes uploads into a private server directory (`storage/private/` or configured absolute path outside public root); newly uploaded documents are accessible only to their owner.
4. **Document ownership** — Every document has an immutable `owner_id` (unless explicit lifecycle deletion occurs) granting sole management rights.
5. **Sharing specific documents with specific registered users** — Owner can grant access to targeted existing users identified by registered account (never public links or anonymous shares).
6. **Separate view and download permissions** — Fine-grained permission flags/levels (`can_view`, `can_download`, or explicit permission model ensuring download cannot be invoked with view-only access).
7. **Immediate access revocation** — Owner revokes a user's access (or specific permission); subsequent in-flight or new requests from that user fail immediately with `403 Forbidden`.
8. **Server-side authorization on every protected request** — Centralized authorization middleware and `DocumentAccessService` verify session identity, ownership, and active permission on every protected route.
9. **Audit records for login, upload, share, revoke, view, and download** — Structured event logging capturing actor, action, target document/subject, outcome, timestamp, request metadata, and cryptographic chain links.
10. **Owner/admin access to permitted audit records** — Scoped audit query endpoints ensuring owners see audit events for documents they own (and authorized admin role if configured, without leaking unrelated private documents' sensitive details).
11. **Append-only, tamper-evident audit history** — Hash-chained `audit_logs` paired with `audit_chain_state`, preserving audit entries even when documents or permissions are deleted, with an integrity verification endpoint/service.
12. **Dashboard showing owned and shared documents** — Unified workspace presenting owned documents, documents shared with the current user, permission badges, and quick security status.

---

## 4. Mandatory Security Guarantees (G1–G5)

| Guarantee | Name | Architectural Enforcement | Verification Strategy |
| :--- | :--- | :--- | :--- |
| **G1** | No unauthorized access | Session middleware rejects unauthenticated callers (`401`); `DocumentAccessService.verifyDocumentAccess()` rejects non-owners without matching active permission (`403`); private file directory is never statically served. | Automated integration tests attempting unauthenticated access, cross-user IDOR on metadata/view/download/audit, and direct path access. |
| **G2** | Immediate revocation | No permission claims are embedded in client tokens; `verifyDocumentAccess()` queries PostgreSQL `document_permissions` on every request; `revokeDocumentPermission()` updates/removes permission atomically in DB. | Automated test: grant access -> verify access succeeds -> revoke access -> immediately retry view/download with same active session -> assert `403`. |
| **G3** | View/download permission enforcement | Separate `/view` and `/download` endpoints and permission checks (`requestedPermission`). View-only grants allow inline preview without attachment download privilege; download requires explicit download permission. | Automated test: grant view-only -> assert view succeeds (`200`) and download fails (`403`); grant download -> assert download succeeds (`200`). |
| **G4** | Owner-only document management and sharing controls | Share, revoke, update metadata, and delete routes require `document.owner_id === currentUser.id` via owner-check guard; recipients (even with view+download) cannot share, revoke, or delete. | Automated test: recipient with view+download attempts share/revoke/delete -> assert `403` and verify permissions remain unchanged. |
| **G5** | Complete, append-only, tamper-evident audit trail | Transactional audit insertion serialized via `audit_chain_state` row lock (`SELECT ... FOR UPDATE`), SHA-256 hash chaining (`previous_hash` + canonical payload -> `entry_hash`), nullable/preserved references so deleting documents/permissions does not cascade-delete audit rows, DB-level `UPDATE`/`DELETE` guards (triggers/privileges), and chain verification routine. | Automated tests verifying audit rows exist for `login`, `upload`, `share`, `revoke`, `view`, `download`; verifying hash chain passes after normal operations; verifying chain verification detects simulated tampering and survives document deletion. |

---

## 5. Repository Module Structure

```text
TrustVault/
├── .gitignore
├── README.md
├── ARCHITECTURE.md
├── DATABASE.md
├── ROADMAP.md
├── THREATS.md
├── backend/
│   ├── src/
│   │   ├── config/          # Fail-closed env validation & security constants
│   │   ├── db/
│   │   │   ├── migrations/              # Ordered SQL migrations for trustvault_db (001–004)
│   │   │   ├── rollbacks/               # Dev-only rollback scripts (004–001)
│   │   │   ├── security_roles.sql       # Self-hosted PostgreSQL least-privilege & audit-owner hardening
│   │   │   ├── security_roles_managed.sql # Managed non-superuser PostgreSQL (Neon Free) hardening
│   │   │   └── pool.js                  # PostgreSQL pool and transaction helpers
│   │   ├── middleware/      # requireAuth, csrfProtection, rateLimiter, security, errorHandler, requestLogger
│   │   ├── repositories/    # Parameterized PostgreSQL repositories (auth, document, permission, audit)
│   │   ├── routes/          # auth, documents, permissions, audit, health routes
│   │   ├── services/        # StorageService, SessionService, DocumentAccessService, AuditChainService, etc.
│   │   ├── utils/           # fileValidation, logger, appError
│   │   ├── app.js           # Express app composition
│   │   └── server.js        # Process bootstrap & graceful shutdown
│   ├── storage/
│   │   └── private/         # Git-ignored private uploaded files (never served statically)
│   └── tests/               # Offline unit & HTTP contract suites
└── frontend/
    └── src/
        ├── components/      # Modals, PasswordField, layout shell, permission badges, feedback states
        ├── context/         # AuthContext & ToastContext
        ├── hooks/           # Transfer & accessible modal focus-trap hooks
        ├── pages/           # 10 authenticated & public screens
        ├── services/        # Credentialed apiClient with CSRF injection & XHR upload
        ├── styles/          # tokens.css & app.css (Deep Navy / Indigo / Violet theme)
        ├── tests/           # Vitest unit & component tests
        └── utils/           # Validation mirrors & display/filename formatters
```

---

## 6. Database Architecture (`trustvault_db`)

### 6.1 Core Tables

All primary keys use `UUID` (`gen_random_uuid()` via `pgcrypto` or application-supplied UUIDv4, verified in Phase 2 migration design). All table and column names strictly use `snake_case`.

1. **`users`**
   - Purpose: Registered user accounts.
   - Key fields: `id (UUID PK)`, `email (UNIQUE, NOT NULL)`, `full_name`, `password_hash (bcrypt)`, `role` (`'user'` / `'admin'` if needed, default `'user'`), `created_at`, `updated_at`.
   - Indexes: Unique index on lowercase/normalized `email`.

2. **`sessions`**
   - Purpose: Server-side session persistence.
   - Key fields: `sid (VARCHAR/UUID PK or session token hash)`, `user_id (UUID FK -> users.id ON DELETE CASCADE)`, `sess (JSONB)` or structured session columns (`expires_at`, `ip_address`, `user_agent`, `created_at`).
   - Indexes: `user_id`, `expires_at` (for cleanup and revocation).

3. **`documents`**
   - Purpose: Private document metadata and storage reference.
   - Key fields: `id (UUID PK)`, `owner_id (UUID FK -> users.id)`, `title`, `original_filename`, `storage_key (UNIQUE, opaque UUID filename)`, `mime_type`, `size_bytes`, `sha256_checksum`, `created_at`, `updated_at`.
   - Indexes: `owner_id`, `created_at`.

4. **`document_permissions`**
   - Purpose: Explicit user-to-document sharing grants.
   - Key fields: `id (UUID PK)`, `document_id (UUID FK -> documents.id ON DELETE CASCADE)`, `grantee_user_id (UUID FK -> users.id ON DELETE CASCADE)`, `granted_by_user_id (UUID FK -> users.id)`, `can_view (BOOLEAN NOT NULL DEFAULT false)`, `can_download (BOOLEAN NOT NULL DEFAULT false)`, `created_at`, `updated_at`.
   - Constraints: `UNIQUE (document_id, grantee_user_id)`, check constraint ensuring `grantee_user_id <> granted_by_user_id` (or owner cannot grant to self redundantly) and at least one permission or explicit validation rules.
   - Indexes: `(document_id, grantee_user_id)`, `grantee_user_id`.

5. **`audit_logs`**
   - Purpose: Append-only, hash-linked security event ledger.
   - Key fields: `id (UUID PK)`, `sequence_number (BIGINT UNIQUE NOT NULL)`, `actor_user_id (UUID NULLABLE)`, `actor_email_snapshot`, `action` (`login`, `upload`, `share`, `revoke`, `view`, `download`, plus auth/denial events as defined in Phase 2/8), `document_id (UUID NULLABLE)`, `document_title_snapshot`, `target_user_id (UUID NULLABLE)`, `status` (`'success'` / `'denied'` / `'failure'`), `metadata (JSONB)`, `previous_hash (CHAR(64) NOT NULL)`, `entry_hash (CHAR(64) NOT NULL)`, `created_at (TIMESTAMPTZ NOT NULL)`.
   - **History Preservation Rule:** `actor_user_id`, `document_id`, and `target_user_id` MUST NOT use `ON DELETE CASCADE`. Deleting a document, permission, or user account must never remove historical rows from `audit_logs`. Instead, columns are nullable (with `ON DELETE SET NULL` or unlinked UUID references + immutable snapshot fields such as `document_title_snapshot` and `actor_email_snapshot`).
   - Indexes: `sequence_number`, `document_id`, `actor_user_id`, `action`, `created_at`.

6. **`audit_chain_state`**
   - Purpose: Singleton/keyed head pointer storing the latest committed `last_sequence_number` and `last_entry_hash` (`genesis` seed initially) so concurrent transactions serialize cleanly via `SELECT ... FOR UPDATE` when appending to `audit_logs`.

### 6.2 Tamper-Evident Audit Chain & Limits of Database-Level Protection

- **Mechanism:**
  1. Inside the same database transaction (or dedicated atomic audit transaction), the audit writer locks the active row in `audit_chain_state` (`FOR UPDATE`).
  2. It computes `sequence_number = last_sequence_number + 1`, sets `previous_hash = last_entry_hash`, builds a canonical JSON/string payload from immutable event fields (`sequence_number`, `timestamp`, `actor`, `action`, `document_id`, `target_user_id`, `status`, `metadata`, `previous_hash`), and computes `entry_hash = SHA-256(canonicalPayload)`.
  3. It inserts into `audit_logs` and updates `audit_chain_state`.
  4. Database triggers on `audit_logs` (and restricted DB role privileges) block `UPDATE` and `DELETE` statements from the application database user.
  5. Verification traverses `audit_logs` ordered by `sequence_number`, confirming contiguous sequence numbers (`1..N`), matching `previous_hash` links, recomputed `entry_hash` equality, and agreement with `audit_chain_state`.

- **Explicit Limits of Database-Level Tamper Protection:**
  - **Privileged DB/Host Compromise:** If an attacker obtains PostgreSQL superuser credentials (`postgres`) or root OS access to the database server, they can disable triggers, truncate/rewrite `audit_logs`, and recompute a valid-looking `audit_chain_state` and hash chain from scratch.
  - **Mitigation & Residual Risk:** Application-level DB roles follow least privilege (no superuser, no `TRIGGER`/`ALTER` rights, `SELECT`-only direct table privileges on `audit_logs` and `audit_chain_state`, with writes exclusively through `SECURITY DEFINER public.append_audit_log()`). True resistance against a compromised DB administrator requires external trust anchors (e.g., periodic off-host WORM log shipping, external cryptographic anchoring, or an HSM/KMS-backed keyed HMAC stored outside the database). This boundary is explicitly documented in `THREATS.md`.

---

## 7. Security & Request Flow Architecture

### 7.1 Authentication & Sessions
- Passwords hashed with `bcrypt` using an appropriate cost factor (`BCRYPT_SALT_ROUNDS >= 12`).
- Login uses constant-time `bcrypt.compare`, regenerates session ID on authentication to prevent session fixation, and sets cookie flags: `HttpOnly: true`, `SameSite: 'lax'` (or `'strict'` where compatible with SPA navigation), `Secure: true` in production HTTPS.
- Failed logins do not reveal whether an email exists.

### 7.2 Private File Storage & Delivery
- `multer` stores uploaded bytes into private disk storage under a generated UUID `storage_key` (never trusting client-supplied filenames for filesystem paths, preventing path traversal and overwrites).
- Maximum file size (`MAX_DOCUMENT_SIZE`) and allowed MIME/extension policies are enforced server-side.
- No `express.static` mount exposes the private storage directory.
- **View endpoint:** Checks `verifyDocumentAccess(userId, documentId, 'view')`, sets `X-Content-Type-Options: nosniff`, `Cache-Control: no-store`, and `Content-Disposition: inline` (for safe previewable types) while streaming from private storage.
- **Download endpoint:** Checks `verifyDocumentAccess(userId, documentId, 'download')`, sets `X-Content-Type-Options: nosniff`, `Cache-Control: no-store`, and `Content-Disposition: attachment; filename="..."` with sanitized filename.

### 7.3 Authorization & Immediate Revocation
- `DocumentAccessService.verifyDocumentAccess(requesterId, documentId, requestedPermission)` runs on every protected document operation:
  - Returns `404` or `403` carefully without leaking sensitive document contents to unauthorized users.
  - Grants full `view`, `download`, and `manage` to `document.owner_id === requesterId`.
  - For non-owners, checks `document_permissions` for `(document_id, grantee_user_id = requesterId)` and enforces `can_view` for `view` and `can_download` for `download`.
- `revokeDocumentPermission()` executes inside a transaction, deletes/updates the permission row immediately, and appends a `revoke` audit event.

---

## 8. UI Design Direction & Required Screens

**Visual Identity:**
- Enterprise cybersecurity aesthetic built on **Deep Navy** backgrounds/surfaces, **Indigo** primary actions/highlights, and **Violet** secondary accents.
- Crisp typography, generous consistent spacing, structured cards and data tables, responsive desktop & mobile navigation, subtle purposeful motion, and WCAG-friendly contrast/keyboard accessibility.
- UI built using custom CSS design tokens (`Deep Navy` surfaces, `Indigo` primary actions, `Violet` accents), `lucide-react` icons, crisp typography, responsive desktop/mobile drawer navigation, accessible `:focus-visible` outlines, keyboard modal focus trapping, and WCAG-friendly contrast.

**Required Screens (10):**
1. **Login** (`/login`)
2. **Signup** (`/signup`)
3. **Dashboard** (`/dashboard`) — Overview of owned documents, shared documents, permission counts, and recent activity.
4. **My Documents** (`/documents/owned`) — Owned files with upload CTA, sharing status, view/download, delete.
5. **Shared Documents** (`/documents/shared`) — Files shared with the user, showing exact granted permissions (`View`, `Download`, or `View-only`).
6. **Upload Document** (`/documents/upload`) — Drag-and-drop private upload with metadata and security notice.
7. **Document Details** (`/documents/:documentId`) — Metadata, integrity checksum, permission-gated inline preview and download actions.
8. **Sharing and Permissions** (`/documents/:documentId/sharing`) — Owner-only interface to search/select registered users, toggle `view` / `download` permissions, and immediately revoke access.
9. **Audit Logs** (`/audit-logs`) — Scoped audit trail viewer with filters (`action`, `document`, `date`), hash-chain integrity verification status indicator.
10. **User Settings** (`/settings`) — Account details, active session information, security posture summary.

---

## 9. Naming Conventions

Strict project-wide identifier rules:
- **JavaScript variables and functions:** `camelCase` — e.g., `documentOwnerId`, `requestedPermission`, `verifyDocumentAccess()`, `revokeDocumentPermission()`
- **Classes and React components:** `PascalCase` — e.g., `DocumentAccessService`, `AuditChainService`, `DocumentDetailsPage`
- **Constants:** `UPPER_SNAKE_CASE` — e.g., `MAX_DOCUMENT_SIZE`, `SESSION_COOKIE_NAME`, `AUDIT_GENESIS_HASH`
- **Database tables and columns:** `snake_case` — e.g., `document_permissions`, `grantee_user_id`, `audit_chain_state`, `previous_hash`
