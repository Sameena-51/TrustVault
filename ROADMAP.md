# TrustVault — Master Development Roadmap

**Project:** TrustVault — Secure Document Sharing System
**Database:** `trustvault_db`
**Mandatory Guarantees:** G1 (No unauthorized access), G2 (Immediate revocation), G3 (View/download enforcement), G4 (Owner-only management & sharing), G5 (Complete, append-only, tamper-evident audit trail)

---

## Phase Execution Protocol

Every phase (1–10) follows a strict 9-step engineering loop:
1. Review relevant official requirements (1–12).
2. Identify security implications and update `THREATS.md`.
3. Design before implementation.
4. Implement **only** the current phase.
5. Review generated code and naming conventions (`camelCase`, `PascalCase`, `UPPER_SNAKE_CASE`, `snake_case`).
6. Run relevant tests (never fabricate results).
7. Fix identified mistakes.
8. Report completed work and remaining risks.
9. Stop and wait for approval before starting the next phase.

---

## Phase Breakdown

### Phase 1 — Planning and Architecture *(Completed)*
- **Objective:** Finalize system architecture, security guarantees mapping, threat baseline, and phased delivery plan.
- **Requirements Covered:** Planning baseline for Requirements 1–12 and Guarantees G1–G5.
- **Deliverables:**
  - `ARCHITECTURE.md`
  - `ROADMAP.md`
  - `THREATS.md`
- **Exit Gate:** Architecture and security specifications finalized before implementation.

### Phase 2 — Database Design and Migrations *(Completed & Verified)*
- **Objective:** Design and verify SQL schema, triggers, least-privilege roles, and ordered migrations for `trustvault_db`.
- **Requirements Covered:** Foundations for Requirements 2, 3, 4, 5, 6, 7, 9, 11.
- **Guarantees Addressed:** G1, G2, G3, G4, G5.
- **Deliverables:**
  - Ordered migration SQL files for `users`, `sessions`, `documents`, `document_permissions`, `audit_logs`, `audit_chain_state`, plus `security_roles.sql`.
  - UUID primary keys, foreign keys, unique constraints, check constraints, and indexes.
  - Non-cascading audit preservation design and DB-level `UPDATE`/`DELETE`/`TRUNCATE` protection triggers on `audit_logs`.
- **Exit Gate:** Migrations apply cleanly to PostgreSQL 19, constraints and audit immutability triggers pass (`DB-01`–`DB-29`), and role-isolation checks succeed.

### Phase 3 — Backend Foundation
- **Objective:** Establish modular Express.js server, configuration validation, PostgreSQL connection/transaction helpers, error handling, and security middleware.
- **Requirements Covered:** Infrastructure for Requirement 8.
- **Deliverables:**
  - `backend/package.json`, `src/config/`, `src/db/pool.js`, `src/app.js`, `src/server.js`.
  - Security headers (`helmet`), strict CORS configuration for frontend origin with credentials, structured JSON logging (redacting secrets/cookies), health check endpoint.
- **Exit Gate:** Server boots cleanly with validated config, DB health check passes, baseline tests pass.

### Phase 4 — Authentication and Sessions
- **Objective:** Implement user signup, login, logout, current-user endpoint, `bcrypt` hashing, and PostgreSQL-backed server-side sessions.
- **Requirements Covered:** Requirements 1, 2, 8, 9 (`login` audit hook / integration prep).
- **Guarantees Addressed:** G1.
- **Deliverables:**
  - `auth` module (`signup`, `login`, `logout`, `me`).
  - Session store integration with `sessions` table and `HttpOnly`, `SameSite`, `Secure` cookie configuration.
  - Auth guard middleware (`requireAuth`).
  - Rate limiting on auth endpoints and session regeneration on login.
- **Exit Gate:** Automated tests verify signup, login, cookie flags, session persistence, logout invalidation, and rejection of unauthenticated requests.

### Phase 5 — Private Document Upload
- **Objective:** Implement private-by-default document uploads via `multer` into non-public storage with ownership binding.
- **Requirements Covered:** Requirements 3, 4, 8, 9 (`upload` audit hook).
- **Guarantees Addressed:** G1, G4.
- **Deliverables:**
  - `StorageService` storing files under `storage/private/` with UUID `storage_key` and SHA-256 checksum.
  - `documents` upload, list-owned, metadata, and owner-only delete endpoints.
  - Strict file size (`MAX_DOCUMENT_SIZE`), MIME/type validation, and path-traversal protection.
- **Exit Gate:** Automated tests confirm files are stored outside public paths, cannot be fetched directly via static URLs, and belong strictly to uploader.

### Phase 6 — Sharing and Permissions
- **Objective:** Implement owner-controlled document sharing with specific registered users and granular `view` / `download` permissions.
- **Requirements Covered:** Requirements 5, 6, 8, 9 (`share` audit hook), 12 (data support).
- **Guarantees Addressed:** G3, G4.
- **Deliverables:**
  - `permissions` module (`shareDocument`, `updateDocumentPermission`, `listDocumentPermissions`, `listSharedWithMe`).
  - Registered user lookup endpoint (privacy-safe).
  - Owner-only guards on all sharing mutations.
- **Exit Gate:** Automated tests verify owner can share with specific users with distinct `view`/`download` flags, and non-owners receive `403` on sharing endpoints.

### Phase 7 — Authorization and Immediate Revocation
- **Objective:** Enforce centralized server-side authorization (`DocumentAccessService`) across view, download, metadata, and management routes, plus immediate revocation.
- **Requirements Covered:** Requirements 6, 7, 8, 9 (`revoke`, `view`, `download` hooks).
- **Guarantees Addressed:** G1, G2, G3, G4.
- **Deliverables:**
  - `DocumentAccessService.verifyDocumentAccess()`.
  - `revokeDocumentPermission()` with transactional DB removal.
  - Permission-gated `/view` (`inline`, `can_view`) and `/download` (`attachment`, `can_download`) streaming endpoints.
- **Exit Gate:** Automated tests prove immediate revocation (active session loses access instantaneously after revoke) and strict view-vs-download enforcement.

### Phase 8 — Tamper-evident Audit Trail
- **Objective:** Complete transactional hash-linked `audit_logs` + `audit_chain_state` integration across all required actions and build verification + scoped audit query APIs.
- **Requirements Covered:** Requirements 9, 10, 11.
- **Guarantees Addressed:** G5.
- **Deliverables:**
  - `AuditChainService` with `SELECT ... FOR UPDATE` serialization on `audit_chain_state`, SHA-256 hash linking, and canonical payload serialization.
  - Full integration for `login`, `upload`, `share`, `revoke`, `view`, and `download`.
  - Owner/admin-scoped `GET /api/audit-logs` and `GET /api/audit-logs/verify` integrity check endpoint.
- **Exit Gate:** Automated tests confirm all 6 event types are logged, chain verification passes, document deletion preserves audit records, and simulated tampering invalidates verification.

### Phase 9 — Frontend and Integration *(Implemented & Integration Verified)*
- **Objective:** Build the Deep Navy / Indigo / Violet enterprise cybersecurity dashboard in React and Vite, integrating all 10 required screens.
- **Requirements Covered:** Requirements 1–12 (end-to-end user experience).
- **Deliverables:**
  - All 10 screens: Login, Signup, Dashboard, My Documents, Shared Documents, Upload Document, Document Details, Sharing and Permissions, Audit Logs, User Settings.
  - Credentialed API client, CSRF/error handling, responsive desktop/mobile layout, accessible controls, permission-aware UI states (never relied upon as security boundary).
- **Exit Gate:** Frontend tests and production build pass; real Chromium + Express + PostgreSQL 19 E2E workflows and live G1–G5 checks pass cleanly.

### Phase 10 — Public Documentation, Deployment Hardening & Release Readiness *(In Progress)*
- **Objective:** Finalize public documentation, parameterize cloud deployment configuration where required, verify production hosting readiness, and perform final release checks.
- **Requirements Covered:** Verification of Requirements 1–12 and Mandatory Security Guarantees G1–G5 in deployment environments.
- **Deliverables:**
  - Finalized `README.md`, `ARCHITECTURE.md`, `DATABASE.md`, `THREATS.md`, `.gitignore`, `.env.example`, `vercel.json`, `frontend/vercel.json`, `security_roles_managed.sql`, and private Backblaze B2 S3 storage driver.
  - Same-origin `/api/:path*` proxy (`SameSite=Lax`) preserving first-party cookies across standard and Incognito browsers.
- **Exit Gate:** All offline backend (`116/116`), backend syntax (`52/52`), frontend Vitest (`20/20`), and Vite build checks pass cleanly; live production auth/cookie/health/audit-verify checks pass on `https://trust-dgsh.vercel.app/`, while live document upload/listing/sharing/audit-log queries await final `trustvault_app` least-privilege `GRANT` execution (`public.documents`, `public.document_permissions`) on Neon `trustvault_db`.
