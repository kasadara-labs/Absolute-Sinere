# Admin API contract - V1.1 changes

Additive changes to `docs/admin-api.md`. All UI text must be printable ASCII only (product rule: no characters that are not on a QWERTY keyboard - use `...`, `-`, `->`, straight quotes; no ellipsis/dash/arrow/check-mark glyphs or emoji).

## 1. Message dictionary (error, warning, success codes)

Code = severity letter + 4 digits: `E` error, `W` warning, `S` success, `I` info. Areas: 1xxx sign-in, 2xxx OAuth/OIDC, 3xxx SAML, 4xxx device/QR, 5xxx administration, 6xxx federation, 7xxx API keys, 9xxx system.

```ts
type MessageSeverity = 'Error' | 'Warning' | 'Success' | 'Info';
interface MessageInfo { code: string; severity: MessageSeverity; area: string; title: string; message: string; resolution?: string; httpStatus: number; }
// GET /api/admin/messages -> MessageInfo[]   (full dictionary incl. admin-only resolution guidance)
```

- **Every** non-2xx admin API response is `application/problem+json` with an extra `code` member, e.g. `{ title, status, code: "E5001", errors: {...} }`. Codes used by the API: E5001 validation, E5002 not found, E5003 forbidden, E5004 conflict, E5005 anti-forgery, E5006 last admin, E5007 built-in item, E9001 unexpected, E9002 rate limited, plus domain codes (E6004 federation test failed, ...).
- Success codes for UI toasts (client chooses): S5001 saved, S5002 created, S5003 deleted, S5004 enabled, S5005 disabled, S5006 secret created, S5007 revoked, S5008 key activated, S5009 key retired, S5010 copied, S5011 rotated, S5012 bulk created, S6001 federation test ok. Warnings: W5001 read-only, W5002 unsaved changes, W5003 shown once.
- `AuditEvent` gains `code?: string`; `GET /audit?code=E2008` filters by code.
- End-user pages show the code prominently (`/error?code=E1004`); users report only the code.

## 2. User types

```ts
type UserType = 'IdpUser' | 'AppUser';   // IdP users administer/operate the identity platform; app users sign in to applications
interface UserSummary { ...; userType: UserType; }
// GET /users?type=IdpUser|AppUser&q&status&page&pageSize
// POST /users/{id}/type { userType: UserType } -> UserSummary
//   Changing an IdP user to an app user removes their platform role assignments (E5006 if they are the last active admin).
// Platform roles (platform.admin / platform.auditor) can only be assigned to IdP users (E5001 with errors.principalId).
// Only IdP users with a platform role can open the admin portal.
interface FederationProviderInfo { ...; provisionUserType: UserType; }      // type for users created on first sign-in (default AppUser)
interface FederationProviderUpsert { ...; provisionUserType: UserType; }
interface Dashboard { ...; idpUsers: number; appUsers: number; }
```

## 3. Permissions at scale

```ts
// GET /permissions?applicationId&q  (unchanged shape; may return hundreds)
// POST /permissions/bulk { applicationId: string; names: string[]; description?: string } -> { created: PermissionInfo[]; skipped: string[] }
//   max 1000 names, each 1-200 chars [A-Za-z0-9._:-]; existing names are skipped, not errors.
// Convention (UI guidance): "resource:action" or "resource.action" - the UI groups by the part before the first ':' or '.'.
```

## 4. Token encryption (JWE) per application

Algorithms (fixed, advertised in discovery): key management `RSA-OAEP`, content encryption `A256CBC-HS512`. Keys: RSA public key, 2048 bits or more, supplied as JWK JSON, PEM `PUBLIC KEY`, or PEM/base64 X.509 certificate. The server normalises to a JWK.

```ts
interface EncryptionKeyInfo { kty: 'RSA'; kid?: string; keySize: number; thumbprint: string; }
// OIDC clients - ID token encryption (nested JWS-in-JWE):
interface ClientDetail { ...; idTokenEncryptionEnabled: boolean; idTokenEncryptionKeyInfo?: EncryptionKeyInfo; }
interface ClientUpsert { ...; idTokenEncryptionEnabled: boolean; idTokenEncryptionKey?: string /* omit = keep existing */; }
// API applications (kind 'Api') - access token encryption for that API's audience:
interface ApplicationInfo { ...; accessTokenEncryptionEnabled: boolean; accessTokenEncryptionKeyInfo?: EncryptionKeyInfo; }
interface ApplicationUpsert { ...; accessTokenEncryptionEnabled: boolean; accessTokenEncryptionKey?: string /* omit = keep existing */; }
// GET /settings adds: jwe: { keyManagement: 'RSA-OAEP'; contentEncryption: 'A256CBC-HS512' }
```
Enabling requires a key (E5001 with errors.idTokenEncryptionKey / errors.accessTokenEncryptionKey). Encrypted access tokens are readable only by that API (they are not accepted by /connect/userinfo).

## 5. SAML metadata download

`GET /saml/metadata?download=1` returns the same signed XML with `Content-Disposition: attachment; filename="idp-metadata.xml"`. `GET /api/admin/saml/idp` adds `downloadUrl`.

## Email delivery (2026-12-06)

- `GET /api/admin/me` adds `emailEnabled`.
- `POST /users/{id}/invite` accepts an optional body `{ "delivery": "email" | "link" }`; `POST /users/{id}/password-reset` (mode `link`) accepts `delivery` too. Default is `email` when email is configured. An emailed response is `{ "emailed": true, "expiresAt", "code": "S5019" }` with no `url`; otherwise `{ "url", "expiresAt", "code" }` as before (also when the user has no email address).
- `POST /users` (mode `invite`) accepts `delivery`; the response adds `inviteEmailed`, and `inviteUrl` is null when emailed.
- `POST /users/import` accepts `delivery`; result rows add `emailed`.
- Invite and password reset for another holder of a platform role return 400 `E5007`.
- `GET /users?q=` longer than 200 characters returns 400 `E5001`.

## User management (2026-11-21)

| Method | Path | Body / query | Result |
|---|---|---|---|
| POST | `/users` | `{ username, email?, displayName?, givenName?, familyName?, userType, mode: invite or password or none, password?, roleIds? }` | 201 `{ user, inviteUrl?, inviteExpiresAt? }` |
| PUT | `/users/{id}` | `{ username, email?, displayName?, givenName?, familyName? }` (local users) | user |
| POST | `/users/{id}/invite` | - | `{ url, expiresAt, code: S5013 }` |
| POST | `/users/{id}/password-reset` | `{ mode: link }` or `{ mode: temporary, password }` | `{ url, expiresAt, code: S5014 }` or `{ mustChangePassword: true }` |
| POST | `/users/{id}/lock` | `{ reason? }` | user |
| POST | `/users/{id}/unlock` | - | user |
| GET | `/users/{id}/access?applicationId=` | - | `{ roles, permissions: [{ id, name, description, inheritedFrom, override, effective }] }` |
| PUT | `/users/{id}/permission-overrides` | `{ applicationId, overrides: [{ permissionId, effect: Allow or Deny or null, reason? }] }` | access (as above) |
| GET | `/users/{id}/permission-overrides` | - | all exceptions of the user |
| POST | `/users/import` | `{ csv, dryRun, sendInvites }` (max 2 MB) | `{ total, valid, created, skipped, errors, rows: [{ row, username, status, message, inviteUrl? }] }` |
| GET | `/users/import/template` | - | CSV template |

`GET /users/{id}` additionally returns `locked, lockedAt, lockReason, lockoutEnd, mustChangePassword, passwordChangedAt, hasPassword, pendingInviteExpiresAt, emailVerified, givenName, familyName, createdBy`; list rows include `locked`.

New message codes: E1009 link invalid, E1010 password policy, E1011 current password wrong, W1002 password change required, S1003 password changed, S1004 password set, S5013-S5018, E5008 import has errors, E5009 not a local account, W5004 link is a secret.
