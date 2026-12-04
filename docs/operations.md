# Operations guide

## Configuration (`Sinere` section; environment variables use `Sinere__Key`)

| Key | Required | Notes |
|---|---|---|
| `ConnectionStrings:Sinere` | yes | SQL Server. Windows auth: `Server=...;Database=...;Integrated Security=true;TrustServerCertificate=false` (use a trusted certificate in production). |
| `Sinere:Issuer` | yes | Public HTTPS base URL, no trailing slash. Changing it invalidates all issued tokens and federation callback registrations. |
| `Sinere:Pepper` | yes | Base64, >= 32 random bytes. HMAC key for every stored verifier (client secrets, codes, refresh tokens, API keys). **Never rotate without re-issuing all credentials.** Store in a secret store / environment, never in source. |
| `Sinere:AutoMigrate` | no | `true` applies EF migrations at startup. Recommended `false` in production; run `AbsoluteSinere.Server migrate` during deployment. |
| `Sinere:DataProtectionCertificateThumbprint` | **yes in production** (or DPAPI) | Thumbprint of a certificate in `LocalMachine\My` used to encrypt the Data Protection key ring (which protects signing keys and federation secrets). Use the same certificate on every instance. Startup fails outside Development without key-ring protection. |
| `Sinere:DataProtectionCertificatePath` + `Sinere:DataProtectionCertificatePassword` | alternative (recommended for Linux containers) | PFX file (mounted secret) used to encrypt the key ring. Supply the password from a secret store, never from source. On Linux the thumbprint option reads the CurrentUser store. |
| `Sinere:ProtectKeysWithDpapi` | alternative | Windows single-host only: encrypts the key ring with machine DPAPI. |
| `Sinere:AllowUnprotectedKeyRing` | no | Explicit opt-out of key-ring encryption (logs a warning on every start). A database backup alone then decrypts signing keys and federation secrets: do not use in production. |
| `Sinere:KnownProxies` | **yes outside Development** (or `NoReverseProxy`) | IPs of trusted reverse proxies (X-Forwarded-For/Proto). Startup fails outside Development when empty, unless `Sinere:NoReverseProxy=true`. |
| `Sinere:NoReverseProxy` | no | Declares that Kestrel terminates TLS directly (no proxy), satisfying the check above. |
| `Sinere:AllowPrivateNetworkOutbound` | no | `false` (default): every outbound call (SAML metadata import, federation discovery/token/JWKS) is refused when the connected IP is loopback, private, link-local, CGNAT, benchmark, NAT64/6to4 or multicast, and redirects are never followed. Set `true` only for an on-premises IdP on a private network. |
| `Sinere:HealthHost` | no | When set, `/health/*` answers only for this host name (bind an internal name/port for probes). Health endpoints are rate-limited either way. |
| `Sinere:AllowNonLocalDevelopment` | no | Development refuses to start with a non-loopback issuer unless this is `true` (prevents running a Development build on a reachable host). |
| `Sinere:RateLimitScale` | no | Test aid; clamped to 1..1000 and logs a warning when not 1. Leave unset in production. |
| `Sinere:LocalLoginMaxFailures` / `LocalLoginGlobalMaxFailures` / `LocalLoginLockoutSeconds` | no | 5 failures per (account, source network) throttle that source; 50 failures across all sources lock the account; both for 900 s. An attacker can no longer lock an administrator out from another network. Per-source counters are per instance; the account-wide counter is in SQL Server. |
| `Sinere:SessionCookieSameSite` | no | `Lax` (default). `None` only if iframe silent auth is unavoidable. |
| lifetimes | no | See `SinereOptions` (`AccessTokenLifetimeSeconds` = 600, `RefreshTokenLifetimeSeconds` = 30 days, `SessionIdleSeconds` = 2 h, ...). |

## First deployment

```powershell
dotnet publish src/AbsoluteSinere.Server -c Release -o publish
publish\AbsoluteSinere.Server.exe migrate
$env:SINERE_BOOTSTRAP_PASSWORD = '<at least 14 characters>'   # or omit to be prompted
publish\AbsoluteSinere.Server.exe bootstrap-admin --username admin
Remove-Item Env:SINERE_BOOTSTRAP_PASSWORD
```

Without `SINERE_BOOTSTRAP_PASSWORD` the password is read without echo. `bootstrap-admin` refuses to convert an existing federated (non-local) user into a local administrator unless `--force` is passed.

The bootstrap administrator is a **break-glass** local account. Configure federation (Entra ID / Okta) for everyday administrators, assign them `platform.admin`, and keep the local account sealed.

## Hosting

- **IIS:** install the ASP.NET Core 10 Hosting Bundle; the app pool identity needs DB access (Windows auth) and read access to the publish folder. Enable HTTPS only.
- **Containers:** see `Dockerfile` (Microsoft base images). Mount the Data Protection key ring via the database (default) and provide configuration via environment variables.
- **Scale-out:** all one-time state (codes, refresh tokens, device codes, QR challenges, replay cache, sessions, Data Protection keys) is in SQL Server and redeemed atomically, so multiple instances are supported. Short in-process caches converge within: clients/scopes 30 s, sessions 10 s, platform-role checks 10 s, API keys 30 s, signing keys 60 s.

## Keys and certificates

- JWT signing and SAML signing keys (RSA-3072) are generated on first start, encrypted with Data Protection, stored in `sinere.SigningKeys`.
- **Rotation:** Admin -> Keys -> *Create pending key* (it is published in JWKS / SAML metadata immediately) -> wait for relying-party caches (>= 24 h for SAML SPs that pin metadata) -> *Activate* (previous key becomes Retiring and stays published) -> after the longest token lifetime, *Retire* the old key.
- **Compromise:** create + activate a new key, retire the compromised key immediately (tokens signed with it stop validating), revoke sessions, notify SAML SPs to refresh metadata.
- **Backup:** back up the database **including** `sinere.DataProtectionKeys`; without the key ring, private keys, federation secrets and sessions cannot be decrypted. If DPAPI protection is enabled, also back up/restore on the same machine identity or use certificate protection.

## Federation outage and revocation (FE-08)

- If an upstream IdP is unavailable, users of that provider cannot start new sessions; existing local sessions and refresh tokens continue until expiry. Disable the provider to stop new attempts.
- Upstream account disablement is **not** pushed to the platform. Mitigate with short session lifetimes and by disabling the local user (Admin -> Users -> Disable revokes sessions and refresh tokens).

## Monitoring

- `/health/live` (process), `/health/ready` (database).
- Audit events: `sinere.AuditEvents` and Admin -> Sessions & audit. Notable events: `RefreshTokenReuseDetected`, `AuthorizationCodeReuseDetected`, `QrLoginSuspicious`, `LoginFailed`, `ApiKeyRejected`, `SamlRequestRejected`.
- Logs never contain secrets, tokens, codes or assertions; audit `Details` are bounded JSON summaries.

## Retention

`CleanupService` (every 5 minutes) deletes expired codes, transactions, replay entries, device/QR records (> 1 day), expired refresh-token families, sessions (> 30 days after expiry) and audit events older than `AuditRetentionDays` (365).

## White-label branding

Admin portal -> **Platform -> Branding** (requires `platform.admin`). Settings apply to every end-user page (sign-in, QR, device activation, sign-out, errors, SAML/OIDC post pages) and to the admin portal:

- Product name, sign-in headline/introduction/footer, security notice, help URL and support email.
- Primary, brand-surface and accent colours. Text colours on buttons, the sign-in panel and links are derived automatically to keep WCAG AA contrast; colours and font names are allowlisted (no CSS injection).
- Logo (PNG, JPEG, WebP or SVG <= 256 KB). Files are validated by content; SVGs with scripts, event handlers, external references or DTDs are rejected, and `/branding/logo` is served with a sandboxing CSP. The logo is also used as the favicon.
- Font family (must be installed on users' devices; no web fonts are downloaded).

Public endpoints: `/branding.css` (generated CSS variables), `/branding/logo`, `/api/branding`. Changes are immediate on the saving instance and propagate to other instances within 30 seconds. Technical identifiers visible to integrators use neutral names (SAML signing certificates: `CN=SAML Signing {kid}`; HTTP Basic realm `token`).

## User types

- **IdP users** administer and operate the identity platform. Only active IdP users can hold `platform.admin` / `platform.auditor` and open the admin portal.
- **App users** sign in to registered applications. They can never reach the admin portal, even with a stale role row.
- The bootstrap administrator is an IdP user. Federated users are created with the provider's `provisionUserType` (default: app user). Change a user's type in Admin > Users; converting to an app user removes platform roles (the last active administrator cannot be converted).

## Message codes

Every error, warning and success shown to users or administrators has a code: severity letter + 4 digits (`E` error, `W` warning, `S` success, `I` info; areas 1xxx sign-in, 2xxx OAuth/OIDC, 3xxx SAML, 4xxx device/QR, 5xxx administration, 6xxx federation, 7xxx API keys, 9xxx system). End users report only the code.

- Look a code up in Admin > Security > Message codes (title, message, resolution) or `GET /api/admin/messages`.
- Find occurrences: Admin > Audit log filtered by code (audit events store the code), or `GET /api/admin/audit?code=E2008`.
- Admin API errors are `application/problem+json` with a `code` member.
- Source of truth: `src/AbsoluteSinere.Server/Infrastructure/Messages.cs`.

## Token encryption (JWE) per application

- OIDC clients: enable "Encrypt ID tokens" and supply the client's RSA public key (JWK, PEM public key or X.509 certificate). ID tokens become nested JWTs (JWS inside JWE).
- API applications: enable "Encrypt access tokens" and supply the API's RSA public key. Access tokens whose single audience is that API are encrypted; only the API can read them, so they are not accepted at `/connect/userinfo`.
- Algorithms: key management `RSA-OAEP`, content encryption `A256CBC-HS512` (the combination supported by Microsoft.IdentityModel). Keys must be RSA 2048 bits or more; private keys are rejected.

## SAML metadata download

`/saml/metadata` serves the signed metadata; `/saml/metadata?download=1` downloads it as `idp-metadata.xml`.

## Text content rule

All user-facing text is printable ASCII (no characters that are not on a QWERTY keyboard). The test `TextContent_IsAsciiOnly` enforces this for the server and admin portal sources and for rendered pages.

## API keys

New keys have the form `idpk_{12-char prefix}_{secret}` so secret scanners can match them without false positives. Legacy `sk_` keys remain valid until rotated. Only callers holding a client-credentials token (subject equal to client_id) with `sinere.apikeys.introspect` may call `/api/apikeys/introspect`, and that scope can only be granted to confidential clients restricted to the client_credentials grant.

## User management (local accounts)

Local users sign in with a username and password on this identity provider. Federated users keep signing in through their provider; for them, password actions are refused (code E5009), while lock, roles and permission exceptions apply to every user.

| Task | Where | Notes |
|---|---|---|
| Create | Admin > Users > New user (wizard) | Password setup: **invite link** (recommended, valid `InviteLifetimeHours` = 72), **temporary password** (must be changed at first sign-in), or later. Roles can be assigned in the wizard. |
| Bulk import | Admin > Users > Import users | CSV columns: `username` (required), `email, displayName, givenName, familyName, userType, roles` (`Application name/role name;...`). Check first (dry run), then import. Existing usernames are skipped, invalid rows are reported, platform roles cannot be imported. Max `UserImportMaxRows` = 1000 rows. Optional invite link per user, downloadable once as CSV. |
| Invite | User page > Send invite | One-time link `/invite?token=...`. Issuing a new link cancels the previous one. |
| Reset password | User page > Reset link | One-time link `/reset-password?token=...`, valid `PasswordResetLifetimeMinutes` = 60. Using it signs the user out everywhere. |
| Temporary password | User page > Set temporary password | The user must choose a new password at the next sign-in before any session is created (encrypted 10-minute ticket cookie). |
| Change password | `/password/change` (link on `/account`) | Requires the current password; other sessions and all refresh tokens are revoked. |
| Lock / unlock | User page | Lock revokes all sessions and refresh tokens and refuses every sign-in method (password, federation, QR, device approval, token refresh) until unlocked. Unlock also clears a temporary failed-sign-in lockout. The last active administrator and your own account cannot be locked. |
| Edit profile | User page > Edit profile | Local users only (federated profiles are refreshed from the provider at each sign-in). Changing the email clears its verified flag. |

**Link delivery.** Links are shown to the administrator once, to send over a trusted channel. No email is sent: the product only uses Microsoft-maintained packages, and `System.Net.Mail.SmtpClient` is not recommended by Microsoft for new development. Only an HMAC verifier of each link is stored. Opening a link does not consume it (safe against mail scanners); setting the password does, atomically.

**Password policy** (NIST SP 800-63B): at least `PasswordMinLength` = 12 characters, at most 256, no composition rules, no common passwords, must not contain the username, name or email local part, at least 4 distinct characters. Hashing: ASP.NET Core Identity `PasswordHasher` (PBKDF2).

## Roles, permissions and user exceptions

Users inherit every permission of their active roles in an application. On the user page (Permissions), choose **Allow** to give a permission no role grants, or **Deny** to remove one even when a role grants it. Deny always wins. Exceptions are per user and permission, audited with an optional reason, and apply to tokens issued afterwards (access tokens already issued keep their claims until they expire). Platform access (`platform.admin`, `platform.auditor`) is controlled by platform roles only and cannot be overridden.
