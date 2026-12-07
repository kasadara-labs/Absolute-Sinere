# Security audit - V1.1 (2026-11-21)

Scope: whole product after V1.1 (protocol core, sessions, QR/device login, federation, SAML, admin API, branding, API keys, Angular admin portal, crypto/key management, configuration and deployment).
Method: three independent read-only audits (protocol/session core; admin surface; SPA/crypto/deployment), then every finding below was re-checked against the code by the lead reviewer. Items marked "verified by execution" were reproduced with a script. This is an internal review, not the independent assessment required before production.

Summary: no critical or high findings. 8 medium, 24 low, 10 informational. The protocol core is in good shape: atomic single-use artifacts, exact redirect/ACS matching, PKCE S256 everywhere, hardened SAML parsing, typ/alg/audience-checked tokens, nonce CSP, peppered HMAC verifiers. The weak spots are trust boundaries between identity providers, authentication-freshness reporting, outbound HTTP (SSRF), input canonicalisation, audit completeness, and deployment hardening.

## Medium

| ID | Finding | Location | Attack / impact | Fix |
|---|---|---|---|---|
| A-M1 | Cross-provider account takeover: external identities are linked on (issuer, subject) without the provider. | Federation/FederationModule.cs:228; Data/SinereDbContext.cs:101 | A second, less trusted OIDC provider whose discovery document claims the corporate tenant's issuer can sign tokens with a victim's `sub` and log in as that user, inheriting manually granted roles (including platform.admin for IdP users) and asserting "verified" emails. | Key links on (ProviderId, Issuer, Subject); reject saving a provider whose discovered issuer is already used by another provider. |
| A-M2 | Authentication freshness and strength are over-reported for QR and federated logins. | Infrastructure/Sessions.cs:49; CrossDevice/CrossDeviceModule.cs:208-210; Federation/FederationModule.cs:43,279 | `prompt=login`, `max_age` and SAML `ForceAuthn` are satisfied by a phone session that is hours old or by a silent upstream login; tokens claim `auth_time=now` and `amr` with pwd/mfa. Step-up checks at relying parties are defeated. | QR: inherit the approver's AuthTime; federation: forward prompt/max_age upstream and use the upstream `auth_time`, denying when older than the request. |
| A-M3 | Unauthenticated table scan on QR status polling. | CrossDevice/CrossDeviceModule.cs:173; no index on BrowserBindingHash (SinereDbContext.cs:225) | Anonymous callers create challenges and poll `/api/auth/qr-login/status` with random cookies; each poll scans `QrLoginChallenges`. Cheap DB-level DoS. | Unique index on BrowserBindingHash; filter by ExpiresAt. |
| A-M4 | SSRF guard bypassable (redirects, DNS rebinding, missed ranges) and absent on the runtime OIDC backchannel. | Admin/AdminSaml.cs:149-166; Protocols/Saml/SamlMetadata.cs:126-135; Admin/AdminFederation.cs:72-88; Federation/FederationModule.cs:77,90 | An SP/IdP-controlled URL that 302-redirects to 10.x/169.254.x/kubernetes is fetched; HTTP status and parser errors leak (port/service oracle). Provider authority is not checked on save, so the login backchannel can be pointed at internal hosts. | One hardened handler for all outbound calls: AllowAutoRedirect=false, SocketsHttpHandler.ConnectCallback validating the connected IP (incl. 100.64/10, 198.18/15, ::, NAT64, 6to4, multicast), used by importer, federation test and OIDC backchannel; validate on save; generic error messages. |
| A-M5 | Audit trail misses the security-relevant part of changes. | Admin/AdminApplications.cs:56,149; Admin/AdminSaml.cs:75; Admin/AdminFederation.cs:47 | A compromised admin can add an attacker redirect URI / ACS URL / federation authority, harvest codes or assertions, then revert; the audit shows two plain "update" rows. | Record before/after diffs of security fields (URIs, keys/certs by thumbprint, authority, trust/provisioning flags). |
| A-M6 | Integer enum values accepted; user-type guard bypass can lock out every admin. | Program.cs:164 (JsonStringEnumConverter defaults); Admin/AdminDirectory.cs:62-80. Verified by execution. | `POST /users/{self}/type {"userType":2}` skips the self and last-admin checks, stores an undefined type, and removes platform access for that admin; repeated, the platform is locked out (recovery only via CLI). Same class affects other enums. | `JsonStringEnumConverter(allowIntegerValues: false)`, `Enum.IsDefined` checks, run guards for any type other than IdpUser. |
| A-M7 | Key ring cannot be protected in the shipped Linux container; operators are pushed to `AllowUnprotectedKeyRing`. | Program.cs:26-44; Dockerfile | Certificate lookup uses Windows `LocalMachine\My`; DPAPI is Windows-only. With the opt-out, a DB backup alone decrypts signing keys and federation secrets (token forgery). The opt-out is silent. | Support PFX file + secret password (or a KMS/Key Vault), log a warning whenever the opt-out is used. |
| A-M8 | SVG logo sanitiser bypass. | Branding/BrandingModule.cs:182-186. Verified by execution. | `<svg><style></style><script>...</script></svg>` is accepted (reader skips the node after `<style>`); CSS escapes evade `url(`/`@import` checks. Mitigated today by the sandbox CSP and `<img>` usage, but it is stored active content if a proxy drops headers or the SVG is ever inlined. | Re-implement as an XDocument allowlist walk (elements and attributes), reject backslashes/`image-set` in CSS, or rasterise/forbid SVG. |

## Low

| ID | Finding | Location | Fix |
|---|---|---|---|
| A-L1 | Per-API access-token encryption is skipped for multi-audience requests, and both ID-token and access-token encryption fail open when the stored key is invalid. | Protocols/Oidc/TokenService.cs:100-104,154-156; Infrastructure/Directory.cs:199-200 | `invalid_scope` when an encrypting API is combined with others; refuse to issue when encryption is enabled but the key is unusable. |
| A-L2 | Redirect URI with an embedded newline smuggles an unvalidated second URI (stored newline-joined). | Admin/AdminModule.cs:183-192; Admin/AdminApplications.cs:308-313. Verified by execution. | Reject control characters in every URI and text field. |
| A-L3 | Federation client secret can be redirected: changing Authority without re-entering the secret sends the stored secret to the new token endpoint. | Admin/AdminFederation.cs:42-43,162-163 | Require the secret again when Authority or ClientId changes. |
| A-L4 | QR-derived sessions outlive the approving session (no parent link; fresh 12 h lifetime). | CrossDevice/CrossDeviceModule.cs:201-210; Infrastructure/Sessions.cs:52,149-157 | Store ParentSessionId, revoke children with the parent, cap lifetime at the parent's. |
| A-L5 | QR number-matching decoys regenerate on every page load, so the correct number is identifiable by reloading. | CrossDevice/CrossDeviceModule.cs:235-237 | Persist the decoy set per challenge. |
| A-L6 | Last-admin guard is check-then-act (race leaves zero admins). | Admin/AdminDirectory.cs:55-57,252-269 | Serializable transaction or conditional SQL re-count. |
| A-L7 | Introspection scope can be granted to user-facing/public clients; introspection does not require a client-credentials token; scopes can be created on the Platform application. | Admin/AdminApplications.cs:210,315-317; ApiKeys/ApiKeyModule.cs:27-28 | Restrict to confidential client_credentials clients, reject tokens with a user `sub`, block platform-app scope creation. |
| A-L8 | Audit events can be dropped (bounded channel DropWrite, failed batch discarded); denied writes and federation role sync are not audited. | Program.cs:49; Infrastructure/Audit.cs:91-92,128-131; Admin/AdminModule.cs:49-51; Federation/FederationModule.cs:290-304 | Retry/persist failed batches, audit 403 and anti-forgery failures, audit sync-driven role changes. |
| A-L9 | Actor identity in audit/GrantedBy/CreatedBy comes from the mutable `name` claim (spoofable by an upstream IdP). | Admin/AdminModule.cs:143; Infrastructure/Audit.cs:84-85 | Store the user id as authoritative actor, resolve names at read time. |
| A-L10 | SAML SP cache not invalidated when its application is disabled/deleted (30 s window even on the saving instance). | Admin/AdminApplications.cs:59-81; Protocols/Saml/SamlSpConfig.cs:151 | Invalidate the application's SP entries. |
| A-L11 | SAML persistent NameID is an unkeyed hash of (entityId, userId); anyone knowing the user id (the OIDC `sub`) can correlate users across SPs. | Protocols/Saml/SamlResponseIssuer.cs:162 | HMAC with a dedicated stable secret (with migration). |
| A-L12 | Unbounded growth from unauthenticated callers: audit rows (4 KB, 365 days), login transactions, device authorizations, replay rows. | Infrastructure/Hosting.cs:207; Protocols/Oidc/AuthorizeEndpoint.cs:104; Protocols/Saml/SamlSsoHandler.cs:131 | Aggregate/sample unauthenticated failures with shorter retention; create login transactions lazily or in a protected cookie. |
| A-L13 | Cache stores misses for arbitrary client_id / entityID; MemoryCache has no size limit; logout endpoints have no rate limit. | Infrastructure/Directory.cs:160-161; Protocols/Saml/SamlSpConfig.cs:176; Program.cs:46; Protocols/Oidc/OidcModule.cs:39 | Do not cache misses, set SizeLimit, rate-limit logout. |
| A-L14 | Rate-limit partition is a single IPv6 address (a /64 gives unlimited partitions). | Program.cs:119-121 | Partition IPv6 by /64; add per-account login limits. |
| A-L15 | Anyone can keep local admin accounts locked (global 5-failure lock; default username `admin`). | Pages/Login.cshtml.cs:58-69 | Lock per (account, source) or use exponential delay; avoid the default username. |
| A-L16 | Username enumeration by timing remains (extra UPDATE round trips for existing users). | Pages/Login.cshtml.cs:51-69 | Equalise paths (dummy write or async counter update). |
| A-L17 | A GUID-shaped client_id lets a client-credentials token carry the same `sub` as a user. | Admin/AdminModule.cs:176; Protocols/Oidc/TokenService.cs:148 | Reject GUID-shaped client ids or namespace client subjects. |
| A-L18 | Development/Testing environments silently disable key-ring guard, SSRF guard, HSTS and the production exception handler. | Program.cs:42,174-180; Admin/AdminSaml.cs:152 | Remove the Testing branch (tests set the explicit opt-out), refuse Development unless the issuer is loopback. |
| A-L19 | Signing/SAML key expiry not enforced or alerted at runtime; concurrent first start can create two Active keys; refresh leaks native RSA/X509 handles every 60 s. | Infrastructure/Keys.cs:47-109,216 | Warn/audit on expiry and pre-create pending keys; unique filtered index on (Use) where Active; skip rebuild when unchanged and dispose old snapshots. |
| A-L20 | HSTS defaults (30 days, no includeSubDomains); no header when behind an untrusted proxy. | Program.cs:179 | AddHsts with 365 days and includeSubDomains; make KnownProxies mandatory outside Development. |
| A-L21 | Container build: no .dockerignore (bin/obj/*.local.json copied), base images not pinned, admin portal not built in the image. | Dockerfile | Add .dockerignore, pin by digest, add a node build stage. |
| A-L22 | `/health/ready` is public, unthrottled and hits the database on every call. | Program.cs:190-191 | Bind to an internal host/port or cache the result. |
| A-L23 | `bootstrap-admin` echoes the typed password and silently converts an existing federated user into a local admin. | Infrastructure/Hosting.cs:133-137,157-170 | Read without echo; require `--force` to convert non-local users. |
| A-L24 | Read-side load by auditors: 10,000-row CSV export and non-sargable audit search allowed 600/min; huge OFFSET paging; unpaged role/permission lists; logo multipart body parsed before the write guard (up to 30 MB). | Admin/AdminSecurity.cs:103-111,161-163; Admin/AdminModule.cs:166; Admin/AdminDirectory.cs:116-121 | Separate tight limiter for export/search, keyset paging, page lists, per-endpoint body size limit. |

## Informational

| ID | Finding | Location |
|---|---|---|
| A-I1 | Federation scheme sync reads providers and version in separate queries (a change can be missed until the next one). | Federation/FederationModule.cs:176-177 |
| A-I2 | Retry-on-failure around non-idempotent consumes can turn a lost commit acknowledgement into a false "reuse" and revoke a refresh family (unconfirmed; needs fault injection). | Program.cs:20; Protocols/Oidc/TokenEndpoint.cs:140-143 |
| A-I3 | `wwwroot/admin/index.html` is also served directly by static files (unauthenticated, literal nonce placeholder). | Program.cs:184; Admin/AdminModule.cs:128 |
| A-I4 | `RateLimitScale` usable in production and can overflow. | Program.cs:118-121 |
| A-I5 | Internal SQL host name committed (no credentials); test factory drops whatever database SINERE_TEST_CONNECTION points to. | appsettings.Development.json; tests/.../SinereWebFactory.cs |
| A-I6 | `sk_` API-key prefix collides with common secret-scanner patterns. | ApiKeys/ApiKeyModule.cs |
| A-I7 | Access-token lifetime configurable up to 24 h for non-revocable JWTs. | Admin/AdminApplications.cs:319 |
| A-I8 | `GET /audit/export` writes an audit row (side effect on GET). | Admin/AdminSecurity.cs:103-110 |
| A-I9 | Owner/Description length not validated (500 instead of 400); unknown key id returns 400 with a raw exception message; mailto accepts `?bcc=` forms. | Admin/AdminDirectory.cs; Admin/AdminSecurity.cs:66-72; Branding/BrandingModule.cs:143 |
| A-I10 | Permission delete removes role links before checking the permission exists. | Admin/AdminDirectory.cs:213-214 |

## Previous review (2026-11-21) - fix verification

H1 fixed (gaps A-M2, A-L4). M1 correct. M2 correct for a single provider (A-M1). M3 correct. M4 guard correct but not achievable on Linux (A-M7). M5 works with a race (A-I1). L1 partial (A-M6, A-L6). L2, L4, L10, L11, L12 verified. L6 incomplete (A-M4). L7 warning only. L8 incomplete (A-L16).

## Strengths confirmed

Atomic single-use consumption for every one-time artifact; exact redirect/ACS/post-logout matching; PKCE S256 mandatory; RFC 9207 `iss`; typ/alg/issuer/audience-checked tokens; hardened inbound SAML (raw-octet signature check, no DTD, depth/size limits, duplicate-ID and embedded-signature rejection); peppered HMAC verifiers with fixed-time comparison; per-request nonce CSP with frame-ancestors none; secrets never returned after creation; the admin portal has no DOM XSS sinks and keeps one-time secrets in memory only; container runs as non-root.

## Remediation status (2026-11-21)

All findings were addressed in migration `SecurityAuditFixes` and the accompanying code. Regression tests: `tests/AbsoluteSinere.Tests/Security/AuditFixesTests.cs`, `Federation/FederationCollisionTests.cs`, `Security/SecurityRegressionTests.cs`. Full suite: 106/106 backend, 67/67 admin portal.

| Id | Status | Fix |
|---|---|---|
| A-M1 | Fixed | Links keyed on (ProviderId, Issuer, Subject) with a unique index; login refused (E1006) when the issuer is already bound to another provider. |
| A-M2 | Fixed | QR session inherits the approver's AuthTime and never claims password transport; federation forwards `prompt=login`/`max_age=0` upstream and uses the upstream `auth_time`. |
| A-M3 | Fixed | Unique index on BrowserBindingHash. |
| A-M4 | Fixed | `OutboundHttp`: one hardened handler (ConnectCallback IP check, no redirects, extended ranges) for metadata import, federation test and the runtime OIDC backchannel; authority validated on save; generic errors. |
| A-M5 | Fixed | Before/after diffs of security fields for applications, clients, SAML SPs and federation providers. |
| A-M6 | Fixed | `allowIntegerValues: false`, `Enum.IsDefined`, guards apply to every non-IdpUser type. |
| A-M7 | Fixed | PFX file + password option, CurrentUser store on Linux, warning when the opt-out is used. |
| A-M8 | Fixed | SVG re-implemented as an XDocument element/attribute allowlist; only internal `url(#id)` references. |
| A-L1 | Fixed | `invalid_scope` when an encrypting API is combined with other audiences; encryption fails closed. |
| A-L2 | Fixed | Control characters and whitespace rejected in URIs and text fields. |
| A-L3 | Fixed | Secret must be re-entered when Authority or ClientId changes (API and admin form). |
| A-L4 | Fixed | ParentSessionId, cascade revoke, lifetime capped at the parent's. |
| A-L5 | Fixed | Decoys stored per challenge. |
| A-L6 | Fixed | `sp_getapplock` inside the transaction for disable, type change and role removal. |
| A-L7 | Fixed | Introspection scope limited to confidential client_credentials-only clients; introspection requires sub == client_id; no scopes on the platform application. |
| A-L8 | Fixed | Writer retries with backoff and logs AUDIT LOSS as critical; 403/anti-forgery failures and role sync audited. |
| A-L9 | Mitigated | Actor recorded as `name [sub]`, so the immutable subject is always present; names are not yet resolved at read time. |
| A-L10 | Fixed | SAML SP cache invalidated on application change. |
| A-L11 | Fixed | Persistent NameID is HMAC-keyed with the pepper (existing SP-side identifiers change once; re-link at SPs that store them). |
| A-L12 | Mitigated | Anonymous failure audits truncated to 1000 characters and kept 30 days; endpoints rate-limited. Login transactions are still created eagerly (bounded by the authorize rate limit and expiry cleanup). |
| A-L13 | Mitigated | Misses no longer cached (clients, SAML SPs, API keys); logout rate-limited. MemoryCache SizeLimit not set, because every entry would need an explicit size; no remaining unauthenticated path inserts arbitrary keys except per-source login counters (bounded by the login rate limit and 900 s expiry). |
| A-L14 | Fixed | IPv6 partitioned by /64; per-account login throttling. |
| A-L15 | Fixed | Throttle per (account, source network) with an atomic per-source counter reserved before verification; account-wide lock only after 50 failures. |
| A-L16 | Fixed | Same hash and same database statements for unknown users; generic E1001. |
| A-L17 | Fixed | GUID-shaped client ids rejected. |
| A-L18 | Fixed | Testing branch removed (tests use explicit opt-outs); Development requires a loopback issuer. |
| A-L19 | Fixed | Unique filtered index on Active key per use; rebuild skipped when unchanged; old snapshots disposed; warning for keys expiring within 30 days. |
| A-L20 | Fixed | HSTS 365 days + includeSubDomains; KnownProxies mandatory outside Development unless NoReverseProxy. |
| A-L21 | Fixed | `.dockerignore` added; build fails when the admin portal was not built. The release workflow builds the admin portal and image from a tag on main after full CI, and publishes the image digest for deployment by digest. |
| A-L22 | Fixed | Health endpoints rate-limited, optional `HealthHost`. |
| A-L23 | Fixed | No-echo password input; `--force` required to convert a non-local user. |
| A-L24 | Fixed | Dedicated Export/Search limiters, OFFSET capped, request size limit on logo upload. |
| A-I1 | Fixed | Providers and version read from the same snapshot. |
| A-I2 | Fixed | EnableRetryOnFailure removed. |
| A-I3 | Fixed | `/admin/index.html` returns 404. |
| A-I4 | Fixed | Clamped with a warning. |
| A-I5 | Fixed | Test factory refuses databases whose name does not end in `TestDb`. The Development connection string (host name only, no credentials) remains in `appsettings.Development.json`, which is excluded from the container image. |
| A-I6 | Fixed | `idpk_` prefix. |
| A-I7 | Fixed | Access-token lifetime capped at 3600 s. |
| A-I8 | Fixed | Export no longer writes an audit row. |
| A-I9 | Fixed | Length validation, 404 for unknown keys, strict support-email format. |
| A-I10 | Fixed | Existence checked before removing role links. |

## Follow-up review 2026-12-06 (features added after this audit)

Scope: local user management (invite/reset links, temporary passwords, lock, CSV import, permission exceptions), the RFC 8628 device flow, locked-user enforcement, and the new admin portal screens. No High findings. All findings below are fixed, with regression tests in `Users/SecurityReviewFixesTests.cs`.

| ID | Severity | Finding | Fix |
|---|---|---|---|
| R-M1 | Medium | Locked administrators counted as active in last-admin checks, so mutual locks could leave no administrator able to sign in; `bootstrap-admin` did not clear the lock. | Last-admin check ignores locked users; `bootstrap-admin` clears `LockedAt`/`LockReason`. |
| R-M2 | Medium | Redeeming one link, or changing the password, left other outstanding links valid (an old leaked invite could reset a new password). | Every password set and every lock cancels all outstanding links of the user. |
| R-L1 | Low | Links issued before a lock worked again after unlock. | Covered by R-M2 (lock cancels links). |
| R-L2 | Low | An administrator could reset another administrator's password and act as them (attribution lost). | Reset, temporary password and invite are refused for other platform role holders (E5007). |
| R-L3 | Low | Wrong current passwords on Change password never locked the account. | Same account-wide threshold and lockout as sign-in. |
| R-L4 | Low | Device grant redeemed after the approving session ended. | Redemption requires the approving session to be active. Device refresh tokens are intentionally not bound to the browser session (a TV stays signed in after the phone signs out); revoke them with the user's sessions. |
| R-L5 | Low | Device `slow_down` check was read-then-write (parallel polls bypassed it). | Single conditional update; interval growth capped at 60 s. |
| R-L6 | Low | /activate showed no request origin; wrong codes limited per IP only. | Shows device and IP with a different-network warning; 20 wrong codes per user per hour. |
| R-L7 | Low | Admin search accepted unbounded `q`. | 200-character limit. |
| R-L8 | Low | Portal: no confirmation for unlock or for replacing a pending invite; one-time links and unsaved permission exceptions could be lost on navigation. | Confirmations added; unsaved-changes guard covers the create page and the user page. |

Accepted residual risks: access tokens are self-contained and stay valid at resource servers until they expire after a lock (max 3600 s; userinfo and refresh are refused at once); per-instance session caches converge within 10 s.
