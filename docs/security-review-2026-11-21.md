# Internal security review: 2026-11-21

Read-only code review of the protocol, session, cross-device, federation and admin code, done by an AI reviewer separate from the code's author. **It is not the independent assessment required by section 11.** Status is as of this commit. Regression tests are in `tests/AbsoluteSinere.Tests/Security/SecurityRegressionTests.cs` unless noted.

| ID | Severity | Finding | Resolution | Evidence |
|---|---|---|---|---|
| H1 | High | A QR login created an unscoped SSO session. A phished admin approving an attacker's QR gave the attacker admin-portal access and silent SSO to every app. | QR-derived sessions carry an `app_scope` claim and are used only for that application. Platform-admin policies reject QR (cross-device) sessions. QR sessions cannot approve device codes or other QR requests. | `H1_QrSession_IsScopedToItsApplication_AndCannotAdminister` |
| M1 | Medium | Open redirect via control characters in `returnUrl` (`/%09/evil`). | `LocalUrl` rejects control characters, backslashes and protocol-relative forms. | `M1_ReturnUrl_CannotRedirectOffSite` (5 cases) |
| M2 | Medium | Unverified upstream email (and the `preferred_username` fallback) was released as `email` and as the SAML emailAddress NameID. | Email is accepted only with `email_verified=true`, or when the provider sets `TrustEmailWithoutVerification` (off by default). The fallback is removed. `email_verified` is emitted. SAML email NameID and attribute require a verified email. | `FederationTests`, `L4_*` (`email_verified`), SAML tests |
| M3 | Medium | Lockout counter lost updates under parallel attempts. | Atomic SQL increment plus lockout. | `M3_ParallelWrongPasswords_StillLockTheAccount` |
| M4 | Medium | The Data Protection key ring was unencrypted in the same database. | Startup fails outside Development/Testing unless `Sinere:DataProtectionCertificateThumbprint` or `Sinere:ProtectKeysWithDpapi` is set. An explicit `Sinere:AllowUnprotectedKeyRing=true` opt-out is required to bypass. | Startup guard (manual) |
| M5 | Medium | Federation provider changes did not propagate to other instances. | 60 s version poll re-syncs schemes and options. | Code review |
| L1 | Low | Last-admin guard counted disabled users and did not cover disable. | Counts active admins; applies to disable and role removal. | `L1_LastActiveAdmin_*` |
| L2 | Low | Scope removed after consumption caused a 500. | Returns `invalid_grant`; the refresh family is revoked. | Code review |
| L3 | Low | A code is burned by a wrong verifier. | Accepted (RFC-compliant DoS-only). | n/a |
| L4 | Low | openid + API token rejected by userinfo. | Issuer added to `aud` when `openid` is granted. | `L4_*`, `AuthorizationCode_Pkce_*` |
| L5 | Low | Per-instance cache invalidation delays (<= 30 s). | **Accepted and documented** (`docs/operations.md`). | n/a |
| L6 | Low | Blind SSRF via the federation test `jwks_uri` / metadata URL. | `jwks_uri` must be https on the authority host. Internal/private IP authorities and metadata hosts are blocked outside Development. | Code review |
| L7 | Low | Per-IP rate limits collapse behind an untrusted proxy. | Startup warning when `KnownProxies` is empty outside Development. **Configuration required.** | n/a |
| L8 | Low | Username enumeration via timing on locked/disabled accounts. | Password hash always verified first. | M3 test path |
| L9 | Low | The introspection scope sees every application's keys. | **Accepted for V1** (gateway-level trust); per-application binding is a backlog item. | n/a |
| L10 | Low | Secrets/API keys could be created without expiry. | Defaults to 365 days, maximum 730. | Code review |
| L11 | Low | A client_id could equal an API audience (ID token as access token for lax APIs). | Collision rejected both ways. | Code review |
| L12 | Low | A huge `page` value caused a 500. | Clamped to 100 000. | Code review |

## Residual risks (documented, not fixed)

- **Real-time QR or device-code phishing.** A user who is socially engineered into approving a relayed request still grants the attacker a session for that one application, even with number matching. Mitigations in place: scoped sessions, warnings, short expiry, audit, no admin access. Stronger proximity binding (e.g. WebAuthn hybrid) is future work.
- **Self-contained access tokens.** Access tokens remain valid until expiry (default 10 minutes) after revocation.
- **SAML metadata trust.** Imported metadata signatures are not verified. Administrators must review drafts before saving.
