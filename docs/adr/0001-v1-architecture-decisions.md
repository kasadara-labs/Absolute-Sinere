# ADR-0001 - V1 architecture decisions (Phase 0 freeze)

Status: Accepted 2026-11-21 (revised same day: Microsoft-maintained dependencies only, by product-owner decision).

## Dependency policy
Only Microsoft-maintained packages are permitted: ASP.NET Core 10 shared framework, EF Core 10 (SQL Server), `Microsoft.AspNetCore.Authentication.OpenIdConnect`,
`Microsoft.IdentityModel.*` (JOSE), `System.Security.Cryptography.Xml` (XML-DSig), `Microsoft.AspNetCore.DataProtection.EntityFrameworkCore`,
MSTest + `Microsoft.AspNetCore.Mvc.Testing`. **Cryptographic primitives are never hand-written**; protocol logic is in-house.

Consequence (accepted risk): protocol state machines (OAuth 2.0, OIDC, RFC 8628, SAML IdP) and the QR encoder are first-party code and
therefore require the independent security review and conformance testing in requirements section 11 before production.

| # | Decision | Choice | Rationale |
|---|---|---|---|
| 1 | Host | Single ASP.NET Core 10 modular monolith `src/AbsoluteSinere.Server` | section 3 principle 1 |
| 2 | OAuth/OIDC | In-house engine (`Protocols/Oidc`): authorization code + PKCE S256 (mandatory), client credentials, refresh (rotating, family reuse revocation), RFC 8628, RFC 7009, discovery, JWKS, userinfo, end-session | Dependency policy |
| 3 | JOSE | `Microsoft.IdentityModel.JsonWebTokens`: RS256 JWS; access tokens `typ=at+jwt` (RFC 9068 shape); optional nested JWE ID tokens per client | JO-01..07 |
| 4 | SAML IdP | In-house on `System.Security.Cryptography.Xml.SignedXml`; HTTP-Redirect inbound (query-string signature), HTTP-POST outbound; hardened `XmlReader` (DTD prohibited, no resolver, size/depth limits) | SA-*, SW-* |
| 5 | Federation | ASP.NET Core `OpenIdConnect` handler, schemes registered at runtime from DB (`fed-{id}`), code + PKCE | FE-* |
| 6 | Human login | Federated OIDC + bootstrap/break-glass local admin (`PasswordHasher` PBKDF2, lockout). Local user passwords deferred | section 12 |
| 7 | Persistence | SQL Server, EF Core migrations; one-time secrets stored only as HMAC-SHA256 verifiers (server pepper); single-use state consumed with conditional `UPDATE` (atomic across instances) | SI-03, DC-06, QL-09 |
| 8 | Keys | RSA-3072 keys generated in-app, private keys encrypted with Data Protection (key ring in DB); lifecycle Pending -> Active -> Retiring -> Retired; key cache refreshed every 60 s | JO-03/06 |
| 9 | UI | Admin portal: **Angular 22** SPA (`@angular/*` only, product-owner exception to the dependency policy) served as static files under `/admin`, same-origin cookie session + `X-XSRF-TOKEN`. End-user protocol pages: **Razor Pages**, vanilla JS, strict CSP with nonces | Same-origin; minimal attack surface on login pages |
| 10 | Sessions | Cookie `__Host-as.session` -> server-side `Sessions` row (idle + absolute timeout, revocable) | SE-01/02 |
| 11 | RBAC | Flat, application-scoped; platform roles on reserved application `platform` | RB-* |
| 12 | API keys | `sk_{prefix}_{secret}`; HMAC verifier; gateway introspection endpoint protected by client-credentials token | AK-* |
| 13 | QR | In-house QR encoder (ISO/IEC 18004 byte mode, EC level M) -> SVG | Dependency policy |
| 14 | Tenancy | Single-tenant V1 | section 12 |
| 15 | Rate limiting | ASP.NET Core rate limiter, per-IP partitions | section 8.1 |

## Recorded deviations
- **JWE algorithms (JO-04):** `Microsoft.IdentityModel` 8.23 supports only `RSA-OAEP` key wrapping with AES-CBC-HMAC content encryption (verified 2026-11-21). ID-token encryption therefore uses `RSA-OAEP` + `A256CBC-HS512` instead of the candidate `RSA-OAEP-256` + `A256GCM`, and discovery advertises it.
- **PKCE:** mandatory (S256) for every client, including confidential ones.
- **Delegated application administrators:** deferred; V1 has `platform.admin` and `platform.auditor`.

## Known V1 limitations
- Self-contained JWT access tokens stay valid until expiry (default 10 min) after revocation/role change (RB-07, SE-05).
- `prompt=none` relies on the session cookie (`SameSite=Lax`): works with top-level redirects; hidden-iframe use is not supported (SI-06).
- No SAML SLO/IdP-initiated/POST-inbound; no upstream SAML.
- No conformance is claimed; see `docs/conformance-matrix.md`.
