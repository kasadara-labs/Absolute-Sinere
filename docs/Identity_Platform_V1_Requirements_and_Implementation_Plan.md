# Self-Hosted Identity Platform — V1 Requirements and Implementation Plan

**Document type:** Product requirements + technical delivery plan  
**Version:** 1.1 (Device Code + QR Login scope added)  
**Date:** 21 November 2026  
**Target:** Self-hosted, standards-based Identity Provider / Authorization Server, with a simple web UI  
**Proposed stack:** ASP.NET Core 10, Angular, SQL Server or PostgreSQL  
**Status:** Proposed scope; standards conformance must be independently validated before production

---

## 1. Executive Summary

Build a lightweight, self-hosted Identity and Access Management (IAM) platform that provides centralized authentication, single sign-on, token issuance, application credentials, federation, and conventional role-based access control (RBAC).

The platform must operate without relying on any third-party hosted identity product for its core functions. External Microsoft Entra ID and Okta connections are **optional upstream identity providers** when customers deliberately enable federation. Using maintained, standards-compliant cryptography/protocol libraries is allowed and preferred over writing security protocols or cryptography from scratch.

**V1 must include:**

1. OAuth 2.0 client credentials, client ID/secret registration and management.
2. OpenID Connect (OIDC) interactive login and silent/session-based login.
3. SAML 2.0 **IdP-side**, Service Provider (SP)-initiated Web Browser SSO, aligned with applicable **OASIS SAML 2.0** normative specifications and **OWASP SAML Security Cheat Sheet** defenses.
4. API-key lifecycle management and validation for machine clients.
5. JWT (RFC 7519), JWS (RFC 7515), JWE (RFC 7516), JWK (RFC 7517), and JWA (RFC 7518) as applicable.
6. Refresh tokens for permitted interactive OAuth/OIDC clients; rotation and reuse detection.
7. OIDC federation from Microsoft Entra ID and Okta.
8. Simple conventional application-scoped RBAC.
9. An easy-to-use browser UI for IdP administrators, plus simple end-user sign-in, error and session pages.
10. OAuth 2.0 Device Authorization Grant (RFC 8628), including a QR-code shortcut and manual user-code fallback for CLI/limited-input devices.
11. QR-code browser login, using approval by an already authenticated user on a trusted mobile browser/device; no password or bearer credential embedded in the QR.
12. Configurable self-hosting on IIS and containers, with auditable security events and operational health checks.

**Critical scope clarification:** OIDC interactive and SAML browser authentication require a **human authentication mechanism**. Client ID/client secret alone cannot securely authenticate a browser user. The recommended V1 baseline is federated user login (Entra/Okta) **plus a tightly controlled bootstrap/break-glass local administrator**. If the platform must support independent, non-federated human login, add local user password authentication and its complete security lifecycle as an explicit V1 workstream; this is a product decision, not a minor implementation detail.

## 2. Objectives and Non-Goals

### 2.1 Objectives

- One central issuer/trust authority for applications and APIs.
- Compatible integration points for OIDC relying parties, SAML service providers, and machine-to-machine clients.
- Pluggable upstream enterprise identity connections without leaking provider-specific token formats to downstream applications.
- Straightforward client, application, role, permission, key, and federation management through a UI.
- Safe-by-default, documented deployment in restricted/on-premises environments.
- Testable interoperability, security, revocation, lifecycle, and audit behavior.

### 2.2 Explicit V1 Non-Goals

- SAML IdP-initiated SSO; SAML Single Logout (SLO); SAML Artifact, ECP or SOAP bindings.
- Acting as an upstream SAML Service Provider to Entra/Okta (OIDC upstream federation only).
- SCIM, LDAP/AD synchronization, automated enterprise user provisioning, or social login.
- MFA engine built into the platform (upstream providers may enforce MFA).
- OIDC dynamic client registration and OpenID Federation trust chains.
- Implicit OAuth grant, Resource Owner Password Credentials grant, or unprotected authorization code flows.
- Complex ABAC, policy scripting, hierarchical role inheritance, and approval workflows.
- Multi-tenancy in the V1 runtime unless expressly selected; schema must avoid preventing later tenant isolation.
- A large identity governance suite, SIEM, or full-featured directory service.

## 3. Architectural Principles

1. **Modular monolith:** one deployable ASP.NET Core host with separate protocol/domain modules, not microservices.
2. **Protocol correctness:** reuse audited/maintained .NET libraries for OAuth/OIDC, SAML and JOSE; do not hand-code XML digital signature validation or cryptographic primitives.
3. **Local trust:** downstream tokens/assertions issued by *this* platform, regardless of upstream identity source.
4. **Least privilege:** deny by default, explicit scopes/audiences/permissions, isolated administration.
5. **Secure by default:** HTTPS, PKCE, allowlisted algorithms, strict redirects, no insecure grants, no sensitive logs.
6. **Cryptographic separation:** signing, decryption, encryption and credential hashing have distinct keys/policies.
7. **Operationally simple:** one application URL, static Angular UI hosted by the ASP.NET Core application if feasible; one database; optional protected key store.
8. **Extensible boundaries:** authentication protocols, federation connectors, storage and cryptographic key providers exposed through defined interfaces.
9. **No unsupported compliance claims:** maintain a standard-by-standard test matrix, evidence and exceptions.

### 3.1 Logical Components

```text
Browser Admin UI / Login UI       OIDC Apps / SAML SPs       API / Service Clients
            |                             |                         |
            +-----------------------------+-------------------------+
                                          |
                            ASP.NET Core Identity Host
                                          |
          +-------------------------------+------------------------------+
          |                 |                |             |              |
      Management         OAuth/OIDC        SAML IdP     API Keys     Federation
      APIs / UI          Token Server      Web SSO      Validator   OIDC Client
          |                 |                |             |              |
          +-----------------+----------------+-------------+--------------+
                                          |
                  Identity / Sessions / RBAC / Key Management
                                          |
                   SQL Server or PostgreSQL + Protected Key Store
```

### 3.2 Actor and Trust Model

| Actor | Responsibility |
|---|---|
| Platform administrator | Configure platform, keys, federation and security settings |
| Application administrator | Manage assigned application integrations and permissions |
| Security auditor | View read-only security events and configuration history |
| End user | Sign into integrated web applications through OIDC/SAML |
| OAuth confidential client | Authenticate with client ID/secret and permitted grants |
| OIDC public client | Use Authorization Code + PKCE; never receive client secret |
| SAML service provider | Send SP-initiated authentication request and validate response |
| Federated identity provider | Authenticate users using Entra/Okta OIDC |
| Protected API | Validate access token (or API key through approved integration) and enforce authorization |
| Device authorization client | CLI/TV/limited-input client that requests authorization and polls for tokens using RFC 8628 |
| Cross-device approval browser | Authenticated user browser on a phone (no dedicated mobile application required in V1) that reviews and approves a specific pending request |
| QR-login requesting browser | Browser displaying an ephemeral QR challenge and awaiting a separately approved, server-bound login result |

## 4. Detailed Functional Requirements

### 4.1 Client and Application Management

- **CM-01:** Register OIDC, OAuth client-credentials, SAML SP, and API-key consuming applications, with clear type distinctions.
- **CM-02:** Create unique `client_id`; generate high-entropy client secrets for confidential clients and show secret **once**.
- **CM-03:** Store only keyed/slow-hashed credentials as appropriate; never return secrets in list/read endpoints.
- **CM-04:** Configure display name, owner, status, grants, allowed scopes, audiences, redirect URIs, post-logout redirect URIs, origins where needed, and token/session lifetimes.
- **CM-05:** Enforce exact pre-registered redirect URI matching under applicable standards and restrict application hostnames/origins.
- **CM-06:** Support client secret/key rotation with explicit overlap and revocation.
- **CM-07:** Suspend or revoke clients, preventing new authorizations; clearly document already-issued token validity.
- **CM-08:** Audit create, update, disable, delete, privilege and secret/key operations.

### 4.2 OAuth 2.0 and Machine-to-Machine Authentication

- **OA-01:** Support `grant_type=client_credentials` for confidential service clients.
- **OA-02:** Authenticate using client ID and secret through TLS; HTTP Basic permitted per OAuth, with secure server-side handling.
- **OA-03:** Validate permitted grants, client status, requested scopes and audience/resource before issuing tokens.
- **OA-04:** Return standard OAuth token/error responses; use `Bearer` access tokens by default.
- **OA-05:** Do **not** issue refresh tokens in the standard client-credentials flow; the client uses its credential to request a new access token.
- **OA-06:** For APIs receiving bearer tokens, verify issuer, audience, lifetime, algorithm, signature and token type; validate scopes/permissions separately.

### 4.3 OIDC Interactive Authentication

- **OI-01:** Implement OIDC discovery (`/.well-known/openid-configuration`) and publish supported grant, response, signing, scope and authentication capabilities accurately.
- **OI-02:** Support Authorization Code Flow with PKCE `S256` for interactive browser login.
- **OI-03:** Require `state`; use and verify `nonce` as required by the selected OIDC flow and client profile.
- **OI-04:** Issue an ID Token for authenticated users and an access token only where the client requests authorized API access.
- **OI-05:** Support standard claims (`sub`, `iss`, `aud`, `exp`, `iat`, etc.), approved scopes (`openid`, `profile`, `email`, application scopes), and `/connect/userinfo` when advertised.
- **OI-06:** Validate all registered redirect URIs and require approved application registration before using flows.
- **OI-07:** Maintain a secure, server-side SSO session with protected cookies, CSRF defenses and idle/absolute lifetimes.
- **OI-08:** Provide end-user login, external-provider selection (when more than one option), logout, and clear error/retry pages.
- **OI-09:** Implement end-session handling and local SSO session invalidation; do **not** imply global logout from upstream IdPs or all relying parties in V1.

### 4.4 OIDC Silent Authentication and Refresh Tokens

- **SI-01:** Handle `prompt=none` using an existing valid IdP login session and return standard OIDC errors such as `login_required` when user interaction is needed.
- **SI-02:** Support refresh token grant for explicitly authorized interactive confidential/public clients, with appropriate client-binding and consent/policy constraints.
- **SI-03:** Use opaque, unpredictable refresh tokens; persist only hashed token values and necessary lifecycle metadata.
- **SI-04:** Rotate refresh tokens on use, invalidate previous values, detect token reuse and revoke the affected token family on replay.
- **SI-05:** Define expiration, inactivity, absolute lifetime, logout and revocation behavior per client category.
- **SI-06:** Do not treat hidden-iframe silent authorization as universally reliable because browser cookie restrictions may block it; prefer safe refresh-token rotation / backend-for-frontend (BFF) patterns where applicable.

### 4.5 JWT, JWS, JWE and JOSE

- **JO-01:** Issue JWTs conforming to RFC 7519, serialized as JWS (RFC 7515) by default.
- **JO-02:** Support allowlisted asymmetric signing algorithms; RS256 is the initial interoperability baseline. Explicitly reject `none` and unconfigured algorithms.
- **JO-03:** Publish signing public keys as JWKS, including `kid`, and provide rollover periods for active/retiring keys.
- **JO-04:** Offer JWE (RFC 7516) only to clients that register encryption key material and can decrypt the result; initial candidate: RSA-OAEP-256 + A256GCM, subject to verified library interoperability.
- **JO-05:** For signed-and-encrypted tokens, sign first and encrypt the resulting JWS as a nested JWT. Document correct header/type handling.
- **JO-06:** Use distinct key purposes, protected private-key storage, rotation, certificate expiry monitoring, and no private-key exposure in management APIs.
- **JO-07:** Validate token type, issuer, audience, lifetime, `nbf`, key ID and algorithm allowlist in all token-consuming paths; avoid JWT cross-use/confusion.
- **JO-08:** Maintain deployment-specific secure key backups and recovery procedures.

### 4.6 SAML 2.0 SP-Initiated Web Browser SSO — Mandatory Compliance Profile

**Role:** The platform acts as the **SAML 2.0 Identity Provider (IdP)**; third-party enterprise applications act as Service Providers (SPs). It is not an SP for upstream SAML federation in V1.

**Normative target:** applicable OASIS SAML 2.0 **Core**, **Profiles** (Web Browser SSO), **Bindings** (HTTP-Redirect and HTTP-POST), **Metadata**, and **Conformance** specifications. The OASIS Technical Overview is explanatory, not a substitute for the normative specifications.

**Security target:** OWASP SAML Security Cheat Sheet and OWASP Web Security Testing Guide test cases, including XML signature wrapping, replay, untrusted metadata, malicious redirects and broken XML validation.

#### 4.6.1 Required Protocol Behavior

- **SA-01:** Accept SP-initiated SAML `<AuthnRequest>` using HTTP-Redirect binding; support decoding/DEFLATE and required binding-signature validation when configured/required by SP trust policy.
- **SA-02:** Identify the SP from its configured `entityID`/issuer and allowlisted metadata; reject unknown/untrusted SPs.
- **SA-03:** Validate the request's ID, issue instant with policy clock-skew, issuer, destination, protocol version, requested ACS location/index and expected binding according to OASIS profile rules.
- **SA-04:** Resolve ACS exclusively against registered/validated SP metadata; never send a response to an arbitrary request-supplied ACS URL.
- **SA-05:** Authenticate the user through an existing SSO session, configured local authentication (if enabled), or allowed OIDC upstream federation.
- **SA-06:** Generate a SAML 2.0 Response containing an assertion with appropriate subject/NameID, authentication statement, subject confirmation and audience restriction.
- **SA-07:** Send SAML Response to the approved ACS using HTTP-POST binding; use correct RelayState preservation, response destination and proper `InResponseTo` correlation.
- **SA-08:** Digitally sign the SAML Response and/or Assertion according to an explicit per-SP signing policy; V1 security baseline is signed assertions with profile-compliant validation. Where the SP requires response signing, sign both or adopt that specific interoperable policy.
- **SA-09:** Use approved modern signing/digest algorithms (e.g., RSA-SHA256, SHA-256); disallow weak/deprecated options.
- **SA-10:** Support IdP metadata publication including entityID, SSO endpoint/binding and signing certificates; import/validate SP metadata and support certificate rollover.
- **SA-11:** Support interoperable NameID formats selected per SP (initially persistent and emailAddress where suitable); avoid using mutable email as the canonical internal identity key.
- **SA-12:** Support attribute release rules (per-SP allowlist), with minimum disclosure; optionally include application roles/permissions where explicitly configured.
- **SA-13:** Handle authentication failures using appropriate SAML status/error paths without disclosing sensitive details.
- **SA-14:** Include replay-resistant IDs, bounded assertion lifetime and a documented clock-skew policy; do not create an unrestricted unsolicited/IdP-initiated response path.
- **SA-15:** Keep SAML logout out of V1 and document expected SP-session/local IdP-session limitations.

#### 4.6.2 OWASP-Mapped Security Controls

- **SW-01 (XML parsing):** Disable DTD/external entity resolution, protect against XXE/entity expansion, impose strict body and XML depth/size limits; validate against trusted SAML schemas using secure parsing.
- **SW-02 (signature):** Verify signature against **trusted SP keys** when signed requests are required; only interpret verified, intended XML elements. No untrusted key supplied inside message may override registered trust.
- **SW-03 (wrapping):** Reject duplicate IDs, invalid references, unexpected element placement and XML signature wrapping variants. Ensure the authenticated data is precisely the signed/validated object.
- **SW-04 (correlation):** Preserve pending request ID and validate `InResponseTo`, where applicable, including on the SP side during interoperability testing; verify response destination and ACS bindings.
- **SW-05 (replay):** Prevent response/assertion replay for in-scope IdP state and document the SP's independent obligation to reject reused assertions/IDs.
- **SW-06 (conditions):** Issue strict `AudienceRestriction`, `Recipient`, `NotBefore`, `NotOnOrAfter`, subject confirmation and valid `Issuer` values; validate relevant inbound request fields.
- **SW-07 (metadata):** Trust SPs only after approved registration; use HTTPS to retrieve metadata; pin/approve entityIDs, endpoints and signing certificates; control refresh/rollover.
- **SW-08 (redirect/RelayState):** Preserve RelayState without using it as an untrusted open-redirect target; respect binding size restrictions.
- **SW-09 (keys):** Protect signing private keys, implement certificate rotation/expiry alerts, and avoid insecure algorithms.
- **SW-10 (negative tests):** Reject modified signatures, oversized XML, malicious ACS, unsigned requests where signatures are required, duplicate IDs, invalid destination, expired/replayed assertions and wrong audiences.

**Responsibility boundary:** As IdP, this system can emit secure compliant assertions and validate inbound requests. A conforming/secure SP must independently validate **received responses/assertions**, including XML signatures, `InResponseTo`, `Recipient`, audience, clock validity and replay. The integration test suite must exercise both sides, but this platform cannot force external SP implementations to behave securely.

### 4.7 Microsoft Entra ID and Okta Federation

- **FE-01:** Add/remove/configure multiple upstream OIDC federation connections (one per relevant issuer/tenant/authorization server).
- **FE-02:** Support discovery URL, issuer, client ID/secret, endpoints, scopes, trusted JWKS and callback registration.
- **FE-03:** Authenticate upstream with Authorization Code + PKCE as appropriate, strictly validating state, nonce, issuer, audience, signature, expiry, token and callback.
- **FE-04:** Link a local user to upstream account by **issuer + immutable `sub`** (and provider context), not email alone.
- **FE-05:** Support explicit claims mapping, just-in-time local user provision where policy allows, and account-linking safety checks.
- **FE-06:** Map upstream groups/claims to **pre-existing local roles** using administrator-approved mapping rules.
- **FE-07:** Always issue the platform's own downstream ID/access token or SAML assertion; do not blindly relay provider credentials.
- **FE-08:** Define behavior for upstream outage, revoked upstream sessions, session freshness and reauthentication; do not promise instant upstream revocation propagation without active integration.
- **FE-09:** Allow enable/disable and test connectivity per federation connection through the UI.

### 4.8 API Keys

- **AK-01:** Generate high-entropy opaque API keys and display the secret portion once.
- **AK-02:** Use a public prefix/key identifier for lookup and store only a protected one-way verifier (hash/HMAC-based design appropriate for high-entropy keys).
- **AK-03:** Associate each key with a service principal, owner, allowed application/API, scopes/permissions, creation/expiration time and status.
- **AK-04:** Support issue, list metadata, rotate, revoke and expire; record last-used timestamp without disclosing keys.
- **AK-05:** Validate keys on the protected API's trusted middleware/gateway integration, not by trusting user-provided roles.
- **AK-06:** Require TLS; rate-limit requests; never log raw keys or include keys in query strings.
- **AK-07:** Do not equate possession of an API key with an authenticated human session.

### 4.9 Conventional RBAC

- **RB-01:** Define `User`, `ServicePrincipal`, `Application`, `Role`, `Permission`, `RolePermission`, `PrincipalRole` and optional `ExternalGroupRoleMapping`.
- **RB-02:** Roles are **application-scoped** by default; platform administration roles are isolated from application roles.
- **RB-03:** Support create/edit/disable role; add/remove permission; assign/remove roles to users/service principals.
- **RB-04:** Authorization follows default deny, explicit permissions and least privilege; no nested roles or policy scripting in V1.
- **RB-05:** Include effective application roles/permissions in issued tokens/assertions **only** according to client/API configuration and required audience; avoid oversized tokens.
- **RB-06:** APIs enforce permissions server-side; UI visibility is convenience, not authorization.
- **RB-07:** Clearly document that existing self-contained JWTs may retain previous privileges until expiry; support shorter lifetimes or online authorization checks for high-risk APIs.
- **RB-08:** Audit every privileged role/permission assignment or removal.

### 4.10 Sessions, Logout and Revocation

- **SE-01:** Maintain protected SSO sessions, with idle timeout, absolute timeout, secure cookie configuration and CSRF protections.
- **SE-02:** Allow end users to log out of local SSO; allow administrators to disable principals and revoke platform-managed sessions.
- **SE-03:** Rotate refresh tokens, maintain token family lineage and block reuse.
- **SE-04:** Support OAuth token revocation endpoint for applicable refresh tokens and other supported revocable credentials.
- **SE-05:** Document limitations of JWT access token revocation and external SP session logout. No claim of instantaneous global logout in V1.
- **SE-06:** Track failed logins, unusual repeated requests, security events and session invalidation without storing token/secret contents.

### 4.11 OAuth 2.0 Device Authorization Grant with QR Code (RFC 8628) — V1

**Purpose:** Enable users to authorize CLI tools, devices and applications with limited input capabilities. This is an OAuth **device authorization grant**, not a new password authentication factor and not interchangeable with QR browser login in §4.12.

**Functional requirements:**

- **DC-01:** Expose `POST /connect/deviceauthorization`, accepting registered `client_id` and an allowlisted optional `scope`. Enable `urn:ietf:params:oauth:grant-type:device_code` only for explicitly authorized clients; confidential clients authenticate according to their registered method.
- **DC-02:** Return a high-entropy, opaque `device_code`, human-friendly `user_code`, `verification_uri`, `expires_in`, `interval`, and where supported `verification_uri_complete`. Display a QR encoding the HTTPS `verification_uri_complete` (not the `device_code`, access token or client secret).
- **DC-03:** Always display the human-readable verification URI and user code alongside the QR. Permit manual entry through `/activate` when cameras are unavailable or QR scanning is not desired.
- **DC-04:** When the authorization URL opens on a phone, authenticate the approving user via the existing local/SSO or federated login system. Reuse session and RBAC checks. An unauthenticated scan must first authenticate the user; scanning alone never grants access.
- **DC-05:** Display requesting application name, allowed scopes/resources, device/request context, the human-readable code and a clear explanation of what approval will do. Require explicit user approval or denial; the code shown in the approving UI must be compared to the requesting device's displayed code.
- **DC-06:** Use the existing `POST /connect/token` for `grant_type=urn:ietf:params:oauth:grant-type:device_code`. Support RFC 8628 `authorization_pending`, `slow_down`, `access_denied`, `expired_token`, polling interval, and single-use atomic redemption.
- **DC-07:** Bind authorization state to the registered client and requested scopes/audiences. Do not expand permissions on approval; tokens represent the actual authenticated user and allowed client scope, subject to RBAC.
- **DC-08:** Short expiry (configurable; recommended 5–10 minutes), rate limits for code guessing and token polling, bounded attempts, durable state for multi-instance deployments, revocation/cleanup, audit events, and generic external failure messages.
- **DC-09:** Protect against cross-device consent phishing: do not permit unrecognized or sensitive clients by default; apply RFC 10027 recommendations, risk-tiered restrictions, clear approval context, and additional binding/proximity mechanisms where the threat model requires them. QR and code matching alone do **not** eliminate phishing risks.
- **DC-10:** No mobile app is needed; activation works in a responsive browser. A dedicated companion app is a future enhancement only.

**Normative flow:**

```text
1. CLI/device -> POST /connect/deviceauthorization (client_id, scope)
2. IdP -> device_code + user_code + verification_uri[_complete] + interval + expiry
3. CLI/device shows QR + URL + user_code; polls token endpoint at allowed interval
4. User scans QR or enters code -> /activate; signs in if necessary
5. IdP displays client, scopes, code and risk warning; user approves or denies
6. IdP atomically records decision; token endpoint returns tokens only after approval
7. CLI/device obtains tokens; code cannot be reused
```

**Explicit V1 limitation:** Device authorization is not intended to bypass interactive policies, turn API keys into user credentials, or provide Device Code grants to arbitrary unregistered clients.

### 4.12 QR-Code Browser Login — V1 (Cross-Device Login Approval)

**Purpose:** Let a user sign into a desktop browser's IdP login page by scanning its QR challenge with a **different, already authenticated** phone browser (or by authenticating on that phone before approval). This is a **proprietary cross-device session approval flow**, **not** itself the OAuth Device Authorization Grant and **not** a separately standardized OIDC authentication method. It ultimately resumes the original OIDC/SAML browser flow through the normal server-side authentication session.

**Functional requirements:**

- **QL-01:** Display a **Sign in with QR Code** option on the IdP browser login page, subject to application and platform policy. Continue to offer existing federation/login methods as fallback.
- **QL-02:** The backend creates a single-use, high-entropy, short-lived **pending login challenge**, cryptographically bound server-side to the exact original browser login transaction and browser cookie/session. Preserve OIDC `state`/`nonce`/PKCE or SAML request ID and trusted SP information without exposing them in the QR.
- **QL-03:** Show a QR containing only an HTTPS URL on the IdP's allowlisted origin with an opaque, purpose-limited challenge reference; never encode an access token, ID token, authorization code, cookie, password, private key or client secret.
- **QL-04:** A mobile browser opening the QR URL authenticates the user through existing IdP session/federation if needed. A valid phone session is a prerequisite for passwordless *approval*, not something the QR itself supplies.
- **QL-05:** The mobile approval page must display the requesting app/website, the target browser/device context where reliable, approximate request time, a short transaction comparison code on both screens, and distinct **Approve** and **Deny** actions. User must deliberately approve; scan does not equal consent.
- **QL-06:** Defend against QR-login hijacking and attacker-presented QR challenges (OWASP QRLJacking). Include explicit warning not to approve requests initiated elsewhere, use matching-code confirmation and device/browser context, apply risk-based step-up or disallow QR login for sensitive administrative operations, and consider stronger proximity/device binding before deployment to high-risk environments. Matching codes and warnings alone are not a guarantee against real-time phishing.
- **QL-07:** After approval, the IdP **only** completes the session for the original bound browser and its original pending login request; it must not return reusable authentication credentials to the phone, place tokens in the QR URL, or log in an unrelated browser that possesses a copied challenge URL.
- **QL-08:** The desktop browser observes request status via authenticated, browser-bound polling or same-origin server-sent events. Statuses: pending, scanned (informational), approved, denied, expired, consumed. Never treat 'scanned' as authenticated.
- **QL-09:** Expire challenges quickly (recommended 60–120 seconds), rotate on manual refresh, invalidate after use or cancellation, enforce atomic single-use consumption, rate-limit creation/approval, and clean up abandoned records. No perpetual QR challenges.
- **QL-10:** Revalidate user status, session policy, app eligibility and required authentication strength immediately before completion. If the phone authenticated only with weak assurance, step-up or deny high-assurance destination apps. Maintain safe handling of concurrent mobile/desktop sessions and logout.
- **QL-11:** Emit auditable `QrLoginCreated`, `QrLoginScanned`, `QrLoginApproved`, `QrLoginDenied`, `QrLoginExpired`, `QrLoginConsumed`, and suspicious-activity events, without logging raw QR challenge references or session secrets.
- **QL-12:** Return the user to the *already validated original* OIDC authorization or SAML login transaction. Preserve registered redirect URI, ACS, `InResponseTo`, state, PKCE, and normal consent/authorization checks. Never use user-supplied QR callback destinations.

**Normative flow:**

```text
1. Desktop browser opens IdP login for a registered OIDC app or SAML SP
2. User selects 'Sign in with QR'; IdP binds new challenge to desktop session
3. Desktop shows rotating/expiring QR + short comparison code
4. Phone scans QR -> IdP origin; authenticates via existing session/Entra/Okta
5. Phone shows target app/device + matching code and Approve / Deny
6. User explicitly approves; IdP records authenticated approving identity
7. Desktop polls with its own bound session; backend atomically completes login
8. Existing OIDC/SAML transaction resumes; QR challenge expires/consumes
```

**Assumptions and exclusions:** V1 uses the mobile **web browser**, not a proprietary mobile app, passkey enrollment, camera identity proofing or biometric authentication. QR login requires a usable phone authentication mechanism. If no external IdP is configured, ordinary users need an independently specified local authentication method; the QR feature does not solve initial human enrollment.

**Security release gate:** Perform attack simulations for copied QR, attacker-originated login, challenge/session swapping, replay, race-to-consume, phishing/approval fatigue, malicious deep links, cross-origin navigation, stolen session cookies, CSRF, and app-context tampering. Apply RFC 10027 cross-device guidance plus OWASP QRLJacking and ASVS checks, with documented residual risks.

## 5. Web UI Requirements

The UI is part of the **IdP product**, not a separate stand-alone application. Prefer an Angular frontend packaged as static files served from the same ASP.NET Core origin. Use a clean responsive design, Noto Sans, accessible controls, clear statuses and explicit confirmation for destructive actions.

### 5.1 Admin Portal Screens

| Screen | Required actions |
|---|---|
| Dashboard | Total apps/clients, active users, federation health, recent authentication failures, expiring certificates |
| Applications | List/register/edit/disable OIDC, SAML, OAuth or API-key consumers |
| OIDC/OAuth Client Editor | Redirect URIs, grant types, scopes, audiences, secrets, lifetimes, PKCE settings |
| SAML SP Editor | Import metadata XML/URL, entityID, ACS URL, certificates, signing policies, NameID/attribute mapping, export IdP metadata |
| Federation Providers | Create Entra/Okta OIDC connection, inspect metadata, test login/configuration, enable/disable |
| Users | Search/list identities, view source, status, linked external identity, assigned roles, session revocation |
| Roles & Permissions | Create roles, assign application permissions, grant/remove principal roles |
| API Keys | Create key, one-time reveal, copy, view metadata/last use, rotate/revoke |
| Keys & Certificates | View active/retiring signing keys, expiry, scheduled rotation, JWKS and SAML metadata |
| Sessions & Audit | Filter authentication/security events, revoke sessions, export safe audit records |
| Device Authorization Settings | Per-client Device Code grant enablement, expiry, polling limits, scope controls and recent approvals |
| QR Login Settings | Per-app enablement, challenge lifetime, trusted-origin policy, risk restrictions and QR login audit filters |
| Settings | Issuer URL, session/token lifetimes, trusted proxy configuration, security policy and maintenance |

### 5.2 End-User Screens

- Sign-in/start page showing available local (if enabled) and federated sign-in options.
- External provider chooser if multiple applicable providers exist.
- Logout confirmation/completion screen.
- Clear access denied, expired request, unknown application, session expired and federation unavailable screens.
- Device activation page (`/activate`) with QR-linked or manually entered code, app/scopes/confirmation display, approval and denial.
- QR browser login option with challenge image, visible matching code, expiration countdown, refresh/cancel and fallback sign-in.
- Mobile-responsive QR login approval page with target-app/browser details, code comparison, Approve/Deny and safe expired-request messages.
- No intrusive end-user administration experience and no unnecessary consent flow in V1 (except explicit required Device Code / QR login approvals).

### 5.3 UI Security and Experience

- All admin actions must call server-side authorized APIs; do not rely on hidden buttons for security.
- Require appropriate platform admin role; protect CSRF, session fixation, content injection and XSS.
- Never persist client secret, API key or private key in browser storage; one-time reveal and explicit copy affordance.
- Support loading, success, failure, validation and empty states.
- WCAG 2.2 AA accessibility target, keyboard support and responsive desktop/tablet usability.
- Prefer server-side pagination/filtering for lists and searchable audit events.
- Provide setup helpers: OIDC integration summary, SAML metadata download, federation callback URL, verification/test flow.

## 6. Initial API / Endpoint Inventory

**OAuth/OIDC (public protocol endpoints):**

```text
GET  /.well-known/openid-configuration
GET  /.well-known/jwks.json
GET  /connect/authorize
POST /connect/token
GET  /connect/userinfo
POST /connect/userinfo        # only if supported and advertised
POST /connect/revoke
POST /connect/deviceauthorization   # RFC 8628; grant enabled per client
GET  /connect/logout          # method/shape must match chosen logout profile
POST /connect/logout         # only if supported by chosen logout profile
```

**SAML IdP (public protocol endpoints):**

```text
GET  /saml/metadata
GET  /saml/sso                 # HTTP-Redirect AuthnRequest binding
POST /saml/sso                # optional inbound POST binding; not required in V1
```

The IdP **returns** its SAML Response via a browser auto-submitted HTTP POST form to each registered SP's ACS endpoint; the ACS is hosted by the SP, **not** by the IdP.

**Device and QR login browser routes (protected according to flow):**

```text
GET  /activate                     # RFC 8628 verification UI, manual code fallback
POST /activate/approve             # authenticated approval, CSRF protected
POST /activate/deny                # authenticated denial, CSRF protected
GET  /login/qr                     # end-user QR login UI
POST /api/auth/qr-login/challenges # bind challenge to requesting browser session
GET  /api/auth/qr-login/status     # browser-bound polling; challenge reference in bound state
GET  /login/qr/approve             # mobile confirmation UI; opaque one-use reference
POST /api/auth/qr-login/approve    # authenticated mobile approval, CSRF protected
POST /api/auth/qr-login/deny       # authenticated mobile denial, CSRF protected
POST /api/auth/qr-login/cancel     # original browser cancellation
```

These are provisional application routes, not standards-defined endpoints. Apply purpose-separated cookies, CSRF controls, no-store responses and referrer-safe links; ensure authorization does not rely on a QR reference alone.

**Admin APIs (authenticated/authorized):**

```text
/api/admin/applications
/api/admin/clients
/api/admin/clients/{id}/secrets
/api/admin/saml/service-providers
/api/admin/federation/providers
/api/admin/users
/api/admin/roles
/api/admin/permissions
/api/admin/role-assignments
/api/admin/api-keys
/api/admin/keys
/api/admin/sessions
/api/admin/audit
/api/admin/settings
```

**Health/operations:**

```text
/health/live
/health/ready
```

Route names are provisional. Discovery/profile standards take precedence over naming preferences; endpoints must be fixed and documented before client integration.

## 7. Data Model (Logical)

| Table/Entity | Primary responsibility |
|---|---|
| `Applications` | Application type, owner, status and allowed resources |
| `OAuthClients` | Client IDs, redirect URIs, grant types, scopes/audiences and policies |
| `ClientSecrets` | Protected secret verifiers, lifecycle and rotation |
| `SamlServiceProviders` | EntityID, metadata, ACS, signed-request policy and NameID settings |
| `SamlCertificates` | Trusted SP signing certs, IdP signing cert metadata and rollover |
| `FederationProviders` | Entra/Okta OIDC configuration and trust policy |
| `Users` | Platform user identities and status |
| `ExternalIdentities` | External issuer/subject and unique link to local user |
| `ServicePrincipals` | Machine/API-key identities |
| `Roles` | Application-scoped or platform administration roles |
| `Permissions` | Normalized action permissions and scope association |
| `RolePermissions` | Role-to-permission assignments |
| `PrincipalRoles` | User/service principal-to-role assignments |
| `ExternalGroupRoleMappings` | Configured provider claim/group to local role mapping |
| `Sessions` | User SSO sessions and security context |
| `Authorizations` | Recorded OIDC authorization grants/consents where necessary |
| `AuthorizationCodes` | Short-lived single-use authorization codes |
| `RefreshTokens` | Hashed values, client binding, rotation family, expiry and reuse state |
| `ApiKeys` | Hashed API-key verifier, principal, scopes and lifecycle |
| `SigningKeys` | Key metadata, purpose, status, certificates and protected private-key references |
| `SamlRequestState` | Pending AuthnRequest ID, SP, expiry, relay and correlation data |
| `ReplayCache` | Short-lived replay prevention values with atomic insert semantics |
| `AuditEvents` | Authentication, key, config, authorization and admin changes |
| `DeviceAuthorizations` | RFC 8628 client, hashed device/user code identifiers, requested scopes, expiry, polling interval, approval state, approving principal, consumed timestamp |
| `QrLoginChallenges` | Hashed opaque challenge reference, original browser/session binding, originating protocol transaction, app, expiry, status, approving principal, consumed timestamp |
| `CrossDeviceSecurityEvents` (logical view or event type) | Cross-device abuse indicators and risk decisions; may be implemented within `AuditEvents` |

**Storage requirements:** Support SQL Server initially (or PostgreSQL if chosen); keep provider-specific persistence behind interfaces. Automatic schema migration, transaction safety, indexes for issuer/subject/client ID/token family, unique constraints, cleanup and retention must be tested. Secrets/private keys are not stored as ordinary plaintext table fields.

## 8. Security Baseline and Threat Model

### 8.1 General Controls

- Enforce HTTPS, secure headers, HSTS in appropriate deployments, strict TLS/certificate validation.
- Encrypt signing and federation secrets at rest using OS-backed/protected-key mechanisms; support external secret store integration later.
- Prefer asymmetric keys; use strict key usage separation and rotation.
- Validate issuer, audience, expiration, scope, redirect URIs and algorithm allowlists.
- Apply rate limits and credential-stuffing/abuse detection to login, authorization and token endpoints.
- Audit all authentication attempts and privileged changes; sanitize PII and never log credentials, raw tokens, authorization codes or SAML assertions.
- Apply secure cookies (`HttpOnly`, `Secure`, appropriate `SameSite`), CSRF protection and host/trusted-proxy restrictions.
- Validate structured request sizes and XML parsing limits; apply CSP/XSS protections to login and admin UI.
- Require admin isolation and least privilege; establish secure initial configuration and bootstrap procedure.
- Define backup/recovery for database, signing keys, encrypted data and replay/session state; exercise restore.
- Provide emergency key compromise/runbook and credential revocation processes.

### 8.2 Specific Security Scenarios to Test

1. Authorization code interception, PKCE downgrade, redirected-code substitution, nonce/state mismatch.
2. Token substitution, JWT algorithm/key confusion, invalid issuer/audience, JWE misuse and unsafe claim release.
3. Refresh-token theft, rotation replay, family revocation and logout edge cases.
4. SAML XML signature wrapping, duplicate ID, weak/invalid signature, untrusted SP metadata, ACS manipulation, replay and RelayState misuse.
5. Federation issuer mix-up, provider misconfiguration, user account linking collision and role escalation through group claims.
6. API key extraction attempts, privilege escalation, disabled/expired key use and leaked key exposure.
7. Admin UI/API broken object level authorization, CSRF/XSS, sensitive audit/log output and improper secrets disclosure.
8. Parallel requests and race conditions in one-time codes, refresh rotation, SAML pending requests and replay caches.

## 9. Non-Functional Requirements

| Area | V1 expectation |
|---|---|
| Hosting | Self-hosted ASP.NET Core on IIS, Docker or Podman; avoid mandatory cloud managed services |
| UI delivery | Same origin as backend where feasible |
| Database | One supported RDBMS in the first certified release, abstraction for the second |
| Availability | Graceful startup/shutdown, health checks; scale-out only with shared persistent/session/rotation/replay state |
| Observability | Structured logs, correlation IDs, trace hooks, metrics on latency/errors/auth outcomes, no secrets |
| Performance | Establish and benchmark measurable latency/throughput SLOs with representative client and SAML/OIDC test traffic before production |
| Retention | Configurable audit retention and cleanup for expired codes, replay values, sessions and tokens |
| Backup | Restorable data + protected keys; documented recovery time and key restoration |
| Security | OWASP ASVS-aligned app review, OAuth BCP, SAML OWASP cases, independent testing |
| Privacy | Data minimization, controlled claims/attributes, configurable PII retention, documented legal obligations |
| Accessibility | WCAG 2.2 AA as a UI acceptance target |
| Documentation | Admin guide, SP/OIDC integration guides, deployment, keys/rotation, troubleshooting, security runbooks |

## 10. Delivery Phases and Dependencies

A phased plan is essential because interactive identity flows depend on sessions, human login and protected key management.

| Phase | Scope | Exit criteria |
|---|---|---|
| **0. Architecture & threat modeling** | Confirm local vs federated human login, deployment, protocol library selection, single-/multi-tenancy, trust boundaries, conformance matrix | ADRs, data model, threat model and interface contracts signed off |
| **1. Identity foundation** | Host, database migrations, principals, sessions, key store, audit, admin bootstrap, basic Angular shell | Secure bootstrap, operational health and role-gated admin access |
| **2. OAuth 2.0 / OIDC** | Client registry, client credentials, authorization code + PKCE, discovery, JWKS, token validation, refresh rotation, silent/session login | Reference OIDC client completes interactive and silent/refresh flows; negative tests pass |
| **3. Federation** | Generic OIDC upstream, Entra/Okta configuration, claims mapping, identity linking, JIT provisioning | Federated login tested independently with Entra and Okta |
| **4. SAML IdP** | Metadata, SP registration, Redirect AuthnRequest, POST Response, signing and security defenses | SAML SP-initiated login and OASIS/OWASP interoperability/attack matrix pass |
| **5. API Keys & RBAC** | Key lifecycle, permission enforcement, application role mapping and admin workflows | Cross-application isolation and negative authorization tests pass |
| **5A. Device Code + QR** | RFC 8628 grant, `/activate` UI, QR verification shortcut, cross-device browser login, challenge lifecycle, phishing controls and abuse tests | Both flows independently pass end-to-end + negative test matrices; no QR-only automatic authentication |
| **6. UI completion & hardening** | Full admin screens, end-user pages, usability, performance, deployment, test automation, external assessment | Production release checklist and security evidence complete |

### 10.1 Estimated Effort

These are planning ranges, not commitments. Assuming a skilled team familiar with IAM protocols and reuse of mature protocol libraries, the **updated entire V1** is approximately **25–41 engineer-weeks**, with a possible **14–24 calendar-week** delivery window using parallel streams and QA/security support. Local username/password authentication, full multi-tenancy, advanced SAML feature support, or writing protocol implementations from scratch will increase this materially. The work estimate must be refined after the Phase 0 decisions and protocol-library proof of concept.

The two QR workstreams add roughly **4–7 engineer-weeks** (Device Code grant/QR ~1–2; QR browser login ~2–3; shared abuse testing/hardening ~1–2), assuming foundational OIDC, sessions and federation already work. Treat these as budgetary estimates; high-assurance proximity binding or a companion mobile app increases scope.

### 10.2 Suggested Work Breakdown

- **Backend/security:** protocol endpoints, keys, token/session lifecycle, SAML, federation, authorization, persistence.
- **Frontend:** Angular administration pages, integration setup helpers, sign-in/error/session pages, QR login desktop and phone approval experiences, and device activation UI.
- **QA/security:** standards conformance test matrix, reference SP/RP interoperability, penetration and abuse tests, CI regression suite.
- **DevOps:** IIS/container packaging, TLS, keys/certificates, health/monitoring, backup/restore and deployment guides.

## 11. Acceptance Criteria / Definition of Done

**Overall release gates:**

- [ ] Registered OAuth confidential client receives a signed, audience-bound access token and cannot request unauthorized scopes.
- [ ] OIDC public browser client successfully completes Authorization Code + PKCE without a client secret.
- [ ] OIDC discovery and JWKS accurately describe deployed behavior and support key rollover.
- [ ] `prompt=none` succeeds with a valid session and returns the correct protocol error without one.
- [ ] Interactive-client refresh tokens rotate safely and detected reuse revokes the affected family.
- [ ] JWS signature verification and configured JWE encryption/decryption pass interoperability/negative cases.
- [ ] Entra ID and Okta each authenticate a test identity through independently configured OIDC connections.
- [ ] SAML registered SP completes **SP-initiated Redirect/POST** Web Browser SSO and receives an appropriately signed assertion/response.
- [ ] SAML conformance tests cover request validation, metadata, issuer/ACS trust, destination, InResponseTo, NameID, conditions, signature, replay, certificate rollover and attribute release.
- [ ] OWASP SAML attack tests reject XML signature wrapping, XXE, malicious ACS, invalid/weak signature, duplicate IDs, replay and altered RelayState redirect attempts.
- [ ] RFC 8628 Device Authorization Grant returns correct standard fields, accepts QR/manual verification, obeys polling/error codes, refuses unauthorized clients, and issues token only once after explicit user approval.
- [ ] Device Code QR contains only the allowed verification HTTPS URL, while the device displays the comparison user code; approval UI makes client/scopes clear.
- [ ] QR browser login works end to end from a second authenticated phone browser, preserving the original OIDC or SAML transaction, with manual/federated sign-in fallback.
- [ ] QR browser login cannot be approved by scanning alone and cannot complete a different browser's session; replay, copied-code, challenge swapping, expiration and concurrent approval tests fail safely.
- [ ] RFC 10027/OWASP QRLJacking threat scenarios have explicit mitigations, automated negative tests where practical, security review evidence and documented residual risk.
- [ ] API key can be created and revealed once, used with its assigned permission, rotated, expired and revoked.
- [ ] Platform admins cannot silently gain consumer application permissions and app roles cannot leak across app boundaries.
- [ ] Admin UI supports every V1 management operation; end-user login/error/logout pages are accessible and responsive.
- [ ] Audit records explain who changed a client, application, provider, key, role or session, without exposing secrets.
- [ ] System can be deployed, upgraded, backed up and restored in a self-hosted target environment.
- [ ] Security review includes protocol interoperability tests and independent assessment or equivalent specialist review.
- [ ] Known deviations from OASIS/OWASP/OIDC requirements are documented and resolved before any unqualified compliance claim.

## 12. Decisions to Freeze During Architecture Phase

| Decision | Default recommendation | Reason |
|---|---|---|
| Human login in V1 | Federated OIDC for ordinary users; protected emergency local admin | Browser SSO requires a real human authentication method |
| Full local user passwords | Defer unless independent login is mandatory | Adds password policy, reset, MFA/risk and account recovery work |
| Upstream federation | OIDC only to Entra/Okta in V1 | Avoid doubling SAML SP and IdP implementation scope |
| SAML request binding | HTTP-Redirect inbound | Common SP-initiated pattern |
| SAML response binding | HTTP-POST outbound | Common Web Browser SSO pattern |
| SAML signing | Signed assertions as baseline, with configurable response signing | Balances trust and SP interoperability |
| OIDC flow | Authorization Code + PKCE S256 | Modern secure baseline |
| Refresh tokens | Only interactive eligible clients, with rotation | Standards-aligned; avoid M2M refresh tokens |
| Device Code | RFC 8628 as explicit per-client opt-in; QR + text code | Useful for CLI/limited-input devices; avoid global enablement |
| QR browser login | Enabled per relying app, mobile browser approval, explicit confirmation | No native phone app or independent authenticator required; mitigate QR hijacking |
| Mobile authentication for QR | Existing phone browser session or federated sign-in, with step-up when needed | QR alone is not identity proof |
| Cross-device risk | Apply RFC 10027 plus OWASP QRLJacking test matrix | QR login/authorization introduces phishing and session-hijack threats |
| Authorization | Flat, application-scoped RBAC | Easy to administer and evaluate |
| Database | SQL Server first (or PostgreSQL if preferred) | Reduce initial conformance matrix |
| UI | Angular served under same origin | Simple deployment and cookie/session behavior |
| Tenancy | Single-tenant V1, tenant-aware schema boundaries | Lower V1 risk while preserving future options |
| Protocol libraries | Proven maintained libraries with license/security review | Avoid protocol-implementation vulnerabilities |

## 13. Standards and Security References

These are implementation inputs, not proof of compliance. The corresponding requirements should be traced to test evidence.

- OASIS SAML 2.0 specifications and conformance resources: https://docs.oasis-open.org/security/saml/v2.0/
- OASIS SAML 2.0 Technical Overview, including SP-initiated Redirect/POST example: https://docs.oasis-open.org/security/saml/Post2.0/sstc-saml-tech-overview-2.0.html
- OWASP SAML Security Cheat Sheet: https://cheatsheetseries.owasp.org/cheatsheets/SAML_Security_Cheat_Sheet.html
- OWASP SAML Authentication Testing: https://wstg.owasp.org/latest/4-Web_Application_Security_Testing/04-Authentication/12-SAML_Authentication/
- OpenID Connect Core 1.0: https://openid.net/specs/openid-connect-core-1_0.html
- OpenID Connect Discovery 1.0: https://openid.net/specs/openid-connect-discovery-1_0.html
- OAuth 2.0 Authorization Framework, RFC 6749: https://www.rfc-editor.org/rfc/rfc6749
- OAuth 2.0 PKCE, RFC 7636: https://www.rfc-editor.org/rfc/rfc7636
- OAuth 2.0 Security Best Current Practice, RFC 9700: https://www.rfc-editor.org/rfc/rfc9700
- JWT, RFC 7519: https://www.rfc-editor.org/rfc/rfc7519
- JWS, RFC 7515: https://www.rfc-editor.org/rfc/rfc7515
- JWE, RFC 7516: https://www.rfc-editor.org/rfc/rfc7516
- JWK, RFC 7517: https://www.rfc-editor.org/rfc/rfc7517
- JWA, RFC 7518: https://www.rfc-editor.org/rfc/rfc7518
- JWT Best Current Practices, RFC 8725: https://www.rfc-editor.org/rfc/rfc8725
- OAuth Token Revocation, RFC 7009: https://www.rfc-editor.org/rfc/rfc7009
- OAuth 2.0 Device Authorization Grant, RFC 8628: https://www.rfc-editor.org/rfc/rfc8628
- Best Current Practice for Security of Cross-Device Flows, RFC 10027: https://www.rfc-editor.org/rfc/rfc10027
- OWASP QRLJacking (QR-code login attack): https://owasp.org/www-community/attacks/Qrljacking

---

**Implementation recommendation:** Treat OIDC/OAuth and SAML as independent protocol adapters over the same identity, session and RBAC core. Build and certify one narrow, secure interoperability profile for each protocol before extending profiles or grants. Do not call the platform “OASIS-compliant” or “OWASP-compliant” solely because individual features are present; require standards-mapped test evidence and an explicit release approval.
