# V1 requirements -> implementation -> evidence

Status legend: **Done** = implemented with automated evidence | **Done (manual)** = implemented, verified manually or by design review only | **Partial** = implemented with documented gaps | **Deferred** = out of V1 scope by decision.
No standards conformance is claimed. Independent security review and protocol conformance testing (requirements section 11) remain open release gates.

Test evidence lives in `tests/AbsoluteSinere.Tests` (MSTest, SQL Server test database `AbsoluteSinereTestDb`). Run with `dotnet test tests/AbsoluteSinere.Tests`.

| Area | Req. | Implementation | Evidence | Status |
|---|---|---|---|---|
| Clients | CM-01..04 | `Admin/AdminApplications.cs`, `Data/Entities.cs` | `AdminApiTests.Clients_*` | Done |
| | CM-02/03 one-time secret, HMAC verifier | `NewSecret`, `SecretHasher` | `Clients_CreateRevealsSecretOnce_*` (secret absent from reads and audit) | Done |
| | CM-05 exact redirect matching | `AuthorizeEndpoint`, `ValidateRedirectUri` | `Authorize_RejectsUnsafeRequests`, `Clients_*` | Done |
| | CM-06 rotation with overlap | secrets API (<=5 active) | `Clients_*` (rotate + revoke old) | Done |
| | CM-07 disable | client status + cache invalidation | `ClientCredentials_*` (disabled -> 401) | Done |
| | CM-08 audit | `AuditLog` (`AdminChange`) | `Clients_*` | Done |
| OAuth M2M | OA-01..05 | `TokenEndpoint.ClientCredentialsAsync` | `ClientCredentials_IssuesAudienceBoundToken_AndEnforcesPolicy` | Done |
| | OA-06 token validation | `AccessTokenValidator` (iss, aud, alg allowlist, typ `at+jwt`, lifetime) | userinfo/introspection tests | Done |
| OIDC | OI-01 discovery | `OidcModule.Discovery` | `Discovery_DescribesDeployedCapabilities` | Done |
| | OI-02/03 code + PKCE S256, state, nonce | `AuthorizeEndpoint`, `TokenEndpoint` | `AuthorizationCode_Pkce_*`, `Pkce_WrongVerifier_*`, `Authorize_RejectsUnsafeRequests` | Done |
| | OI-04/05 ID token, claims, userinfo | `TokenService`, `UserInfoAsync` | `AuthorizationCode_Pkce_IssuesValidTokens_AndUserInfo` | Done |
| | OI-07 server-side SSO session | `SessionService` (idle/absolute, revocable) | logout/disable tests | Done |
| | OI-08 login, provider chooser, errors | `Pages/Login`, `Pages/Error` | federation + flow tests | Done |
| | OI-09 end session | `EndSessionService`, `Pages/Logout` | `Revocation_And_Logout_*` | Done |
| | RFC 9207 `iss` response parameter | `AuthorizationCodeIssuer` | flow tests assert `iss` | Done |
| Silent/refresh | SI-01 `prompt=none` | `AuthorizeEndpoint` | `PromptNone_*` | Done |
| | SI-02..04 rotation, reuse -> family revocation | `TokenEndpoint.RefreshTokenAsync` | `RefreshToken_Rotates_*`, `RefreshToken_ConcurrentRedemption_*`, `AuthorizationCode_Replay_*` | Done |
| | SI-05 lifetimes | `SinereOptions` + per-client overrides | config | Done (manual) |
| | SI-06 iframe caveat | ADR-0001 limitation | - | Documented |
| JOSE | JO-01..03 JWS RS256, JWKS with kid, rollover | `TokenService`, `KeyStore` | `Keys_Rotation_PublishesThenRetires` | Done |
| | JO-04/05 nested JWE ID token | `TokenService` (RSA-OAEP + A256CBC-HS512) | `IdToken_IsNestedJwe_*` | Done - **deviation**: RSA-OAEP-256/A256GCM unsupported by Microsoft.IdentityModel 8.23 |
| | JO-06 key protection | Data Protection (+ optional DPAPI) | design review | Done (manual) |
| | JO-07 validation | `AccessTokenValidator` | tests | Done |
| | JO-08 backup/recovery | `docs/operations.md` | - | Documented |
| SAML | SA-01..14, SW-01..10 | `Protocols/Saml/*` | `SamlIdpTests` (38 tests incl. wrapping, XXE, replay, ACS, SigAlg) | Done |
| | SA-15 no SLO | - | - | Deferred (non-goal) |
| Federation | FE-01..03, FE-07, FE-09 | `Federation/FederationModule.cs`, admin API | `FederatedLogin_ProvisionsLinksAndMapsRoles` (self-federation E2E) | Done |
| | FE-04 link by iss+sub, never by email | `FederationLoginService` | same test asserts no email linking | Done |
| | FE-05/06 claims mapping, JIT, group->role | `SyncMappedRolesAsync` | same test (incl. platform-role escalation blocked) | Done |
| | FE-08 outage/revocation | `docs/operations.md` | - | Documented |
| | Real Entra ID / Okta tenants | - | - | **Open**: requires tenant credentials (release gate section 11) |
| API keys | AK-01..07 | `ApiKeys/ApiKeyModule.cs` | `ApiKeys_LifeCycle_WithGatewayIntrospection` | Done |
| RBAC | RB-01..08 | `RbacService`, `AdminDirectory.cs` | `Rbac_AssignmentsAndSafeguards`, `Roles_AreIncludedOnlyForTheAudienceApplication` | Done |
| | Application administrator (delegated per-app admin) | - | - | **Deferred**: V1 has platform admin + auditor only |
| Sessions | SE-01..06 | `SessionService`, revocation | logout/disable/revoke tests | Done |
| Device code | DC-01..08 | `OidcModule.DeviceAuthorizationAsync`, `TokenEndpoint.DeviceCodeAsync`, `Pages/Activate` | `DeviceCode_FullFlow_*`, `DeviceCode_Denied_*` | Done |
| | DC-09 phishing controls | per-client opt-in, unverified-app warning, rate limits | design review | Partial (proximity binding not implemented) |
| QR login: session scope | QL-06/07 | QR sessions scoped to one application, never admin | `H1_QrSession_*` | Done |
| QR login | QL-01..12 | `CrossDevice/CrossDeviceModule.cs`, `Pages/QrLogin`, `Pages/QrApprove`, `wwwroot/js/qr-login.js` | `QrLogin_EndToEnd_*`, `QrLogin_WrongNumber_*`, `QrLogin_Expired_*` | Done |
| | QL-06 QRLJacking | number matching, browser binding, warnings, disabled for platform admin | tests above | Partial - real-time relay phishing remains a residual risk |
| QR encoder | ISO/IEC 18004 | `Qr/QrCode.cs` | `QrCodeTests` (independent decoder with RS syndrome check, standard format/version codewords) | Done |
| Admin UI | section 5.1 | `src/AbsoluteSinere.Admin` (Angular) | build + manual | See README |
| User types (IdP users vs app users) | Product decision | `UserType`, `RbacService.HasAnyRoleAsync`, users API | `UserTypes_OnlyIdpUsersCanAdminister` | Done |
| Message-code dictionary | Product decision | `Infrastructure/Messages.cs`, problem+json `code`, coded end-user pages, audit `Code` | `ApiErrors_CarryDictionaryCodes`, `EndUserPages_ShowCodes_AndAuditRecordsThem` | Done |
| JWE per application (ID tokens per client, access tokens per API) | JO-04/05 | `TokenService.Encrypt`, `EncryptionKeys` | `Jwe_PerApi_AccessTokens_And_PerClient_IdTokens`, `IdToken_IsNestedJwe_*` | Done |
| ASCII-only text content | Product rule | sweep + guard test | `TextContent_IsAsciiOnly` | Done |
| White-label branding | Product decision | `Branding/BrandingModule.cs`, Admin -> Branding | `BrandingTests` (sign-in pages, CSS-injection, contrast, SVG sanitisation) | Done |
| End-user UI | section 5.2 | Razor pages sharing `wwwroot/css/sinere.css` | flow tests | Done |
| Security headers / CSP | section 8.1 | `SecurityHeadersMiddleware` (nonce CSP, frame-ancestors none) | manual (curl) | Done (manual) |
| Rate limiting | section 8.1, DC-08, QL-09 | ASP.NET Core rate limiter per IP | - | Done (manual) |
| Health | section 6 | `/health/live`, `/health/ready` | manual | Done (manual) |
| Performance SLOs | section 9 | caches (keys, clients, scopes, sessions, API keys), set-based EF updates, pooled DbContext, async audit | - | **Open**: benchmark before production |
| Internal security review | section 8, section 11 | [security-review-2026-11-21.md](security-review-2026-11-21.md): 1 high, 5 medium, 12 low; all high/medium fixed | `SecurityRegressionTests` | Done |
| Independent assessment | section 11 | - | - | **Open** |
