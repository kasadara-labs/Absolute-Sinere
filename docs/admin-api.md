# Admin API contract (V1)

Base path `/api/admin`. JSON, camelCase. Same-origin cookie session (`__Host-sinere.session`).
Mutating requests (POST/PUT/DELETE) must send header `X-XSRF-TOKEN` with the value of the JS-readable cookie `XSRF-TOKEN`
(issued by `GET /api/admin/me`; Angular's `withXsrfConfiguration({cookieName:'XSRF-TOKEN', headerName:'X-XSRF-TOKEN'})` handles it).

- `401` -> not signed in: navigate to `/login?returnUrl=/admin/`.
- `403` -> signed in but lacks `platform.admin` (writes) / `platform.auditor` or admin (reads).
- Errors: RFC 7807 `application/problem+json`; validation errors as `{ title, status, errors: { field: string[] } }`.
- Paged lists: query `?q=&page=1&pageSize=25` -> `Paged<T>`.
- Timestamps: ISO-8601 strings (UTC offset).
- Secrets (client secrets, API keys) are returned **only once** in create/rotate responses; never in reads.

```ts
interface Paged<T> { items: T[]; total: number; page: number; pageSize: number; }
type Status = 'Active' | 'Disabled';
type ApplicationKind = 'Oidc' | 'Saml' | 'Api' | 'Service' | 'Platform';
type ClientType = 'Confidential' | 'Public';
type KeyUse = 'Signing' | 'Saml';
type KeyStatus = 'Pending' | 'Active' | 'Retiring' | 'Retired';
type PrincipalType = 'User' | 'ServicePrincipal';
type ScopeKind = 'Identity' | 'Resource';

interface Me { userId: string; name: string; roles: string[]; canWrite: boolean; issuer: string; }

interface Dashboard {
  applications: number; clients: number; samlServiceProviders: number; users: number; activeSessions: number; apiKeys: number;
  federationProviders: { id: string; displayName: string; status: Status }[];
  recentFailures: AuditEvent[];            // last 10 failure events
  expiringKeys: KeyInfo[];                 // active/retiring keys expiring within 30 days
  authOutcomes24h: { success: number; failure: number };
}

interface ApplicationInfo { id: string; name: string; description?: string; kind: ApplicationKind; owner?: string; audience?: string;
  status: Status; qrLoginEnabled: boolean; createdAt: string; updatedAt: string; clientCount: number; samlCount: number; roleCount: number; }
interface ApplicationUpsert { name: string; description?: string; kind: ApplicationKind; owner?: string; audience?: string; qrLoginEnabled: boolean; }
// GET /applications?q&kind&page&pageSize -> Paged<ApplicationInfo>; GET /applications/{id} -> ApplicationInfo
// POST /applications (ApplicationUpsert) -> ApplicationInfo; PUT /applications/{id}; POST /applications/{id}/enable|disable; DELETE /applications/{id}

interface SecretInfo { id: string; hint: string; description?: string; createdAt: string; expiresAt?: string; revokedAt?: string; lastUsedAt?: string; }
interface ClientDetail { id: string; applicationId: string; applicationName: string; clientId: string; displayName: string; clientType: ClientType;
  status: Status; allowedGrantTypes: string[]; redirectUris: string[]; postLogoutRedirectUris: string[]; allowedScopes: string[];
  requirePkce: boolean; includeRolesInTokens: boolean; accessTokenLifetimeSeconds?: number; refreshTokenLifetimeSeconds?: number;
  refreshTokenIdleSeconds?: number; idTokenEncryptionJwk?: string; deviceCodeTrusted: boolean; secrets: SecretInfo[]; createdAt: string; updatedAt: string; }
interface ClientUpsert { applicationId?: string; newApplicationName?: string; clientId?: string /* generated when empty, create only */;
  displayName: string; clientType: ClientType; allowedGrantTypes: string[]; redirectUris: string[]; postLogoutRedirectUris: string[];
  allowedScopes: string[]; requirePkce: boolean; includeRolesInTokens: boolean; accessTokenLifetimeSeconds?: number;
  refreshTokenLifetimeSeconds?: number; refreshTokenIdleSeconds?: number; idTokenEncryptionJwk?: string; deviceCodeTrusted: boolean; }
// grant types: 'authorization_code' | 'client_credentials' | 'refresh_token' | 'urn:ietf:params:oauth:grant-type:device_code'
// GET /clients?q&applicationId&page -> Paged<ClientDetail>; GET /clients/{id} -> ClientDetail
// POST /clients (ClientUpsert) -> { client: ClientDetail; secret?: string }   (secret only for Confidential)
// PUT /clients/{id} (ClientUpsert) -> ClientDetail; POST /clients/{id}/enable|disable; DELETE /clients/{id}
// POST /clients/{id}/secrets { description?: string; expiresInDays?: number } -> { secret: string; info: SecretInfo }
// POST /clients/{id}/secrets/{secretId}/revoke -> SecretInfo
// GET /clients/{id}/integration -> { issuer, discoveryUrl, authorizeUrl, tokenUrl, userinfoUrl, jwksUrl, deviceAuthorizationUrl, logoutUrl }

interface ScopeInfo { id: string; name: string; description?: string; kind: ScopeKind; applicationId?: string; applicationName?: string; audience?: string; }
// GET /scopes -> ScopeInfo[]; POST /scopes { name, description?, kind, applicationId? } -> ScopeInfo; DELETE /scopes/{id}

interface AcsEndpoint { index: number; url: string; isDefault: boolean; }
interface AttributeRule { claim: 'email'|'name'|'given_name'|'family_name'|'username'|'roles'|'permissions'|'sub'; name: string; }
interface SamlSpDetail { id: string; applicationId: string; applicationName: string; entityId: string; displayName: string; status: Status;
  acsEndpoints: AcsEndpoint[]; signingCertificates: { base64: string; subject: string; notAfter: string; thumbprint: string }[];
  requireSignedAuthnRequests: boolean; signAssertion: boolean; signResponse: boolean; nameIdFormat: string; attributeRelease: AttributeRule[];
  includeRoles: boolean; assertionLifetimeSeconds: number; metadataUrl?: string; createdAt: string; updatedAt: string; }
interface SamlSpUpsert { applicationId?: string; newApplicationName?: string; entityId: string; displayName: string; acsEndpoints: AcsEndpoint[];
  signingCertificates: string[] /* base64 DER or PEM */; requireSignedAuthnRequests: boolean; signAssertion: boolean; signResponse: boolean;
  nameIdFormat: string; attributeRelease: AttributeRule[]; includeRoles: boolean; assertionLifetimeSeconds: number; metadataUrl?: string; }
// nameIdFormat: 'urn:oasis:names:tc:SAML:2.0:nameid-format:persistent' | 'urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress' | 'urn:oasis:names:tc:SAML:1.1:nameid-format:unspecified'
// GET /saml/service-providers?q&page -> Paged<SamlSpDetail>; GET /saml/service-providers/{id}; POST; PUT /{id}; POST /{id}/enable|disable; DELETE /{id}
// POST /saml/metadata/parse { xml?: string; url?: string } -> SamlSpUpsert (draft for review; nothing saved)
// GET /saml/idp -> { entityId, metadataUrl, ssoUrl, certificates: { base64, subject, notAfter, thumbprint, status }[] }

interface FederationProviderInfo { id: string; name: string; displayName: string; kind: 'entra'|'okta'|'oidc'; authority: string; clientId: string;
  hasClientSecret: boolean; scopes: string; status: Status; allowJitProvisioning: boolean; emailClaim: string; nameClaim: string; groupsClaim: string;
  callbackUrl: string; createdAt: string; updatedAt: string; }
interface FederationProviderUpsert { name: string; displayName: string; kind: 'entra'|'okta'|'oidc'; authority: string; clientId: string;
  clientSecret?: string /* omit/null keeps existing */; scopes: string; allowJitProvisioning: boolean; emailClaim: string; nameClaim: string; groupsClaim: string; }
// GET /federation/providers -> FederationProviderInfo[]; GET /federation/providers/{id}; POST; PUT /{id}; POST /{id}/enable|disable; DELETE /{id}
// POST /federation/providers/{id}/test -> { ok: boolean; issuer?: string; authorizationEndpoint?: string; signingKeys?: number; error?: string }
// GET /federation/providers/{id}/mappings -> { id, claimValue, roleId, roleName, applicationName }[]
// POST /federation/providers/{id}/mappings { claimValue, roleId }; DELETE /federation/providers/{id}/mappings/{mappingId}

interface UserSummary { id: string; username?: string; email?: string; displayName?: string; status: Status; isLocal: boolean; createdAt: string; lastLoginAt?: string; source: string; }
interface RoleAssignment { id: string; roleId: string; roleName: string; applicationId: string; applicationName: string;
  principalType: PrincipalType; principalId: string; principalName: string; source: string; grantedAt: string; grantedBy?: string; }
interface UserDetail extends UserSummary { externalIdentities: { providerName: string; issuer: string; subject: string; email?: string; linkedAt: string; lastLoginAt?: string }[];
  roles: RoleAssignment[]; activeSessions: number; }
// GET /users?q&status&page -> Paged<UserSummary>; GET /users/{id} -> UserDetail
// POST /users/{id}/enable|disable; POST /users/{id}/sessions/revoke -> { revoked: number }

interface RoleInfo { id: string; applicationId: string; applicationName: string; name: string; description?: string; status: Status;
  permissions: { id: string; name: string }[]; assignmentCount: number; }
// GET /roles?applicationId -> RoleInfo[]; GET /roles/{id} -> RoleInfo; POST /roles { applicationId, name, description? }; PUT /roles/{id} { name, description?, status }
// DELETE /roles/{id}; PUT /roles/{id}/permissions { permissionIds: string[] } -> RoleInfo
interface PermissionInfo { id: string; applicationId: string; name: string; description?: string; }
// GET /permissions?applicationId -> PermissionInfo[]; POST /permissions { applicationId, name, description? }; DELETE /permissions/{id}
// GET /role-assignments?roleId&principalId -> RoleAssignment[]; POST /role-assignments { roleId, principalType, principalId } -> RoleAssignment; DELETE /role-assignments/{id}
// GET /principals/search?q -> { type: PrincipalType; id: string; name: string; detail?: string }[]   (users + service principals, max 20)

interface ServicePrincipalInfo { id: string; name: string; owner?: string; status: Status; oauthClientId?: string; createdAt: string; }
// GET /service-principals -> ServicePrincipalInfo[]; POST /service-principals { name, owner? } -> ServicePrincipalInfo

interface ApiKeyInfo { id: string; name: string; prefix: string; servicePrincipalId: string; servicePrincipalName: string; applicationId: string;
  applicationName: string; scopes: string[]; createdBy?: string; createdAt: string; expiresAt?: string; revokedAt?: string; lastUsedAt?: string;
  state: 'Active'|'Expired'|'Revoked'; }
// GET /api-keys?applicationId&q&page -> Paged<ApiKeyInfo>
// POST /api-keys { name, applicationId, servicePrincipalId, scopes: string[], expiresInDays?: number } -> { key: string; info: ApiKeyInfo }
// POST /api-keys/{id}/rotate { expiresInDays?: number; revokeOldAfterMinutes?: number } -> { key: string; info: ApiKeyInfo }
// POST /api-keys/{id}/revoke -> ApiKeyInfo

interface KeyInfo { id: string; kid: string; use: KeyUse; status: KeyStatus; algorithm: string; createdAt: string; activatedAt?: string; expiresAt: string; retiredAt?: string; }
// GET /keys -> KeyInfo[]; POST /keys { use } -> KeyInfo (Pending, published for rollover); POST /keys/{id}/activate; POST /keys/{id}/retire

interface SessionInfo { id: string; userId: string; userName: string; createdAt: string; lastSeenAt: string; absoluteExpiresAt: string; amr: string;
  ipAddress?: string; userAgent?: string; revokedAt?: string; active: boolean; }
// GET /sessions?userId&activeOnly=true&page -> Paged<SessionInfo>; POST /sessions/{id}/revoke

interface AuditEvent { id: number; timestamp: string; eventType: string; outcome: 'success'|'failure'|'info'; actorType?: string; actorId?: string;
  actorName?: string; targetType?: string; targetId?: string; clientId?: string; ipAddress?: string; correlationId?: string; details?: string; }
// GET /audit?eventType&outcome&from&to&q&page -> Paged<AuditEvent>;  GET /audit/event-types -> string[]
// GET /audit/export?(same filters) -> text/csv download (max 10 000 rows)

interface DeviceAuthorizationInfo { id: string; clientId: string; clientName: string; scopes: string[]; status: string; createdAt: string; expiresAt: string;
  userId?: string; userName?: string; decidedAt?: string; consumedAt?: string; requestIp?: string; }
// GET /device-authorizations?status&page -> Paged<DeviceAuthorizationInfo>
interface QrLoginInfo { id: string; applicationName?: string; status: string; createdAt: string; expiresAt: string; scannedAt?: string;
  approvedUserId?: string; approvedUserName?: string; decidedAt?: string; consumedAt?: string; requestIp?: string; }
// GET /qr-logins?status&page -> Paged<QrLoginInfo>

interface Settings { issuer: string; discoveryUrl: string; jwksUrl: string; samlMetadataUrl: string;
  accessTokenLifetimeSeconds: number; idTokenLifetimeSeconds: number; refreshTokenLifetimeSeconds: number; refreshTokenIdleSeconds: number;
  sessionIdleSeconds: number; sessionAbsoluteSeconds: number; deviceCodeLifetimeSeconds: number; deviceCodeIntervalSeconds: number;
  qrChallengeLifetimeSeconds: number; localLoginEnabled: boolean; version: string; }
// GET /settings -> Settings (read-only in V1; configured via appsettings / environment)
```
