// Typed mirror of docs/admin-api.md (V1). Keep in sync with the backend contract.

export interface Paged<T> { items: T[]; total: number; page: number; pageSize: number; }
export type Status = 'Active' | 'Disabled';
/** Built-in platform application (platform.admin / platform.auditor roles live here). */
export const PLATFORM_APPLICATION_ID = '5a1e0000-0000-4000-8000-000000000001';

export type ApplicationKind = 'Oidc' | 'Saml' | 'Api' | 'Service' | 'Platform';
export type ClientType = 'Confidential' | 'Public';
export type KeyUse = 'Signing' | 'Saml';
export type KeyStatus = 'Pending' | 'Active' | 'Retiring' | 'Retired';
export type PrincipalType = 'User' | 'ServicePrincipal';
export type ScopeKind = 'Identity' | 'Resource';

export type UserType = 'IdpUser' | 'AppUser';
export const USER_TYPE_LABELS: Readonly<Record<UserType, string>> = { IdpUser: 'IdP user', AppUser: 'App user' };

export type MessageSeverity = 'Error' | 'Warning' | 'Success' | 'Info';
export interface MessageInfo { code: string; severity: MessageSeverity; area: string; title: string; message: string; resolution?: string; httpStatus: number; }

/** Normalised public encryption key (server converts JWK / PEM / certificate input to a JWK). */
export interface EncryptionKeyInfo { kty: 'RSA'; kid?: string; keySize: number; thumbprint: string; }

export const APPLICATION_KINDS: readonly ApplicationKind[] = ['Oidc', 'Saml', 'Api', 'Service', 'Platform'];
export const APPLICATION_KIND_LABELS: Readonly<Record<ApplicationKind, string>> = { Oidc: 'OIDC app', Saml: 'SAML app', Api: 'API', Service: 'Service', Platform: 'Platform' };

export interface Me { userId: string; name: string; roles: string[]; canWrite: boolean; issuer: string; emailEnabled?: boolean; }

export interface Dashboard {
  applications: number; clients: number; samlServiceProviders: number; users: number; activeSessions: number; apiKeys: number;
  federationProviders: { id: string; displayName: string; status: Status }[];
  recentFailures: AuditEvent[];
  expiringKeys: KeyInfo[];
  authOutcomes24h: { success: number; failure: number };
  idpUsers?: number; appUsers?: number;
}

export interface ApplicationInfo {
  id: string; name: string; description?: string; kind: ApplicationKind; owner?: string; audience?: string;
  status: Status; qrLoginEnabled: boolean; createdAt: string; updatedAt: string; clientCount: number; samlCount: number; roleCount: number;
  accessTokenEncryptionEnabled?: boolean; accessTokenEncryptionKeyInfo?: EncryptionKeyInfo;
}
export interface ApplicationUpsert {
  name: string; description?: string; kind: ApplicationKind; owner?: string; audience?: string; qrLoginEnabled: boolean;
  accessTokenEncryptionEnabled: boolean; /** Omit to keep the stored key. */ accessTokenEncryptionKey?: string;
}

export interface SecretInfo { id: string; hint: string; description?: string; createdAt: string; expiresAt?: string; revokedAt?: string; lastUsedAt?: string; }

export const GRANT_AUTHORIZATION_CODE = 'authorization_code';
export const GRANT_CLIENT_CREDENTIALS = 'client_credentials';
export const GRANT_REFRESH_TOKEN = 'refresh_token';
export const GRANT_DEVICE_CODE = 'urn:ietf:params:oauth:grant-type:device_code';
export type GrantType = typeof GRANT_AUTHORIZATION_CODE | typeof GRANT_CLIENT_CREDENTIALS | typeof GRANT_REFRESH_TOKEN | typeof GRANT_DEVICE_CODE;

export interface ClientDetail {
  id: string; applicationId: string; applicationName: string; clientId: string; displayName: string; clientType: ClientType;
  status: Status; allowedGrantTypes: string[]; redirectUris: string[]; postLogoutRedirectUris: string[]; allowedScopes: string[];
  requirePkce: boolean; includeRolesInTokens: boolean; accessTokenLifetimeSeconds?: number; refreshTokenLifetimeSeconds?: number;
  refreshTokenIdleSeconds?: number; deviceCodeTrusted: boolean; secrets: SecretInfo[]; createdAt: string; updatedAt: string;
  idTokenEncryptionEnabled?: boolean; idTokenEncryptionKeyInfo?: EncryptionKeyInfo;
}
export interface ClientUpsert {
  applicationId?: string; newApplicationName?: string; clientId?: string;
  displayName: string; clientType: ClientType; allowedGrantTypes: string[]; redirectUris: string[]; postLogoutRedirectUris: string[];
  allowedScopes: string[]; requirePkce: boolean; includeRolesInTokens: boolean; accessTokenLifetimeSeconds?: number;
  refreshTokenLifetimeSeconds?: number; refreshTokenIdleSeconds?: number; deviceCodeTrusted: boolean;
  idTokenEncryptionEnabled: boolean; /** Omit to keep the stored key. */ idTokenEncryptionKey?: string;
}
export interface ClientCreated { client: ClientDetail; secret?: string; }
export interface SecretCreated { secret: string; info: SecretInfo; }
export interface ClientIntegration {
  issuer: string; discoveryUrl: string; authorizeUrl: string; tokenUrl: string; userinfoUrl: string; jwksUrl: string;
  deviceAuthorizationUrl: string; logoutUrl: string;
}

export interface ScopeInfo { id: string; name: string; description?: string; kind: ScopeKind; applicationId?: string; applicationName?: string; audience?: string; }

export interface AcsEndpoint { index: number; url: string; isDefault: boolean; }
export type AttributeClaim = 'email' | 'name' | 'given_name' | 'family_name' | 'username' | 'roles' | 'permissions' | 'sub';
export const ATTRIBUTE_CLAIMS: readonly AttributeClaim[] = ['email', 'name', 'given_name', 'family_name', 'username', 'roles', 'permissions', 'sub'];
export interface AttributeRule { claim: AttributeClaim; name: string; }
export interface CertificateInfo { base64: string; subject: string; notAfter: string; thumbprint: string; }
export interface SamlSpDetail {
  id: string; applicationId: string; applicationName: string; entityId: string; displayName: string; status: Status;
  acsEndpoints: AcsEndpoint[]; signingCertificates: CertificateInfo[];
  requireSignedAuthnRequests: boolean; signAssertion: boolean; signResponse: boolean; nameIdFormat: string; attributeRelease: AttributeRule[];
  includeRoles: boolean; assertionLifetimeSeconds: number; metadataUrl?: string; createdAt: string; updatedAt: string;
}
export interface SamlSpUpsert {
  applicationId?: string; newApplicationName?: string; entityId: string; displayName: string; acsEndpoints: AcsEndpoint[];
  signingCertificates: string[]; requireSignedAuthnRequests: boolean; signAssertion: boolean; signResponse: boolean;
  nameIdFormat: string; attributeRelease: AttributeRule[]; includeRoles: boolean; assertionLifetimeSeconds: number; metadataUrl?: string;
}
export const NAMEID_FORMATS: readonly { value: string; label: string }[] = [
  { value: 'urn:oasis:names:tc:SAML:2.0:nameid-format:persistent', label: 'Persistent (opaque, stable per SP)' },
  { value: 'urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress', label: 'Email address' },
  { value: 'urn:oasis:names:tc:SAML:1.1:nameid-format:unspecified', label: 'Unspecified' },
];
export interface SamlIdpInfo {
  entityId: string; metadataUrl: string; ssoUrl: string; /** Same XML with Content-Disposition: attachment. */ downloadUrl?: string;
  certificates: (CertificateInfo & { status: string })[];
}

export type FederationKind = 'entra' | 'okta' | 'oidc';
export interface FederationProviderInfo {
  id: string; name: string; displayName: string; kind: FederationKind; authority: string; clientId: string;
  hasClientSecret: boolean; scopes: string; status: Status; allowJitProvisioning: boolean; trustEmailWithoutVerification: boolean; emailClaim: string; nameClaim: string; groupsClaim: string;
  callbackUrl: string; createdAt: string; updatedAt: string; provisionUserType?: UserType;
}
export interface FederationProviderUpsert {
  name: string; displayName: string; kind: FederationKind; authority: string; clientId: string;
  clientSecret?: string | null; scopes: string; allowJitProvisioning: boolean; trustEmailWithoutVerification: boolean; emailClaim: string; nameClaim: string; groupsClaim: string;
  provisionUserType: UserType;
}
export interface FederationTestResult { ok: boolean; issuer?: string; authorizationEndpoint?: string; signingKeys?: number; error?: string; }
export interface FederationMapping { id: string; claimValue: string; roleId: string; roleName: string; applicationName: string; }

export interface UserSummary {
  id: string; username?: string; email?: string; displayName?: string; status: Status; isLocal: boolean; createdAt: string; lastLoginAt?: string; source: string;
  userType: UserType; locked?: boolean;
}
export interface RoleAssignment {
  id: string; roleId: string; roleName: string; applicationId: string; applicationName: string;
  principalType: PrincipalType; principalId: string; principalName: string; source: string; grantedAt: string; grantedBy?: string;
}
export interface ExternalIdentity { providerName: string; issuer: string; subject: string; email?: string; linkedAt: string; lastLoginAt?: string; }
export interface UserDetail extends UserSummary {
  externalIdentities: ExternalIdentity[]; roles: RoleAssignment[]; activeSessions: number;
  emailVerified: boolean; givenName?: string; familyName?: string; createdBy?: string;
  lockedAt?: string; lockReason?: string; lockoutEnd?: string; mustChangePassword: boolean; passwordChangedAt?: string; hasPassword: boolean;
  pendingInviteExpiresAt?: string;
}

/** invite: one-time link; password: administrator-set temporary password (changed at first sign-in); none: set up later. */
export type UserCreateMode = 'invite' | 'password' | 'none';
export interface UserCreate {
  username: string; email?: string; displayName?: string; givenName?: string; familyName?: string; userType: UserType;
  mode: UserCreateMode; password?: string; roleIds: string[];
}
export interface UserProfileUpdate { username: string; email?: string; displayName?: string; givenName?: string; familyName?: string; }
export interface UserCreated { user: { id: string; username: string }; inviteUrl?: string; inviteExpiresAt?: string; inviteEmailed?: boolean; }
/** Either the link itself (delivery 'link', or no email possible) or `emailed` (the link is never shown). */
export interface LinkIssued { url?: string; emailed?: boolean; expiresAt: string; code: string; }
export type LinkDelivery = 'email' | 'link';

export type PermissionEffect = 'Allow' | 'Deny';
export interface AccessPermission {
  id: string; name: string; description?: string; inheritedFrom: string[]; override: PermissionEffect | null; overrideReason?: string; effective: boolean;
}
export interface UserAccess { roles: { id: string; name: string; status: Status; source: string }[]; permissions: AccessPermission[]; }
export interface PermissionOverrideChange { permissionId: string; effect: PermissionEffect | null; reason?: string; }

export interface ImportRow { row: number; username?: string; status: 'valid' | 'created' | 'skipped' | 'error'; message?: string; inviteUrl?: string; emailed?: boolean; }
export interface ImportResult { dryRun: boolean; total: number; created: number; valid: number; skipped: number; errors: number; rows: ImportRow[]; code?: string; }

export interface RoleInfo {
  id: string; applicationId: string; applicationName: string; name: string; description?: string; status: Status;
  permissions: { id: string; name: string }[]; assignmentCount: number;
}
export interface PermissionInfo { id: string; applicationId: string; name: string; description?: string; }
export interface BulkPermissionsResult { created: PermissionInfo[]; skipped: string[]; }
export interface PrincipalResult { type: PrincipalType; id: string; name: string; detail?: string; }

export interface ServicePrincipalInfo { id: string; name: string; owner?: string; status: Status; oauthClientId?: string; createdAt: string; }

export type ApiKeyState = 'Active' | 'Expired' | 'Revoked';
export interface ApiKeyInfo {
  id: string; name: string; prefix: string; servicePrincipalId: string; servicePrincipalName: string; applicationId: string;
  applicationName: string; scopes: string[]; createdBy?: string; createdAt: string; expiresAt?: string; revokedAt?: string; lastUsedAt?: string;
  state: ApiKeyState;
}
export interface ApiKeyCreated { key: string; info: ApiKeyInfo; }

export interface KeyInfo {
  id: string; kid: string; use: KeyUse; status: KeyStatus; algorithm: string; createdAt: string; activatedAt?: string; expiresAt: string; retiredAt?: string;
}

export interface SessionInfo {
  id: string; userId: string; userName: string; createdAt: string; lastSeenAt: string; absoluteExpiresAt: string; amr: string;
  ipAddress?: string; userAgent?: string; revokedAt?: string; active: boolean;
}

export type AuditOutcome = 'success' | 'failure' | 'info';
export interface AuditEvent {
  id: number; timestamp: string; eventType: string; outcome: AuditOutcome; actorType?: string; actorId?: string;
  actorName?: string; targetType?: string; targetId?: string; clientId?: string; ipAddress?: string; correlationId?: string; details?: string;
  code?: string;
}

export interface DeviceAuthorizationInfo {
  id: string; clientId: string; clientName: string; scopes: string[]; status: string; createdAt: string; expiresAt: string;
  userId?: string; userName?: string; decidedAt?: string; consumedAt?: string; requestIp?: string;
}
export interface QrLoginInfo {
  id: string; applicationName?: string; status: string; createdAt: string; expiresAt: string; scannedAt?: string;
  approvedUserId?: string; approvedUserName?: string; decidedAt?: string; consumedAt?: string; requestIp?: string;
}

export interface Settings {
  issuer: string; discoveryUrl: string; jwksUrl: string; samlMetadataUrl: string;
  accessTokenLifetimeSeconds: number; idTokenLifetimeSeconds: number; refreshTokenLifetimeSeconds: number; refreshTokenIdleSeconds: number;
  sessionIdleSeconds: number; sessionAbsoluteSeconds: number; deviceCodeLifetimeSeconds: number; deviceCodeIntervalSeconds: number;
  qrChallengeLifetimeSeconds: number; localLoginEnabled: boolean; version: string;
  jwe?: { keyManagement: string; contentEncryption: string };
}
