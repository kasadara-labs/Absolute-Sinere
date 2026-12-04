namespace AbsoluteSinere.Data;

public enum EntityStatus { Active, Disabled }
public enum ApplicationKind { Oidc, Saml, Api, Service, Platform }
public enum ClientType { Confidential, Public }
public enum PrincipalType { User, ServicePrincipal }
public enum KeyUse { Signing, Encryption, Saml }
public enum KeyStatus { Pending, Active, Retiring, Retired }
public enum ScopeKind { Identity, Resource }
/// <summary>IdP users administer/operate the identity platform; app users sign in to applications.</summary>
public enum UserType { AppUser, IdpUser }
public enum CrossDeviceStatus { Pending, Scanned, Approved, Denied, Consumed, Expired, Cancelled }

/// <summary>A logical application (OIDC relying party, SAML SP, protected API or service).</summary>
public sealed class Application
{
    public Guid Id { get; set; } = Guid.NewGuid();
    public required string Name { get; set; }
    public string? Description { get; set; }
    public ApplicationKind Kind { get; set; }
    public string? Owner { get; set; }
    /// <summary>Audience identifier when this application is a protected API (token "aud").</summary>
    public string? Audience { get; set; }
    public EntityStatus Status { get; set; } = EntityStatus.Active;
    public bool QrLoginEnabled { get; set; }
    /// <summary>API applications: encrypt access tokens for this audience (nested JWE) with the API's public key.</summary>
    public bool AccessTokenEncryptionEnabled { get; set; }
    public string? AccessTokenEncryptionJwk { get; set; }
    public DateTimeOffset CreatedAt { get; set; } = DateTimeOffset.UtcNow;
    public DateTimeOffset UpdatedAt { get; set; } = DateTimeOffset.UtcNow;
}

public sealed class OAuthClient
{
    public Guid Id { get; set; } = Guid.NewGuid();
    public Guid ApplicationId { get; set; }
    public Application? Application { get; set; }
    public required string ClientId { get; set; }
    public required string DisplayName { get; set; }
    public ClientType ClientType { get; set; }
    public EntityStatus Status { get; set; } = EntityStatus.Active;
    /// <summary>Space-separated grant types (authorization_code, client_credentials, refresh_token, urn:ietf:params:oauth:grant-type:device_code).</summary>
    public string AllowedGrantTypes { get; set; } = "";
    /// <summary>Newline-separated exact redirect URIs.</summary>
    public string RedirectUris { get; set; } = "";
    public string PostLogoutRedirectUris { get; set; } = "";
    /// <summary>Space-separated scopes this client may request.</summary>
    public string AllowedScopes { get; set; } = "";
    public bool RequirePkce { get; set; } = true;
    public bool IncludeRolesInTokens { get; set; }
    public int? AccessTokenLifetimeSeconds { get; set; }
    public int? RefreshTokenLifetimeSeconds { get; set; }
    public int? RefreshTokenIdleSeconds { get; set; }
    /// <summary>When true (and a key is stored), ID tokens are returned as nested JWE.</summary>
    public bool IdTokenEncryptionEnabled { get; set; }
    /// <summary>Normalised public RSA JWK (JSON) used for ID token encryption.</summary>
    public string? IdTokenEncryptionJwk { get; set; }
    /// <summary>Device-code clients marked high risk are refused unless explicitly allowed (DC-09).</summary>
    public bool DeviceCodeTrusted { get; set; }
    public DateTimeOffset CreatedAt { get; set; } = DateTimeOffset.UtcNow;
    public DateTimeOffset UpdatedAt { get; set; } = DateTimeOffset.UtcNow;
    public List<ClientSecret> Secrets { get; set; } = [];
}

public sealed class ClientSecret
{
    public Guid Id { get; set; } = Guid.NewGuid();
    public Guid OAuthClientId { get; set; }
    public required string Verifier { get; set; }
    public required string Hint { get; set; }
    public string? Description { get; set; }
    public DateTimeOffset CreatedAt { get; set; } = DateTimeOffset.UtcNow;
    public DateTimeOffset? ExpiresAt { get; set; }
    public DateTimeOffset? RevokedAt { get; set; }
    public DateTimeOffset? LastUsedAt { get; set; }
}

public sealed class Scope
{
    public Guid Id { get; set; } = Guid.NewGuid();
    public required string Name { get; set; }
    public string? Description { get; set; }
    public ScopeKind Kind { get; set; }
    /// <summary>For resource scopes: the protected API application whose audience the scope belongs to.</summary>
    public Guid? ApplicationId { get; set; }
    public Application? Application { get; set; }
}

public sealed class SamlServiceProvider
{
    public Guid Id { get; set; } = Guid.NewGuid();
    public Guid ApplicationId { get; set; }
    public Application? Application { get; set; }
    public required string EntityId { get; set; }
    public required string DisplayName { get; set; }
    public EntityStatus Status { get; set; } = EntityStatus.Active;
    /// <summary>JSON array of {index, url, isDefault}; HTTP-POST binding only.</summary>
    public string AcsEndpoints { get; set; } = "[]";
    /// <summary>JSON array of base64 DER certificates trusted for AuthnRequest signatures.</summary>
    public string SigningCertificates { get; set; } = "[]";
    public bool RequireSignedAuthnRequests { get; set; } = true;
    public bool SignAssertion { get; set; } = true;
    public bool SignResponse { get; set; }
    public string NameIdFormat { get; set; } = "urn:oasis:names:tc:SAML:2.0:nameid-format:persistent";
    /// <summary>JSON array of {claim, name} attribute release rules (allowlist).</summary>
    public string AttributeRelease { get; set; } = "[]";
    public bool IncludeRoles { get; set; }
    public int AssertionLifetimeSeconds { get; set; } = 300;
    public string? MetadataUrl { get; set; }
    public DateTimeOffset CreatedAt { get; set; } = DateTimeOffset.UtcNow;
    public DateTimeOffset UpdatedAt { get; set; } = DateTimeOffset.UtcNow;
}

public sealed class FederationProvider
{
    public Guid Id { get; set; } = Guid.NewGuid();
    public required string Name { get; set; }
    public required string DisplayName { get; set; }
    /// <summary>entra | okta | oidc</summary>
    public string Kind { get; set; } = "oidc";
    public required string Authority { get; set; }
    public required string ClientId { get; set; }
    /// <summary>Data-Protection encrypted client secret.</summary>
    public string? ClientSecretProtected { get; set; }
    public string Scopes { get; set; } = "openid profile email";
    public EntityStatus Status { get; set; } = EntityStatus.Disabled;
    public bool AllowJitProvisioning { get; set; } = true;
    /// <summary>Treat the email claim as verified even without email_verified (only for providers that guarantee ownership, e.g. managed tenants).</summary>
    public bool TrustEmailWithoutVerification { get; set; }
    /// <summary>User type assigned to users created on first sign-in through this provider.</summary>
    public UserType ProvisionUserType { get; set; } = UserType.AppUser;
    public string EmailClaim { get; set; } = "email";
    public string NameClaim { get; set; } = "name";
    public string GroupsClaim { get; set; } = "groups";
    public DateTimeOffset CreatedAt { get; set; } = DateTimeOffset.UtcNow;
    public DateTimeOffset UpdatedAt { get; set; } = DateTimeOffset.UtcNow;
}

public sealed class User
{
    public Guid Id { get; set; } = Guid.NewGuid();
    public string? Username { get; set; }
    public UserType UserType { get; set; } = UserType.AppUser;
    public string? Email { get; set; }
    /// <summary>True only when the upstream IdP asserted email_verified (or the provider is trusted for email).</summary>
    public bool EmailVerified { get; set; }
    public string? DisplayName { get; set; }
    public string? GivenName { get; set; }
    public string? FamilyName { get; set; }
    public EntityStatus Status { get; set; } = EntityStatus.Active;
    public bool IsLocal { get; set; }
    public string? PasswordHash { get; set; }
    public int FailedLoginCount { get; set; }
    /// <summary>Temporary lock after repeated failed sign-ins (cleared automatically when it ends).</summary>
    public DateTimeOffset? LockoutEnd { get; set; }
    /// <summary>Administrative lock: blocks every sign-in method and token refresh until an administrator unlocks the account.</summary>
    public DateTimeOffset? LockedAt { get; set; }
    public string? LockReason { get; set; }
    /// <summary>Local users only: the next password sign-in must choose a new password before a session is created.</summary>
    public bool MustChangePassword { get; set; }
    public DateTimeOffset? PasswordChangedAt { get; set; }
    public DateTimeOffset CreatedAt { get; set; } = DateTimeOffset.UtcNow;
    public string? CreatedBy { get; set; }
    public DateTimeOffset? LastLoginAt { get; set; }
    public List<ExternalIdentity> ExternalIdentities { get; set; } = [];

    /// <summary>True when the account may sign in or keep using tokens (active and not administratively locked).</summary>
    public bool CanSignIn => Status == EntityStatus.Active && LockedAt is null;
}

public enum UserTokenPurpose { Invite, PasswordReset }

/// <summary>One-time link for accepting an invitation or resetting a password. Only an HMAC verifier is stored.</summary>
public sealed class UserToken
{
    public Guid Id { get; set; } = Guid.NewGuid();
    public Guid UserId { get; set; }
    public User? User { get; set; }
    public UserTokenPurpose Purpose { get; set; }
    public required string TokenHash { get; set; }
    public DateTimeOffset CreatedAt { get; set; } = DateTimeOffset.UtcNow;
    public DateTimeOffset ExpiresAt { get; set; }
    public DateTimeOffset? ConsumedAt { get; set; }
    public string? CreatedBy { get; set; }
}

public enum PermissionEffect { Allow, Deny }

/// <summary>User-level exception to role inheritance: Allow adds a permission the roles do not give; Deny removes one they do.</summary>
public sealed class UserPermissionOverride
{
    public Guid Id { get; set; } = Guid.NewGuid();
    public Guid UserId { get; set; }
    public Guid PermissionId { get; set; }
    public Permission? Permission { get; set; }
    public PermissionEffect Effect { get; set; }
    public string? Reason { get; set; }
    public DateTimeOffset GrantedAt { get; set; } = DateTimeOffset.UtcNow;
    public string? GrantedBy { get; set; }
}

public sealed class ExternalIdentity
{
    public Guid Id { get; set; } = Guid.NewGuid();
    public Guid UserId { get; set; }
    public User? User { get; set; }
    public Guid ProviderId { get; set; }
    public required string Issuer { get; set; }
    public required string Subject { get; set; }
    public string? Email { get; set; }
    public DateTimeOffset LinkedAt { get; set; } = DateTimeOffset.UtcNow;
    public DateTimeOffset? LastLoginAt { get; set; }
}

public sealed class ServicePrincipal
{
    public Guid Id { get; set; } = Guid.NewGuid();
    public required string Name { get; set; }
    public string? Owner { get; set; }
    /// <summary>Set when the principal represents an OAuth confidential client (client credentials).</summary>
    public Guid? OAuthClientId { get; set; }
    public EntityStatus Status { get; set; } = EntityStatus.Active;
    public DateTimeOffset CreatedAt { get; set; } = DateTimeOffset.UtcNow;
}

public sealed class Role
{
    public Guid Id { get; set; } = Guid.NewGuid();
    public Guid ApplicationId { get; set; }
    public Application? Application { get; set; }
    public required string Name { get; set; }
    public string? Description { get; set; }
    public EntityStatus Status { get; set; } = EntityStatus.Active;
    public List<RolePermission> Permissions { get; set; } = [];
}

public sealed class Permission
{
    public Guid Id { get; set; } = Guid.NewGuid();
    public Guid ApplicationId { get; set; }
    public required string Name { get; set; }
    public string? Description { get; set; }
}

public sealed class RolePermission
{
    public Guid RoleId { get; set; }
    public Guid PermissionId { get; set; }
    public Permission? Permission { get; set; }
}

public sealed class PrincipalRole
{
    public Guid Id { get; set; } = Guid.NewGuid();
    public Guid RoleId { get; set; }
    public Role? Role { get; set; }
    public PrincipalType PrincipalType { get; set; }
    public Guid PrincipalId { get; set; }
    /// <summary>"manual" or "federation:{providerId}" for mapping-managed assignments.</summary>
    public string Source { get; set; } = "manual";
    public DateTimeOffset GrantedAt { get; set; } = DateTimeOffset.UtcNow;
    public string? GrantedBy { get; set; }
}

public sealed class ExternalGroupRoleMapping
{
    public Guid Id { get; set; } = Guid.NewGuid();
    public Guid ProviderId { get; set; }
    public required string ClaimValue { get; set; }
    public Guid RoleId { get; set; }
    public Role? Role { get; set; }
}

public sealed class Session
{
    public Guid Id { get; set; } = Guid.NewGuid();
    public Guid UserId { get; set; }
    public User? User { get; set; }
    public DateTimeOffset CreatedAt { get; set; } = DateTimeOffset.UtcNow;
    public DateTimeOffset LastSeenAt { get; set; } = DateTimeOffset.UtcNow;
    public DateTimeOffset AbsoluteExpiresAt { get; set; }
    public DateTimeOffset? RevokedAt { get; set; }
    public DateTimeOffset AuthTime { get; set; } = DateTimeOffset.UtcNow;
    /// <summary>pwd | fed | qr (RFC 8176-style method references, space separated).</summary>
    public string Amr { get; set; } = "";
    public Guid? ProviderId { get; set; }
    /// <summary>Session that approved this one (QR login). Revoking the parent revokes the child (audit A-L4).</summary>
    public Guid? ParentSessionId { get; set; }
    public string? IpAddress { get; set; }
    public string? UserAgent { get; set; }
}

/// <summary>Server-side state for an in-flight browser login (validated OIDC authorize or SAML AuthnRequest).</summary>
public sealed class LoginTransaction
{
    public Guid Id { get; set; } = Guid.NewGuid();
    /// <summary>oidc | saml</summary>
    public required string Protocol { get; set; }
    public required string Payload { get; set; }
    public string? ApplicationName { get; set; }
    public Guid? ApplicationId { get; set; }
    public DateTimeOffset CreatedAt { get; set; } = DateTimeOffset.UtcNow;
    public DateTimeOffset ExpiresAt { get; set; }
    public DateTimeOffset? CompletedAt { get; set; }
}

public sealed class AuthorizationCode
{
    public Guid Id { get; set; } = Guid.NewGuid();
    public required string CodeHash { get; set; }
    public Guid OAuthClientId { get; set; }
    public Guid UserId { get; set; }
    public Guid SessionId { get; set; }
    public required string RedirectUri { get; set; }
    public required string Scopes { get; set; }
    public string? Nonce { get; set; }
    public required string CodeChallenge { get; set; }
    public DateTimeOffset AuthTime { get; set; }
    public string Amr { get; set; } = "";
    public DateTimeOffset CreatedAt { get; set; } = DateTimeOffset.UtcNow;
    public DateTimeOffset ExpiresAt { get; set; }
    public DateTimeOffset? ConsumedAt { get; set; }
}

public sealed class RefreshToken
{
    public Guid Id { get; set; } = Guid.NewGuid();
    public required string TokenHash { get; set; }
    public Guid FamilyId { get; set; }
    public Guid OAuthClientId { get; set; }
    public Guid UserId { get; set; }
    public Guid? SessionId { get; set; }
    public required string Scopes { get; set; }
    public DateTimeOffset AuthTime { get; set; }
    public string Amr { get; set; } = "";
    public DateTimeOffset CreatedAt { get; set; } = DateTimeOffset.UtcNow;
    public DateTimeOffset ExpiresAt { get; set; }
    public DateTimeOffset FamilyExpiresAt { get; set; }
    public DateTimeOffset? ConsumedAt { get; set; }
    public DateTimeOffset? RevokedAt { get; set; }
    public string? RevokedReason { get; set; }
}

public sealed class ApiKey
{
    public Guid Id { get; set; } = Guid.NewGuid();
    public required string Name { get; set; }
    public required string Prefix { get; set; }
    public required string Verifier { get; set; }
    public Guid ServicePrincipalId { get; set; }
    public ServicePrincipal? ServicePrincipal { get; set; }
    public Guid ApplicationId { get; set; }
    public Application? Application { get; set; }
    public string Scopes { get; set; } = "";
    public string? CreatedBy { get; set; }
    public DateTimeOffset CreatedAt { get; set; } = DateTimeOffset.UtcNow;
    public DateTimeOffset? ExpiresAt { get; set; }
    public DateTimeOffset? RevokedAt { get; set; }
    public DateTimeOffset? LastUsedAt { get; set; }
    /// <summary>Set when this key was issued by rotating another key.</summary>
    public Guid? RotatedFromId { get; set; }
}

public sealed class SigningKey
{
    public Guid Id { get; set; } = Guid.NewGuid();
    public required string Kid { get; set; }
    public KeyUse Use { get; set; }
    public string Algorithm { get; set; } = "RS256";
    public KeyStatus Status { get; set; } = KeyStatus.Pending;
    public required string PrivateKeyProtected { get; set; }
    public required string PublicKeyPem { get; set; }
    /// <summary>Self-signed X.509 (DER, base64) for SAML metadata.</summary>
    public string? CertificateDer { get; set; }
    public DateTimeOffset CreatedAt { get; set; } = DateTimeOffset.UtcNow;
    public DateTimeOffset? ActivatedAt { get; set; }
    public DateTimeOffset? RetiredAt { get; set; }
    public DateTimeOffset ExpiresAt { get; set; }
}

public sealed class ReplayCacheEntry
{
    public required string Key { get; set; }
    public DateTimeOffset ExpiresAt { get; set; }
}

public sealed class AuditEvent
{
    public long Id { get; set; }
    public DateTimeOffset Timestamp { get; set; } = DateTimeOffset.UtcNow;
    public required string EventType { get; set; }
    /// <summary>Message dictionary code (e.g. E2008) for lookup by end-user reports.</summary>
    public string? Code { get; set; }
    /// <summary>success | failure | info</summary>
    public string Outcome { get; set; } = "success";
    public string? ActorType { get; set; }
    public string? ActorId { get; set; }
    public string? ActorName { get; set; }
    public string? TargetType { get; set; }
    public string? TargetId { get; set; }
    public string? ClientId { get; set; }
    public string? IpAddress { get; set; }
    public string? CorrelationId { get; set; }
    public string? Details { get; set; }
}

public sealed class DeviceAuthorization
{
    public Guid Id { get; set; } = Guid.NewGuid();
    public required string DeviceCodeHash { get; set; }
    public required string UserCodeHash { get; set; }
    public Guid OAuthClientId { get; set; }
    public OAuthClient? OAuthClient { get; set; }
    public required string Scopes { get; set; }
    public CrossDeviceStatus Status { get; set; } = CrossDeviceStatus.Pending;
    public int IntervalSeconds { get; set; } = 5;
    public DateTimeOffset CreatedAt { get; set; } = DateTimeOffset.UtcNow;
    public DateTimeOffset ExpiresAt { get; set; }
    public DateTimeOffset? LastPolledAt { get; set; }
    public Guid? UserId { get; set; }
    public Guid? SessionId { get; set; }
    public DateTimeOffset? AuthTime { get; set; }
    public string Amr { get; set; } = "";
    public DateTimeOffset? DecidedAt { get; set; }
    public DateTimeOffset? ConsumedAt { get; set; }
    public string? RequestIp { get; set; }
    public string? RequestUserAgent { get; set; }
}

public sealed class QrLoginChallenge
{
    public Guid Id { get; set; } = Guid.NewGuid();
    public required string ReferenceHash { get; set; }
    public required string BrowserBindingHash { get; set; }
    public Guid TransactionId { get; set; }
    public required string ComparisonCode { get; set; }
    /// <summary>Fixed, shuffled number choices shown on the phone (stable across reloads, audit A-L5).</summary>
    public string DecoyCodes { get; set; } = "";
    public string? ApplicationName { get; set; }
    public CrossDeviceStatus Status { get; set; } = CrossDeviceStatus.Pending;
    public DateTimeOffset CreatedAt { get; set; } = DateTimeOffset.UtcNow;
    public DateTimeOffset ExpiresAt { get; set; }
    public DateTimeOffset? ScannedAt { get; set; }
    public Guid? ApprovedUserId { get; set; }
    public Guid? ApprovingSessionId { get; set; }
    public DateTimeOffset? DecidedAt { get; set; }
    public DateTimeOffset? ConsumedAt { get; set; }
    public string? RequestIp { get; set; }
    public string? RequestUserAgent { get; set; }
}

public sealed class PlatformSetting
{
    public required string Key { get; set; }
    public required string Value { get; set; }
    public DateTimeOffset UpdatedAt { get; set; } = DateTimeOffset.UtcNow;
}
