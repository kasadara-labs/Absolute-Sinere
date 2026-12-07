using Microsoft.AspNetCore.DataProtection.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore;

namespace AbsoluteSinere.Data;

public sealed class SinereDbContext(DbContextOptions<SinereDbContext> options) : DbContext(options), IDataProtectionKeyContext
{
    public DbSet<Application> Applications => Set<Application>();
    public DbSet<OAuthClient> OAuthClients => Set<OAuthClient>();
    public DbSet<ClientSecret> ClientSecrets => Set<ClientSecret>();
    public DbSet<Scope> Scopes => Set<Scope>();
    public DbSet<SamlServiceProvider> SamlServiceProviders => Set<SamlServiceProvider>();
    public DbSet<FederationProvider> FederationProviders => Set<FederationProvider>();
    public DbSet<User> Users => Set<User>();
    public DbSet<ExternalIdentity> ExternalIdentities => Set<ExternalIdentity>();
    public DbSet<UserToken> UserTokens => Set<UserToken>();
    public DbSet<UserPermissionOverride> UserPermissionOverrides => Set<UserPermissionOverride>();
    public DbSet<AbsoluteSinere.Infrastructure.EmailMessage> EmailMessages => Set<AbsoluteSinere.Infrastructure.EmailMessage>();
    public DbSet<ServicePrincipal> ServicePrincipals => Set<ServicePrincipal>();
    public DbSet<Role> Roles => Set<Role>();
    public DbSet<Permission> Permissions => Set<Permission>();
    public DbSet<RolePermission> RolePermissions => Set<RolePermission>();
    public DbSet<PrincipalRole> PrincipalRoles => Set<PrincipalRole>();
    public DbSet<ExternalGroupRoleMapping> ExternalGroupRoleMappings => Set<ExternalGroupRoleMapping>();
    public DbSet<Session> Sessions => Set<Session>();
    public DbSet<LoginTransaction> LoginTransactions => Set<LoginTransaction>();
    public DbSet<AuthorizationCode> AuthorizationCodes => Set<AuthorizationCode>();
    public DbSet<RefreshToken> RefreshTokens => Set<RefreshToken>();
    public DbSet<ApiKey> ApiKeys => Set<ApiKey>();
    public DbSet<SigningKey> SigningKeys => Set<SigningKey>();
    public DbSet<ReplayCacheEntry> ReplayCache => Set<ReplayCacheEntry>();
    public DbSet<AuditEvent> AuditEvents => Set<AuditEvent>();
    public DbSet<DeviceAuthorization> DeviceAuthorizations => Set<DeviceAuthorization>();
    public DbSet<QrLoginChallenge> QrLoginChallenges => Set<QrLoginChallenge>();
    public DbSet<PlatformSetting> PlatformSettings => Set<PlatformSetting>();
    public DbSet<DataProtectionKey> DataProtectionKeys => Set<DataProtectionKey>();

    protected override void ConfigureConventions(ModelConfigurationBuilder b)
    {
        b.Properties<Enum>().HaveConversion<string>().HaveMaxLength(32);
        b.Properties<string>().HaveMaxLength(400);
    }

    protected override void OnModelCreating(ModelBuilder b)
    {
        b.HasDefaultSchema("sinere");

        b.Entity<Application>(e =>
        {
            e.Property(x => x.Name).HasMaxLength(200);
            e.HasIndex(x => x.Name).IsUnique();
            e.HasIndex(x => x.Audience).IsUnique().HasFilter("[Audience] IS NOT NULL");
            e.Property(x => x.Description).HasMaxLength(2000);
            e.Property(x => x.AccessTokenEncryptionJwk).HasMaxLength(8000);
        });

        b.Entity<OAuthClient>(e =>
        {
            e.Property(x => x.ClientId).HasMaxLength(100);
            e.HasIndex(x => x.ClientId).IsUnique();
            e.Property(x => x.RedirectUris).HasMaxLength(8000);
            e.Property(x => x.PostLogoutRedirectUris).HasMaxLength(8000);
            e.Property(x => x.AllowedScopes).HasMaxLength(4000);
            e.Property(x => x.IdTokenEncryptionJwk).HasMaxLength(8000);
            e.HasOne(x => x.Application).WithMany().HasForeignKey(x => x.ApplicationId).OnDelete(DeleteBehavior.Cascade);
            e.HasMany(x => x.Secrets).WithOne().HasForeignKey(x => x.OAuthClientId).OnDelete(DeleteBehavior.Cascade);
        });

        b.Entity<Scope>(e =>
        {
            e.Property(x => x.Name).HasMaxLength(200);
            e.HasIndex(x => x.Name).IsUnique();
            e.HasOne(x => x.Application).WithMany().HasForeignKey(x => x.ApplicationId).OnDelete(DeleteBehavior.Cascade);
        });

        b.Entity<SamlServiceProvider>(e =>
        {
            e.Property(x => x.EntityId).HasMaxLength(400);
            e.HasIndex(x => x.EntityId).IsUnique();
            e.Property(x => x.AcsEndpoints).HasMaxLength(8000);
            e.Property(x => x.SigningCertificates).HasMaxLength(-1);
            e.Property(x => x.AttributeRelease).HasMaxLength(8000);
            e.HasOne(x => x.Application).WithMany().HasForeignKey(x => x.ApplicationId).OnDelete(DeleteBehavior.Cascade);
        });

        b.Entity<FederationProvider>(e =>
        {
            e.Property(x => x.Name).HasMaxLength(100);
            e.HasIndex(x => x.Name).IsUnique();
            e.Property(x => x.ClientSecretProtected).HasMaxLength(4000);
        });

        b.Entity<User>(e =>
        {
            e.HasIndex(x => x.Username).IsUnique().HasFilter("[Username] IS NOT NULL");
            e.HasIndex(x => x.Email);
            e.HasIndex(x => new { x.UserType, x.Status });
            e.Property(x => x.PasswordHash).HasMaxLength(1000);
            e.Property(x => x.LockReason).HasMaxLength(400);
            e.Property(x => x.CreatedBy).HasMaxLength(300);
            e.Ignore(x => x.CanSignIn);
            e.HasMany(x => x.ExternalIdentities).WithOne(x => x.User).HasForeignKey(x => x.UserId).OnDelete(DeleteBehavior.Cascade);
        });

        b.Entity<AbsoluteSinere.Infrastructure.EmailMessage>(e =>
        {
            e.Property(x => x.ToAddress).HasMaxLength(320);
            e.Property(x => x.BodyProtected).HasMaxLength(-1);
            e.Property(x => x.Subject).HasMaxLength(300);
            e.Property(x => x.Kind).HasMaxLength(40);
            e.Property(x => x.Status).HasConversion<string>().HasMaxLength(16);
            e.Property(x => x.LastError).HasMaxLength(500);
            e.HasIndex(x => new { x.Status, x.NextAttemptAt });
            e.HasIndex(x => x.LockId);
            e.HasIndex(x => x.CreatedAt);
        });
        b.Entity<UserToken>(e =>
        {
            e.Property(x => x.Purpose).HasConversion<string>().HasMaxLength(32);
            e.Property(x => x.TokenHash).HasMaxLength(64);
            e.Property(x => x.CreatedBy).HasMaxLength(300);
            e.HasIndex(x => x.TokenHash).IsUnique();
            e.HasIndex(x => new { x.UserId, x.Purpose });
            e.HasIndex(x => x.ExpiresAt);
            e.HasOne(x => x.User).WithMany().HasForeignKey(x => x.UserId).OnDelete(DeleteBehavior.Cascade);
        });

        b.Entity<UserPermissionOverride>(e =>
        {
            e.Property(x => x.Effect).HasConversion<string>().HasMaxLength(16);
            e.Property(x => x.Reason).HasMaxLength(400);
            e.Property(x => x.GrantedBy).HasMaxLength(300);
            e.HasIndex(x => new { x.UserId, x.PermissionId }).IsUnique();
            e.HasIndex(x => x.PermissionId);
            e.HasOne<User>().WithMany().HasForeignKey(x => x.UserId).OnDelete(DeleteBehavior.Cascade);
            e.HasOne(x => x.Permission).WithMany().HasForeignKey(x => x.PermissionId).OnDelete(DeleteBehavior.Cascade);
        });

        b.Entity<ExternalIdentity>(e =>
        {
            // Audit A-M1: identities are namespaced by the configured provider, not by the (spoofable) issuer string alone.
            e.HasIndex(x => new { x.ProviderId, x.Issuer, x.Subject }).IsUnique();
            e.HasIndex(x => new { x.Issuer, x.Subject });
            e.HasIndex(x => new { x.ProviderId, x.UserId }).IsUnique();
        });

        b.Entity<ServicePrincipal>(e =>
        {
            e.HasIndex(x => x.OAuthClientId).IsUnique().HasFilter("[OAuthClientId] IS NOT NULL");
        });

        b.Entity<Role>(e =>
        {
            e.Property(x => x.Name).HasMaxLength(200);
            e.HasIndex(x => new { x.ApplicationId, x.Name }).IsUnique();
            e.HasOne(x => x.Application).WithMany().HasForeignKey(x => x.ApplicationId).OnDelete(DeleteBehavior.Cascade);
            e.HasMany(x => x.Permissions).WithOne().HasForeignKey(x => x.RoleId).OnDelete(DeleteBehavior.Cascade);
        });

        b.Entity<Permission>(e =>
        {
            e.Property(x => x.Name).HasMaxLength(200);
            e.HasIndex(x => new { x.ApplicationId, x.Name }).IsUnique();
            e.HasOne<Application>().WithMany().HasForeignKey(x => x.ApplicationId).OnDelete(DeleteBehavior.Cascade);
        });

        b.Entity<RolePermission>(e =>
        {
            e.HasKey(x => new { x.RoleId, x.PermissionId });
            e.HasOne(x => x.Permission).WithMany().HasForeignKey(x => x.PermissionId).OnDelete(DeleteBehavior.NoAction);
        });

        b.Entity<PrincipalRole>(e =>
        {
            e.HasIndex(x => new { x.PrincipalType, x.PrincipalId, x.RoleId }).IsUnique();
            e.HasOne(x => x.Role).WithMany().HasForeignKey(x => x.RoleId).OnDelete(DeleteBehavior.Cascade);
        });

        b.Entity<ExternalGroupRoleMapping>(e =>
        {
            e.HasIndex(x => new { x.ProviderId, x.ClaimValue, x.RoleId }).IsUnique();
            e.HasOne<FederationProvider>().WithMany().HasForeignKey(x => x.ProviderId).OnDelete(DeleteBehavior.Cascade);
            e.HasOne(x => x.Role).WithMany().HasForeignKey(x => x.RoleId).OnDelete(DeleteBehavior.NoAction);
        });

        b.Entity<Session>(e =>
        {
            e.HasIndex(x => x.UserId);
            e.HasIndex(x => x.ParentSessionId);
            e.HasOne(x => x.User).WithMany().HasForeignKey(x => x.UserId).OnDelete(DeleteBehavior.Cascade);
        });

        b.Entity<LoginTransaction>(e =>
        {
            e.Property(x => x.Payload).HasMaxLength(-1);
            e.HasIndex(x => x.ExpiresAt);
        });

        b.Entity<AuthorizationCode>(e =>
        {
            e.Property(x => x.CodeHash).HasMaxLength(64);
            e.HasIndex(x => x.CodeHash).IsUnique();
            e.Property(x => x.RedirectUri).HasMaxLength(2000);
            e.Property(x => x.Scopes).HasMaxLength(4000);
            e.Property(x => x.Nonce).HasMaxLength(1000);
            e.HasIndex(x => x.ExpiresAt);
        });

        b.Entity<RefreshToken>(e =>
        {
            e.Property(x => x.TokenHash).HasMaxLength(64);
            e.HasIndex(x => x.TokenHash).IsUnique();
            e.HasIndex(x => x.FamilyId);
            e.HasIndex(x => x.SessionId);
            e.HasIndex(x => x.UserId);
            e.Property(x => x.Scopes).HasMaxLength(4000);
        });

        b.Entity<ApiKey>(e =>
        {
            e.Property(x => x.Prefix).HasMaxLength(32);
            e.HasIndex(x => x.Prefix).IsUnique();
            e.Property(x => x.Verifier).HasMaxLength(64);
            e.Property(x => x.Scopes).HasMaxLength(4000);
            e.HasOne(x => x.ServicePrincipal).WithMany().HasForeignKey(x => x.ServicePrincipalId).OnDelete(DeleteBehavior.Cascade);
            e.HasOne(x => x.Application).WithMany().HasForeignKey(x => x.ApplicationId).OnDelete(DeleteBehavior.NoAction);
        });

        b.Entity<SigningKey>(e =>
        {
            e.Property(x => x.Kid).HasMaxLength(64);
            e.HasIndex(x => x.Kid).IsUnique();
            // Audit A-L19: at most one active key per use, even when several instances initialise concurrently.
            e.HasIndex(x => x.Use).IsUnique().HasFilter("[Status] = N'Active'").HasDatabaseName("IX_SigningKeys_Use_Active");
            e.Property(x => x.PrivateKeyProtected).HasMaxLength(-1);
            e.Property(x => x.PublicKeyPem).HasMaxLength(4000);
            e.Property(x => x.CertificateDer).HasMaxLength(-1);
        });

        b.Entity<ReplayCacheEntry>(e =>
        {
            e.HasKey(x => x.Key);
            e.HasIndex(x => x.ExpiresAt);
        });

        b.Entity<AuditEvent>(e =>
        {
            e.Property(x => x.EventType).HasMaxLength(100);
            e.HasIndex(x => x.Timestamp);
            e.HasIndex(x => new { x.EventType, x.Timestamp });
            e.Property(x => x.Code).HasMaxLength(16);
            e.HasIndex(x => new { x.Code, x.Timestamp });
            e.Property(x => x.Details).HasMaxLength(4000);
        });

        b.Entity<DeviceAuthorization>(e =>
        {
            e.Property(x => x.DeviceCodeHash).HasMaxLength(64);
            e.Property(x => x.UserCodeHash).HasMaxLength(64);
            e.HasIndex(x => x.DeviceCodeHash).IsUnique();
            e.HasIndex(x => x.UserCodeHash).IsUnique();
            e.HasIndex(x => x.ExpiresAt);
            e.Property(x => x.Scopes).HasMaxLength(4000);
            e.HasOne(x => x.OAuthClient).WithMany().HasForeignKey(x => x.OAuthClientId).OnDelete(DeleteBehavior.Cascade);
        });

        b.Entity<QrLoginChallenge>(e =>
        {
            e.Property(x => x.ReferenceHash).HasMaxLength(64);
            e.Property(x => x.BrowserBindingHash).HasMaxLength(64);
            e.Property(x => x.DecoyCodes).HasMaxLength(32);
            e.HasIndex(x => x.ReferenceHash).IsUnique();
            e.HasIndex(x => x.BrowserBindingHash).IsUnique(); // audit A-M3: status polling must not scan
            e.HasIndex(x => x.ExpiresAt);
        });

        b.Entity<PlatformSetting>(e =>
        {
            e.HasKey(x => x.Key);
            e.Property(x => x.Key).HasMaxLength(100);
            e.Property(x => x.Value).HasMaxLength(-1); // branding logo (base64, <= 256 KB raw)
        });

        b.Entity<DataProtectionKey>(e =>
        {
            e.ToTable("DataProtectionKeys");
            e.Property(x => x.Xml).HasMaxLength(-1);
            e.Property(x => x.FriendlyName).HasMaxLength(400);
        });
    }
}
