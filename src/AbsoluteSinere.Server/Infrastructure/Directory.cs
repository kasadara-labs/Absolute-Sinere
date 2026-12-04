using System.Collections.Frozen;
using System.Text.Json;
using AbsoluteSinere.Data;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Caching.Memory;
using Microsoft.Extensions.Options;
using Microsoft.IdentityModel.Tokens;

namespace AbsoluteSinere.Infrastructure;

public static class Platform
{
    public static readonly Guid ApplicationId = Guid.Parse("5a1e0000-0000-4000-8000-000000000001");
    public static readonly Guid AdminRoleId = Guid.Parse("5a1e0000-0000-4000-8000-000000000011");
    public static readonly Guid AuditorRoleId = Guid.Parse("5a1e0000-0000-4000-8000-000000000012");
    public const string ApplicationName = "AbsoluteSinere Platform";
    public const string AdminRole = "platform.admin";
    public const string AuditorRole = "platform.auditor";
    public const string AdminPolicy = "PlatformAdmin";
    public const string ReadPolicy = "PlatformRead";
    /// <summary>Scope a gateway/API must hold (client credentials) to call API-key introspection.</summary>
    public const string ApiKeyIntrospectScope = "sinere.apikeys.introspect";

    public static readonly FrozenSet<string> IdentityScopes = new[] { "openid", "profile", "email", "offline_access", "roles" }.ToFrozenSet(StringComparer.Ordinal);
}

public static class GrantTypes
{
    public const string AuthorizationCode = "authorization_code";
    public const string ClientCredentials = "client_credentials";
    public const string RefreshToken = "refresh_token";
    public const string DeviceCode = "urn:ietf:params:oauth:grant-type:device_code";
    public static readonly string[] All = [AuthorizationCode, ClientCredentials, RefreshToken, DeviceCode];
}

public sealed record EffectiveAccess(IReadOnlyList<string> Roles, IReadOnlyList<string> Permissions)
{
    public static readonly EffectiveAccess Empty = new([], []);
}

/// <summary>Flat, application-scoped RBAC evaluation (RB-01..05). Default deny.</summary>
public sealed class RbacService(SinereDbContext db)
{
    public async Task<EffectiveAccess> GetAsync(PrincipalType type, Guid principalId, Guid applicationId, CancellationToken ct)
    {
        var rows = await (
            from pr in db.PrincipalRoles.AsNoTracking()
            join r in db.Roles on pr.RoleId equals r.Id
            where pr.PrincipalType == type && pr.PrincipalId == principalId && r.ApplicationId == applicationId && r.Status == EntityStatus.Active
            from rp in db.RolePermissions.Where(x => x.RoleId == r.Id).DefaultIfEmpty()
            select new { Role = r.Name, Permission = rp == null ? null : rp.Permission!.Name })
            .ToListAsync(ct);
        var permissions = rows.Where(r => r.Permission is not null).Select(r => r.Permission!).ToHashSet(StringComparer.Ordinal);
        if (type == PrincipalType.User)
        {
            // User-level exceptions override inheritance: Deny always wins over any role; Allow adds a permission no role gives.
            var overrides = await db.UserPermissionOverrides.AsNoTracking()
                .Where(o => o.UserId == principalId && o.Permission!.ApplicationId == applicationId)
                .Select(o => new { o.Permission!.Name, o.Effect }).ToListAsync(ct);
            foreach (var o in overrides)
                if (o.Effect == PermissionEffect.Deny) permissions.Remove(o.Name); else permissions.Add(o.Name);
        }
        if (rows.Count == 0 && permissions.Count == 0) return EffectiveAccess.Empty;
        return new EffectiveAccess(
            rows.Select(r => r.Role).Distinct(StringComparer.Ordinal).Order(StringComparer.Ordinal).ToList(),
            permissions.Order(StringComparer.Ordinal).ToList());
    }

    /// <summary>Role check for a user. Platform roles count only for active IdP users.</summary>
    public Task<bool> HasAnyRoleAsync(Guid userId, Guid applicationId, CancellationToken ct, params string[] roles) =>
        (from pr in db.PrincipalRoles
         join r in db.Roles on pr.RoleId equals r.Id
         join u in db.Users on pr.PrincipalId equals u.Id
         where pr.PrincipalType == PrincipalType.User && pr.PrincipalId == userId && r.ApplicationId == applicationId
               && r.Status == EntityStatus.Active && roles.Contains(r.Name)
               && (applicationId != Platform.ApplicationId || (u.UserType == UserType.IdpUser && u.Status == EntityStatus.Active))
         select pr.Id).AnyAsync(ct);
}

/// <summary>Server-side pending browser logins (OIDC authorize / SAML AuthnRequest) awaiting authentication.</summary>
public sealed class LoginTransactionService(SinereDbContext db, IOptions<SinereOptions> options)
{
    public async Task<LoginTransaction> CreateAsync(string protocol, object payload, string? applicationName, Guid? applicationId, CancellationToken ct)
    {
        var tx = new LoginTransaction
        {
            Protocol = protocol,
            Payload = JsonSerializer.Serialize(payload),
            ApplicationName = applicationName,
            ApplicationId = applicationId,
            ExpiresAt = DateTimeOffset.UtcNow.AddSeconds(options.Value.LoginTransactionLifetimeSeconds),
        };
        db.LoginTransactions.Add(tx);
        await db.SaveChangesAsync(ct);
        return tx;
    }

    public Task<LoginTransaction?> GetActiveAsync(Guid id, CancellationToken ct)
    {
        var now = DateTimeOffset.UtcNow;
        return db.LoginTransactions.AsNoTracking().FirstOrDefaultAsync(t => t.Id == id && t.CompletedAt == null && t.ExpiresAt > now, ct);
    }

    /// <summary>Atomically marks the transaction complete; false when it was already completed (replay) or expired.</summary>
    public async Task<bool> CompleteAsync(Guid id, CancellationToken ct)
    {
        var now = DateTimeOffset.UtcNow;
        return await db.LoginTransactions.Where(t => t.Id == id && t.CompletedAt == null && t.ExpiresAt > now)
            .ExecuteUpdateAsync(s => s.SetProperty(t => t.CompletedAt, now), ct) == 1;
    }

    public static string ResumeUrl(LoginTransaction tx) => tx.Protocol switch
    {
        "oidc" => "/connect/authorize/resume?tx=" + tx.Id.ToString("N"),
        "saml" => "/saml/resume?tx=" + tx.Id.ToString("N"),
        _ => "/",
    };

    /// <summary>True when the pending request demands a fresh sign-in (OIDC prompt=login / max_age, SAML ForceAuthn).</summary>
    public static bool RequiresFreshAuthentication(LoginTransaction tx)
    {
        try
        {
            using var doc = JsonDocument.Parse(tx.Payload);
            var root = doc.RootElement;
            if (root.TryGetProperty("ForceAuthn", out var fa) && fa.ValueKind == JsonValueKind.True) return true;
            if (root.TryGetProperty("MaxAge", out var ma) && ma.ValueKind == JsonValueKind.Number) return true;
            return root.TryGetProperty("Prompt", out var p) && p.ValueKind == JsonValueKind.String && SpaceList.Split(p.GetString()).Contains("login");
        }
        catch (JsonException)
        {
            return false;
        }
    }

    public static T Read<T>(LoginTransaction tx) => JsonSerializer.Deserialize<T>(tx.Payload) ?? throw new InvalidOperationException("Corrupt login transaction.");
}

public sealed record SecretVerifier(string Verifier, DateTimeOffset? ExpiresAt, DateTimeOffset? RevokedAt, Guid Id);

/// <summary>Immutable, cached view of an OAuth client and its application.</summary>
public sealed class ClientInfo
{
    public required Guid Id { get; init; }
    public required string ClientId { get; init; }
    public required string DisplayName { get; init; }
    public required Guid ApplicationId { get; init; }
    public required string ApplicationName { get; init; }
    public required ClientType ClientType { get; init; }
    public required bool Enabled { get; init; }
    public required FrozenSet<string> GrantTypes { get; init; }
    public required FrozenSet<string> RedirectUris { get; init; }
    public required FrozenSet<string> PostLogoutRedirectUris { get; init; }
    public required FrozenSet<string> AllowedScopes { get; init; }
    public required bool RequirePkce { get; init; }
    public required bool IncludeRoles { get; init; }
    public required bool DeviceCodeTrusted { get; init; }
    public required bool QrLoginEnabled { get; init; }
    public int? AccessTokenLifetimeSeconds { get; init; }
    public int? RefreshTokenLifetimeSeconds { get; init; }
    public int? RefreshTokenIdleSeconds { get; init; }
    public RsaSecurityKey? IdTokenEncryptionKey { get; init; }
    /// <summary>Encryption is required for this client; issuing must fail when no usable key is available.</summary>
    public bool IdTokenEncryptionRequired { get; init; }
    /// <summary>Active service principal representing this client for client_credentials RBAC (cached).</summary>
    public Guid? ServicePrincipalId { get; init; }
    public required IReadOnlyList<SecretVerifier> Secrets { get; init; }
    public bool IsConfidential => ClientType == ClientType.Confidential;
}

public sealed record ScopeInfo(string Name, string? Description, ScopeKind Kind, Guid? ApplicationId, string? Audience, string? ApplicationName);

/// <summary>Hot-path cache for clients and the scope catalog (performance requirement). Admin writes call <see cref="Invalidate"/>.</summary>
public sealed class ClientStore(IDbContextFactory<SinereDbContext> factory, IMemoryCache cache, IOptions<SinereOptions> options, ILogger<ClientStore> logger)
{
    private const string ScopeKey = "scopes:all";
    private TimeSpan Ttl => TimeSpan.FromSeconds(options.Value.ClientCacheSeconds);

    public async Task<ClientInfo?> FindAsync(string clientId, CancellationToken ct)
    {
        if (string.IsNullOrEmpty(clientId) || clientId.Length > 100) return null;
        if (cache.TryGetValue("client:" + clientId, out ClientInfo? info)) return info;

        await using var db = await factory.CreateDbContextAsync(ct);
        var c = await db.OAuthClients.AsNoTracking().Include(x => x.Application).Include(x => x.Secrets)
            .FirstOrDefaultAsync(x => x.ClientId == clientId, ct);
        Guid? spId = c is null ? null : await db.ServicePrincipals.AsNoTracking()
            .Where(sp => sp.OAuthClientId == c.Id && sp.Status == EntityStatus.Active).Select(sp => (Guid?)sp.Id).FirstOrDefaultAsync(ct);
        if (c is null) return null; // misses are not cached (unbounded keys from anonymous callers, A-L13)
        info = Map(c, spId);
        cache.Set("client:" + clientId, info, Ttl);
        return info;
    }

    public void Invalidate(string clientId) => cache.Remove("client:" + clientId);

    public sealed record ApiEncryption(bool Required, RsaSecurityKey? Key);

    /// <summary>Access-token encryption policy for an API application. Cached.</summary>
    public async Task<ApiEncryption> GetAccessTokenEncryptionAsync(Guid applicationId, CancellationToken ct)
    {
        var key = "apienc:" + applicationId;
        if (cache.TryGetValue(key, out ApiEncryption? k) && k is not null) return k;
        await using var db = await factory.CreateDbContextAsync(ct);
        var row = await db.Applications.AsNoTracking().Where(a => a.Id == applicationId)
            .Select(a => new { a.AccessTokenEncryptionEnabled, a.AccessTokenEncryptionJwk }).FirstOrDefaultAsync(ct);
        k = row is { AccessTokenEncryptionEnabled: true } ? new ApiEncryption(true, EncryptionKeys.Load(row.AccessTokenEncryptionJwk)) : new ApiEncryption(false, null);
        cache.Set(key, k, Ttl);
        return k;
    }

    public void InvalidateApplication(Guid applicationId) => cache.Remove("apienc:" + applicationId);
    public void InvalidateScopes() => cache.Remove(ScopeKey);

    public async Task<FrozenDictionary<string, ScopeInfo>> GetScopesAsync(CancellationToken ct)
    {
        if (cache.TryGetValue(ScopeKey, out FrozenDictionary<string, ScopeInfo>? scopes) && scopes is not null) return scopes;
        await using var db = await factory.CreateDbContextAsync(ct);
        scopes = (await db.Scopes.AsNoTracking()
                .Select(s => new ScopeInfo(s.Name, s.Description, s.Kind, s.ApplicationId,
                    s.Application == null || s.Application.Status != EntityStatus.Active ? null : s.Application.Audience,
                    s.Application == null ? null : s.Application.Name))
                .ToListAsync(ct))
            .ToFrozenDictionary(s => s.Name, StringComparer.Ordinal);
        cache.Set(ScopeKey, scopes, Ttl);
        return scopes;
    }

    private ClientInfo Map(OAuthClient c, Guid? servicePrincipalId)
    {
        var enc = c.IdTokenEncryptionEnabled ? EncryptionKeys.Load(c.IdTokenEncryptionJwk) : null;
        if (c.IdTokenEncryptionEnabled && enc is null) logger.LogWarning("ID token encryption is enabled for client {ClientId} but its key is invalid", c.ClientId);

        return new ClientInfo
        {
            Id = c.Id,
            ClientId = c.ClientId,
            DisplayName = c.DisplayName,
            ApplicationId = c.ApplicationId,
            ApplicationName = c.Application?.Name ?? c.DisplayName,
            ClientType = c.ClientType,
            Enabled = c.Status == EntityStatus.Active && c.Application?.Status == EntityStatus.Active,
            GrantTypes = SpaceList.Split(c.AllowedGrantTypes).ToFrozenSet(StringComparer.Ordinal),
            RedirectUris = SpaceList.Lines(c.RedirectUris).ToFrozenSet(StringComparer.Ordinal),
            PostLogoutRedirectUris = SpaceList.Lines(c.PostLogoutRedirectUris).ToFrozenSet(StringComparer.Ordinal),
            AllowedScopes = SpaceList.Split(c.AllowedScopes).ToFrozenSet(StringComparer.Ordinal),
            RequirePkce = c.RequirePkce || c.ClientType == ClientType.Public,
            IncludeRoles = c.IncludeRolesInTokens,
            DeviceCodeTrusted = c.DeviceCodeTrusted,
            QrLoginEnabled = c.Application?.QrLoginEnabled == true,
            AccessTokenLifetimeSeconds = c.AccessTokenLifetimeSeconds,
            RefreshTokenLifetimeSeconds = c.RefreshTokenLifetimeSeconds,
            RefreshTokenIdleSeconds = c.RefreshTokenIdleSeconds,
            IdTokenEncryptionKey = enc,
            IdTokenEncryptionRequired = c.IdTokenEncryptionEnabled,
            ServicePrincipalId = servicePrincipalId,
            Secrets = c.Secrets.Select(s => new SecretVerifier(s.Verifier, s.ExpiresAt, s.RevokedAt, s.Id)).ToList(),
        };
    }
}
