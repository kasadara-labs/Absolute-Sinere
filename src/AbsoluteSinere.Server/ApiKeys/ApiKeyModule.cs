using System.Text.Json.Serialization;
using AbsoluteSinere.Data;
using AbsoluteSinere.Infrastructure;
using AbsoluteSinere.Protocols.Oidc;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Caching.Memory;
using Microsoft.Extensions.Options;

namespace AbsoluteSinere.ApiKeys;

/// <summary>API-key lifecycle and validation (AK-01..07). Keys are opaque: <c>sk_{prefix}_{secret}</c>; only an HMAC verifier is stored.</summary>
public static class ApiKeyModule
{
    public const string PlatformAudience = "urn:absolutesinere:platform";

    public static void AddApiKeys(IServiceCollection services) => services.AddScoped<ApiKeyService>();

    public static void AddApiKeyAuthentication(IServiceCollection services) { }

    public static void MapApiKeys(IEndpointRouteBuilder app)
    {
        // Gateway/API integration point. Callers authenticate with a client-credentials access token holding sinere.apikeys.introspect.
        app.MapPost("/api/apikeys/introspect", async (HttpContext ctx, AccessTokenValidator validator, ApiKeyService keys) =>
        {
            ctx.Response.NoStore();
            var token = AccessTokenValidator.BearerToken(ctx.Request);
            var jwt = token is null ? null : await validator.ValidateAsync(token, PlatformAudience);
            // Only client-credentials tokens (sub == client_id) holding the introspection scope may introspect (A-L7).
            if (jwt is null || !SpaceList.Split(jwt.TryGetPayloadValue<string>("scope", out var s) ? s : null).Contains(Platform.ApiKeyIntrospectScope)
                || !jwt.TryGetPayloadValue<string>("client_id", out var callerId) || jwt.Subject != callerId)
            {
                ctx.Response.Headers.WWWAuthenticate = "Bearer error=\"invalid_token\"";
                return Results.StatusCode(StatusCodes.Status401Unauthorized);
            }
            string? key = null;
            if (ctx.Request.HasFormContentType) key = (await ctx.Request.ReadFormAsync(ctx.RequestAborted))["key"].ToString();
            else if (ctx.Request.HasJsonContentType()) key = (await ctx.Request.ReadFromJsonAsync<IntrospectRequest>(ctx.RequestAborted))?.Key;
            var result = await keys.ValidateAsync(key, callerClientId: jwt.TryGetPayloadValue<string>("client_id", out var cid) ? cid : null, ctx.RequestAborted);
            return Results.Json(result);
        }).DisableAntiforgery().RequireRateLimiting(RateLimits.ApiKey);
    }

    public sealed record IntrospectRequest(string? Key);
}

public sealed record ApiKeyIntrospection(
    [property: JsonPropertyName("active")] bool Active,
    [property: JsonPropertyName("key_id"), JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] string? KeyId = null,
    [property: JsonPropertyName("name"), JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] string? Name = null,
    [property: JsonPropertyName("application_id"), JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] string? ApplicationId = null,
    [property: JsonPropertyName("aud"), JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] string? Audience = null,
    [property: JsonPropertyName("scope"), JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] string? Scope = null,
    [property: JsonPropertyName("sub"), JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] string? Subject = null,
    [property: JsonPropertyName("principal_name"), JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] string? PrincipalName = null,
    [property: JsonPropertyName("roles"), JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] IReadOnlyList<string>? Roles = null,
    [property: JsonPropertyName("permissions"), JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] IReadOnlyList<string>? Permissions = null,
    [property: JsonPropertyName("exp"), JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] long? ExpiresAt = null);

internal sealed record CachedKey(Guid Id, string Name, string Verifier, Guid PrincipalId, string PrincipalName, Guid ApplicationId, string? Audience,
    string Scopes, DateTimeOffset? ExpiresAt, bool Usable, DateTimeOffset? LastUsedAt);

public sealed class ApiKeyService(SinereDbContext db, SecretHasher hasher, IMemoryCache cache, RbacService rbac, AuditLog audit)
{
    private const string PrefixCharset = "abcdefghijkmnpqrstuvwxyz23456789";
    private static readonly TimeSpan CacheTtl = TimeSpan.FromSeconds(30);

    public async Task<(string Key, ApiKey Entity)> CreateAsync(string name, Guid applicationId, Guid servicePrincipalId, IEnumerable<string> scopes,
        int? expiresInDays, string? createdBy, Guid? rotatedFrom, CancellationToken ct)
    {
        var prefix = SecretHasher.RandomString(PrefixCharset, 12);
        var key = $"idpk_{prefix}_{SecretHasher.NewToken(32)}";
        var entity = new ApiKey
        {
            Name = name,
            Prefix = prefix,
            Verifier = hasher.Verifier(Purposes.ApiKey, key),
            ApplicationId = applicationId,
            ServicePrincipalId = servicePrincipalId,
            Scopes = SpaceList.Join(scopes),
            CreatedBy = createdBy,
            ExpiresAt = expiresInDays is > 0 ? DateTimeOffset.UtcNow.AddDays(expiresInDays.Value) : null,
            RotatedFromId = rotatedFrom,
        };
        db.ApiKeys.Add(entity);
        await db.SaveChangesAsync(ct);
        audit.Write(AuditEvents.AdminChange, targetType: "api_key", targetId: entity.Id.ToString(), details: new { action = rotatedFrom is null ? "create" : "rotate", prefix });
        return (key, entity);
    }

    public async Task<(string Key, ApiKey Entity)?> RotateAsync(Guid id, int? expiresInDays, int revokeOldAfterMinutes, string? actor, CancellationToken ct)
    {
        var old = await db.ApiKeys.FirstOrDefaultAsync(k => k.Id == id, ct);
        if (old is null || old.RevokedAt is not null) return null;
        var created = await CreateAsync(old.Name, old.ApplicationId, old.ServicePrincipalId, SpaceList.Split(old.Scopes), expiresInDays, actor, old.Id, ct);
        var overlapEnd = DateTimeOffset.UtcNow.AddMinutes(Math.Clamp(revokeOldAfterMinutes, 0, 7 * 24 * 60));
        if (revokeOldAfterMinutes <= 0) old.RevokedAt = DateTimeOffset.UtcNow;
        else if (old.ExpiresAt is null || old.ExpiresAt > overlapEnd) old.ExpiresAt = overlapEnd;
        await db.SaveChangesAsync(ct);
        cache.Remove("apikey:" + old.Prefix);
        return created;
    }

    public async Task<ApiKey?> RevokeAsync(Guid id, CancellationToken ct)
    {
        var key = await db.ApiKeys.FirstOrDefaultAsync(k => k.Id == id, ct);
        if (key is null) return null;
        key.RevokedAt ??= DateTimeOffset.UtcNow;
        await db.SaveChangesAsync(ct);
        cache.Remove("apikey:" + key.Prefix);
        audit.Write(AuditEvents.AdminChange, targetType: "api_key", targetId: key.Id.ToString(), details: new { action = "revoke", prefix = key.Prefix });
        return key;
    }

    public async Task<ApiKeyIntrospection> ValidateAsync(string? key, string? callerClientId, CancellationToken ct)
    {
        // Keys look like idpk_{prefix}_{secret}; legacy sk_ keys remain valid until rotated (A-I6: distinctive prefix for secret scanners).
        if (string.IsNullOrEmpty(key) || key.Length > 128 || !(key.StartsWith("idpk_", StringComparison.Ordinal) || key.StartsWith("sk_", StringComparison.Ordinal)))
            return Reject("malformed", callerClientId);
        var parts = key.Split('_', 3);
        if (parts.Length != 3 || parts[1].Length != 12) return Reject("malformed", callerClientId);
        var prefix = parts[1];

        if (!cache.TryGetValue("apikey:" + prefix, out CachedKey? cached))
        {
            cached = await db.ApiKeys.AsNoTracking().Where(k => k.Prefix == prefix)
                .Select(k => new CachedKey(k.Id, k.Name, k.Verifier, k.ServicePrincipalId, k.ServicePrincipal!.Name, k.ApplicationId, k.Application!.Audience,
                    k.Scopes, k.ExpiresAt, k.RevokedAt == null && k.ServicePrincipal.Status == EntityStatus.Active && k.Application.Status == EntityStatus.Active, k.LastUsedAt))
                .FirstOrDefaultAsync(ct);
            if (cached is not null) cache.Set("apikey:" + prefix, cached, CacheTtl); // misses are not cached (A-L13)
        }
        if (cached is null || !hasher.Verify(Purposes.ApiKey, key, cached.Verifier)) return Reject("unknown", callerClientId);
        var now = DateTimeOffset.UtcNow;
        if (!cached.Usable || (cached.ExpiresAt is { } exp && exp <= now)) return Reject("inactive", callerClientId, cached.Id);

        if (cached.LastUsedAt is null || now - cached.LastUsedAt > TimeSpan.FromMinutes(5))
        {
            await db.ApiKeys.Where(k => k.Id == cached.Id).ExecuteUpdateAsync(s => s.SetProperty(k => k.LastUsedAt, now), ct);
            cache.Set("apikey:" + prefix, cached with { LastUsedAt = now }, CacheTtl);
        }
        var access = await rbac.GetAsync(PrincipalType.ServicePrincipal, cached.PrincipalId, cached.ApplicationId, ct);
        return new ApiKeyIntrospection(true, cached.Id.ToString(), cached.Name, cached.ApplicationId.ToString(), cached.Audience, cached.Scopes,
            cached.PrincipalId.ToString(), cached.PrincipalName, access.Roles, access.Permissions, cached.ExpiresAt?.ToUnixTimeSeconds());
    }

    private ApiKeyIntrospection Reject(string reason, string? caller, Guid? keyId = null)
    {
        audit.Write(AuditEvents.ApiKeyRejected, "failure", targetType: "api_key", targetId: keyId?.ToString(), clientId: caller, details: new { reason });
        return new ApiKeyIntrospection(false);
    }
}
