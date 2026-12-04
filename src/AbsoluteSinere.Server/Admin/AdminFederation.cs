using System.Text.Json;
using AbsoluteSinere.Data;
using AbsoluteSinere.Federation;
using AbsoluteSinere.Infrastructure;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;
using static AbsoluteSinere.Admin.AdminModule;

namespace AbsoluteSinere.Admin;

/// <summary>Upstream OIDC federation providers and group->role mappings (FE-01..09).</summary>
public static class AdminFederation
{
    public sealed record ProviderUpsert(string Name, string DisplayName, string Kind, string Authority, string ClientId, string? ClientSecret, string Scopes,
        bool AllowJitProvisioning, string EmailClaim, string NameClaim, string GroupsClaim, bool TrustEmailWithoutVerification = false, UserType ProvisionUserType = UserType.AppUser);

    public sealed record MappingCreate(string ClaimValue, Guid RoleId);

    public static void Map(RouteGroupBuilder api)
    {
        api.MapGet("/federation/providers", async (SinereDbContext db, IOptions<SinereOptions> o, CancellationToken ct) =>
            Results.Json((await db.FederationProviders.AsNoTracking().OrderBy(p => p.DisplayName).ToListAsync(ct)).Select(p => ToInfo(p, o.Value))));
        api.MapGet("/federation/providers/{id:guid}", async (Guid id, SinereDbContext db, IOptions<SinereOptions> o, CancellationToken ct) =>
            await db.FederationProviders.AsNoTracking().FirstOrDefaultAsync(p => p.Id == id, ct) is { } p ? Results.Json(ToInfo(p, o.Value)) : Results.NotFound());
        api.MapPost("/federation/providers", async (HttpContext ctx, ProviderUpsert body, SinereDbContext db, IDataProtectionProvider dp, FederationSchemeManager schemes, IOptions<SinereOptions> o, IConfiguration config, CancellationToken ct) =>
        {
            if (await ValidateAsync(db, body, null, ct) is { } error) return error;
            if (await OutboundHttp.CheckUrlAsync(body.Authority?.Trim(), OutboundHttp.AllowPrivate(config), ct) is { } authorityError) return Invalid("authority", authorityError);
            var p = new FederationProvider { Name = body.Name.Trim(), DisplayName = body.DisplayName.Trim(), Authority = body.Authority.Trim().TrimEnd('/'), ClientId = body.ClientId.Trim() };
            Apply(p, body, dp);
            db.FederationProviders.Add(p);
            await db.SaveChangesAsync(ct);
            await schemes.SyncAsync(ct);
            Audit(ctx, "create", "federation_provider", p.Id, new { p.Name, p.Kind, p.Authority });
            return Results.Json(ToInfo(p, o.Value), statusCode: 201);
        });
        api.MapPut("/federation/providers/{id:guid}", async (HttpContext ctx, Guid id, ProviderUpsert body, SinereDbContext db, IDataProtectionProvider dp, FederationSchemeManager schemes, IOptions<SinereOptions> o, IConfiguration config, CancellationToken ct) =>
        {
            var p = await db.FederationProviders.FirstOrDefaultAsync(x => x.Id == id, ct);
            if (p is null) return Results.NotFound();
            if (await ValidateAsync(db, body, id, ct) is { } error) return error;
            if (await OutboundHttp.CheckUrlAsync(body.Authority?.Trim(), OutboundHttp.AllowPrivate(config), ct) is { } authorityError) return Invalid("authority", authorityError);
            var endpointChanged = !string.Equals(p.Authority, body.Authority.Trim().TrimEnd('/'), StringComparison.Ordinal) || !string.Equals(p.ClientId, body.ClientId.Trim(), StringComparison.Ordinal);
            if (endpointChanged && string.IsNullOrWhiteSpace(body.ClientSecret))
                return Invalid("clientSecret", "Re-enter the client secret when the authority or client ID changes, so the stored secret is never sent to a different provider.");
            var before = Snapshot(p);
            (p.Name, p.DisplayName, p.Authority, p.ClientId) = (body.Name.Trim(), body.DisplayName.Trim(), body.Authority.Trim().TrimEnd('/'), body.ClientId.Trim());
            Apply(p, body, dp);
            p.UpdatedAt = DateTimeOffset.UtcNow;
            await db.SaveChangesAsync(ct);
            await schemes.SyncAsync(ct);
            Audit(ctx, "update", "federation_provider", id, new { p.Name, secretChanged = body.ClientSecret is { Length: > 0 }, changes = Diff(before, Snapshot(p)) });
            return Results.Json(ToInfo(p, o.Value));
        });
        api.MapPost("/federation/providers/{id:guid}/{action:regex(^(enable|disable)$)}", async (HttpContext ctx, Guid id, string action, SinereDbContext db, FederationSchemeManager schemes, IOptions<SinereOptions> o, CancellationToken ct) =>
        {
            var p = await db.FederationProviders.FirstOrDefaultAsync(x => x.Id == id, ct);
            if (p is null) return Results.NotFound();
            p.Status = action == "enable" ? EntityStatus.Active : EntityStatus.Disabled;
            p.UpdatedAt = DateTimeOffset.UtcNow;
            await db.SaveChangesAsync(ct);
            await schemes.SyncAsync(ct);
            Audit(ctx, action, "federation_provider", id);
            return Results.Json(ToInfo(p, o.Value));
        });
        api.MapDelete("/federation/providers/{id:guid}", async (HttpContext ctx, Guid id, SinereDbContext db, FederationSchemeManager schemes, CancellationToken ct) =>
        {
            if (await db.ExternalIdentities.AnyAsync(e => e.ProviderId == id, ct))
                return Problem(Messages.Conflict, 409, "Users are linked to this provider. Disable it instead of deleting it.");
            if (await db.FederationProviders.Where(p => p.Id == id).ExecuteDeleteAsync(ct) == 0) return Results.NotFound();
            await schemes.SyncAsync(ct);
            Audit(ctx, "delete", "federation_provider", id);
            return Results.NoContent();
        });
        api.MapPost("/federation/providers/{id:guid}/test", async (Guid id, SinereDbContext db, IHttpClientFactory http, IConfiguration config, CancellationToken ct) =>
        {
            var p = await db.FederationProviders.AsNoTracking().FirstOrDefaultAsync(x => x.Id == id, ct);
            if (p is null) return Results.NotFound();
            if (await OutboundHttp.CheckUrlAsync(p.Authority, OutboundHttp.AllowPrivate(config), ct) is { } blocked) return Results.Json(new { ok = false, code = Messages.FederationTestFailed, error = blocked });
            try
            {
                using var client = http.CreateClient(OutboundHttp.ClientName);
                using var discovery = JsonDocument.Parse(await client.GetStringAsync(p.Authority + "/.well-known/openid-configuration", ct));
                var root = discovery.RootElement;
                var issuer = root.GetProperty("issuer").GetString();
                var jwksUri = root.GetProperty("jwks_uri").GetString();
                // Security review L6: only follow https JWKS URLs on the authority host.
                if (!Uri.TryCreate(jwksUri, UriKind.Absolute, out var ju) || ju.Scheme != Uri.UriSchemeHttps
                    || !string.Equals(ju.Host, new Uri(p.Authority).Host, StringComparison.OrdinalIgnoreCase))
                    return Results.Json(new { ok = false, error = "jwks_uri must be an https URL on the same host as the authority." });
                using var jwks = JsonDocument.Parse(await client.GetStringAsync(jwksUri, ct));
                var keys = jwks.RootElement.GetProperty("keys").GetArrayLength();
                var ok = issuer is not null && Uri.TryCreate(issuer, UriKind.Absolute, out var iu) && iu.Scheme == Uri.UriSchemeHttps && keys > 0;
                return Results.Json(new
                {
                    ok,
                    code = ok ? Messages.FederationTestOk : Messages.FederationTestFailed,
                    issuer,
                    authorizationEndpoint = root.TryGetProperty("authorization_endpoint", out var ae) ? ae.GetString() : null,
                    signingKeys = keys,
                    error = ok ? null : "Discovery document is incomplete (issuer must be https and JWKS must contain keys).",
                });
            }
            catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException or JsonException or KeyNotFoundException or InvalidOperationException)
            {
                return Results.Json(new { ok = false, code = Messages.FederationTestFailed, error = "Could not load the provider's discovery document or keys." });
            }
        });

        api.MapGet("/federation/providers/{id:guid}/mappings", async (Guid id, SinereDbContext db, CancellationToken ct) =>
            Results.Json(await db.ExternalGroupRoleMappings.AsNoTracking().Where(m => m.ProviderId == id).OrderBy(m => m.ClaimValue)
                .Select(m => new { m.Id, m.ClaimValue, m.RoleId, roleName = m.Role!.Name, applicationName = m.Role.Application!.Name }).ToListAsync(ct)));
        api.MapPost("/federation/providers/{id:guid}/mappings", async (HttpContext ctx, Guid id, MappingCreate body, SinereDbContext db, CancellationToken ct) =>
        {
            if (!await db.FederationProviders.AnyAsync(p => p.Id == id, ct)) return Results.NotFound();
            if (string.IsNullOrWhiteSpace(body.ClaimValue) || body.ClaimValue.Length > 400) return Invalid("claimValue", "Enter the group ID or claim value (max 400 characters).");
            var role = await db.Roles.AsNoTracking().FirstOrDefaultAsync(r => r.Id == body.RoleId, ct);
            if (role is null) return Invalid("roleId", "Select an existing role.");
            if (role.ApplicationId == Platform.ApplicationId) return Invalid("roleId", "Platform administration roles cannot be granted through federation mappings.");
            if (await db.ExternalGroupRoleMappings.AnyAsync(m => m.ProviderId == id && m.ClaimValue == body.ClaimValue.Trim() && m.RoleId == body.RoleId, ct))
                return Invalid("claimValue", "This mapping already exists.");
            var m = new ExternalGroupRoleMapping { ProviderId = id, ClaimValue = body.ClaimValue.Trim(), RoleId = body.RoleId };
            db.ExternalGroupRoleMappings.Add(m);
            await db.SaveChangesAsync(ct);
            Audit(ctx, "create_mapping", "federation_provider", id, new { m.ClaimValue, role = role.Name });
            return Results.Json(new { m.Id, m.ClaimValue, m.RoleId, roleName = role.Name, applicationName = (await db.Applications.FirstAsync(a => a.Id == role.ApplicationId, ct)).Name }, statusCode: 201);
        });
        api.MapDelete("/federation/providers/{id:guid}/mappings/{mappingId:guid}", async (HttpContext ctx, Guid id, Guid mappingId, SinereDbContext db, CancellationToken ct) =>
        {
            if (await db.ExternalGroupRoleMappings.Where(m => m.Id == mappingId && m.ProviderId == id).ExecuteDeleteAsync(ct) == 0) return Results.NotFound();
            Audit(ctx, "delete_mapping", "federation_provider", id, new { mappingId });
            return Results.NoContent();
        });
    }

    private static async Task<IResult?> ValidateAsync(SinereDbContext db, ProviderUpsert b, Guid? id, CancellationToken ct)
    {
        var e = new Dictionary<string, string[]>();
        if (string.IsNullOrWhiteSpace(b.Name) || !SlugPattern().IsMatch(b.Name.Trim())) e["name"] = ["2-63 lowercase letters, digits or hyphens."];
        else if (await db.FederationProviders.AnyAsync(p => p.Name == b.Name.Trim() && p.Id != id, ct)) e["name"] = ["This name is already used."];
        if (string.IsNullOrWhiteSpace(b.DisplayName) || b.DisplayName.Length > 100) e["displayName"] = ["Display name is required (max 100 characters)."];
        if (b.Kind is not ("entra" or "okta" or "oidc")) e["kind"] = ["Choose entra, okta or oidc."];
        if (!Uri.TryCreate(b.Authority?.Trim(), UriKind.Absolute, out var a) || a.Scheme != Uri.UriSchemeHttps || !string.IsNullOrEmpty(a.Query))
            e["authority"] = ["Authority must be an absolute https URL without query string."];
        else if (b.Kind == "entra" && (a.AbsolutePath.Contains("/common", StringComparison.OrdinalIgnoreCase) || a.AbsolutePath.Contains("/organizations", StringComparison.OrdinalIgnoreCase)))
            e["authority"] = ["Use a tenant-specific Entra authority (https://login.microsoftonline.com/{tenant-id}/v2.0); multi-tenant endpoints cannot be issuer-validated."];
        if (string.IsNullOrWhiteSpace(b.ClientId) || b.ClientId.Length > 200 || HasControl(b.ClientId)) e["clientId"] = ["Client ID is required (max 200 characters, no control characters)."];
        if (HasControl(b.DisplayName) || HasControl(b.Authority) || HasControl(b.Scopes) || HasControl(b.EmailClaim) || HasControl(b.NameClaim) || HasControl(b.GroupsClaim))
            e["displayName"] = ["Control characters are not allowed."];
        if (!Enum.IsDefined(b.ProvisionUserType)) e["provisionUserType"] = ["Choose IdpUser or AppUser."];
        if (id is null && string.IsNullOrWhiteSpace(b.ClientSecret)) e["clientSecret"] = ["Client secret is required."];
        if (b.ClientSecret is { Length: > 1000 }) e["clientSecret"] = ["Too long."];
        if (!SpaceList.Split(b.Scopes).Contains("openid")) e["scopes"] = ["Scopes must include openid."];
        foreach (var (name, value) in new[] { ("emailClaim", b.EmailClaim), ("nameClaim", b.NameClaim), ("groupsClaim", b.GroupsClaim) })
            if (string.IsNullOrWhiteSpace(value) || value.Length > 100) e[name] = ["Required (max 100 characters)."];
        return e.Count > 0 ? Invalid(e) : null;
    }

    private static Dictionary<string, object?> Snapshot(FederationProvider p) => new()
    {
        ["authority"] = p.Authority, ["clientId"] = p.ClientId, ["scopes"] = p.Scopes, ["allowJitProvisioning"] = p.AllowJitProvisioning,
        ["trustEmailWithoutVerification"] = p.TrustEmailWithoutVerification, ["provisionUserType"] = p.ProvisionUserType.ToString(),
        ["emailClaim"] = p.EmailClaim, ["nameClaim"] = p.NameClaim, ["groupsClaim"] = p.GroupsClaim, ["status"] = p.Status.ToString(),
    };

    private static void Apply(FederationProvider p, ProviderUpsert b, IDataProtectionProvider dp)
    {
        p.Kind = b.Kind;
        p.Scopes = SpaceList.Join(SpaceList.Split(b.Scopes));
        p.AllowJitProvisioning = b.AllowJitProvisioning;
        p.TrustEmailWithoutVerification = b.TrustEmailWithoutVerification;
        p.ProvisionUserType = b.ProvisionUserType;
        p.EmailClaim = b.EmailClaim.Trim();
        p.NameClaim = b.NameClaim.Trim();
        p.GroupsClaim = b.GroupsClaim.Trim();
        if (!string.IsNullOrWhiteSpace(b.ClientSecret))
            p.ClientSecretProtected = dp.CreateProtector(FederationSchemeManager.SecretPurpose).Protect(b.ClientSecret);
    }

    private static object ToInfo(FederationProvider p, SinereOptions o) => new
    {
        p.Id, p.Name, p.DisplayName, p.Kind, p.Authority, p.ClientId, hasClientSecret = p.ClientSecretProtected is not null, p.Scopes, p.Status,
        p.AllowJitProvisioning, p.TrustEmailWithoutVerification, p.ProvisionUserType, p.EmailClaim, p.NameClaim, p.GroupsClaim,
        callbackUrl = o.IssuerUri("/signin-fed/" + p.Id.ToString("N")),
        p.CreatedAt, p.UpdatedAt,
    };
}
