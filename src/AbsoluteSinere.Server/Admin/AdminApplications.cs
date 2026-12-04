using AbsoluteSinere.Data;
using AbsoluteSinere.Infrastructure;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;
using Microsoft.IdentityModel.Tokens;
using static AbsoluteSinere.Admin.AdminModule;

namespace AbsoluteSinere.Admin;

/// <summary>Applications, OAuth/OIDC clients, secrets and scopes (CM-01..08).</summary>
public static class AdminApplications
{
    public sealed record ApplicationUpsert(string Name, string? Description, ApplicationKind Kind, string? Owner, string? Audience, bool QrLoginEnabled,
        bool AccessTokenEncryptionEnabled = false, string? AccessTokenEncryptionKey = null);

    public sealed record ClientUpsert(Guid? ApplicationId, string? NewApplicationName, string? ClientId, string DisplayName, ClientType ClientType,
        string[] AllowedGrantTypes, string[] RedirectUris, string[] PostLogoutRedirectUris, string[] AllowedScopes, bool RequirePkce, bool IncludeRolesInTokens,
        int? AccessTokenLifetimeSeconds, int? RefreshTokenLifetimeSeconds, int? RefreshTokenIdleSeconds, string? IdTokenEncryptionJwk, bool DeviceCodeTrusted,
        bool IdTokenEncryptionEnabled = false, string? IdTokenEncryptionKey = null);

    public sealed record SecretCreate(string? Description, int? ExpiresInDays);
    public sealed record ScopeCreate(string Name, string? Description, ScopeKind Kind, Guid? ApplicationId);

    public static void Map(RouteGroupBuilder api)
    {
        api.MapGet("/applications", async (SinereDbContext db, string? q, ApplicationKind? kind, bool? includePlatform, int? page, int? pageSize, CancellationToken ct) =>
        {
            // The built-in platform application is hidden from lists; role pickers opt in to assign platform roles to IdP users.
            var query = db.Applications.AsNoTracking().Where(a => includePlatform == true || a.Kind != ApplicationKind.Platform);
            if (!string.IsNullOrWhiteSpace(q)) query = query.Where(a => a.Name.Contains(q) || (a.Description != null && a.Description.Contains(q)));
            if (kind is { } k) query = query.Where(a => a.Kind == k);
            return Results.Json(await PageAsync(Project(db, query.OrderBy(a => a.Name)), page, pageSize, ct));
        });
        api.MapGet("/applications/{id:guid}", async (Guid id, SinereDbContext db, CancellationToken ct) =>
            await Project(db, db.Applications.AsNoTracking().Where(a => a.Id == id)).FirstOrDefaultAsync(ct) is { } a ? Results.Json(a) : Results.NotFound());
        api.MapPost("/applications", async (HttpContext ctx, ApplicationUpsert body, SinereDbContext db, CancellationToken ct) =>
        {
            if (await ValidateApplicationAsync(db, body, null, ct) is { } error) return error;
            var app = new Application { Name = body.Name.Trim(), Description = body.Description, Kind = body.Kind, Owner = body.Owner, Audience = Normalize(body.Audience), QrLoginEnabled = body.QrLoginEnabled };
            ApplyEncryption(app, body);
            db.Applications.Add(app);
            await db.SaveChangesAsync(ct);
            Audit(ctx, "create", "application", app.Id, new { app.Name });
            return Results.Json(await Project(db, db.Applications.Where(a => a.Id == app.Id)).FirstAsync(ct), statusCode: 201);
        });
        api.MapPut("/applications/{id:guid}", async (HttpContext ctx, Guid id, ApplicationUpsert body, SinereDbContext db, ClientStore clients, CancellationToken ct) =>
        {
            var app = await db.Applications.FirstOrDefaultAsync(a => a.Id == id && a.Kind != ApplicationKind.Platform, ct);
            if (app is null) return Results.NotFound();
            if (await ValidateApplicationAsync(db, body, id, ct) is { } error) return error;
            var before = AppSnapshot(app);
            (app.Name, app.Description, app.Kind, app.Owner, app.Audience, app.QrLoginEnabled, app.UpdatedAt) =
                (body.Name.Trim(), body.Description, body.Kind, body.Owner, Normalize(body.Audience), body.QrLoginEnabled, DateTimeOffset.UtcNow);
            ApplyEncryption(app, body);
            clients.InvalidateApplication(id);
            await db.SaveChangesAsync(ct);
            await InvalidateApplicationClientsAsync(db, clients, id, ct);
            await InvalidateSamlAsync(db, ctx, id, ct);
            Audit(ctx, "update", "application", id, new { changes = Diff(before, AppSnapshot(app)) });
            return Results.Json(await Project(db, db.Applications.Where(a => a.Id == id)).FirstAsync(ct));
        });
        api.MapPost("/applications/{id:guid}/{action:regex(^(enable|disable)$)}", async (HttpContext ctx, Guid id, string action, SinereDbContext db, ClientStore clients, CancellationToken ct) =>
        {
            var status = action == "enable" ? EntityStatus.Active : EntityStatus.Disabled;
            var n = await db.Applications.Where(a => a.Id == id && a.Kind != ApplicationKind.Platform)
                .ExecuteUpdateAsync(s => s.SetProperty(a => a.Status, status).SetProperty(a => a.UpdatedAt, DateTimeOffset.UtcNow), ct);
            if (n == 0) return Results.NotFound();
            await InvalidateApplicationClientsAsync(db, clients, id, ct);
            await InvalidateSamlAsync(db, ctx, id, ct);
            Audit(ctx, action, "application", id);
            return Results.Json(await Project(db, db.Applications.Where(a => a.Id == id)).FirstAsync(ct));
        });
        api.MapDelete("/applications/{id:guid}", async (HttpContext ctx, Guid id, SinereDbContext db, ClientStore clients, CancellationToken ct) =>
        {
            if (id == Platform.ApplicationId) return Problem(Messages.ProtectedObject, 400, "The platform application cannot be deleted.");
            if (await db.ApiKeys.AnyAsync(k => k.ApplicationId == id && k.RevokedAt == null, ct))
                return Problem(Messages.Conflict, 409, "Revoke the application's API keys first.");
            await InvalidateApplicationClientsAsync(db, clients, id, ct);
            await InvalidateSamlAsync(db, ctx, id, ct);
            await db.ApiKeys.Where(k => k.ApplicationId == id).ExecuteDeleteAsync(ct);
            var n = await db.Applications.Where(a => a.Id == id).ExecuteDeleteAsync(ct);
            clients.InvalidateScopes();
            if (n == 0) return Results.NotFound();
            Audit(ctx, "delete", "application", id);
            return Results.NoContent();
        });

        api.MapGet("/clients", async (SinereDbContext db, string? q, Guid? applicationId, int? page, int? pageSize, CancellationToken ct) =>
        {
            var query = db.OAuthClients.AsNoTracking().Include(c => c.Application).Include(c => c.Secrets).AsQueryable();
            if (!string.IsNullOrWhiteSpace(q)) query = query.Where(c => c.ClientId.Contains(q) || c.DisplayName.Contains(q));
            if (applicationId is { } aid) query = query.Where(c => c.ApplicationId == aid);
            var paged = await PageAsync(query.OrderBy(c => c.DisplayName), page, pageSize, ct);
            return Results.Json(new Paged<object>(paged.Items.Select(ToDetail).ToList(), paged.Total, paged.Page, paged.PageSize));
        });
        api.MapGet("/clients/{id:guid}", async (Guid id, SinereDbContext db, CancellationToken ct) =>
            await LoadClientAsync(db, id, ct) is { } c ? Results.Json(ToDetail(c)) : Results.NotFound());
        api.MapGet("/clients/{id:guid}/integration", async (Guid id, SinereDbContext db, IOptions<SinereOptions> o, CancellationToken ct) =>
        {
            if (!await db.OAuthClients.AnyAsync(c => c.Id == id, ct)) return Results.NotFound();
            var x = o.Value;
            return Results.Json(new
            {
                issuer = x.Issuer,
                discoveryUrl = x.IssuerUri("/.well-known/openid-configuration"),
                authorizeUrl = x.IssuerUri("/connect/authorize"),
                tokenUrl = x.IssuerUri("/connect/token"),
                userinfoUrl = x.IssuerUri("/connect/userinfo"),
                jwksUrl = x.IssuerUri("/.well-known/jwks.json"),
                deviceAuthorizationUrl = x.IssuerUri("/connect/deviceauthorization"),
                logoutUrl = x.IssuerUri("/connect/logout"),
            });
        });
        api.MapPost("/clients", async (HttpContext ctx, ClientUpsert body, SinereDbContext db, ClientStore clients, SecretHasher hasher, CancellationToken ct) =>
        {
            if (await ValidateClientAsync(db, clients, body, null, ct) is { } error) return error;
            var outcome = await db.InTransactionAsync<(OAuthClient? Client, string? Secret)>(async c =>
            {
                var appId = await ResolveApplicationAsync(db, body.ApplicationId, body.NewApplicationName, ApplicationKind.Oidc, c);
                if (appId is null) return (null, null);
                var created = new OAuthClient
                {
                    ApplicationId = appId.Value,
                    ClientId = string.IsNullOrWhiteSpace(body.ClientId) ? "app_" + SecretHasher.RandomString("abcdefghijkmnpqrstuvwxyz23456789", 16) : body.ClientId.Trim(),
                    DisplayName = body.DisplayName.Trim(),
                    ClientType = body.ClientType,
                };
                Apply(created, body);
                db.OAuthClients.Add(created);
                var s = created.ClientType == ClientType.Confidential ? NewSecret(db, created, hasher, "Initial secret", 365) : null;
                await db.SaveChangesAsync(c);
                await EnsureServicePrincipalAsync(db, created, c);
                return (created, s);
            }, ct);
            if (outcome.Client is null) return Invalid("applicationId", "Select an existing application or enter a new application name.");
            var client = outcome.Client;
            var secret = outcome.Secret;
            clients.Invalidate(client.ClientId);
            Audit(ctx, "create", "client", client.Id, new { client.ClientId, type = client.ClientType.ToString(), grants = client.AllowedGrantTypes });
            return Results.Json(new { client = ToDetail((await LoadClientAsync(db, client.Id, ct))!), secret }, statusCode: 201);
        });
        api.MapPut("/clients/{id:guid}", async (HttpContext ctx, Guid id, ClientUpsert body, SinereDbContext db, ClientStore clients, CancellationToken ct) =>
        {
            var client = await db.OAuthClients.Include(c => c.Secrets).FirstOrDefaultAsync(c => c.Id == id, ct);
            if (client is null) return Results.NotFound();
            if (body.ClientType != client.ClientType) return Invalid("clientType", "The client type cannot be changed after creation.");
            if (await ValidateClientAsync(db, clients, body, client, ct) is { } error) return error;
            var before = ClientSnapshot(client);
            client.DisplayName = body.DisplayName.Trim();
            Apply(client, body);
            client.UpdatedAt = DateTimeOffset.UtcNow;
            await db.SaveChangesAsync(ct);
            await EnsureServicePrincipalAsync(db, client, ct);
            clients.Invalidate(client.ClientId);
            Audit(ctx, "update", "client", id, new { changes = Diff(before, ClientSnapshot(client)) });
            return Results.Json(ToDetail((await LoadClientAsync(db, id, ct))!));
        });
        api.MapPost("/clients/{id:guid}/{action:regex(^(enable|disable)$)}", async (HttpContext ctx, Guid id, string action, SinereDbContext db, ClientStore clients, CancellationToken ct) =>
        {
            var client = await db.OAuthClients.FirstOrDefaultAsync(c => c.Id == id, ct);
            if (client is null) return Results.NotFound();
            client.Status = action == "enable" ? EntityStatus.Active : EntityStatus.Disabled;
            client.UpdatedAt = DateTimeOffset.UtcNow;
            await db.SaveChangesAsync(ct);
            clients.Invalidate(client.ClientId);
            Audit(ctx, action, "client", id);
            return Results.Json(ToDetail((await LoadClientAsync(db, id, ct))!));
        });
        api.MapDelete("/clients/{id:guid}", async (HttpContext ctx, Guid id, SinereDbContext db, ClientStore clients, CancellationToken ct) =>
        {
            var client = await db.OAuthClients.FirstOrDefaultAsync(c => c.Id == id, ct);
            if (client is null) return Results.NotFound();
            await db.RefreshTokens.Where(t => t.OAuthClientId == id).ExecuteDeleteAsync(ct);
            await db.AuthorizationCodes.Where(t => t.OAuthClientId == id).ExecuteDeleteAsync(ct);
            await db.ServicePrincipals.Where(s => s.OAuthClientId == id).ExecuteUpdateAsync(s => s.SetProperty(x => x.OAuthClientId, (Guid?)null).SetProperty(x => x.Status, EntityStatus.Disabled), ct);
            db.OAuthClients.Remove(client);
            await db.SaveChangesAsync(ct);
            clients.Invalidate(client.ClientId);
            Audit(ctx, "delete", "client", id, new { client.ClientId });
            return Results.NoContent();
        });
        api.MapPost("/clients/{id:guid}/secrets", async (HttpContext ctx, Guid id, SecretCreate body, SinereDbContext db, ClientStore clients, SecretHasher hasher, CancellationToken ct) =>
        {
            var client = await db.OAuthClients.Include(c => c.Secrets).FirstOrDefaultAsync(c => c.Id == id, ct);
            if (client is null) return Results.NotFound();
            if (client.ClientType != ClientType.Confidential) return Invalid("clientType", "Public clients do not use secrets.");
            if (body.ExpiresInDays is < 1 or > 730) return Invalid("expiresInDays", "Choose between 1 and 730 days.");
            if (client.Secrets.Count(s => s.RevokedAt == null) >= 5) return Invalid("secrets", "At most 5 active secrets; revoke an old secret first.");
            var secret = NewSecret(db, client, hasher, body.Description, body.ExpiresInDays ?? 365);
            await db.SaveChangesAsync(ct);
            clients.Invalidate(client.ClientId);
            var info = client.Secrets.OrderByDescending(s => s.CreatedAt).First();
            Audit(ctx, "create_secret", "client", id, new { secretId = info.Id, info.Hint });
            return Results.Json(new { secret, info = ToSecretInfo(info) }, statusCode: 201);
        });
        api.MapPost("/clients/{id:guid}/secrets/{secretId:guid}/revoke", async (HttpContext ctx, Guid id, Guid secretId, SinereDbContext db, ClientStore clients, CancellationToken ct) =>
        {
            var client = await db.OAuthClients.Include(c => c.Secrets).FirstOrDefaultAsync(c => c.Id == id, ct);
            var secret = client?.Secrets.FirstOrDefault(s => s.Id == secretId);
            if (client is null || secret is null) return Results.NotFound();
            secret.RevokedAt ??= DateTimeOffset.UtcNow;
            await db.SaveChangesAsync(ct);
            clients.Invalidate(client.ClientId);
            Audit(ctx, "revoke_secret", "client", id, new { secretId });
            return Results.Json(ToSecretInfo(secret));
        });

        api.MapGet("/scopes", async (SinereDbContext db, CancellationToken ct) => Results.Json(await db.Scopes.AsNoTracking().OrderBy(s => s.Kind).ThenBy(s => s.Name)
            .Select(s => new { s.Id, s.Name, s.Description, s.Kind, s.ApplicationId, applicationName = s.Application == null ? null : s.Application.Name, audience = s.Application == null ? null : s.Application.Audience })
            .ToListAsync(ct)));
        api.MapPost("/scopes", async (HttpContext ctx, ScopeCreate body, SinereDbContext db, ClientStore clients, CancellationToken ct) =>
        {
            var name = body.Name?.Trim() ?? "";
            if (!System.Text.RegularExpressions.Regex.IsMatch(name, "^[A-Za-z0-9._:/-]{2,200}$")) return Invalid("name", "Use 2-200 characters: letters, digits, . _ : / -");
            if (body.Kind != ScopeKind.Resource) return Invalid("kind", "Only resource scopes can be created; identity scopes are built in.");
            if (body.ApplicationId == Platform.ApplicationId) return Invalid("applicationId", "Scopes cannot be added to the platform application."); // A-L7
            var app = body.ApplicationId is { } aid ? await db.Applications.FirstOrDefaultAsync(a => a.Id == aid, ct) : null;
            if (app is null) return Invalid("applicationId", "Select the API application that owns this scope.");
            if (string.IsNullOrEmpty(app.Audience)) return Invalid("applicationId", "The application has no audience; set one before adding scopes.");
            if (await db.Scopes.AnyAsync(s => s.Name == name, ct)) return Invalid("name", "A scope with this name already exists.");
            var scope = new Scope { Name = name, Description = body.Description, Kind = ScopeKind.Resource, ApplicationId = app.Id };
            db.Scopes.Add(scope);
            await db.SaveChangesAsync(ct);
            clients.InvalidateScopes();
            Audit(ctx, "create", "scope", scope.Id, new { name });
            return Results.Json(new { scope.Id, scope.Name, scope.Description, scope.Kind, scope.ApplicationId, applicationName = app.Name, audience = app.Audience }, statusCode: 201);
        });
        api.MapDelete("/scopes/{id:guid}", async (HttpContext ctx, Guid id, SinereDbContext db, ClientStore clients, CancellationToken ct) =>
        {
            var scope = await db.Scopes.FirstOrDefaultAsync(s => s.Id == id, ct);
            if (scope is null) return Results.NotFound();
            if (scope.Kind == ScopeKind.Identity || scope.Name == Platform.ApiKeyIntrospectScope) return Problem(Messages.ProtectedObject, 400, "Built-in scopes cannot be deleted.");
            db.Scopes.Remove(scope);
            await db.SaveChangesAsync(ct);
            clients.InvalidateScopes();
            Audit(ctx, "delete", "scope", id, new { scope.Name });
            return Results.NoContent();
        });
    }

    private static IQueryable<object> Project(SinereDbContext db, IQueryable<Application> q) => q.Select(a => new
    {
        a.Id, a.Name, a.Description, a.Kind, a.Owner, a.Audience, a.Status, a.QrLoginEnabled, a.CreatedAt, a.UpdatedAt,
        a.AccessTokenEncryptionEnabled, accessTokenEncryptionJwk = a.AccessTokenEncryptionJwk,
        clientCount = db.OAuthClients.Count(c => c.ApplicationId == a.Id),
        samlCount = db.SamlServiceProviders.Count(s => s.ApplicationId == a.Id),
        roleCount = db.Roles.Count(r => r.ApplicationId == a.Id),
    });

    private static string? Normalize(string? s) => string.IsNullOrWhiteSpace(s) ? null : s.Trim();

    private static Dictionary<string, object?> AppSnapshot(Application a) => new()
    {
        ["name"] = a.Name, ["kind"] = a.Kind.ToString(), ["audience"] = a.Audience, ["owner"] = a.Owner, ["qrLoginEnabled"] = a.QrLoginEnabled,
        ["accessTokenEncryptionEnabled"] = a.AccessTokenEncryptionEnabled, ["accessTokenEncryptionKey"] = EncryptionKeys.Info(a.AccessTokenEncryptionJwk)?.Thumbprint,
    };

    private static Dictionary<string, object?> ClientSnapshot(OAuthClient c) => new()
    {
        ["displayName"] = c.DisplayName, ["grants"] = c.AllowedGrantTypes, ["redirectUris"] = c.RedirectUris, ["postLogoutRedirectUris"] = c.PostLogoutRedirectUris,
        ["scopes"] = c.AllowedScopes, ["includeRoles"] = c.IncludeRolesInTokens, ["deviceCodeTrusted"] = c.DeviceCodeTrusted,
        ["accessTokenLifetime"] = c.AccessTokenLifetimeSeconds, ["refreshTokenLifetime"] = c.RefreshTokenLifetimeSeconds, ["refreshTokenIdle"] = c.RefreshTokenIdleSeconds,
        ["idTokenEncryptionEnabled"] = c.IdTokenEncryptionEnabled, ["idTokenEncryptionKey"] = EncryptionKeys.Info(c.IdTokenEncryptionJwk)?.Thumbprint,
    };

    /// <summary>SAML SP configuration depends on the application status: drop cached entries (A-L10).</summary>
    private static async Task InvalidateSamlAsync(SinereDbContext db, HttpContext ctx, Guid appId, CancellationToken ct)
    {
        var cache = ctx.RequestServices.GetRequiredService<Microsoft.Extensions.Caching.Memory.IMemoryCache>();
        foreach (var entity in await db.SamlServiceProviders.Where(s => s.ApplicationId == appId).Select(s => s.EntityId).ToListAsync(ct))
            AbsoluteSinere.Protocols.Saml.SamlSpStore.InvalidateSp(cache, entity);
    }

    private static void ApplyEncryption(Application app, ApplicationUpsert body)
    {
        if (!string.IsNullOrWhiteSpace(body.AccessTokenEncryptionKey)) app.AccessTokenEncryptionJwk = EncryptionKeys.Normalize(body.AccessTokenEncryptionKey).Jwk;
        app.AccessTokenEncryptionEnabled = body.AccessTokenEncryptionEnabled && app.Kind == ApplicationKind.Api && app.AccessTokenEncryptionJwk is not null;
    }

    private static async Task<IResult?> ValidateApplicationAsync(SinereDbContext db, ApplicationUpsert body, Guid? id, CancellationToken ct)
    {
        var errors = new Dictionary<string, string[]>();
        if (string.IsNullOrWhiteSpace(body.Name) || body.Name.Length > 200 || HasControl(body.Name)) errors["name"] = ["Name is required (max 200 characters, no control characters)."];
        if (body.Description?.Length > 2000) errors["description"] = ["Max 2000 characters."];
        if (body.Owner?.Length > 400 || HasControl(body.Owner)) errors["owner"] = ["Max 400 characters, no control characters."];
        if (!Enum.IsDefined(body.Kind)) errors["kind"] = ["Unknown application kind."];
        else if (await db.Applications.AnyAsync(a => a.Name == body.Name.Trim() && a.Id != id, ct)) errors["name"] = ["An application with this name already exists."];
        if (body.Kind == ApplicationKind.Platform) errors["kind"] = ["Reserved application kind."];
        if (!string.IsNullOrWhiteSpace(body.AccessTokenEncryptionKey) && EncryptionKeys.Normalize(body.AccessTokenEncryptionKey).Error is { } keyError) errors["accessTokenEncryptionKey"] = [keyError];
        if (body.AccessTokenEncryptionEnabled)
        {
            if (body.Kind != ApplicationKind.Api) errors["accessTokenEncryptionEnabled"] = ["Access token encryption applies to API applications only."];
            else if (string.IsNullOrWhiteSpace(Normalize(body.Audience))) errors["audience"] = ["An API with access token encryption needs an audience."];
            else if (string.IsNullOrWhiteSpace(body.AccessTokenEncryptionKey) && (id is null || string.IsNullOrWhiteSpace(await db.Applications.Where(a => a.Id == id).Select(a => a.AccessTokenEncryptionJwk).FirstOrDefaultAsync(ct))))
                errors["accessTokenEncryptionKey"] = ["Provide the API's RSA public key to enable access token encryption."];
        }
        if (Normalize(body.Audience) is { } aud)
        {
            if (aud.Length > 400 || (!Uri.TryCreate(aud, UriKind.Absolute, out _))) errors["audience"] = ["Audience must be an absolute URI (e.g. https://api.example.com or urn:example:api)."];
            else if (await db.Applications.AnyAsync(a => a.Audience == aud && a.Id != id, ct)) errors["audience"] = ["Another application already uses this audience."];
            else if (await db.OAuthClients.AnyAsync(c => c.ClientId == aud, ct)) errors["audience"] = ["An audience must not equal an OAuth client ID."];
        }
        return errors.Count > 0 ? Invalid(errors) : null;
    }

    public static async Task<Guid?> ResolveApplicationAsync(SinereDbContext db, Guid? applicationId, string? newName, ApplicationKind kind, CancellationToken ct)
    {
        if (applicationId is { } id)
            return await db.Applications.AnyAsync(a => a.Id == id && a.Kind != ApplicationKind.Platform, ct) ? id : null;
        if (string.IsNullOrWhiteSpace(newName) || newName.Length > 200) return null;
        var name = newName.Trim();
        if (await db.Applications.AnyAsync(a => a.Name == name, ct)) return null;
        var app = new Application { Name = name, Kind = kind };
        db.Applications.Add(app);
        await db.SaveChangesAsync(ct);
        return app.Id;
    }

    private static async Task<IResult?> ValidateClientAsync(SinereDbContext db, ClientStore clients, ClientUpsert body, OAuthClient? existing, CancellationToken ct)
    {
        var e = new Dictionary<string, string[]>();
        if (string.IsNullOrWhiteSpace(body.DisplayName) || body.DisplayName.Length > 200) e["displayName"] = ["Display name is required (max 200 characters)."];
        if (existing is null && !string.IsNullOrWhiteSpace(body.ClientId))
        {
            if (!ClientIdPattern().IsMatch(body.ClientId.Trim())) e["clientId"] = ["3-100 characters: letters, digits, . _ : -"];
            else if (Guid.TryParse(body.ClientId.Trim(), out _)) e["clientId"] = ["A client ID must not look like a user ID (GUID)."]; // A-L17
            else if (await db.OAuthClients.AnyAsync(c => c.ClientId == body.ClientId.Trim(), ct)) e["clientId"] = ["This client ID is already in use."];
            else if (await db.Applications.AnyAsync(a => a.Audience == body.ClientId.Trim(), ct)) e["clientId"] = ["A client ID must not equal an API audience."];
        }
        if (existing is null && body.ApplicationId is null && string.IsNullOrWhiteSpace(body.NewApplicationName)) e["applicationId"] = ["Select an application or enter a new application name."];
        if (existing is null && body.ApplicationId is null && !string.IsNullOrWhiteSpace(body.NewApplicationName) && await db.Applications.AnyAsync(a => a.Name == body.NewApplicationName.Trim(), ct))
            e["newApplicationName"] = ["An application with this name already exists."];

        var grants = (body.AllowedGrantTypes ?? []).Distinct().ToArray();
        if (grants.Length == 0) e["allowedGrantTypes"] = ["Select at least one grant type."];
        if (grants.Except(GrantTypes.All).Any()) e["allowedGrantTypes"] = ["Unsupported grant type."];
        if (body.ClientType == ClientType.Public && grants.Contains(GrantTypes.ClientCredentials)) e["allowedGrantTypes"] = ["Public clients cannot use client_credentials."];
        if (grants.Contains(GrantTypes.RefreshToken) && !grants.Contains(GrantTypes.AuthorizationCode) && !grants.Contains(GrantTypes.DeviceCode))
            e["allowedGrantTypes"] = ["refresh_token requires authorization_code or device_code."];

        var redirects = (body.RedirectUris ?? []).Select(r => r.Trim()).Where(r => r.Length > 0).Distinct().ToArray();
        if (grants.Contains(GrantTypes.AuthorizationCode) && redirects.Length == 0) e["redirectUris"] = ["At least one redirect URI is required for authorization_code."];
        var bad = redirects.Select(r => (r, ValidateRedirectUri(r))).FirstOrDefault(x => x.Item2 is not null);
        if (bad.Item2 is not null) e["redirectUris"] = [$"{bad.r}: {bad.Item2}"];
        var badLogout = (body.PostLogoutRedirectUris ?? []).Select(r => r.Trim()).Where(r => r.Length > 0).Select(r => (r, ValidateRedirectUri(r))).FirstOrDefault(x => x.Item2 is not null);
        if (badLogout.Item2 is not null) e["postLogoutRedirectUris"] = [$"{badLogout.r}: {badLogout.Item2}"];

        var catalog = await clients.GetScopesAsync(ct);
        var unknown = (body.AllowedScopes ?? []).Where(s => !catalog.ContainsKey(s)).ToArray();
        if (unknown.Length > 0) e["allowedScopes"] = [$"Unknown scope(s): {string.Join(", ", unknown)}"];

        if (body.AccessTokenLifetimeSeconds is < 60 or > 3600) e["accessTokenLifetimeSeconds"] = ["Between 60 and 3600 seconds (access tokens cannot be revoked)."];
        if (HasControl(body.DisplayName) || body.DisplayName?.Length > 200) e["displayName"] = ["Max 200 characters, no control characters."];
        if ((body.AllowedScopes ?? []).Contains(Platform.ApiKeyIntrospectScope)
            && (body.ClientType != ClientType.Confidential || !(body.AllowedGrantTypes ?? []).Contains(GrantTypes.ClientCredentials) || (body.AllowedGrantTypes ?? []).Length != 1))
            e["allowedScopes"] = ["The API-key introspection scope is only for confidential clients that use client_credentials exclusively."]; // A-L7
        if (body.RefreshTokenLifetimeSeconds is < 3600 or > 31_536_000) e["refreshTokenLifetimeSeconds"] = ["Between 3600 and 31536000 seconds."];
        if (body.RefreshTokenIdleSeconds is < 300 or > 31_536_000) e["refreshTokenIdleSeconds"] = ["Between 300 and 31536000 seconds."];
        var keyInput = !string.IsNullOrWhiteSpace(body.IdTokenEncryptionKey) ? body.IdTokenEncryptionKey : body.IdTokenEncryptionJwk;
        if (!string.IsNullOrWhiteSpace(keyInput) && EncryptionKeys.Normalize(keyInput).Error is { } keyError) e["idTokenEncryptionKey"] = [keyError];
        var effectiveEnabled = body.IdTokenEncryptionEnabled || (!string.IsNullOrWhiteSpace(body.IdTokenEncryptionJwk) && string.IsNullOrWhiteSpace(body.IdTokenEncryptionKey));
        if (effectiveEnabled && string.IsNullOrWhiteSpace(keyInput) && string.IsNullOrWhiteSpace(existing?.IdTokenEncryptionJwk))
            e["idTokenEncryptionKey"] = ["Provide the client's RSA public key to enable ID token encryption."];
        return e.Count > 0 ? Invalid(e) : null;
    }

    private static void Apply(OAuthClient c, ClientUpsert b)
    {
        c.AllowedGrantTypes = SpaceList.Join(b.AllowedGrantTypes ?? []);
        c.RedirectUris = string.Join('\n', (b.RedirectUris ?? []).Select(r => r.Trim()).Where(r => r.Length > 0).Distinct());
        c.PostLogoutRedirectUris = string.Join('\n', (b.PostLogoutRedirectUris ?? []).Select(r => r.Trim()).Where(r => r.Length > 0).Distinct());
        c.AllowedScopes = SpaceList.Join(b.AllowedScopes ?? []);
        c.RequirePkce = true; // V1 policy: PKCE mandatory for all clients
        c.IncludeRolesInTokens = b.IncludeRolesInTokens;
        c.AccessTokenLifetimeSeconds = b.AccessTokenLifetimeSeconds;
        c.RefreshTokenLifetimeSeconds = b.RefreshTokenLifetimeSeconds;
        c.RefreshTokenIdleSeconds = b.RefreshTokenIdleSeconds;
        var keyInput = !string.IsNullOrWhiteSpace(b.IdTokenEncryptionKey) ? b.IdTokenEncryptionKey : b.IdTokenEncryptionJwk;
        if (!string.IsNullOrWhiteSpace(keyInput)) c.IdTokenEncryptionJwk = EncryptionKeys.Normalize(keyInput).Jwk;
        c.IdTokenEncryptionEnabled = (b.IdTokenEncryptionEnabled || (!string.IsNullOrWhiteSpace(b.IdTokenEncryptionJwk) && string.IsNullOrWhiteSpace(b.IdTokenEncryptionKey)))
            && c.IdTokenEncryptionJwk is not null;
        c.DeviceCodeTrusted = b.DeviceCodeTrusted;
    }

    private static string NewSecret(SinereDbContext db, OAuthClient client, SecretHasher hasher, string? description, int? expiresInDays)
    {
        var secret = "cs_" + SecretHasher.NewToken(32);
        // Added explicitly: entities with client-generated GUID keys discovered via navigation would be treated as updates.
        var entity = new ClientSecret
        {
            OAuthClientId = client.Id,
            Verifier = hasher.Verifier(Purposes.ClientSecret, secret),
            Hint = "..." + secret[^4..],
            Description = description,
            ExpiresAt = expiresInDays is > 0 ? DateTimeOffset.UtcNow.AddDays(expiresInDays.Value) : null,
        };
        db.ClientSecrets.Add(entity);
        if (!client.Secrets.Contains(entity)) client.Secrets.Add(entity);
        return secret;
    }

    private static async Task EnsureServicePrincipalAsync(SinereDbContext db, OAuthClient client, CancellationToken ct)
    {
        if (!client.AllowedGrantTypes.Contains(GrantTypes.ClientCredentials)) return;
        if (await db.ServicePrincipals.AnyAsync(s => s.OAuthClientId == client.Id, ct)) return;
        db.ServicePrincipals.Add(new ServicePrincipal { Name = client.DisplayName + " (client)", OAuthClientId = client.Id });
        await db.SaveChangesAsync(ct);
    }

    private static async Task InvalidateApplicationClientsAsync(SinereDbContext db, ClientStore clients, Guid appId, CancellationToken ct)
    {
        foreach (var id in await db.OAuthClients.Where(c => c.ApplicationId == appId).Select(c => c.ClientId).ToListAsync(ct)) clients.Invalidate(id);
        clients.InvalidateScopes();
    }

    private static Task<OAuthClient?> LoadClientAsync(SinereDbContext db, Guid id, CancellationToken ct) =>
        db.OAuthClients.AsNoTracking().Include(c => c.Application).Include(c => c.Secrets).FirstOrDefaultAsync(c => c.Id == id, ct);

    private static object ToSecretInfo(ClientSecret s) => new { s.Id, s.Hint, s.Description, s.CreatedAt, s.ExpiresAt, s.RevokedAt, s.LastUsedAt };

    private static object ToDetail(OAuthClient c) => new
    {
        c.Id, c.ApplicationId, applicationName = c.Application?.Name ?? "", c.ClientId, c.DisplayName, c.ClientType, c.Status,
        allowedGrantTypes = SpaceList.Split(c.AllowedGrantTypes),
        redirectUris = SpaceList.Lines(c.RedirectUris),
        postLogoutRedirectUris = SpaceList.Lines(c.PostLogoutRedirectUris),
        allowedScopes = SpaceList.Split(c.AllowedScopes),
        c.RequirePkce, includeRolesInTokens = c.IncludeRolesInTokens, c.AccessTokenLifetimeSeconds, c.RefreshTokenLifetimeSeconds, c.RefreshTokenIdleSeconds,
        c.IdTokenEncryptionJwk, c.IdTokenEncryptionEnabled, idTokenEncryptionKeyInfo = EncryptionKeys.Info(c.IdTokenEncryptionJwk), c.DeviceCodeTrusted,
        secrets = c.Secrets.OrderByDescending(s => s.CreatedAt).Select(ToSecretInfo),
        c.CreatedAt, c.UpdatedAt,
    };
}
