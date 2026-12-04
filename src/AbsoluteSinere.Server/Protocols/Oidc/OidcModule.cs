using System.Text.Json;
using AbsoluteSinere.Data;
using AbsoluteSinere.Infrastructure;
using Microsoft.AspNetCore.Authentication;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;

namespace AbsoluteSinere.Protocols.Oidc;

public static class OidcModule
{
    public const string DeviceUserCodeCharset = "BCDFGHJKLMNPQRSTVWXZ"; // RFC 8628 section 6.1: no vowels, case-insensitive

    public static void AddOidc(IServiceCollection services)
    {
        services.AddScoped<TokenService>();
        services.AddScoped<ClientAuthenticator>();
        services.AddScoped<AuthorizationCodeIssuer>();
        services.AddScoped<TokenEndpoint>();
        services.AddSingleton<AccessTokenValidator>();
        services.AddScoped<EndSessionService>();
    }

    public static void MapOidc(IEndpointRouteBuilder app)
    {
        app.MapGet("/.well-known/openid-configuration", Discovery).AllowAnonymous();
        app.MapGet("/.well-known/jwks.json", (HttpContext ctx, KeyStore keys) =>
        {
            ctx.Response.Headers.CacheControl = "public, max-age=300";
            return Results.Content(keys.Current.JwksJson, "application/jwk-set+json");
        }).AllowAnonymous();

        app.MapMethods("/connect/authorize", ["GET", "POST"], AuthorizeEndpoint.HandleAsync).DisableAntiforgery().RequireRateLimiting(RateLimits.Authorize);
        app.MapGet("/connect/authorize/resume", AuthorizeEndpoint.ResumeAsync).RequireRateLimiting(RateLimits.Authorize);
        app.MapPost("/connect/token", (HttpContext ctx, TokenEndpoint endpoint) => endpoint.HandleAsync(ctx)).DisableAntiforgery().RequireRateLimiting(RateLimits.Token);
        app.MapMethods("/connect/userinfo", ["GET", "POST"], UserInfoAsync).DisableAntiforgery().RequireRateLimiting(RateLimits.Token);
        app.MapPost("/connect/revoke", RevokeAsync).DisableAntiforgery().RequireRateLimiting(RateLimits.Token);
        app.MapPost("/connect/deviceauthorization", DeviceAuthorizationAsync).DisableAntiforgery().RequireRateLimiting(RateLimits.Token);
        app.MapMethods("/connect/logout", ["GET", "POST"], (HttpContext ctx, EndSessionService svc) => svc.HandleAsync(ctx)).DisableAntiforgery().RequireRateLimiting(RateLimits.Logout);
    }

    private static string? _discoveryJson;

    private static IResult Discovery(HttpContext ctx, IOptions<SinereOptions> options)
    {
        ctx.Response.Headers.CacheControl = "public, max-age=300";
        var json = _discoveryJson ??= BuildDiscovery(options.Value);
        return Results.Content(json, "application/json");
    }

    private static string BuildDiscovery(SinereOptions o) => JsonSerializer.Serialize(new Dictionary<string, object>
    {
        ["issuer"] = o.Issuer,
        ["authorization_endpoint"] = o.IssuerUri("/connect/authorize"),
        ["token_endpoint"] = o.IssuerUri("/connect/token"),
        ["userinfo_endpoint"] = o.IssuerUri("/connect/userinfo"),
        ["jwks_uri"] = o.IssuerUri("/.well-known/jwks.json"),
        ["revocation_endpoint"] = o.IssuerUri("/connect/revoke"),
        ["end_session_endpoint"] = o.IssuerUri("/connect/logout"),
        ["device_authorization_endpoint"] = o.IssuerUri("/connect/deviceauthorization"),
        ["scopes_supported"] = Platform.IdentityScopes.Order().ToArray(),
        ["response_types_supported"] = new[] { "code" },
        ["response_modes_supported"] = new[] { "query", "form_post" },
        ["grant_types_supported"] = GrantTypes.All,
        ["subject_types_supported"] = new[] { "public" },
        ["id_token_signing_alg_values_supported"] = new[] { "RS256" },
        ["id_token_encryption_alg_values_supported"] = new[] { TokenService.IdTokenEncryptionAlg },
        ["id_token_encryption_enc_values_supported"] = new[] { TokenService.IdTokenEncryptionEnc },
        ["token_endpoint_auth_methods_supported"] = new[] { "client_secret_basic", "client_secret_post", "none" },
        ["revocation_endpoint_auth_methods_supported"] = new[] { "client_secret_basic", "client_secret_post", "none" },
        ["code_challenge_methods_supported"] = new[] { "S256" },
        ["prompt_values_supported"] = new[] { "none", "login" },
        ["claims_supported"] = new[] { "sub", "iss", "aud", "exp", "iat", "auth_time", "nonce", "amr", "sid", "azp", "name", "given_name", "family_name", "preferred_username", "email", "roles", "permissions" },
        ["authorization_response_iss_parameter_supported"] = true,
        ["claims_parameter_supported"] = false,
        ["request_parameter_supported"] = false,
        ["request_uri_parameter_supported"] = false,
        ["frontchannel_logout_supported"] = false,
        ["backchannel_logout_supported"] = false,
    });

    private static async Task<IResult> UserInfoAsync(HttpContext ctx, AccessTokenValidator validator, SinereDbContext db, IOptions<SinereOptions> options)
    {
        ctx.Response.NoStore();
        var token = AccessTokenValidator.BearerToken(ctx.Request);
        if (token is null && HttpMethods.IsPost(ctx.Request.Method) && ctx.Request.HasFormContentType)
            token = (await ctx.Request.ReadFormAsync(ctx.RequestAborted))["access_token"].ToString();
        var jwt = string.IsNullOrEmpty(token) ? null : await validator.ValidateAsync(token, options.Value.Issuer);
        if (jwt is null) return Challenge(ctx, OAuthErrors.InvalidToken);

        var scopes = SpaceList.Split(jwt.TryGetPayloadValue<string>("scope", out var s) ? s : null);
        if (!scopes.Contains("openid")) return Challenge(ctx, OAuthErrors.InsufficientScope, StatusCodes.Status403Forbidden);
        if (!Guid.TryParse(jwt.Subject, out var userId)) return Challenge(ctx, OAuthErrors.InvalidToken);
        var user = await db.Users.AsNoTracking().FirstOrDefaultAsync(u => u.Id == userId, ctx.RequestAborted);
        if (user is null || !user.CanSignIn) return Challenge(ctx, OAuthErrors.InvalidToken);

        var claims = TokenService.UserClaims(user, scopes);
        claims["sub"] = user.Id.ToString();
        if (jwt.TryGetPayloadValue<string[]>("roles", out var roles)) claims["roles"] = roles;
        if (jwt.TryGetPayloadValue<string[]>("permissions", out var perms)) claims["permissions"] = perms;
        return Results.Json(claims);
    }

    private static IResult Challenge(HttpContext ctx, string error, int status = StatusCodes.Status401Unauthorized)
    {
        ctx.Response.Headers.WWWAuthenticate = $"Bearer error=\"{error}\"";
        return Results.StatusCode(status);
    }

    /// <summary>RFC 7009 revocation. Refresh tokens revoke their family; JWT access tokens are self-contained (SE-05) and are acknowledged without effect.</summary>
    private static async Task<IResult> RevokeAsync(HttpContext ctx, ClientAuthenticator authenticator, SinereDbContext db, SecretHasher hasher, AuditLog audit)
    {
        var ct = ctx.RequestAborted;
        ctx.Response.NoStore();
        if (!ctx.Request.HasFormContentType) return TokenEndpoint.Error(OAuthErrors.InvalidRequest, "Form body required.");
        var form = await ctx.Request.ReadFormAsync(ct);
        var auth = await authenticator.AuthenticateAsync(ctx, form, ct);
        if (!auth.Succeeded)
            return Results.Json(new OAuthError(auth.Error!, auth.Description), statusCode: auth.Error == OAuthErrors.InvalidClient ? 401 : 400);
        var token = form["token"].ToString();
        if (string.IsNullOrEmpty(token)) return TokenEndpoint.Error(OAuthErrors.InvalidRequest, "token is required.");
        if (token.Length <= 256)
        {
            var hash = hasher.Verifier(Purposes.RefreshToken, token);
            var row = await db.RefreshTokens.AsNoTracking().FirstOrDefaultAsync(t => t.TokenHash == hash, ct);
            if (row is not null && row.OAuthClientId == auth.Client!.Id)
            {
                var now = DateTimeOffset.UtcNow;
                await db.RefreshTokens.Where(t => t.FamilyId == row.FamilyId && t.RevokedAt == null)
                    .ExecuteUpdateAsync(x => x.SetProperty(t => t.RevokedAt, now).SetProperty(t => t.RevokedReason, "revoked_by_client"), ct);
                audit.Write(AuditEvents.TokenRevoked, clientId: auth.Client.ClientId, targetType: "refresh_token_family", targetId: row.FamilyId.ToString());
            }
        }
        return Results.Ok();
    }

    /// <summary>RFC 8628 section 3.1-3.2 device authorization request (DC-01, DC-02).</summary>
    private static async Task<IResult> DeviceAuthorizationAsync(HttpContext ctx, ClientAuthenticator authenticator, TokenService tokens,
        SinereDbContext db, SecretHasher hasher, AuditLog audit, IOptions<SinereOptions> options)
    {
        var ct = ctx.RequestAborted;
        ctx.Response.NoStore();
        if (!ctx.Request.HasFormContentType) return TokenEndpoint.Error(OAuthErrors.InvalidRequest, "Form body required.");
        var form = await ctx.Request.ReadFormAsync(ct);
        if (form.Any(kv => kv.Value.Count > 1)) return TokenEndpoint.Error(OAuthErrors.InvalidRequest, "Parameters must not be repeated.");
        var auth = await authenticator.AuthenticateAsync(ctx, form, ct);
        if (!auth.Succeeded)
            return Results.Json(new OAuthError(auth.Error!, auth.Description), statusCode: auth.Error == OAuthErrors.InvalidClient ? 401 : 400);
        var client = auth.Client!;
        if (!client.GrantTypes.Contains(GrantTypes.DeviceCode))
            return TokenEndpoint.Error(OAuthErrors.UnauthorizedClient, "The client is not allowed to use the device authorization grant.");

        var validation = await tokens.ValidateScopesAsync(client, form["scope"], userContext: true, ct);
        if (!validation.IsValid) return TokenEndpoint.Error(validation.Error!, validation.Description);

        var o = options.Value;
        var deviceCode = SecretHasher.NewToken(32);
        string userCode;
        string userCodeHash;
        var attempts = 0;
        do
        {
            userCode = SecretHasher.RandomString(DeviceUserCodeCharset, 8);
            userCodeHash = hasher.Verifier(Purposes.UserCode, userCode);
        }
        while (await db.DeviceAuthorizations.AnyAsync(d => d.UserCodeHash == userCodeHash, ct) && ++attempts < 5);

        var row = new DeviceAuthorization
        {
            DeviceCodeHash = hasher.Verifier(Purposes.DeviceCode, deviceCode),
            UserCodeHash = userCodeHash,
            OAuthClientId = client.Id,
            Scopes = SpaceList.Join(validation.Scopes),
            IntervalSeconds = o.DeviceCodeIntervalSeconds,
            ExpiresAt = DateTimeOffset.UtcNow.AddSeconds(o.DeviceCodeLifetimeSeconds),
            RequestIp = ctx.ClientIp(),
            RequestUserAgent = ctx.UserAgentSummary(),
        };
        db.DeviceAuthorizations.Add(row);
        await db.SaveChangesAsync(ct);
        audit.Write(AuditEvents.DeviceAuthorizationCreated, clientId: client.ClientId, targetType: "device_authorization", targetId: row.Id.ToString());

        var formatted = FormatUserCode(userCode);
        return Results.Json(new Dictionary<string, object>
        {
            ["device_code"] = deviceCode,
            ["user_code"] = formatted,
            ["verification_uri"] = o.IssuerUri("/activate"),
            ["verification_uri_complete"] = o.IssuerUri("/activate?user_code=" + formatted),
            ["expires_in"] = o.DeviceCodeLifetimeSeconds,
            ["interval"] = o.DeviceCodeIntervalSeconds,
        });
    }

    public static string FormatUserCode(string code) => code.Length == 8 ? code[..4] + "-" + code[4..] : code;

    /// <summary>Normalizes user input: uppercase, strips separators/whitespace; returns null for invalid input.</summary>
    public static string? NormalizeUserCode(string? input)
    {
        if (string.IsNullOrWhiteSpace(input) || input.Length > 32) return null;
        var chars = input.ToUpperInvariant().Where(char.IsLetterOrDigit).ToArray();
        return chars.Length == 8 && chars.All(c => DeviceUserCodeCharset.Contains(c)) ? new string(chars) : null;
    }
}

/// <summary>OIDC RP-initiated logout (OI-09, SE-02). Without a valid id_token_hint for the current session, the user confirms first.</summary>
public sealed class EndSessionService(AccessTokenValidator validator, ClientStore clients, SessionService sessions, AuditLog audit)
{
    public sealed record LogoutRequest(ClientInfo? Client, string? PostLogoutRedirectUri, string? State, string? HintSessionId);

    public async Task<IResult> HandleAsync(HttpContext ctx)
    {
        ctx.Response.NoStore();
        var p = ctx.Request.HasFormContentType ? (await ctx.Request.ReadFormAsync(ctx.RequestAborted)).ToDictionary(k => k.Key, v => v.Value.ToString())
            : ctx.Request.Query.ToDictionary(k => k.Key, v => v.Value.ToString());
        var request = await ValidateAsync(p.GetValueOrDefault("id_token_hint"), p.GetValueOrDefault("client_id"),
            p.GetValueOrDefault("post_logout_redirect_uri"), p.GetValueOrDefault("state"), ctx.RequestAborted);

        var current = await sessions.GetCurrentAsync(ctx);
        if (current is null || (request.HintSessionId is not null && request.HintSessionId == current.SessionId.ToString()))
        {
            if (current is not null) await SignOutAsync(ctx, current, request.Client?.ClientId);
            return Results.Redirect(FinalRedirect(request));
        }

        var query = new Dictionary<string, string?>
        {
            ["client_id"] = request.Client?.ClientId,
            ["post_logout_redirect_uri"] = request.PostLogoutRedirectUri,
            ["state"] = request.State,
        };
        return Results.Redirect(Microsoft.AspNetCore.WebUtilities.QueryHelpers.AddQueryString("/logout", query.Where(q => q.Value is not null)!));
    }

    public async Task<LogoutRequest> ValidateAsync(string? idTokenHint, string? clientId, string? postLogoutRedirectUri, string? state, CancellationToken ct)
    {
        string? hintSid = null;
        if (!string.IsNullOrEmpty(idTokenHint))
        {
            var jwt = await validator.ValidateIdTokenHintAsync(idTokenHint);
            if (jwt is not null)
            {
                clientId ??= jwt.Audiences.FirstOrDefault();
                if (jwt.Audiences.Contains(clientId)) hintSid = jwt.TryGetPayloadValue<string>("sid", out var s) ? s : null;
            }
        }
        var client = string.IsNullOrEmpty(clientId) ? null : await clients.FindAsync(clientId, ct);
        if (client is { Enabled: false }) client = null;
        var redirect = client is not null && postLogoutRedirectUri is not null && client.PostLogoutRedirectUris.Contains(postLogoutRedirectUri)
            ? postLogoutRedirectUri : null;
        return new LogoutRequest(client, redirect, state is { Length: <= 1024 } ? state : null, hintSid);
    }

    public async Task SignOutAsync(HttpContext ctx, SessionInfo session, string? clientId)
    {
        await sessions.RevokeAsync(session.SessionId, "logout", ctx.RequestAborted);
        await ctx.SignOutAsync(SinereSchemes.Session);
        audit.Write(AuditEvents.Logout, clientId: clientId, targetType: "session", targetId: session.SessionId.ToString(),
            actorId: session.UserId.ToString(), actorType: "user");
    }

    public static string FinalRedirect(LogoutRequest request) => request.PostLogoutRedirectUri is null
        ? "/logged-out"
        : Microsoft.AspNetCore.WebUtilities.QueryHelpers.AddQueryString(request.PostLogoutRedirectUri,
            request.State is null ? new Dictionary<string, string?>() : new Dictionary<string, string?> { ["state"] = request.State });
}
