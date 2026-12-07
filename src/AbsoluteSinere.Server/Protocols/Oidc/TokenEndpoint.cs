using System.Text.Json.Serialization;
using AbsoluteSinere.Data;
using AbsoluteSinere.Infrastructure;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;

namespace AbsoluteSinere.Protocols.Oidc;

public sealed record TokenResponse(
    [property: JsonPropertyName("access_token")] string AccessToken,
    [property: JsonPropertyName("token_type")] string TokenType,
    [property: JsonPropertyName("expires_in")] int ExpiresIn,
    [property: JsonPropertyName("scope")] string Scope,
    [property: JsonPropertyName("id_token"), JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] string? IdToken,
    [property: JsonPropertyName("refresh_token"), JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] string? RefreshToken);

public sealed record OAuthError(
    [property: JsonPropertyName("error")] string Error,
    [property: JsonPropertyName("error_description"), JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] string? Description);

/// <summary>RFC 6749 section 3.2 token endpoint: authorization_code (+PKCE), client_credentials, refresh_token (rotation), device_code (RFC 8628).</summary>
public sealed class TokenEndpoint(
    ClientAuthenticator authenticator,
    TokenService tokens,
    SinereDbContext db,
    SecretHasher hasher,
    SessionService sessions,
    AuditLog audit)
{
    public async Task<IResult> HandleAsync(HttpContext ctx)
    {
        var ct = ctx.RequestAborted;
        ctx.Response.NoStore();
        if (!ctx.Request.HasFormContentType) return Error(OAuthErrors.InvalidRequest, "Content-Type must be application/x-www-form-urlencoded.");
        var form = await ctx.Request.ReadFormAsync(ct);
        if (form.Any(kv => kv.Value.Count > 1)) return Error(OAuthErrors.InvalidRequest, "Parameters must not be repeated.");

        var auth = await authenticator.AuthenticateAsync(ctx, form, ct);
        if (!auth.Succeeded)
        {
            if (auth.Error == OAuthErrors.InvalidClient)
            {
                if (auth.UsedBasic) ctx.Response.Headers.WWWAuthenticate = "Basic realm=\"token\"";
                return Results.Json(new OAuthError(auth.Error, auth.Description), statusCode: StatusCodes.Status401Unauthorized);
            }
            return Error(auth.Error!, auth.Description);
        }
        var client = auth.Client!;
        var grantType = form["grant_type"].ToString();
        if (string.IsNullOrEmpty(grantType)) return Error(OAuthErrors.InvalidRequest, "grant_type is required.");
        if (!GrantTypes.All.Contains(grantType)) return Error(OAuthErrors.UnsupportedGrantType, null);
        if (!client.GrantTypes.Contains(grantType)) return Error(OAuthErrors.UnauthorizedClient, "The client is not allowed to use this grant type.");

        var result = grantType switch
        {
            GrantTypes.AuthorizationCode => await AuthorizationCodeAsync(client, form, ct),
            GrantTypes.ClientCredentials => await ClientCredentialsAsync(client, form, ct),
            GrantTypes.RefreshToken => await RefreshTokenAsync(client, form, ct),
            GrantTypes.DeviceCode => await DeviceCodeAsync(client, form, ct),
            _ => Error(OAuthErrors.UnsupportedGrantType, null),
        };
        return result;
    }

    private async Task<IResult> AuthorizationCodeAsync(ClientInfo client, IFormCollection form, CancellationToken ct)
    {
        var code = form["code"].ToString();
        var verifier = form["code_verifier"].ToString();
        var redirectUri = form["redirect_uri"].ToString();
        if (string.IsNullOrEmpty(code) || code.Length > 256) return Error(OAuthErrors.InvalidRequest, "code is required.");

        var hash = hasher.Verifier(Purposes.AuthorizationCode, code);
        var row = await db.AuthorizationCodes.AsNoTracking().FirstOrDefaultAsync(c => c.CodeHash == hash, ct);
        if (row is null || row.OAuthClientId != client.Id) return Fail(client, "invalid authorization code");

        var now = DateTimeOffset.UtcNow;
        // Atomic single-use redemption (safe across instances).
        var consumed = await db.AuthorizationCodes
            .Where(c => c.Id == row.Id && c.ConsumedAt == null && c.ExpiresAt > now)
            .ExecuteUpdateAsync(s => s.SetProperty(c => c.ConsumedAt, now), ct);
        if (consumed != 1)
        {
            if (row.ConsumedAt is not null || await db.AuthorizationCodes.AnyAsync(c => c.Id == row.Id && c.ConsumedAt != null, ct))
            {
                // RFC 6749 section 4.1.2: revoke tokens previously issued from a replayed code.
                await RevokeFamilyAsync(row.Id, "code_reuse", ct);
                audit.Write(AuditEvents.AuthorizationCodeReuse, "failure", clientId: client.ClientId, targetType: "user", targetId: row.UserId.ToString());
            }
            return Fail(client, "authorization code expired or already used");
        }

        if (!string.Equals(row.RedirectUri, redirectUri, StringComparison.Ordinal)) return Fail(client, "redirect_uri mismatch");
        if (verifier.Length is < 43 or > 128 || !SecretHasher.FixedTimeEquals(SecretHasher.Sha256Base64Url(verifier), row.CodeChallenge))
            return Fail(client, "PKCE verification failed");

        var user = await db.Users.AsNoTracking().FirstOrDefaultAsync(u => u.Id == row.UserId, ct);
        if (user is null || !user.CanSignIn) return Fail(client, "user is not active");
        if (!await sessions.IsActiveAsync(row.SessionId, row.UserId, ct)) return Fail(client, "session ended");

        IssuedTokens issued;
        try
        {
            issued = await tokens.IssueForUserAsync(client, user, SpaceList.Split(row.Scopes), new UserAuthContext(row.AuthTime, row.Amr, row.SessionId),
                row.Nonce, familyId: row.Id, familyExpiresAt: null, ct);
        }
        catch (InvalidOperationException) { return Fail(client, "granted scopes are no longer allowed"); }
        return Success(client, issued, "authorization_code", user.Id);
    }

    private async Task<IResult> ClientCredentialsAsync(ClientInfo client, IFormCollection form, CancellationToken ct)
    {
        if (!client.IsConfidential) return Error(OAuthErrors.UnauthorizedClient, "client_credentials requires a confidential client.");
        var validation = await tokens.ValidateScopesAsync(client, form["scope"], userContext: false, ct);
        if (!validation.IsValid) return Error(validation.Error!, validation.Description);
        // OA-05: no refresh token for client credentials.
        IssuedTokens issued;
        try { issued = await tokens.IssueForClientAsync(client, validation, ct); }
        catch (InvalidOperationException) { return Fail(client, "token encryption misconfigured"); }
        return Success(client, issued, "client_credentials", null);
    }

    private async Task<IResult> RefreshTokenAsync(ClientInfo client, IFormCollection form, CancellationToken ct)
    {
        var value = form["refresh_token"].ToString();
        if (string.IsNullOrEmpty(value) || value.Length > 256) return Error(OAuthErrors.InvalidRequest, "refresh_token is required.");
        var hash = hasher.Verifier(Purposes.RefreshToken, value);
        var row = await db.RefreshTokens.AsNoTracking().FirstOrDefaultAsync(t => t.TokenHash == hash, ct);
        if (row is null || row.OAuthClientId != client.Id) return Fail(client, "invalid refresh token");
        if (row.RevokedAt is not null) return Fail(client, "refresh token revoked");

        var now = DateTimeOffset.UtcNow;
        if (row.ConsumedAt is not null) return await ReuseDetectedAsync(client, row, ct);
        if (row.ExpiresAt <= now || row.FamilyExpiresAt <= now) return Fail(client, "refresh token expired");

        var original = SpaceList.Split(row.Scopes);
        var requested = SpaceList.Split(form["scope"]);
        if (requested.Length > 0 && requested.Except(original, StringComparer.Ordinal).Any())
            return Error(OAuthErrors.InvalidScope, "Requested scope exceeds the original grant.");
        var scopes = requested.Length > 0 ? requested : original;
        if (!scopes.Contains("offline_access")) scopes = [.. scopes, "offline_access"]; // keep the family alive

        var rotated = await db.RefreshTokens
            .Where(t => t.Id == row.Id && t.ConsumedAt == null && t.RevokedAt == null)
            .ExecuteUpdateAsync(s => s.SetProperty(t => t.ConsumedAt, now), ct);
        if (rotated != 1) return await ReuseDetectedAsync(client, row, ct); // lost a race with a concurrent redemption

        var user = await db.Users.AsNoTracking().FirstOrDefaultAsync(u => u.Id == row.UserId, ct);
        if (user is null || !user.CanSignIn)
        {
            await RevokeFamilyAsync(row.FamilyId, "user_inactive", ct);
            return Fail(client, "user is not active");
        }

        IssuedTokens issued;
        try
        {
            issued = await tokens.IssueForUserAsync(client, user, scopes, new UserAuthContext(row.AuthTime, row.Amr, row.SessionId),
                nonce: null, familyId: row.FamilyId, familyExpiresAt: row.FamilyExpiresAt, ct);
        }
        catch (InvalidOperationException)
        {
            await RevokeFamilyAsync(row.FamilyId, "scope_revoked", ct);
            return Fail(client, "granted scopes are no longer allowed");
        }
        // ID tokens on refresh carry no nonce (OIDC Core section 12.2).
        return Success(client, issued, "refresh_token", user.Id);
    }

    private async Task<IResult> ReuseDetectedAsync(ClientInfo client, RefreshToken row, CancellationToken ct)
    {
        // SI-04 / RFC 9700 section 4.14.2: replay of a rotated refresh token revokes the whole family.
        await RevokeFamilyAsync(row.FamilyId, "reuse_detected", ct);
        audit.Write(AuditEvents.RefreshTokenReuse, "failure", clientId: client.ClientId, targetType: "user", targetId: row.UserId.ToString(),
            details: new { familyId = row.FamilyId });
        return Error(OAuthErrors.InvalidGrant, "Refresh token is no longer valid.");
    }

    private async Task<IResult> DeviceCodeAsync(ClientInfo client, IFormCollection form, CancellationToken ct)
    {
        var deviceCode = form["device_code"].ToString();
        if (string.IsNullOrEmpty(deviceCode) || deviceCode.Length > 256) return Error(OAuthErrors.InvalidRequest, "device_code is required.");
        var hash = hasher.Verifier(Purposes.DeviceCode, deviceCode);
        var row = await db.DeviceAuthorizations.AsNoTracking().FirstOrDefaultAsync(d => d.DeviceCodeHash == hash, ct);
        if (row is null || row.OAuthClientId != client.Id) return Fail(client, "invalid device_code");

        var now = DateTimeOffset.UtcNow;
        if (row.Status == CrossDeviceStatus.Consumed) return Fail(client, "device_code already used");
        if (row.ExpiresAt <= now || row.Status == CrossDeviceStatus.Expired) return Error(OAuthErrors.ExpiredToken, "The device code has expired.");
        if (row.Status == CrossDeviceStatus.Denied) return Error(OAuthErrors.AccessDenied, "The user denied the request.");

        // Polling-rate enforcement (RFC 8628 section 3.5), check-and-set in one statement so parallel polls cannot bypass it.
        var onTime = await db.DeviceAuthorizations.Where(d => d.Id == row.Id && (d.LastPolledAt == null || d.LastPolledAt <= now.AddSeconds(-d.IntervalSeconds)))
            .ExecuteUpdateAsync(s => s.SetProperty(d => d.LastPolledAt, now), ct);
        if (onTime != 1)
        {
            // slow_down adds 5 seconds to the interval (capped, so a misbehaving client cannot overflow it).
            await db.DeviceAuthorizations.Where(d => d.Id == row.Id && d.IntervalSeconds < 60)
                .ExecuteUpdateAsync(s => s.SetProperty(d => d.IntervalSeconds, d => d.IntervalSeconds + 5), ct);
            return Error(OAuthErrors.SlowDown, null);
        }

        if (row.Status is CrossDeviceStatus.Pending or CrossDeviceStatus.Scanned) return Error(OAuthErrors.AuthorizationPending, null);
        if (row.Status != CrossDeviceStatus.Approved || row.UserId is null) return Fail(client, "invalid device authorization state");

        var redeemed = await db.DeviceAuthorizations
            .Where(d => d.Id == row.Id && d.Status == CrossDeviceStatus.Approved)
            .ExecuteUpdateAsync(s => s.SetProperty(d => d.Status, CrossDeviceStatus.Consumed).SetProperty(d => d.ConsumedAt, now), ct);
        if (redeemed != 1) return Fail(client, "device_code already used");

        var user = await db.Users.AsNoTracking().FirstOrDefaultAsync(u => u.Id == row.UserId, ct);
        if (user is null || !user.CanSignIn) return Fail(client, "user is not active");
        // The approving sign-in must still be valid when the device redeems (a user who signs out after a mistaken approval stops the grant).
        if (row.SessionId is { } approvingSession && !await sessions.IsActiveAsync(approvingSession, row.UserId.Value, ct)) return Fail(client, "approving session ended");

        IssuedTokens issued;
        try
        {
            issued = await tokens.IssueForUserAsync(client, user, SpaceList.Split(row.Scopes),
                new UserAuthContext(row.AuthTime ?? now, row.Amr, SessionId: null), nonce: null, familyId: row.Id, familyExpiresAt: null, ct);
        }
        catch (InvalidOperationException) { return Fail(client, "granted scopes are no longer allowed"); }
        return Success(client, issued, "device_code", user.Id);
    }

    private async Task RevokeFamilyAsync(Guid familyId, string reason, CancellationToken ct)
    {
        var now = DateTimeOffset.UtcNow;
        await db.RefreshTokens.Where(t => t.FamilyId == familyId && t.RevokedAt == null)
            .ExecuteUpdateAsync(s => s.SetProperty(t => t.RevokedAt, now).SetProperty(t => t.RevokedReason, reason), ct);
    }

    private IResult Success(ClientInfo client, IssuedTokens issued, string grant, Guid? userId)
    {
        audit.Write(AuditEvents.TokenIssued, clientId: client.ClientId, targetType: userId is null ? "client" : "user",
            targetId: userId?.ToString() ?? client.ClientId, details: new { grant, scope = issued.Scope, refresh = issued.RefreshToken is not null });
        return Results.Json(new TokenResponse(issued.AccessToken, "Bearer", issued.ExpiresIn, issued.Scope, issued.IdToken, issued.RefreshToken));
    }

    private IResult Fail(ClientInfo client, string reason)
    {
        audit.Write(AuditEvents.TokenRequestFailed, "failure", clientId: client.ClientId, details: new { reason });
        return Error(OAuthErrors.InvalidGrant, null);
    }

    public static IResult Error(string error, string? description) =>
        Results.Json(new OAuthError(error, description), statusCode: StatusCodes.Status400BadRequest);
}
