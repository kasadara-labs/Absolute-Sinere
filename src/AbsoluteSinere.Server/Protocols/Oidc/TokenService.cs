using System.Collections.Frozen;
using AbsoluteSinere.Data;
using AbsoluteSinere.Infrastructure;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;

namespace AbsoluteSinere.Protocols.Oidc;

public sealed record UserAuthContext(DateTimeOffset AuthTime, string Amr, Guid? SessionId);

public sealed record IssuedTokens(string AccessToken, int ExpiresIn, string Scope, string? IdToken, string? RefreshToken);

public sealed record ScopeValidation(string[] Scopes, string[] Audiences, Guid[] ResourceApplicationIds, string? Error, string? Description)
{
    public bool IsValid => Error is null;
    public static ScopeValidation Fail(string description) => new([], [], [], OAuthErrors.InvalidScope, description);
}

public static class OAuthErrors
{
    public const string InvalidRequest = "invalid_request";
    public const string InvalidClient = "invalid_client";
    public const string InvalidGrant = "invalid_grant";
    public const string UnauthorizedClient = "unauthorized_client";
    public const string UnsupportedGrantType = "unsupported_grant_type";
    public const string UnsupportedResponseType = "unsupported_response_type";
    public const string InvalidScope = "invalid_scope";
    public const string AccessDenied = "access_denied";
    public const string ServerError = "server_error";
    public const string LoginRequired = "login_required";
    public const string AuthorizationPending = "authorization_pending";
    public const string SlowDown = "slow_down";
    public const string ExpiredToken = "expired_token";
    public const string InvalidToken = "invalid_token";
    public const string InsufficientScope = "insufficient_scope";
}

/// <summary>Issues JWS access/ID tokens (RFC 7519/7515/9068) and opaque rotating refresh tokens.</summary>
public sealed class TokenService(
    KeyStore keys,
    IOptions<SinereOptions> options,
    ClientStore clients,
    RbacService rbac,
    SinereDbContext db,
    SecretHasher hasher)
{
    public const string AccessTokenType = "at+jwt";
    public const string IdTokenEncryptionAlg = SecurityAlgorithms.RsaOAEP;          // "RSA-OAEP"
    public const string IdTokenEncryptionEnc = SecurityAlgorithms.Aes256CbcHmacSha512; // "A256CBC-HS512"
    private static readonly JsonWebTokenHandler Handler = new() { SetDefaultTimesOnTokenCreation = false };

    private SinereOptions O => options.Value;

    /// <summary>Validates requested scopes against the client registration and the scope catalog (OA-03, DC-07).</summary>
    public async Task<ScopeValidation> ValidateScopesAsync(ClientInfo client, string? requested, bool userContext, CancellationToken ct)
    {
        var catalog = await clients.GetScopesAsync(ct);
        var scopes = SpaceList.Split(requested);
        if (scopes.Length == 0)
        {
            if (userContext) return ScopeValidation.Fail("The scope parameter is required.");
            scopes = client.AllowedScopes.Where(s => catalog.TryGetValue(s, out var info) && info.Kind == ScopeKind.Resource).ToArray();
            if (scopes.Length == 0) return ScopeValidation.Fail("No default scopes are registered for this client.");
        }
        if (scopes.Length > 50) return ScopeValidation.Fail("Too many scopes requested.");
        var encryptingApis = 0;

        var audiences = new List<string>();
        var apps = new List<Guid>();
        foreach (var s in scopes)
        {
            if (!client.AllowedScopes.Contains(s) || !catalog.TryGetValue(s, out var info))
                return ScopeValidation.Fail($"The scope '{Truncate(s)}' is not allowed for this client.");
            if (info.Kind == ScopeKind.Identity)
            {
                if (!userContext) return ScopeValidation.Fail($"The scope '{s}' requires an end-user grant.");
                if (s == "offline_access" && !client.GrantTypes.Contains(GrantTypes.RefreshToken))
                    return ScopeValidation.Fail("offline_access requires the refresh_token grant to be enabled for this client.");
                continue;
            }
            if (info.Audience is null) return ScopeValidation.Fail($"The scope '{s}' belongs to an inactive or unconfigured API.");
            if (!audiences.Contains(info.Audience)) audiences.Add(info.Audience);
            if (info.ApplicationId is { } appId && !apps.Contains(appId))
            {
                apps.Add(appId);
                if ((await clients.GetAccessTokenEncryptionAsync(appId, ct)).Required) encryptingApis++;
            }
        }
        // A-L1: a token for an API that requires encryption must not be combined with other audiences (it would be issued readable).
        if (encryptingApis > 0 && audiences.Count > 1)
            return ScopeValidation.Fail("Scopes for an API that requires encrypted access tokens cannot be combined with scopes for other APIs.");
        return new ScopeValidation(scopes, audiences.ToArray(), apps.ToArray(), null, null);
    }

    public async Task<IssuedTokens> IssueForUserAsync(ClientInfo client, User user, string[] scopes, UserAuthContext auth, string? nonce,
        Guid familyId, DateTimeOffset? familyExpiresAt, CancellationToken ct)
    {
        var validation = await ValidateScopesAsync(client, SpaceList.Join(scopes), userContext: true, ct);
        if (!validation.IsValid) throw new InvalidOperationException(validation.Description);

        var now = DateTimeOffset.UtcNow;
        var includeRoles = client.IncludeRoles || scopes.Contains("roles");
        var accessLifetime = client.AccessTokenLifetimeSeconds ?? O.AccessTokenLifetimeSeconds;

        // Audience: registered APIs for resource scopes; identity-only tokens are audience-bound to this issuer (userinfo).
        // Per-API JWE: an access token for a single API that requires encryption is readable only by that API (not by userinfo).
        var apiPolicy = validation.ResourceApplicationIds.Length == 1
            ? await clients.GetAccessTokenEncryptionAsync(validation.ResourceApplicationIds[0], ct) : new ClientStore.ApiEncryption(false, null);
        if (apiPolicy.Required && apiPolicy.Key is null) throw new InvalidOperationException("Access token encryption is required but no usable key is configured.");
        var apiEncryption = apiPolicy.Key;
        string[] audiences = validation.Audiences.Length == 0 ? [O.Issuer]
            : scopes.Contains("openid") && apiEncryption is null ? [.. validation.Audiences, O.Issuer] : validation.Audiences;
        var claims = BaseClaims(user.Id.ToString(), client.ClientId, audiences, scopes, now, accessLifetime);
        claims["auth_time"] = auth.AuthTime.ToUnixTimeSeconds();
        if (auth.SessionId is { } sid) claims["sid"] = sid.ToString();
        if (includeRoles)
        {
            var roleApp = validation.ResourceApplicationIds.Length == 1 ? validation.ResourceApplicationIds[0]
                : validation.ResourceApplicationIds.Length == 0 ? client.ApplicationId : (Guid?)null;
            if (roleApp is { } appId) await AddAccessClaimsAsync(claims, PrincipalType.User, user.Id, appId, ct);
        }
        var accessToken = Sign(claims, AccessTokenType, now, accessLifetime);
        if (apiEncryption is not null) accessToken = Encrypt(accessToken, apiEncryption);

        string? idToken = null;
        if (scopes.Contains("openid"))
        {
            var id = new Dictionary<string, object>
            {
                ["iss"] = O.Issuer,
                ["sub"] = user.Id.ToString(),
                ["aud"] = client.ClientId,
                ["azp"] = client.ClientId,
                ["auth_time"] = auth.AuthTime.ToUnixTimeSeconds(),
                ["amr"] = SpaceList.Split(auth.Amr),
            };
            if (auth.SessionId is { } s) id["sid"] = s.ToString();
            if (!string.IsNullOrEmpty(nonce)) id["nonce"] = nonce;
            foreach (var (k, v) in UserClaims(user, scopes)) id[k] = v;
            if (includeRoles) await AddAccessClaimsAsync(id, PrincipalType.User, user.Id, client.ApplicationId, ct);
            idToken = Sign(id, "JWT", now, O.IdTokenLifetimeSeconds);
            if (client.IdTokenEncryptionKey is { } encKey) idToken = Encrypt(idToken, encKey);
            else if (client.IdTokenEncryptionRequired) throw new InvalidOperationException("ID token encryption is required but no usable key is configured."); // fail closed
        }

        string? refresh = null;
        if (scopes.Contains("offline_access") && client.GrantTypes.Contains(GrantTypes.RefreshToken))
            refresh = await CreateRefreshTokenAsync(client, user.Id, scopes, auth, familyId, familyExpiresAt, ct);

        return new IssuedTokens(accessToken, accessLifetime, SpaceList.Join(scopes), idToken, refresh);
    }

    public async Task<IssuedTokens> IssueForClientAsync(ClientInfo client, ScopeValidation validation, CancellationToken ct)
    {
        var now = DateTimeOffset.UtcNow;
        var lifetime = client.AccessTokenLifetimeSeconds ?? O.AccessTokenLifetimeSeconds;
        var claims = BaseClaims(client.ClientId, client.ClientId, validation.Audiences, validation.Scopes, now, lifetime);
        if (validation.ResourceApplicationIds.Length == 1)
        {
            if (client.ServicePrincipalId is { } id) await AddAccessClaimsAsync(claims, PrincipalType.ServicePrincipal, id, validation.ResourceApplicationIds[0], ct);
        }
        var token = Sign(claims, AccessTokenType, now, lifetime);
        if (validation.ResourceApplicationIds.Length == 1)
        {
            var policy = await clients.GetAccessTokenEncryptionAsync(validation.ResourceApplicationIds[0], ct);
            if (policy.Required && policy.Key is null) throw new InvalidOperationException("Access token encryption is required but no usable key is configured.");
            if (policy.Key is { } apiKey) token = Encrypt(token, apiKey);
        }
        return new IssuedTokens(token, lifetime, SpaceList.Join(validation.Scopes), null, null);
    }

    private async Task<string> CreateRefreshTokenAsync(ClientInfo client, Guid userId, string[] scopes, UserAuthContext auth, Guid familyId,
        DateTimeOffset? familyExpiresAt, CancellationToken ct)
    {
        var now = DateTimeOffset.UtcNow;
        var familyExpiry = familyExpiresAt ?? now.AddSeconds(client.RefreshTokenLifetimeSeconds ?? O.RefreshTokenLifetimeSeconds);
        var idle = now.AddSeconds(client.RefreshTokenIdleSeconds ?? O.RefreshTokenIdleSeconds);
        var value = SecretHasher.NewToken(32);
        db.RefreshTokens.Add(new RefreshToken
        {
            TokenHash = hasher.Verifier(Purposes.RefreshToken, value),
            FamilyId = familyId,
            OAuthClientId = client.Id,
            UserId = userId,
            SessionId = auth.SessionId,
            Scopes = SpaceList.Join(scopes),
            AuthTime = auth.AuthTime,
            Amr = auth.Amr,
            CreatedAt = now,
            ExpiresAt = idle < familyExpiry ? idle : familyExpiry,
            FamilyExpiresAt = familyExpiry,
        });
        await db.SaveChangesAsync(ct);
        return value;
    }

    private Dictionary<string, object> BaseClaims(string sub, string clientId, string[] audiences, string[] scopes, DateTimeOffset now, int lifetime) => new()
    {
        ["iss"] = O.Issuer,
        ["sub"] = sub,
        ["aud"] = audiences.Length == 1 ? audiences[0] : audiences,
        ["client_id"] = clientId,
        ["scope"] = SpaceList.Join(scopes),
        ["jti"] = SecretHasher.NewToken(16),
    };

    private async Task AddAccessClaimsAsync(Dictionary<string, object> claims, PrincipalType type, Guid principalId, Guid applicationId, CancellationToken ct)
    {
        var access = await rbac.GetAsync(type, principalId, applicationId, ct);
        if (access.Roles.Count > 0) claims["roles"] = access.Roles.ToArray();
        if (access.Permissions.Count > 0) claims["permissions"] = access.Permissions.ToArray();
    }

    public static Dictionary<string, object> UserClaims(User user, IReadOnlyCollection<string> scopes)
    {
        var c = new Dictionary<string, object>();
        if (scopes.Contains("profile"))
        {
            if (user.DisplayName is { } n) c["name"] = n;
            if (user.GivenName is { } g) c["given_name"] = g;
            if (user.FamilyName is { } f) c["family_name"] = f;
            var preferred = user.Username ?? user.Email;
            if (preferred is not null) c["preferred_username"] = preferred;
        }
        if (scopes.Contains("email") && user.Email is { } e)
        {
            c["email"] = e;
            c["email_verified"] = user.EmailVerified;
        }
        return c;
    }

    /// <summary>Nested JWT: the signed JWS is encrypted (RSA-OAEP + A256CBC-HS512) to the recipient's public key.</summary>
    private static string Encrypt(string jws, RsaSecurityKey recipient) =>
        Handler.EncryptToken(jws, new EncryptingCredentials(recipient, IdTokenEncryptionAlg, IdTokenEncryptionEnc));

    private string Sign(Dictionary<string, object> claims, string type, DateTimeOffset now, int lifetimeSeconds)
    {
        var descriptor = new SecurityTokenDescriptor
        {
            Claims = claims,
            IssuedAt = now.UtcDateTime,
            NotBefore = now.UtcDateTime,
            Expires = now.AddSeconds(lifetimeSeconds).UtcDateTime,
            TokenType = type,
            SigningCredentials = keys.Current.Signing,
        };
        return Handler.CreateToken(descriptor);
    }

    private static string Truncate(string s) => s.Length > 60 ? s[..60] + "..." : s;
}

/// <summary>Validates access tokens issued by this server for its own protected endpoints (OA-06, JO-07).</summary>
public sealed class AccessTokenValidator(KeyStore keys, IOptions<SinereOptions> options)
{
    private static readonly JsonWebTokenHandler Handler = new();

    public async Task<JsonWebToken?> ValidateAsync(string token, string audience)
    {
        if (string.IsNullOrEmpty(token) || token.Length > 16 * 1024) return null;
        var result = await Handler.ValidateTokenAsync(token, new TokenValidationParameters
        {
            ValidIssuer = options.Value.Issuer,
            ValidAudience = audience,
            IssuerSigningKeys = keys.Current.ValidationKeys,
            ValidAlgorithms = [SecurityAlgorithms.RsaSha256],
            ValidTypes = [TokenService.AccessTokenType],
            RequireExpirationTime = true,
            RequireSignedTokens = true,
            ClockSkew = TimeSpan.FromSeconds(30),
        });
        return result.IsValid ? result.SecurityToken as JsonWebToken : null;
    }

    /// <summary>Validates an ID token hint signed by this server; lifetime is not enforced (OIDC RP-initiated logout).</summary>
    public async Task<JsonWebToken?> ValidateIdTokenHintAsync(string token)
    {
        if (string.IsNullOrEmpty(token) || token.Length > 16 * 1024) return null;
        var result = await Handler.ValidateTokenAsync(token, new TokenValidationParameters
        {
            ValidIssuer = options.Value.Issuer,
            ValidateAudience = false,
            ValidateLifetime = false,
            IssuerSigningKeys = keys.Current.ValidationKeys,
            ValidAlgorithms = [SecurityAlgorithms.RsaSha256],
            ValidTypes = ["JWT"],
            RequireSignedTokens = true,
        });
        return result.IsValid ? result.SecurityToken as JsonWebToken : null;
    }

    public static string? BearerToken(HttpRequest request)
    {
        var header = request.Headers.Authorization.ToString();
        return header.StartsWith("Bearer ", StringComparison.OrdinalIgnoreCase) ? header[7..].Trim() : null;
    }
}

public static class ScopeSets
{
    public static FrozenSet<string> ToSet(this string scopes) => SpaceList.Split(scopes).ToFrozenSet(StringComparer.Ordinal);
}
