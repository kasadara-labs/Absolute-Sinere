using System.Globalization;
using System.Security.Claims;
using AbsoluteSinere.Data;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Caching.Memory;
using Microsoft.Extensions.Options;

namespace AbsoluteSinere.Infrastructure;

public static class SinereSchemes
{
    public const string Session = "sinere.session";
    public const string External = "sinere.external";
    public const string ApiKey = "sinere.apikey";
    public const string SessionCookieName = "__Host-sinere.session";
    public const string ExternalCookieName = "__Host-sinere.external";
    public const string QrBindingCookieName = "__Host-sinere.qr";
}

/// <param name="ScopedApplicationId">Set for QR-derived sessions: usable only for that application (security review H1).</param>
public sealed record SessionInfo(Guid SessionId, Guid UserId, DateTimeOffset AuthTime, string Amr, string? Name, Guid? ScopedApplicationId = null)
{
    public bool IsCrossDevice => SpaceList.Split(Amr).Contains("qr");
    public bool UsableFor(Guid applicationId) => ScopedApplicationId is null || ScopedApplicationId == applicationId;
}

internal sealed record CachedSessionState(Guid UserId, DateTimeOffset AbsoluteExpiresAt, DateTimeOffset LastSeenAt, bool Revoked, bool UserActive);

/// <summary>Server-side SSO sessions referenced by an opaque cookie (SE-01/02, OI-07).</summary>
public sealed class SessionService(SinereDbContext db, IMemoryCache cache, IOptions<SinereOptions> options, AuditLog audit)
{
    private static readonly TimeSpan CacheTtl = TimeSpan.FromSeconds(10);
    private static readonly TimeSpan TouchInterval = TimeSpan.FromSeconds(60);

    /// <param name="authTime">When the user actually authenticated (QR: the approver's sign-in; federation: upstream auth_time). Defaults to now.</param>
    /// <param name="parentSessionId">Approving session for QR logins; the new session is revoked with it and never outlives it.</param>
    public async Task<Session> CreateAndSignInAsync(HttpContext ctx, User user, string amr, Guid? providerId, CancellationToken ct, Guid? scopedApplicationId = null,
        DateTimeOffset? authTime = null, Guid? parentSessionId = null, DateTimeOffset? notAfter = null)
    {
        var o = options.Value;
        var now = DateTimeOffset.UtcNow;
        var authenticatedAt = authTime is { } at && at <= now ? at : now;
        var absolute = now.AddSeconds(o.SessionAbsoluteSeconds);
        if (notAfter is { } cap && cap < absolute) absolute = cap;

        // Session fixation defence: always mint a new session; revoke the previous one on this browser.
        var previous = await GetCurrentAsync(ctx);
        if (previous is not null) await RevokeAsync(previous.SessionId, "replaced", ct);

        var session = new Session
        {
            UserId = user.Id,
            AuthTime = authenticatedAt,
            CreatedAt = now,
            LastSeenAt = now,
            AbsoluteExpiresAt = absolute,
            Amr = amr,
            ProviderId = providerId,
            ParentSessionId = parentSessionId,
            IpAddress = ctx.ClientIp(),
            UserAgent = ctx.UserAgentSummary(),
        };
        db.Sessions.Add(session);
        await db.Users.Where(u => u.Id == user.Id).ExecuteUpdateAsync(s => s.SetProperty(u => u.LastLoginAt, now), ct);
        await db.SaveChangesAsync(ct);

        var identity = new ClaimsIdentity(SinereSchemes.Session, "name", "role");
        identity.AddClaim(new Claim("sub", user.Id.ToString()));
        identity.AddClaim(new Claim("sid", session.Id.ToString()));
        identity.AddClaim(new Claim("amr", amr));
        identity.AddClaim(new Claim("auth_time", authenticatedAt.ToUnixTimeSeconds().ToString(CultureInfo.InvariantCulture)));
        identity.AddClaim(new Claim("name", user.DisplayName ?? user.Username ?? user.Email ?? user.Id.ToString()));
        if (scopedApplicationId is { } scope) identity.AddClaim(new Claim("app_scope", scope.ToString()));

        await ctx.SignInAsync(SinereSchemes.Session, new ClaimsPrincipal(identity), new AuthenticationProperties
        {
            IsPersistent = false,
            IssuedUtc = now,
            ExpiresUtc = absolute,
            AllowRefresh = false,
        });
        ctx.User = new ClaimsPrincipal(identity);
        audit.Write(AuditEvents.LoginSucceeded, targetType: "user", targetId: user.Id.ToString(),
            details: new { amr, sessionId = session.Id, providerId }, actorId: user.Id.ToString(), actorName: identity.Name, actorType: "user");
        return session;
    }

    /// <summary>Returns the validated session for the current request, or null.</summary>
    public async Task<SessionInfo?> GetCurrentAsync(HttpContext ctx)
    {
        var result = await ctx.AuthenticateAsync(SinereSchemes.Session);
        return result.Succeeded ? FromPrincipal(result.Principal) : null;
    }

    /// <summary>The current session if it may be used to sign in to <paramref name="applicationId"/>; QR-scoped sessions are restricted to their application.</summary>
    public async Task<SessionInfo?> GetCurrentForApplicationAsync(HttpContext ctx, Guid applicationId)
    {
        var s = await GetCurrentAsync(ctx);
        return s is not null && s.UsableFor(applicationId) ? s : null;
    }

    /// <summary>A session that may approve other devices / QR requests or administer the platform: never a QR-derived one.</summary>
    public async Task<SessionInfo?> GetCurrentPrimaryAsync(HttpContext ctx)
    {
        var s = await GetCurrentAsync(ctx);
        return s is not null && !s.IsCrossDevice ? s : null;
    }

    public static SessionInfo? FromPrincipal(ClaimsPrincipal? p)
    {
        if (p?.Identity?.IsAuthenticated != true) return null;
        if (!Guid.TryParse(p.FindFirstValue("sid"), out var sid) || !Guid.TryParse(p.FindFirstValue("sub"), out var sub)) return null;
        _ = long.TryParse(p.FindFirstValue("auth_time"), NumberStyles.None, CultureInfo.InvariantCulture, out var at);
        Guid? scope = Guid.TryParse(p.FindFirstValue("app_scope"), out var a) ? a : null;
        return new SessionInfo(sid, sub, DateTimeOffset.FromUnixTimeSeconds(at), p.FindFirstValue("amr") ?? "", p.FindFirstValue("name"), scope);
    }

    /// <summary>Cookie OnValidatePrincipal hook: enforces revocation, idle/absolute lifetime and user status.</summary>
    public async Task ValidatePrincipalAsync(CookieValidatePrincipalContext context)
    {
        var info = FromPrincipal(context.Principal);
        if (info is null || !await IsActiveAsync(info.SessionId, info.UserId, context.HttpContext.RequestAborted))
        {
            context.RejectPrincipal();
            await context.HttpContext.SignOutAsync(SinereSchemes.Session);
        }
    }

    public async Task<bool> IsActiveAsync(Guid sessionId, Guid userId, CancellationToken ct)
    {
        var key = "sess:" + sessionId;
        if (!cache.TryGetValue(key, out CachedSessionState? state) || state is null)
        {
            state = await db.Sessions.AsNoTracking().Where(s => s.Id == sessionId)
                .Select(s => new CachedSessionState(s.UserId, s.AbsoluteExpiresAt, s.LastSeenAt, s.RevokedAt != null, s.User!.Status == EntityStatus.Active && s.User.LockedAt == null))
                .FirstOrDefaultAsync(ct);
            if (state is null) return false;
            cache.Set(key, state, CacheTtl);
        }

        var now = DateTimeOffset.UtcNow;
        if (state.Revoked || !state.UserActive || state.UserId != userId || now >= state.AbsoluteExpiresAt) return false;
        if (now - state.LastSeenAt > TimeSpan.FromSeconds(options.Value.SessionIdleSeconds)) return false;

        if (now - state.LastSeenAt > TouchInterval)
        {
            await db.Sessions.Where(s => s.Id == sessionId).ExecuteUpdateAsync(s => s.SetProperty(x => x.LastSeenAt, now), ct);
            cache.Set(key, state with { LastSeenAt = now }, CacheTtl);
        }
        return true;
    }

    /// <summary>Revokes a session and every refresh token bound to it (SE-02).</summary>
    public async Task RevokeAsync(Guid sessionId, string reason, CancellationToken ct)
    {
        var now = DateTimeOffset.UtcNow;
        await db.Sessions.Where(s => s.Id == sessionId && s.RevokedAt == null).ExecuteUpdateAsync(s => s.SetProperty(x => x.RevokedAt, now), ct);
        await db.RefreshTokens.Where(t => t.SessionId == sessionId && t.RevokedAt == null)
            .ExecuteUpdateAsync(s => s.SetProperty(x => x.RevokedAt, now).SetProperty(x => x.RevokedReason, "session_" + reason), ct);
        cache.Remove("sess:" + sessionId);
        audit.Write(AuditEvents.SessionRevoked, targetType: "session", targetId: sessionId.ToString(), details: new { reason });
        // Sessions approved from this one (QR logins) end with it.
        var children = await db.Sessions.Where(s => s.ParentSessionId == sessionId && s.RevokedAt == null).Select(s => s.Id).ToListAsync(ct);
        foreach (var child in children) await RevokeAsync(child, "parent_" + reason, ct);
    }

    public async Task<int> RevokeAllForUserAsync(Guid userId, string reason, CancellationToken ct)
    {
        var ids = await db.Sessions.Where(s => s.UserId == userId && s.RevokedAt == null).Select(s => s.Id).ToListAsync(ct);
        foreach (var id in ids) await RevokeAsync(id, reason, ct);
        var now = DateTimeOffset.UtcNow;
        await db.RefreshTokens.Where(t => t.UserId == userId && t.RevokedAt == null)
            .ExecuteUpdateAsync(s => s.SetProperty(x => x.RevokedAt, now).SetProperty(x => x.RevokedReason, "user_" + reason), ct);
        return ids.Count;
    }
}
