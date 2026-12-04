using System.Security.Cryptography;
using AbsoluteSinere.Data;
using AbsoluteSinere.Infrastructure;
using AbsoluteSinere.Protocols.Oidc;
using AbsoluteSinere.Qr;
using Microsoft.AspNetCore.Antiforgery;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;

namespace AbsoluteSinere.CrossDevice;

public static class CrossDeviceModule
{
    public static void AddCrossDevice(IServiceCollection services)
    {
        services.AddScoped<DeviceActivationService>();
        services.AddScoped<QrLoginService>();
    }

    public static void MapCrossDevice(IEndpointRouteBuilder app)
    {
        var qr = app.MapGroup("/api/auth/qr-login").RequireRateLimiting(RateLimits.Qr);
        qr.MapPost("/challenges", async (HttpContext ctx, QrChallengeRequest body, QrLoginService svc, IAntiforgery af) =>
        {
            if (!await af.IsRequestValidAsync(ctx)) return Results.StatusCode(StatusCodes.Status400BadRequest);
            ctx.Response.NoStore();
            var result = await svc.CreateAsync(ctx, body.Tx, ctx.RequestAborted);
            return result is null ? Results.Problem(statusCode: 400, title: "QR sign-in is not available for this request.") : Results.Json(result);
        });
        qr.MapGet("/status", async (HttpContext ctx, QrLoginService svc) =>
        {
            ctx.Response.NoStore();
            return Results.Json(await svc.StatusAsync(ctx, ctx.RequestAborted));
        });
        qr.MapPost("/cancel", async (HttpContext ctx, QrLoginService svc, IAntiforgery af) =>
        {
            if (!await af.IsRequestValidAsync(ctx)) return Results.StatusCode(StatusCodes.Status400BadRequest);
            await svc.CancelAsync(ctx, ctx.RequestAborted);
            return Results.NoContent();
        });
    }

    /// <summary>Summarises a User-Agent for display (browser + OS) without exposing the full header.</summary>
    public static string DescribeDevice(string? ua)
    {
        if (string.IsNullOrEmpty(ua)) return "Unknown device";
        string browser = ua.Contains("Edg/") ? "Edge" : ua.Contains("Chrome/") ? "Chrome" : ua.Contains("Firefox/") ? "Firefox" : ua.Contains("Safari/") ? "Safari" : "Browser";
        string os = ua.Contains("Windows") ? "Windows" : ua.Contains("Mac OS X") && !ua.Contains("Mobile") ? "macOS" : ua.Contains("Android") ? "Android"
            : ua.Contains("iPhone") || ua.Contains("iPad") ? "iOS" : ua.Contains("Linux") ? "Linux" : "unknown OS";
        return $"{browser} on {os}";
    }
}

public sealed record QrChallengeRequest(string Tx);
public sealed record QrChallengeResponse(string Svg, string ComparisonCode, DateTimeOffset ExpiresAt, int LifetimeSeconds);
public sealed record QrStatusResponse(string Status, string? Next);

public sealed record DevicePending(DeviceAuthorization Authorization, ClientInfo Client, IReadOnlyList<ScopeInfo> Scopes, string UserCode);

/// <summary>RFC 8628 end-user verification (/activate): lookup, explicit approve/deny bound to the authenticated session (DC-03..07).</summary>
public sealed class DeviceActivationService(SinereDbContext db, SecretHasher hasher, ClientStore clients, AuditLog audit)
{
    public async Task<DevicePending?> FindAsync(string? input, CancellationToken ct)
    {
        var code = OidcModule.NormalizeUserCode(input);
        if (code is null)
        {
            audit.Write(AuditEvents.DeviceCodeGuessFailed, "failure", details: new { reason = "malformed" });
            return null;
        }
        var hash = hasher.Verifier(Purposes.UserCode, code);
        var now = DateTimeOffset.UtcNow;
        var row = await db.DeviceAuthorizations.AsNoTracking().FirstOrDefaultAsync(d => d.UserCodeHash == hash, ct);
        if (row is null || row.ExpiresAt <= now || row.Status is not (CrossDeviceStatus.Pending or CrossDeviceStatus.Scanned))
        {
            audit.Write(AuditEvents.DeviceCodeGuessFailed, "failure", details: new { reason = row is null ? "unknown" : "not_pending" });
            return null;
        }
        var client = await db.OAuthClients.AsNoTracking().Where(c => c.Id == row.OAuthClientId).Select(c => c.ClientId).FirstAsync(ct);
        var info = await clients.FindAsync(client, ct);
        if (info is null || !info.Enabled) return null;
        if (row.Status == CrossDeviceStatus.Pending)
            await db.DeviceAuthorizations.Where(d => d.Id == row.Id && d.Status == CrossDeviceStatus.Pending)
                .ExecuteUpdateAsync(s => s.SetProperty(d => d.Status, CrossDeviceStatus.Scanned), ct);
        var catalog = await clients.GetScopesAsync(ct);
        var scopes = SpaceList.Split(row.Scopes).Select(s => catalog.TryGetValue(s, out var i) ? i : new ScopeInfo(s, null, ScopeKind.Resource, null, null, null)).ToList();
        return new DevicePending(row, info, scopes, OidcModule.FormatUserCode(code));
    }

    public async Task<bool> DecideAsync(string? input, bool approve, SessionInfo session, CancellationToken ct)
    {
        var code = OidcModule.NormalizeUserCode(input);
        if (code is null) return false;
        var hash = hasher.Verifier(Purposes.UserCode, code);
        var now = DateTimeOffset.UtcNow;
        var target = approve ? CrossDeviceStatus.Approved : CrossDeviceStatus.Denied;
        var updated = await db.DeviceAuthorizations
            .Where(d => d.UserCodeHash == hash && d.ExpiresAt > now && (d.Status == CrossDeviceStatus.Pending || d.Status == CrossDeviceStatus.Scanned))
            .ExecuteUpdateAsync(s => s
                .SetProperty(d => d.Status, target)
                .SetProperty(d => d.UserId, session.UserId)
                .SetProperty(d => d.SessionId, session.SessionId)
                .SetProperty(d => d.AuthTime, session.AuthTime)
                .SetProperty(d => d.Amr, session.Amr)
                .SetProperty(d => d.DecidedAt, now), ct);
        if (updated == 1)
            audit.Write(approve ? AuditEvents.DeviceAuthorizationApproved : AuditEvents.DeviceAuthorizationDenied,
                targetType: "user", targetId: session.UserId.ToString(), actorId: session.UserId.ToString(), actorType: "user");
        return updated == 1;
    }
}

public sealed record QrApprovalView(QrLoginChallenge Challenge, string DeviceDescription, bool DifferentNetwork, IReadOnlyList<string> CodeChoices);

/// <summary>
/// Proprietary cross-device login approval (QL-01..12). The desktop browser is bound by an HttpOnly cookie secret;
/// the QR carries only an opaque one-time reference to an approval page on this origin.
/// </summary>
public sealed class QrLoginService(SinereDbContext db, SecretHasher hasher, SessionService sessions, LoginTransactionService transactions,
    AuditLog audit, IOptions<SinereOptions> options)
{
    private SinereOptions O => options.Value;

    public async Task<bool> IsAvailableAsync(LoginTransaction tx, CancellationToken ct)
    {
        if (tx.ApplicationId is not { } appId || appId == Platform.ApplicationId) return false; // never for platform administration (QL-06)
        return await db.Applications.AsNoTracking().AnyAsync(a => a.Id == appId && a.QrLoginEnabled && a.Status == EntityStatus.Active, ct);
    }

    public async Task<QrChallengeResponse?> CreateAsync(HttpContext ctx, string? txValue, CancellationToken ct)
    {
        if (!Guid.TryParse(txValue, out var txId)) return null;
        var tx = await transactions.GetActiveAsync(txId, ct);
        if (tx is null || !await IsAvailableAsync(tx, ct)) return null;

        // Rotate: cancel any outstanding challenge bound to this browser.
        await CancelAsync(ctx, ct);

        var binding = SecretHasher.NewToken(32);
        var reference = SecretHasher.NewToken(32);
        var comparison = RandomNumberGenerator.GetInt32(10, 100).ToString(System.Globalization.CultureInfo.InvariantCulture);
        var pool = new HashSet<string> { comparison };
        while (pool.Count < 3) pool.Add(RandomNumberGenerator.GetInt32(10, 100).ToString(System.Globalization.CultureInfo.InvariantCulture));
        var choices = pool.OrderBy(_ => RandomNumberGenerator.GetInt32(1000)).ToList();
        var now = DateTimeOffset.UtcNow;
        var challenge = new QrLoginChallenge
        {
            ReferenceHash = hasher.Verifier(Purposes.QrReference, reference),
            BrowserBindingHash = hasher.Verifier(Purposes.QrBinding, binding),
            TransactionId = tx.Id,
            ComparisonCode = comparison,
            DecoyCodes = string.Join(',', choices),
            ApplicationName = tx.ApplicationName,
            ExpiresAt = now.AddSeconds(O.QrChallengeLifetimeSeconds),
            RequestIp = ctx.ClientIp(),
            RequestUserAgent = ctx.UserAgentSummary(),
        };
        db.QrLoginChallenges.Add(challenge);
        await db.SaveChangesAsync(ct);

        ctx.Response.Cookies.Append(SinereSchemes.QrBindingCookieName, binding, new CookieOptions
        {
            HttpOnly = true, Secure = true, SameSite = SameSiteMode.Strict, Path = "/", IsEssential = true,
            MaxAge = TimeSpan.FromSeconds(O.QrChallengeLifetimeSeconds + 30),
        });
        audit.Write(AuditEvents.QrLoginCreated, targetType: "qr_challenge", targetId: challenge.Id.ToString(), details: new { app = tx.ApplicationName });

        var url = O.IssuerUri("/login/qr/approve?ref=" + reference);
        var svg = QrCode.Encode(url, QrEcc.Medium).ToSvg(title: "QR code: scan with your phone to sign in");
        return new QrChallengeResponse(svg, challenge.ComparisonCode, challenge.ExpiresAt, O.QrChallengeLifetimeSeconds);
    }

    private async Task<QrLoginChallenge?> BoundChallengeAsync(HttpContext ctx, CancellationToken ct)
    {
        var binding = ctx.Request.Cookies[SinereSchemes.QrBindingCookieName];
        if (string.IsNullOrEmpty(binding) || binding.Length > 100) return null;
        var hash = hasher.Verifier(Purposes.QrBinding, binding);
        return await db.QrLoginChallenges.AsNoTracking().Where(c => c.BrowserBindingHash == hash).OrderByDescending(c => c.CreatedAt).FirstOrDefaultAsync(ct);
    }

    /// <summary>Desktop polling (QL-08). Completion happens only here, for the bound browser (QL-07).</summary>
    public async Task<QrStatusResponse> StatusAsync(HttpContext ctx, CancellationToken ct)
    {
        var c = await BoundChallengeAsync(ctx, ct);
        if (c is null) return new("expired", null);
        var now = DateTimeOffset.UtcNow;

        if (c.Status is CrossDeviceStatus.Pending or CrossDeviceStatus.Scanned && c.ExpiresAt <= now)
        {
            if (await db.QrLoginChallenges.Where(x => x.Id == c.Id && (x.Status == CrossDeviceStatus.Pending || x.Status == CrossDeviceStatus.Scanned))
                    .ExecuteUpdateAsync(s => s.SetProperty(x => x.Status, CrossDeviceStatus.Expired), ct) == 1)
                audit.Write(AuditEvents.QrLoginExpired, targetType: "qr_challenge", targetId: c.Id.ToString());
            return new("expired", null);
        }

        if (c.Status != CrossDeviceStatus.Approved) return new(c.Status.ToString().ToLowerInvariant(), null);

        // Approved: atomically consume, re-validate, then create the desktop session (QL-09, QL-10).
        var consumed = await db.QrLoginChallenges.Where(x => x.Id == c.Id && x.Status == CrossDeviceStatus.Approved && x.ExpiresAt > now.AddSeconds(-30))
            .ExecuteUpdateAsync(s => s.SetProperty(x => x.Status, CrossDeviceStatus.Consumed).SetProperty(x => x.ConsumedAt, now), ct);
        if (consumed != 1) return new("expired", null);
        ctx.Response.Cookies.Delete(SinereSchemes.QrBindingCookieName, new CookieOptions { Secure = true, Path = "/" });

        var tx = await transactions.GetActiveAsync(c.TransactionId, ct);
        var user = c.ApprovedUserId is { } uid ? await db.Users.FirstOrDefaultAsync(u => u.Id == uid, ct) : null;
        var approverActive = c.ApprovingSessionId is { } sid && c.ApprovedUserId is { } u2 && await sessions.IsActiveAsync(sid, u2, ct);
        if (tx is null || user is null || !user.CanSignIn || !approverActive || !await IsAvailableAsync(tx, ct))
        {
            audit.Write(AuditEvents.QrLoginSuspicious, "failure", targetType: "qr_challenge", targetId: c.Id.ToString(), details: new { reason = "revalidation_failed" });
            return new("denied", null);
        }

        var approver = await db.Sessions.AsNoTracking().Where(s => s.Id == c.ApprovingSessionId)
            .Select(s => new { s.Id, s.Amr, s.AuthTime, s.AbsoluteExpiresAt }).FirstAsync(ct);
        // Scoped to the requesting application (H1); authentication time is the approver's real sign-in (A-M2);
        // revoked with and never outliving the approving session (A-L4).
        await sessions.CreateAndSignInAsync(ctx, user, SpaceList.Join(["qr", .. SpaceList.Split(approver.Amr).Where(a => a != "qr")]), null, ct, tx.ApplicationId,
            authTime: approver.AuthTime, parentSessionId: approver.Id, notAfter: approver.AbsoluteExpiresAt);
        audit.Write(AuditEvents.QrLoginConsumed, targetType: "qr_challenge", targetId: c.Id.ToString(), actorId: user.Id.ToString(), actorType: "user");
        return new("consumed", LoginTransactionService.ResumeUrl(tx));
    }

    public async Task CancelAsync(HttpContext ctx, CancellationToken ct)
    {
        var c = await BoundChallengeAsync(ctx, ct);
        if (c is null) return;
        await db.QrLoginChallenges.Where(x => x.Id == c.Id && (x.Status == CrossDeviceStatus.Pending || x.Status == CrossDeviceStatus.Scanned))
            .ExecuteUpdateAsync(s => s.SetProperty(x => x.Status, CrossDeviceStatus.Cancelled), ct);
    }

    /// <summary>Phone side: resolve the reference for display and mark it scanned (informational only).</summary>
    public async Task<QrApprovalView?> GetForApprovalAsync(HttpContext ctx, string? reference, CancellationToken ct)
    {
        var c = await FindByReferenceAsync(reference, ct);
        if (c is null) return null;
        if (c.Status == CrossDeviceStatus.Pending)
        {
            await db.QrLoginChallenges.Where(x => x.Id == c.Id && x.Status == CrossDeviceStatus.Pending)
                .ExecuteUpdateAsync(s => s.SetProperty(x => x.Status, CrossDeviceStatus.Scanned).SetProperty(x => x.ScannedAt, DateTimeOffset.UtcNow), ct);
            audit.Write(AuditEvents.QrLoginScanned, targetType: "qr_challenge", targetId: c.Id.ToString());
        }
        // Number matching: the stored choice set is identical on every load, so reloading reveals nothing (A-L5).
        var choices = c.DecoyCodes.Split(',', StringSplitOptions.RemoveEmptyEntries).ToList();
        if (choices.Count != 3 || !choices.Contains(c.ComparisonCode)) choices = [c.ComparisonCode];
        return new QrApprovalView(c, CrossDeviceModule.DescribeDevice(c.RequestUserAgent), c.RequestIp != ctx.ClientIp(), choices);
    }

    public async Task<string> DecideAsync(HttpContext ctx, string? reference, bool approve, string? selectedCode, SessionInfo session, CancellationToken ct)
    {
        var c = await FindByReferenceAsync(reference, ct);
        if (c is null) return "expired";
        var now = DateTimeOffset.UtcNow;
        var matched = selectedCode is not null && SecretHasher.FixedTimeEquals(selectedCode, c.ComparisonCode);
        if (approve && !matched)
        {
            // Wrong number: deny the challenge (possible attacker-originated request or approval fatigue).
            approve = false;
            audit.Write(AuditEvents.QrLoginSuspicious, "failure", targetType: "qr_challenge", targetId: c.Id.ToString(), details: new { reason = "code_mismatch" },
                actorId: session.UserId.ToString(), actorType: "user");
        }
        var target = approve ? CrossDeviceStatus.Approved : CrossDeviceStatus.Denied;
        var updated = await db.QrLoginChallenges
            .Where(x => x.Id == c.Id && x.ExpiresAt > now && (x.Status == CrossDeviceStatus.Pending || x.Status == CrossDeviceStatus.Scanned))
            .ExecuteUpdateAsync(s => s.SetProperty(x => x.Status, target).SetProperty(x => x.ApprovedUserId, session.UserId)
                .SetProperty(x => x.ApprovingSessionId, session.SessionId).SetProperty(x => x.DecidedAt, now), ct);
        if (updated != 1) return "expired";
        audit.Write(approve ? AuditEvents.QrLoginApproved : AuditEvents.QrLoginDenied, targetType: "qr_challenge", targetId: c.Id.ToString(),
            actorId: session.UserId.ToString(), actorType: "user");
        return approve ? "approved" : matched || selectedCode is null ? "denied" : "mismatch";
    }

    private async Task<QrLoginChallenge?> FindByReferenceAsync(string? reference, CancellationToken ct)
    {
        if (string.IsNullOrEmpty(reference) || reference.Length > 100) return null;
        var hash = hasher.Verifier(Purposes.QrReference, reference);
        var now = DateTimeOffset.UtcNow;
        return await db.QrLoginChallenges.AsNoTracking()
            .FirstOrDefaultAsync(c => c.ReferenceHash == hash && c.ExpiresAt > now && (c.Status == CrossDeviceStatus.Pending || c.Status == CrossDeviceStatus.Scanned), ct);
    }
}
