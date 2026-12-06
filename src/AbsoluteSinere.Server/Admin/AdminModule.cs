using System.Security.Claims;
using System.Text.RegularExpressions;
using AbsoluteSinere.Data;
using AbsoluteSinere.Infrastructure;
using Microsoft.AspNetCore.Antiforgery;
using Microsoft.AspNetCore.Authorization;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;

namespace AbsoluteSinere.Admin;

/// <summary>Admin REST API (docs/admin-api.md) and the Angular portal host. Every endpoint is authorized server-side (RB-06, section 5.3).</summary>
public static partial class AdminModule
{
    public static void AddAdmin(IServiceCollection services) { }

    public static void MapAdmin(IEndpointRouteBuilder app)
    {
        var api = app.MapGroup("/api/admin")
            .RequireAuthorization(Platform.ReadPolicy)
            .RequireRateLimiting(RateLimits.Admin)
            .AddEndpointFilter(WriteGuard)
            .DisableAntiforgery(); // validated explicitly by WriteGuard (header token)

        api.MapGet("/me", Me);
        api.MapGet("/dashboard", Dashboard);
        api.MapGet("/settings", (IOptions<SinereOptions> o) => Settings(o.Value));
        api.MapGet("/messages", () => Results.Json(Messages.All.Values.OrderBy(m => m.Code, StringComparer.Ordinal)));

        AdminApplications.Map(api);
        AdminDirectory.Map(api);
        AdminUsers.Map(api);
        AdminSecurity.Map(api);
        AdminFederation.Map(api);
        AdminSaml.Map(api);
        AdminBranding.Map(api);

        // Angular SPA: static assets under /admin/*, index.html with a per-request CSP nonce.
        app.MapFallback("/admin/{**path}", ServeSpaAsync).RequireAuthorization(Platform.ReadPolicy);
    }

    /// <summary>Writes require platform.admin and a valid X-XSRF-TOKEN header (double-submit with the antiforgery cookie).</summary>
    private static async ValueTask<object?> WriteGuard(EndpointFilterInvocationContext ctx, EndpointFilterDelegate next)
    {
        var http = ctx.HttpContext;
        http.Response.NoStore();
        if (HttpMethods.IsGet(http.Request.Method) || HttpMethods.IsHead(http.Request.Method)) return await next(ctx);

        var auth = http.RequestServices.GetRequiredService<Microsoft.AspNetCore.Authorization.IAuthorizationService>();
        var audit = http.RequestServices.GetRequiredService<AuditLog>();
        if (!(await auth.AuthorizeAsync(http.User, Platform.AdminPolicy)).Succeeded)
        {
            audit.Write(AuditEvents.AdminChange, "failure", details: new { denied = http.Request.Method + " " + http.Request.Path }, code: Messages.Forbidden);
            return Problem(Messages.Forbidden, 403);
        }
        var af = http.RequestServices.GetRequiredService<IAntiforgery>();
        if (!await af.IsRequestValidAsync(http))
        {
            audit.Write(AuditEvents.AdminChange, "failure", details: new { denied = http.Request.Method + " " + http.Request.Path }, code: Messages.AntiforgeryFailed);
            return Problem(Messages.AntiforgeryFailed, 400);
        }
        return await next(ctx);
    }

    private static async Task<IResult> Me(HttpContext ctx, SinereDbContext db, IAntiforgery af, IOptions<SinereOptions> o, Microsoft.AspNetCore.Authorization.IAuthorizationService auth)
    {
        var info = SessionService.FromPrincipal(ctx.User)!;
        var tokens = af.GetAndStoreTokens(ctx);
        ctx.Response.Cookies.Append("XSRF-TOKEN", tokens.RequestToken!, new CookieOptions { HttpOnly = false, Secure = true, SameSite = SameSiteMode.Strict, Path = "/" });
        var roles = await (from pr in db.PrincipalRoles
                           join r in db.Roles on pr.RoleId equals r.Id
                           where pr.PrincipalType == PrincipalType.User && pr.PrincipalId == info.UserId && r.ApplicationId == Platform.ApplicationId && r.Status == EntityStatus.Active
                           select r.Name).ToListAsync(ctx.RequestAborted);
        return Results.Json(new
        {
            userId = info.UserId,
            name = info.Name ?? "",
            roles,
            canWrite = roles.Contains(Platform.AdminRole),
            issuer = o.Value.Issuer,
            emailEnabled = ctx.RequestServices.GetRequiredService<EmailOutbox>().Enabled,
        });
    }

    private static async Task<IResult> Dashboard(SinereDbContext db, KeyStore keys, CancellationToken ct)
    {
        var now = DateTimeOffset.UtcNow;
        var since = now.AddHours(-24);
        var outcomes = await db.AuditEvents.AsNoTracking()
            .Where(e => e.Timestamp >= since && (e.EventType == AuditEvents.LoginSucceeded || e.EventType == AuditEvents.LoginFailed || e.EventType == AuditEvents.TokenIssued || e.EventType == AuditEvents.TokenRequestFailed))
            .GroupBy(e => e.Outcome).Select(g => new { g.Key, Count = g.Count() }).ToListAsync(ct);
        var keyRows = await db.SigningKeys.AsNoTracking().Where(k => (k.Status == KeyStatus.Active || k.Status == KeyStatus.Retiring) && k.ExpiresAt < now.AddDays(30)).ToListAsync(ct);
        return Results.Json(new
        {
            applications = await db.Applications.CountAsync(a => a.Kind != ApplicationKind.Platform, ct),
            clients = await db.OAuthClients.CountAsync(ct),
            samlServiceProviders = await db.SamlServiceProviders.CountAsync(ct),
            users = await db.Users.CountAsync(ct),
            idpUsers = await db.Users.CountAsync(u => u.UserType == UserType.IdpUser, ct),
            appUsers = await db.Users.CountAsync(u => u.UserType == UserType.AppUser, ct),
            activeSessions = await db.Sessions.CountAsync(s => s.RevokedAt == null && s.AbsoluteExpiresAt > now, ct),
            apiKeys = await db.ApiKeys.CountAsync(k => k.RevokedAt == null && (k.ExpiresAt == null || k.ExpiresAt > now), ct),
            federationProviders = await db.FederationProviders.AsNoTracking().OrderBy(p => p.DisplayName).Select(p => new { p.Id, p.DisplayName, p.Status }).ToListAsync(ct),
            recentFailures = await db.AuditEvents.AsNoTracking().Where(e => e.Outcome == "failure").OrderByDescending(e => e.Id).Take(10).ToListAsync(ct),
            expiringKeys = keyRows.Select(AdminSecurity.ToKeyInfo),
            authOutcomes24h = new
            {
                success = outcomes.Where(x => x.Key == "success").Sum(x => x.Count),
                failure = outcomes.Where(x => x.Key == "failure").Sum(x => x.Count),
            },
        });
    }

    private static IResult Settings(SinereOptions o) => Results.Json(new
    {
        issuer = o.Issuer,
        discoveryUrl = o.IssuerUri("/.well-known/openid-configuration"),
        jwksUrl = o.IssuerUri("/.well-known/jwks.json"),
        samlMetadataUrl = o.IssuerUri("/saml/metadata"),
        o.AccessTokenLifetimeSeconds,
        o.IdTokenLifetimeSeconds,
        o.RefreshTokenLifetimeSeconds,
        o.RefreshTokenIdleSeconds,
        o.SessionIdleSeconds,
        o.SessionAbsoluteSeconds,
        o.DeviceCodeLifetimeSeconds,
        o.DeviceCodeIntervalSeconds,
        o.QrChallengeLifetimeSeconds,
        o.LocalLoginEnabled,
        jwe = new { keyManagement = EncryptionKeys.KeyManagement, contentEncryption = EncryptionKeys.ContentEncryption },
        version = typeof(AdminModule).Assembly.GetName().Version?.ToString() ?? "1.0.0",
    });

    private static string? _indexHtml;

    private static async Task<IResult> ServeSpaAsync(HttpContext ctx, IWebHostEnvironment env)
    {
        if (ctx.Request.Path.Value == "/admin") return Results.Redirect("/admin/"); // base href requires the trailing slash
        var path = env.WebRootFileProvider.GetFileInfo("admin/index.html");
        if (!path.Exists) return Results.Content("<!doctype html><title>Admin portal not built</title><p>Run <code>npm run build</code> in src/AbsoluteSinere.Admin.</p>", "text/html");
        if (_indexHtml is null || env.IsDevelopment())
        {
            await using var s = path.CreateReadStream();
            using var reader = new StreamReader(s);
            _indexHtml = await reader.ReadToEndAsync();
        }
        ctx.Response.NoStore();
        var nonce = SecurityHeadersMiddleware.Nonce(ctx);
        return Results.Content(_indexHtml.Replace("__CSP_NONCE__", nonce, StringComparison.Ordinal), "text/html; charset=utf-8");
    }

    // ---- shared helpers ----

    /// <summary>Authoritative actor: the immutable user id, with the (mutable, upstream-controlled) display name for readability (A-L9).</summary>
    public static string Actor(HttpContext ctx)
    {
        var sub = ctx.User.FindFirstValue("sub") ?? "unknown";
        var name = ctx.User.FindFirstValue("name");
        return string.IsNullOrEmpty(name) ? sub : $"{name} [{sub}]";
    }

    public static bool HasControl(string? value) => value is not null && value.Any(char.IsControl);

    /// <summary>Changed fields only, as { field: { from, to } } for the audit trail (A-M5).</summary>
    public static Dictionary<string, object?> Diff(Dictionary<string, object?> before, Dictionary<string, object?> after) =>
        after.Where(kv => !Equals(Normalize(before.GetValueOrDefault(kv.Key)), Normalize(kv.Value)))
             .ToDictionary(kv => kv.Key, kv => (object?)new { from = before.GetValueOrDefault(kv.Key), to = kv.Value });

    private static string? Normalize(object? v) => v switch { null => null, string s => s, System.Collections.IEnumerable e => string.Join("\n", e.Cast<object>()), _ => v.ToString() };

    public static void Audit(HttpContext ctx, string action, string targetType, object? targetId, object? details = null) =>
        ctx.RequestServices.GetRequiredService<AuditLog>().Write(AuditEvents.AdminChange, targetType: targetType, targetId: targetId?.ToString(),
            details: new { action, details });

    private static Dictionary<string, object?> CodeExt(string code) => new() { ["code"] = code };

    public static IResult Invalid(string field, string message) =>
        Results.ValidationProblem(new Dictionary<string, string[]> { [field] = [message] }, title: Messages.Get(Messages.ValidationFailed).Title, extensions: CodeExt(Messages.ValidationFailed));

    public static IResult Invalid(Dictionary<string, string[]> errors) =>
        Results.ValidationProblem(errors, title: Messages.Get(Messages.ValidationFailed).Title, extensions: CodeExt(Messages.ValidationFailed));

    /// <summary>problem+json with a dictionary code; detail defaults to the dictionary message.</summary>
    public static IResult Problem(string code, int? status = null, string? detail = null)
    {
        var m = Messages.Get(code);
        return Results.Problem(title: m.Title, detail: detail ?? m.Message, statusCode: status ?? m.HttpStatus, extensions: CodeExt(m.Code));
    }

    public sealed record Paged<T>(IReadOnlyList<T> Items, int Total, int Page, int PageSize);

    public static (int Page, int PageSize) Paging(int? page, int? pageSize) => (Math.Clamp(page ?? 1, 1, 100_000 / Math.Clamp(pageSize ?? 25, 1, 100)), Math.Clamp(pageSize ?? 25, 1, 100));

    public static async Task<Paged<T>> PageAsync<T>(IQueryable<T> query, int? page, int? pageSize, CancellationToken ct)
    {
        var (p, s) = Paging(page, pageSize);
        var total = await query.CountAsync(ct);
        var items = await query.Skip((p - 1) * s).Take(s).ToListAsync(ct);
        return new Paged<T>(items, total, p, s);
    }

    [GeneratedRegex("^[A-Za-z0-9._:-]{3,100}$")]
    public static partial Regex ClientIdPattern();

    [GeneratedRegex("^[a-z0-9][a-z0-9-]{1,62}$")]
    public static partial Regex SlugPattern();

    /// <summary>Redirect URI policy: absolute, no fragment/wildcard; https, loopback http, or private-use scheme (RFC 8252).</summary>
    public static string? ValidateRedirectUri(string uri)
    {
        if (uri.Any(c => char.IsControl(c) || char.IsWhiteSpace(c))) return "Whitespace and control characters are not allowed."; // A-L2
        if (uri.Length > 2000 || uri.Contains('*')) return "Wildcards are not allowed.";
        if (!Uri.TryCreate(uri, UriKind.Absolute, out var u)) return "Must be an absolute URI.";
        if (!string.IsNullOrEmpty(u.Fragment)) return "Fragments are not allowed.";
        if (u.Scheme == Uri.UriSchemeHttps) return null;
        if (u.Scheme == Uri.UriSchemeHttp) return u.IsLoopback ? null : "http is only allowed for loopback addresses.";
        if (u.Scheme is "javascript" or "data" or "file" or "vbscript") return "Scheme not allowed.";
        return u.Scheme.Contains('.') ? null : "Custom schemes must be reverse-domain (e.g. com.example.app).";
    }
}
