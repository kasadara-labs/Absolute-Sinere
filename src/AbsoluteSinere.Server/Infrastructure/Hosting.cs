using System.Security.Cryptography;
using AbsoluteSinere.Data;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Identity;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Caching.Memory;
using Microsoft.Extensions.Options;

namespace AbsoluteSinere.Infrastructure;

public static class RateLimits
{
    public const string Token = "token";
    public const string Authorize = "authorize";
    public const string Login = "login";
    public const string UserCode = "user-code";
    public const string Qr = "qr";
    public const string ApiKey = "api-key";
    public const string Admin = "admin";
    public const string Export = "export";
    public const string Search = "search";
    public const string Logout = "logout";
    public const string Health = "health";
}

public sealed class PlatformRoleRequirement(params string[] roles) : IAuthorizationRequirement
{
    public string[] Roles { get; } = roles;
}

/// <summary>Platform administration authorization is evaluated server-side from the database (RB-02, RB-06).</summary>
public sealed class PlatformRoleHandler(RbacService rbac, IMemoryCache cache) : AuthorizationHandler<PlatformRoleRequirement>
{
    protected override async Task HandleRequirementAsync(AuthorizationHandlerContext context, PlatformRoleRequirement requirement)
    {
        var info = SessionService.FromPrincipal(context.User);
        // QR-derived (cross-device) sessions never grant platform administration (security review H1, QL-06).
        if (info is null || info.IsCrossDevice || info.ScopedApplicationId is not null) return;
        var key = $"platform-roles:{info.UserId}:{string.Join(',', requirement.Roles)}";
        if (!cache.TryGetValue(key, out bool allowed))
        {
            allowed = await rbac.HasAnyRoleAsync(info.UserId, Platform.ApplicationId, CancellationToken.None, requirement.Roles);
            cache.Set(key, allowed, TimeSpan.FromSeconds(10));
        }
        if (allowed) context.Succeed(requirement);
    }
}

/// <summary>Security headers with a per-request CSP nonce (HttpContext.Items["csp-nonce"]).</summary>
public sealed class SecurityHeadersMiddleware(RequestDelegate next)
{
    public const string NonceKey = "csp-nonce";

    public Task InvokeAsync(HttpContext ctx)
    {
        var nonce = Convert.ToBase64String(RandomNumberGenerator.GetBytes(16));
        ctx.Items[NonceKey] = nonce;
        ctx.Response.OnStarting(() =>
        {
            var h = ctx.Response.Headers;
            if (!h.ContainsKey("Content-Security-Policy"))
                h.ContentSecurityPolicy = Csp(nonce, "'self'");
            h.XContentTypeOptions = "nosniff";
            h["Referrer-Policy"] = "no-referrer";
            h.XFrameOptions = "DENY";
            h["Cross-Origin-Opener-Policy"] = "same-origin";
            h["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()";
            return Task.CompletedTask;
        });
        return next(ctx);
    }

    public static string Csp(string nonce, string formAction) =>
        $"default-src 'self'; script-src 'self' 'nonce-{nonce}'; style-src 'self' 'nonce-{nonce}'; img-src 'self' data:; font-src 'self'; connect-src 'self'; " +
        $"frame-ancestors 'none'; base-uri 'self'; object-src 'none'; form-action {formAction}";

    public static string Nonce(HttpContext ctx) => ctx.Items[NonceKey] as string ?? "";
}

public static class SinereInitialization
{
    public static async Task InitializeSinereAsync(this IServiceProvider root, IConfiguration config, ILogger logger)
    {
        await using var scope = root.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<SinereDbContext>();
        if (config.GetValue("Sinere:AutoMigrate", true))
        {
            logger.LogInformation("Applying database migrations");
            await db.Database.MigrateAsync();
        }
        await SeedAsync(db);
        await scope.ServiceProvider.GetRequiredService<KeyStore>().EnsureKeysAsync(CancellationToken.None);
    }

    public static async Task SeedAsync(SinereDbContext db)
    {
        if (!await db.Applications.AnyAsync(a => a.Id == Platform.ApplicationId))
        {
            db.Applications.Add(new Application { Id = Platform.ApplicationId, Name = Platform.ApplicationName, Kind = ApplicationKind.Platform, Description = "Reserved: platform administration roles." });
            db.Roles.Add(new Role { Id = Platform.AdminRoleId, ApplicationId = Platform.ApplicationId, Name = Platform.AdminRole, Description = "Full platform administration." });
            db.Roles.Add(new Role { Id = Platform.AuditorRoleId, ApplicationId = Platform.ApplicationId, Name = Platform.AuditorRole, Description = "Read-only access to configuration and security events." });
        }
        var existing = await db.Scopes.Select(s => s.Name).ToListAsync();
        var standard = new (string Name, string Desc)[]
        {
            ("openid", "Sign you in"),
            ("profile", "Your name and profile"),
            ("email", "Your email address"),
            ("offline_access", "Stay signed in (refresh tokens)"),
            ("roles", "Your application roles and permissions"),
        };
        foreach (var (name, desc) in standard.Where(s => !existing.Contains(s.Name)))
            db.Scopes.Add(new Scope { Name = name, Description = desc, Kind = ScopeKind.Identity });
        if (!existing.Contains(Platform.ApiKeyIntrospectScope))
            db.Scopes.Add(new Scope { Name = Platform.ApiKeyIntrospectScope, Description = "Introspect API keys (gateways)", Kind = ScopeKind.Resource, ApplicationId = Platform.ApplicationId });
        await db.SaveChangesAsync();
        if (!await db.Applications.AnyAsync(a => a.Id == Platform.ApplicationId && a.Audience != null))
            await db.Applications.Where(a => a.Id == Platform.ApplicationId).ExecuteUpdateAsync(s => s.SetProperty(a => a.Audience, "urn:absolutesinere:platform"));
    }
}

/// <summary>Operational commands: <c>migrate</c>, <c>bootstrap-admin --username NAME</c> (password from SINERE_BOOTSTRAP_PASSWORD or stdin).</summary>
public static class CommandLine
{
    public static async Task<bool> TryRunAsync(WebApplication app, string[] args)
    {
        if (args.Length == 0) return false;
        switch (args[0])
        {
            case "migrate":
                await app.Services.InitializeSinereAsync(app.Configuration, app.Logger);
                Console.WriteLine("Database migrated and seeded.");
                return true;
            case "bootstrap-admin":
                await app.Services.InitializeSinereAsync(app.Configuration, app.Logger);
                var username = ArgValue(args, "--username") ?? "admin";
                var password = Environment.GetEnvironmentVariable("SINERE_BOOTSTRAP_PASSWORD");
                if (string.IsNullOrEmpty(password))
                {
                    Console.Write("Password: ");
                    password = ReadHidden();
                }
                if (string.IsNullOrEmpty(password) || password.Length < 14)
                {
                    Console.Error.WriteLine("Password must be at least 14 characters.");
                    Environment.ExitCode = 2;
                    return true;
                }
                if (!await BootstrapAdminAsync(app.Services, username, password, args.Contains("--force")))
                {
                    Console.Error.WriteLine($"User '{username}' exists and is not a local account. Re-run with --force to convert it into a local IdP administrator.");
                    Environment.ExitCode = 3;
                    return true;
                }
                Console.WriteLine($"Local administrator '{username}' is ready.");
                return true;
            case "send-test-email":
                var to = ArgValue(args, "--to");
                var mail = app.Services.GetRequiredService<Microsoft.Extensions.Options.IOptions<EmailOptions>>().Value;
                if (!mail.Enabled) { Console.Error.WriteLine("Email is not enabled (Sinere:Email:Enabled)."); Environment.ExitCode = 2; return true; }
                if (string.IsNullOrWhiteSpace(to) || !System.Net.Mail.MailAddress.TryCreate(to, out _)) { Console.Error.WriteLine("Usage: send-test-email --to <address>"); Environment.ExitCode = 2; return true; }
                try
                {
                    var server = mail.UsesPickup ? "the pickup directory" : $"{mail.Host}:{mail.Port} (STARTTLS)";
                    await EmailSender.SendDirectAsync(mail, to, EmailTemplates.Test("AbsoluteSinere", server), CancellationToken.None);
                    Console.WriteLine($"Test email sent to {to} through {server}.");
                }
                catch (Exception ex) when (ex is System.Net.Mail.SmtpException or InvalidOperationException or OperationCanceledException or System.Security.Authentication.AuthenticationException or IOException)
                {
                    Console.Error.WriteLine($"Sending failed: {ex.GetType().Name}: {ex.Message}{(ex.InnerException is { } inner ? " | " + inner.Message : "")}");
                    Environment.ExitCode = 4;
                }
                return true;
            default:
                return false;
        }
    }

    /// <summary>Reads a line from the console without echoing it.</summary>
    private static string ReadHidden()
    {
        if (Console.IsInputRedirected) return Console.ReadLine() ?? "";
        var sb = new System.Text.StringBuilder();
        while (true)
        {
            var key = Console.ReadKey(intercept: true);
            if (key.Key == ConsoleKey.Enter) break;
            if (key.Key == ConsoleKey.Backspace) { if (sb.Length > 0) sb.Length--; continue; }
            if (!char.IsControl(key.KeyChar)) sb.Append(key.KeyChar);
        }
        Console.WriteLine();
        return sb.ToString();
    }

    public static async Task<bool> BootstrapAdminAsync(IServiceProvider root, string username, string password, bool force = false)
    {
        await using var scope = root.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<SinereDbContext>();
        var user = await db.Users.FirstOrDefaultAsync(u => u.Username == username);
        if (user is not null && !user.IsLocal && !force) return false;
        if (user is null)
        {
            user = new User { Username = username, DisplayName = "Platform Administrator", IsLocal = true };
            db.Users.Add(user);
        }
        user.IsLocal = true;
        user.UserType = UserType.IdpUser;
        user.Status = EntityStatus.Active;
        user.FailedLoginCount = 0;
        user.LockoutEnd = null;
        user.LockedAt = null;
        user.LockReason = null;
        user.PasswordHash = new PasswordHasher<User>().HashPassword(user, password);
        if (!await db.PrincipalRoles.AnyAsync(r => r.PrincipalId == user.Id && r.RoleId == Platform.AdminRoleId))
            db.PrincipalRoles.Add(new PrincipalRole { PrincipalId = user.Id, PrincipalType = PrincipalType.User, RoleId = Platform.AdminRoleId, GrantedBy = "bootstrap" });
        await db.SaveChangesAsync();
        return true;
    }

    private static string? ArgValue(string[] args, string name)
    {
        var i = Array.IndexOf(args, name);
        return i >= 0 && i + 1 < args.Length ? args[i + 1] : null;
    }
}

/// <summary>Removes expired one-time state and applies retention (section 9 Retention).</summary>
public sealed class CleanupService(IDbContextFactory<SinereDbContext> factory, IOptions<SinereOptions> options, ILogger<CleanupService> logger) : BackgroundService
{
    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        using var timer = new PeriodicTimer(TimeSpan.FromMinutes(5));
        do
        {
            try { await RunOnceAsync(stoppingToken); }
            catch (Exception ex) when (ex is not OperationCanceledException) { logger.LogError(ex, "Cleanup failed"); }
        }
        while (await timer.WaitForNextTickAsync(stoppingToken));
    }

    public async Task RunOnceAsync(CancellationToken ct)
    {
        await using var db = await factory.CreateDbContextAsync(ct);
        var now = DateTimeOffset.UtcNow;
        var grace = now.AddHours(-1);
        await db.AuthorizationCodes.Where(x => x.ExpiresAt < grace).ExecuteDeleteAsync(ct);
        await db.LoginTransactions.Where(x => x.ExpiresAt < grace).ExecuteDeleteAsync(ct);
        await db.ReplayCache.Where(x => x.ExpiresAt < now).ExecuteDeleteAsync(ct);
        await db.DeviceAuthorizations.Where(x => x.ExpiresAt < now.AddDays(-1)).ExecuteDeleteAsync(ct);
        await db.QrLoginChallenges.Where(x => x.ExpiresAt < now.AddDays(-1)).ExecuteDeleteAsync(ct);
        await db.UserTokens.Where(x => x.ExpiresAt < now.AddDays(-7)).ExecuteDeleteAsync(ct);
        await db.EmailMessages.Where(x => x.CreatedAt < now.AddDays(-30)).ExecuteDeleteAsync(ct);
        await db.RefreshTokens.Where(x => x.FamilyExpiresAt < now.AddDays(-1) || (x.ExpiresAt < now.AddDays(-7))).ExecuteDeleteAsync(ct);
        await db.Sessions.Where(x => x.AbsoluteExpiresAt < now.AddDays(-30)).ExecuteDeleteAsync(ct);
        await db.AuditEvents.Where(x => x.Timestamp < now.AddDays(-options.Value.AuditRetentionDays)).ExecuteDeleteAsync(ct);
        // Unauthenticated failure noise (no actor) is kept for 30 days only, bounding growth driven by anonymous callers.
        await db.AuditEvents.Where(x => x.ActorId == null && x.Outcome == "failure" && x.Timestamp < now.AddDays(-30)).ExecuteDeleteAsync(ct);
    }
}
