using System.ComponentModel.DataAnnotations;
using AbsoluteSinere.CrossDevice;
using AbsoluteSinere.Data;
using AbsoluteSinere.Federation;
using AbsoluteSinere.Infrastructure;
using AbsoluteSinere.Users;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using Microsoft.AspNetCore.RateLimiting;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Caching.Memory;
using Microsoft.Extensions.Options;

namespace AbsoluteSinere.Pages;

[EnableRateLimiting(RateLimits.Login)]
public sealed class LoginModel(SinereDbContext db, SessionService sessions, LoginTransactionService transactions, QrLoginService qr,
    AuditLog audit, IOptions<SinereOptions> options, Microsoft.Extensions.Caching.Memory.IMemoryCache cache) : PageModel
{
    private static readonly PasswordHasher<User> Hasher = new();
    private static readonly string DummyHash = Hasher.HashPassword(new User(), Guid.NewGuid().ToString());

    [BindProperty(SupportsGet = true)] public string? Tx { get; set; }
    [BindProperty(SupportsGet = true)] public string? ReturnUrl { get; set; }
    [BindProperty, Required, StringLength(100)] public string Username { get; set; } = "";
    [BindProperty, Required, StringLength(256), DataType(DataType.Password)] public string Password { get; set; } = "";

    public string? ApplicationName { get; private set; }
    public bool LocalLoginEnabled => options.Value.LocalLoginEnabled;
    public bool ForgotPasswordAvailable => AbsoluteSinere.Pages.Password.ForgotPasswordModel.IsAvailable(options.Value, HttpContext.RequestServices.GetRequiredService<EmailOutbox>());
    public bool QrAvailable { get; private set; }
    public string? ErrorMessage { get; private set; }
    public string? ErrorCode { get; private set; }
    /// <summary>Success notice after setting a password (?notice=S1004 and similar; only success codes are shown).</summary>
    [BindProperty(SupportsGet = true, Name = "notice")] public string? NoticeCode { get; set; }
    public MessageInfo? Notice => NoticeCode is { } c && Messages.All.TryGetValue(c, out var m) && m.Severity == MessageSeverity.Success ? m : null;
    public List<(Guid Id, string DisplayName, string Kind)> Providers { get; } = [];

    public async Task<IActionResult> OnGetAsync() => await LoadAsync() ? Page() : Redirect("/error?code=" + Messages.RequestExpired);

    public async Task<IActionResult> OnPostAsync()
    {
        if (!await LoadAsync()) return Redirect("/error?code=" + Messages.RequestExpired);
        if (!LocalLoginEnabled) return Forbid();
        if (!ModelState.IsValid)
        {
            ErrorCode = Messages.ValidationFailed;
            ErrorMessage = "Enter your username and password.";
            return Page();
        }

        var ct = HttpContext.RequestAborted;
        var o = options.Value;
        var user = await db.Users.FirstOrDefaultAsync(u => u.Username == Username && u.IsLocal, ct);
        var now = DateTimeOffset.UtcNow;
        // A-L15: failures are throttled per (account, source network); a much higher account-wide threshold stops distributed guessing.
        // An attacker can therefore no longer lock an administrator out from their own network.
        var sourceKey = "login-fail:" + Username.ToUpperInvariant() + ":" + HttpContext.ClientPartition();
        // Reserve the attempt atomically before verifying, so a parallel burst cannot read a stale count and skip the throttle.
        SourceCounter counter;
        lock (CounterGate)
            counter = cache.GetOrCreate(sourceKey, e => { e.AbsoluteExpirationRelativeToNow = TimeSpan.FromSeconds(o.LocalLoginLockoutSeconds); return new SourceCounter(); })!;
        var attempt = Interlocked.Increment(ref counter.Value);
        var targetId = user?.Id ?? Guid.Empty;
        // Always hash and always run the same database statements (A-L16: no timing difference for unknown users).
        PasswordVerificationResult verdict;
        if (user?.PasswordHash is { } hash) verdict = Hasher.VerifyHashedPassword(user, hash, Password);
        else
        {
            Hasher.VerifyHashedPassword(new User(), DummyHash, Password);
            verdict = PasswordVerificationResult.Failed;
        }
        if (attempt > o.LocalLoginMaxFailures) return await FailAsync(user, "throttled_source", targetId, ct);
        if (user is null || user.PasswordHash is null) return await FailAsync(null, "unknown_user", targetId, ct);
        if (user.LockoutEnd is { } until && until > now) return await FailAsync(user, "locked_out", targetId, ct);
        if (user.LockedAt is not null) return await FailAsync(user, "admin_locked", targetId, ct);
        if (user.Status != EntityStatus.Active) return await FailAsync(user, "disabled", targetId, ct);
        if (verdict == PasswordVerificationResult.Failed) return await FailAsync(user, "bad_password", targetId, ct);
        cache.Remove(sourceKey);
        if (verdict == PasswordVerificationResult.SuccessRehashNeeded) user!.PasswordHash = Hasher.HashPassword(user, Password);
        user.FailedLoginCount = 0;
        user.LockoutEnd = null;
        await db.SaveChangesAsync(ct);

        if (user.MustChangePassword)
        {
            // No session yet: a short-lived, encrypted ticket proves the password was verified; the new password must be set first.
            PasswordChangeTicket.Issue(HttpContext, user.Id, await ContinuationAsync());
            return Redirect("/password/change");
        }
        await sessions.CreateAndSignInAsync(HttpContext, user, "pwd", null, ct);
        return Redirect(await ContinuationAsync());
    }

    private static readonly object CounterGate = new();

    private sealed class SourceCounter { public int Value; }

    private async Task<IActionResult> FailAsync(User? user, string reason, Guid targetId, CancellationToken ct)
    {
        var o = options.Value;
        // Atomic account-wide counter (M3); the same statements run for unknown users (Guid.Empty matches no row).
        var lockUntil = DateTimeOffset.UtcNow.AddSeconds(o.LocalLoginLockoutSeconds);
        var globalMax = o.LocalLoginGlobalMaxFailures;
        await db.Users.Where(u => u.Id == targetId).ExecuteUpdateAsync(s => s.SetProperty(u => u.FailedLoginCount, u => u.FailedLoginCount + 1), ct);
        await db.Users.Where(u => u.Id == targetId && u.FailedLoginCount >= globalMax)
            .ExecuteUpdateAsync(s => s.SetProperty(u => u.LockoutEnd, lockUntil).SetProperty(u => u.FailedLoginCount, 0), ct);
        return Failed(user, reason);
    }

    private IActionResult Failed(User? user, string reason)
    {
        var auditCode = reason switch { "locked_out" or "throttled_source" or "admin_locked" => Messages.AccountLocked, "disabled" => Messages.AccountDisabled, _ => Messages.SignInFailed };
        audit.Write(AuditEvents.LoginFailed, "failure", targetType: "user", targetId: user?.Id.ToString(), details: new { reason, method = "pwd" }, code: auditCode);
        // The user always sees the same code so account state cannot be probed.
        ErrorCode = Messages.SignInFailed;
        ErrorMessage = "The username or password is incorrect, or the account is locked. Try again later.";
        Password = "";
        return Page();
    }

    private async Task<string> ContinuationAsync()
    {
        if (Guid.TryParse(Tx, out var txId) && await transactions.GetActiveAsync(txId, HttpContext.RequestAborted) is { } tx)
            return LoginTransactionService.ResumeUrl(tx);
        return FederationModule.LocalUrl(ReturnUrl);
    }

    private async Task<bool> LoadAsync()
    {
        var ct = HttpContext.RequestAborted;
        if (Tx is not null)
        {
            if (!Guid.TryParse(Tx, out var txId)) return false;
            var tx = await transactions.GetActiveAsync(txId, ct);
            if (tx is null) return false;
            ApplicationName = tx.ApplicationName;
            QrAvailable = await qr.IsAvailableAsync(tx, ct);
        }
        ReturnUrl = ReturnUrl is null ? null : FederationModule.LocalUrl(ReturnUrl);
        var providers = await db.FederationProviders.AsNoTracking().Where(p => p.Status == EntityStatus.Active)
            .OrderBy(p => p.DisplayName).Select(p => new { p.Id, p.DisplayName, p.Kind }).ToListAsync(ct);
        Providers.AddRange(providers.Select(p => (p.Id, p.DisplayName, p.Kind)));
        return true;
    }

    public string ExternalUrl(Guid providerId) => $"/login/external/{providerId}?" + (Tx is not null ? "tx=" + Uri.EscapeDataString(Tx) : "returnUrl=" + Uri.EscapeDataString(ReturnUrl ?? "/account"));
}
