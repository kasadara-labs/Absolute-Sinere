using System.Collections.Frozen;
using System.Text;
using AbsoluteSinere.Branding;
using AbsoluteSinere.Data;
using AbsoluteSinere.Infrastructure;
using Microsoft.AspNetCore.Identity;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Caching.Memory;
using Microsoft.Extensions.Options;

namespace AbsoluteSinere.Users;

/// <summary>
/// NIST SP 800-63B password rules: minimum length, no composition rules, block common and context-specific passwords.
/// </summary>
public static class PasswordPolicy
{
    public const int MaxLength = 256;

    // Most common passwords of 12+ characters (the shorter ones already fail the length rule).
    private static readonly FrozenSet<string> Common = new[]
    {
        "123456789012", "1234567890123", "12345678901234", "123456789abc", "qwertyuiopas", "qwertyuiop123", "qwerty123456",
        "password1234", "password12345", "password123456", "passw0rd1234", "p@ssw0rd1234", "p@ssword1234", "password!123",
        "iloveyou1234", "welcome12345", "welcome123456", "letmein12345", "administrator", "administrator1", "changeme1234",
        "1q2w3e4r5t6y", "1qaz2wsx3edc", "zaq12wsxcde3", "abcdefghijkl", "abcd12345678", "aaaaaaaaaaaa", "111111111111",
        "000000000000", "987654321098", "qazwsxedcrfv", "asdfghjkl123", "football1234", "baseball1234", "superman1234",
        "trustno11234", "monkey123456", "dragon123456", "sunshine1234", "princess1234", "starwars1234", "computer1234",
        "michael12345", "corporate123", "summer2024!!", "summer2025!!", "summer2026!!", "winter2025!!", "winter2026!!",
        "spring2026!!", "autumn2026!!", "company12345", "temporary123", "temppassword", "newpassword1", "newpassword123",
    }.ToFrozenSet(StringComparer.OrdinalIgnoreCase);

    /// <summary>Returns null when acceptable, otherwise a user-facing reason (ASCII).</summary>
    public static string? Validate(string? password, int minLength, params string?[] context)
    {
        if (string.IsNullOrEmpty(password) || password.Length < minLength) return $"Use at least {minLength} characters.";
        if (password.Length > MaxLength) return $"Use at most {MaxLength} characters.";
        if (password.Any(char.IsControl)) return "Do not use control characters.";
        if (password.Distinct().Count() < 4) return "Use more varied characters.";
        if (Common.Contains(password)) return "This password is too common.";
        foreach (var c in context)
        {
            if (string.IsNullOrWhiteSpace(c)) continue;
            var part = c.Split('@')[0].Trim();
            if (part.Length >= 4 && password.Contains(part, StringComparison.OrdinalIgnoreCase)) return "Do not include your username, name or email.";
        }
        return null;
    }
}

public sealed record IssuedLink(string Url, DateTimeOffset ExpiresAt);

public enum TokenRedeemResult { Ok, Invalid, PasswordRejected }

/// <summary>Local account lifecycle: create, invite, reset, change password, administrative lock. Passwords use ASP.NET Core Identity's PBKDF2 hasher.</summary>
public sealed class UserAccountService(SinereDbContext db, SecretHasher hasher, IOptions<SinereOptions> options, SessionService sessions, AuditLog audit, IMemoryCache cache,
    EmailOutbox outbox, BrandingService branding)
{
    public static readonly PasswordHasher<User> Hasher = new();

    private SinereOptions O => options.Value;

    public string? CheckPassword(User user, string? password) =>
        PasswordPolicy.Validate(password, O.PasswordMinLength, user.Username, user.Email, user.DisplayName, user.GivenName, user.FamilyName);

    public const string SelfServiceActor = "self-service";

    /// <summary>True when email is configured; links can then be emailed instead of handed over.</summary>
    public bool EmailEnabled => outbox.Enabled;

    /// <summary>
    /// Issues a one-time link and cancels earlier unused links of the same purpose. With <paramref name="email"/> the link is
    /// queued to the user's address in the same transaction; Emailed is false when it could not be (no email configured or no address).
    /// </summary>
    public async Task<(IssuedLink Link, bool Emailed)> IssueLinkAsync(User user, UserTokenPurpose purpose, string? actor, bool email, CancellationToken ct)
    {
        var now = DateTimeOffset.UtcNow;
        var product = email ? await ProductNameAsync(ct) : "";
        var (entity, link) = NewLink(user.Id, purpose, actor);
        var emailed = false;
        await db.InTransactionAsync(async c =>
        {
            await db.UserTokens.Where(t => t.UserId == user.Id && t.Purpose == purpose && t.ConsumedAt == null)
                .ExecuteUpdateAsync(s => s.SetProperty(t => t.ConsumedAt, now), c);
            db.UserTokens.Add(entity);
            emailed = email && QueueLinkEmail(user, purpose, link, product, actor == SelfServiceActor);
            await db.SaveChangesAsync(c);
            return true;
        }, ct);
        if (emailed) outbox.Flush();
        return (link, emailed);
    }

    /// <summary>Adds the link email to the pending changes of this DbContext (caller saves, then calls <see cref="FlushEmail"/>).</summary>
    public bool QueueLinkEmail(User user, UserTokenPurpose purpose, IssuedLink link, string product, bool selfService = false) =>
        outbox.Enqueue(db, user.Email, purpose == UserTokenPurpose.Invite
            ? EmailTemplates.Invite(product, user, link.Url, link.ExpiresAt)
            : EmailTemplates.PasswordReset(product, user, link.Url, link.ExpiresAt, selfService),
            purpose == UserTokenPurpose.Invite ? "invite" : "password_reset", user.Id, link.ExpiresAt);

    public void FlushEmail() => outbox.Flush();

    public async Task<string> ProductNameAsync(CancellationToken ct) =>
        (await branding.GetAsync(ct)).Settings.ProductName is { Length: > 0 } name ? name : "AbsoluteSinere";

    /// <summary>Security notification (best effort: a mail problem never blocks the account change that caused it).</summary>
    private async Task NotifyAsync(Guid userId, Func<string, User, EmailContent> build, string kind, CancellationToken ct)
    {
        if (!outbox.Enabled) return;
        try
        {
            var user = await db.Users.AsNoTracking().FirstOrDefaultAsync(u => u.Id == userId, ct);
            if (user?.Email is null) return;
            db.ChangeTracker.Clear();
            if (!outbox.Enqueue(db, user.Email, build(await ProductNameAsync(ct), user), kind, user.Id)) return;
            await db.SaveChangesAsync(ct);
            outbox.Flush();
        }
        catch (Exception ex) when (ex is DbUpdateException or InvalidOperationException) { db.ChangeTracker.Clear(); }
    }

    /// <summary>Creates (but does not save) a link for a user that has no earlier links, e.g. during bulk import.</summary>
    public (UserToken Entity, IssuedLink Link) NewLink(Guid userId, UserTokenPurpose purpose, string? actor)
    {
        var token = SecretHasher.NewToken(32);
        var now = DateTimeOffset.UtcNow;
        var expires = purpose == UserTokenPurpose.Invite ? now.AddHours(O.InviteLifetimeHours) : now.AddMinutes(O.PasswordResetLifetimeMinutes);
        var entity = new UserToken { UserId = userId, Purpose = purpose, TokenHash = hasher.Verifier(Purposes.UserToken, token), ExpiresAt = expires, CreatedBy = actor };
        var path = purpose == UserTokenPurpose.Invite ? "/invite" : "/reset-password";
        return (entity, new IssuedLink(O.IssuerUri(path + "?token=" + Uri.EscapeDataString(token)), expires));
    }

    /// <summary>The user a still-valid link belongs to, or null. Does not consume the link.</summary>
    public async Task<User?> FindByLinkAsync(string? token, UserTokenPurpose purpose, CancellationToken ct)
    {
        if (string.IsNullOrEmpty(token) || token.Length > 100) return null;
        var hash = hasher.Verifier(Purposes.UserToken, token);
        var now = DateTimeOffset.UtcNow;
        return await (from t in db.UserTokens.AsNoTracking()
                      join u in db.Users.AsNoTracking() on t.UserId equals u.Id
                      where t.TokenHash == hash && t.Purpose == purpose && t.ConsumedAt == null && t.ExpiresAt > now
                            && u.IsLocal && u.Status == EntityStatus.Active && u.LockedAt == null
                      select u).FirstOrDefaultAsync(ct);
    }

    /// <summary>Consumes the link (exactly once, atomically) and sets the password. Every existing session and refresh token is revoked.</summary>
    public async Task<(TokenRedeemResult Result, string? Reason)> RedeemLinkAsync(string? token, UserTokenPurpose purpose, string? newPassword, CancellationToken ct)
    {
        var user = await FindByLinkAsync(token, purpose, ct);
        if (user is null) return (TokenRedeemResult.Invalid, null);
        if (CheckPassword(user, newPassword) is { } reason) return (TokenRedeemResult.PasswordRejected, reason);

        var hash = hasher.Verifier(Purposes.UserToken, token!);
        var now = DateTimeOffset.UtcNow;
        var ok = await db.InTransactionAsync(async c =>
        {
            if (await db.UserTokens.Where(t => t.TokenHash == hash && t.ConsumedAt == null && t.ExpiresAt > now)
                    .ExecuteUpdateAsync(s => s.SetProperty(t => t.ConsumedAt, now), c) != 1) return false;
            var passwordHash = Hasher.HashPassword(user, newPassword!);
            await db.Users.Where(u => u.Id == user.Id).ExecuteUpdateAsync(s => s
                .SetProperty(u => u.PasswordHash, passwordHash).SetProperty(u => u.PasswordChangedAt, now).SetProperty(u => u.MustChangePassword, false)
                .SetProperty(u => u.FailedLoginCount, 0).SetProperty(u => u.LockoutEnd, (DateTimeOffset?)null), c);
            await CancelLinksAsync(user.Id, c);
            // Accepting an invite does not prove email ownership (the link is delivered by an administrator), so EmailVerified is unchanged.
            return true;
        }, ct);
        if (!ok) return (TokenRedeemResult.Invalid, null);
        await sessions.RevokeAllForUserAsync(user.Id, purpose == UserTokenPurpose.Invite ? "invite_accepted" : "password_reset", ct);
        if (purpose == UserTokenPurpose.PasswordReset) await NotifyAsync(user.Id, (p, u) => EmailTemplates.PasswordChanged(p, u, now), "password_changed", ct);
        audit.Write(AuditEvents.PasswordChanged, targetType: "user", targetId: user.Id.ToString(), details: new { via = purpose.ToString() }, code: Messages.PasswordSet);
        return (TokenRedeemResult.Ok, null);
    }

    /// <summary>Administrator-set temporary password; the user must replace it at the next sign-in.</summary>
    public async Task<string?> SetTemporaryPasswordAsync(User user, string password, string? actor, CancellationToken ct)
    {
        if (CheckPassword(user, password) is { } reason) return reason;
        user.PasswordHash = Hasher.HashPassword(user, password);
        user.MustChangePassword = true;
        user.PasswordChangedAt = DateTimeOffset.UtcNow;
        user.FailedLoginCount = 0;
        user.LockoutEnd = null;
        await db.SaveChangesAsync(ct);
        await CancelLinksAsync(user.Id, ct);
        await sessions.RevokeAllForUserAsync(user.Id, "password_reset", ct);
        await NotifyAsync(user.Id, (p, u) => EmailTemplates.PasswordChanged(p, u, DateTimeOffset.UtcNow), "password_changed", ct);
        return null;
    }

    /// <summary>Self-service change. Revokes every other session and all refresh tokens; the caller's session is kept when given.</summary>
    public async Task<(bool Ok, string? Code, string? Reason)> ChangePasswordAsync(Guid userId, string? current, string? next, Guid? keepSessionId, CancellationToken ct)
    {
        var user = await db.Users.FirstOrDefaultAsync(u => u.Id == userId && u.IsLocal, ct);
        if (user?.PasswordHash is null || !user.CanSignIn) return (false, Messages.NotLocalUser, null);
        if (user.LockoutEnd > DateTimeOffset.UtcNow) return (false, Messages.AccountLocked, null);
        if (string.IsNullOrEmpty(current) || Hasher.VerifyHashedPassword(user, user.PasswordHash, current) == PasswordVerificationResult.Failed)
        {
            // Same account-wide threshold as sign-in, so a hijacked session cannot guess the password without limit.
            var lockUntil = DateTimeOffset.UtcNow.AddSeconds(O.LocalLoginLockoutSeconds);
            var max = O.LocalLoginGlobalMaxFailures;
            await db.Users.Where(u => u.Id == userId).ExecuteUpdateAsync(s => s.SetProperty(u => u.FailedLoginCount, u => u.FailedLoginCount + 1), ct);
            await db.Users.Where(u => u.Id == userId && u.FailedLoginCount >= max)
                .ExecuteUpdateAsync(s => s.SetProperty(u => u.LockoutEnd, lockUntil).SetProperty(u => u.FailedLoginCount, 0), ct);
            return (false, Messages.CurrentPasswordWrong, null);
        }
        if (CheckPassword(user, next) is { } reason) return (false, Messages.PasswordPolicy, reason);
        if (string.Equals(current, next, StringComparison.Ordinal)) return (false, Messages.PasswordPolicy, "Choose a password different from the current one.");
        user.PasswordHash = Hasher.HashPassword(user, next!);
        user.MustChangePassword = false;
        user.PasswordChangedAt = DateTimeOffset.UtcNow;
        user.FailedLoginCount = 0;
        await db.SaveChangesAsync(ct);
        await CancelLinksAsync(userId, ct);
        var others = await db.Sessions.Where(s => s.UserId == userId && s.RevokedAt == null && s.Id != keepSessionId).Select(s => s.Id).ToListAsync(ct);
        foreach (var id in others) await sessions.RevokeAsync(id, "password_changed", ct);
        var now = DateTimeOffset.UtcNow;
        await db.RefreshTokens.Where(t => t.UserId == userId && t.RevokedAt == null)
            .ExecuteUpdateAsync(s => s.SetProperty(x => x.RevokedAt, now).SetProperty(x => x.RevokedReason, "user_password_changed"), ct);
        audit.Write(AuditEvents.PasswordChanged, targetType: "user", targetId: userId.ToString(), details: new { via = "self_service" }, code: Messages.PasswordChanged);
        await NotifyAsync(userId, (p, u) => EmailTemplates.PasswordChanged(p, u, now), "password_changed", ct);
        return (true, null, null);
    }

    /// <summary>Completes a required change after a temporary-password sign-in (the old password was verified moments ago).</summary>
    public async Task<(User? User, string? Reason)> CompleteRequiredChangeAsync(Guid userId, string? next, CancellationToken ct)
    {
        var user = await db.Users.FirstOrDefaultAsync(u => u.Id == userId && u.IsLocal && u.MustChangePassword, ct);
        if (user?.PasswordHash is null || !user.CanSignIn) return (null, null);
        if (CheckPassword(user, next) is { } reason) return (user, reason);
        if (Hasher.VerifyHashedPassword(user, user.PasswordHash, next!) != PasswordVerificationResult.Failed) return (user, "Choose a password different from the temporary one.");
        user.PasswordHash = Hasher.HashPassword(user, next!);
        user.MustChangePassword = false;
        user.PasswordChangedAt = DateTimeOffset.UtcNow;
        await db.SaveChangesAsync(ct);
        await CancelLinksAsync(userId, ct);
        await sessions.RevokeAllForUserAsync(userId, "password_changed", ct);
        audit.Write(AuditEvents.PasswordChanged, targetType: "user", targetId: userId.ToString(), details: new { via = "required_change" }, code: Messages.PasswordChanged);
        return (user, null);
    }

    /// <summary>Cancels every outstanding invite and reset link of the user (any purpose).</summary>
    private Task<int> CancelLinksAsync(Guid userId, CancellationToken ct)
    {
        var now = DateTimeOffset.UtcNow;
        return db.UserTokens.Where(t => t.UserId == userId && t.ConsumedAt == null).ExecuteUpdateAsync(s => s.SetProperty(t => t.ConsumedAt, now), ct);
    }

    public async Task<bool> LockAsync(Guid userId, string? reason, CancellationToken ct)
    {
        var now = DateTimeOffset.UtcNow;
        var n = await db.Users.Where(u => u.Id == userId).ExecuteUpdateAsync(s => s.SetProperty(u => u.LockedAt, now).SetProperty(u => u.LockReason, reason), ct);
        if (n == 0) return false;
        await CancelLinksAsync(userId, ct); // links issued before the lock must not work again after unlock
        await sessions.RevokeAllForUserAsync(userId, "user_locked", ct);
        InvalidateRoleCache(userId);
        await NotifyAsync(userId, (p, u) => EmailTemplates.AccountLocked(p, u, now), "account_locked", ct);
        return true;
    }

    public async Task<bool> UnlockAsync(Guid userId, CancellationToken ct)
    {
        var n = await db.Users.Where(u => u.Id == userId).ExecuteUpdateAsync(s => s
            .SetProperty(u => u.LockedAt, (DateTimeOffset?)null).SetProperty(u => u.LockReason, (string?)null)
            .SetProperty(u => u.LockoutEnd, (DateTimeOffset?)null).SetProperty(u => u.FailedLoginCount, 0), ct);
        InvalidateRoleCache(userId);
        return n == 1;
    }

    private void InvalidateRoleCache(Guid userId)
    {
        foreach (var roles in new[] { $"{Platform.AdminRole}", $"{Platform.AdminRole},{Platform.AuditorRole}" }) cache.Remove($"platform-roles:{userId}:{roles}");
    }
}

/// <summary>RFC 4180 CSV reader (quoted fields, doubled quotes, CRLF/LF). In-house to keep the dependency rule.</summary>
public static class Csv
{
    public static List<string[]> Parse(string text, int maxRows)
    {
        var rows = new List<string[]>();
        var row = new List<string>();
        var field = new StringBuilder();
        var quoted = false;
        for (var i = 0; i < text.Length; i++)
        {
            var c = text[i];
            if (quoted)
            {
                if (c == '"' && i + 1 < text.Length && text[i + 1] == '"') { field.Append('"'); i++; }
                else if (c == '"') quoted = false;
                else field.Append(c);
                continue;
            }
            switch (c)
            {
                case '"' when field.Length == 0: quoted = true; break;
                case ',': row.Add(field.ToString()); field.Clear(); break;
                case '\r': break;
                case '\n':
                    row.Add(field.ToString()); field.Clear();
                    if (row.Count > 1 || row[0].Length > 0) rows.Add(row.ToArray());
                    row.Clear();
                    if (rows.Count > maxRows) throw new FormatException($"At most {maxRows - 1} data rows are allowed.");
                    break;
                default: field.Append(c); break;
            }
        }
        if (quoted) throw new FormatException("A quoted field is not closed.");
        if (field.Length > 0 || row.Count > 0) { row.Add(field.ToString()); rows.Add(row.ToArray()); }
        if (rows.Count > maxRows) throw new FormatException($"At most {maxRows - 1} data rows are allowed.");
        return rows;
    }

    /// <summary>Quotes a value and neutralises spreadsheet formula injection.</summary>
    public static string Escape(string? value)
    {
        var v = value ?? "";
        if (v.Length > 0 && "=+-@\t\r".Contains(v[0])) v = "'" + v;
        return "\"" + v.Replace("\"", "\"\"") + "\"";
    }
}
