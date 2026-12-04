using Microsoft.AspNetCore.DataProtection;

namespace AbsoluteSinere.Users;

/// <summary>
/// Proof that a user with a temporary password just verified it. Lives in an encrypted, 10-minute, HttpOnly cookie scoped to /password,
/// so no session exists until a new password is chosen. It is only honoured while the user still has MustChangePassword set.
/// </summary>
public static class PasswordChangeTicket
{
    private const string CookieName = ".AbsoluteSinere.PwChange";
    private const string Purpose = "AbsoluteSinere.PasswordChangeTicket.v1";
    private static readonly TimeSpan Lifetime = TimeSpan.FromMinutes(10);

    public static void Issue(HttpContext ctx, Guid userId, string continuation)
    {
        var protector = Protector(ctx);
        var value = protector.Protect(userId.ToString("N") + "|" + continuation, Lifetime);
        ctx.Response.Cookies.Append(CookieName, value, new CookieOptions
        {
            HttpOnly = true, Secure = true, SameSite = SameSiteMode.Strict, Path = "/password", MaxAge = Lifetime, IsEssential = true,
        });
    }

    public static (Guid UserId, string Continuation)? Read(HttpContext ctx)
    {
        if (ctx.Request.Cookies[CookieName] is not { Length: > 0 and < 4096 } raw) return null;
        try
        {
            var parts = Protector(ctx).Unprotect(raw).Split('|', 2);
            return parts.Length == 2 && Guid.TryParseExact(parts[0], "N", out var id) ? (id, parts[1]) : null;
        }
        catch (System.Security.Cryptography.CryptographicException) { return null; } // tampered or expired
    }

    public static void Clear(HttpContext ctx) => ctx.Response.Cookies.Delete(CookieName, new CookieOptions { Path = "/password", Secure = true });

    private static ITimeLimitedDataProtector Protector(HttpContext ctx) =>
        ctx.RequestServices.GetRequiredService<IDataProtectionProvider>().CreateProtector(Purpose).ToTimeLimitedDataProtector();
}
