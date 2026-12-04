using System.ComponentModel.DataAnnotations;
using AbsoluteSinere.Data;
using AbsoluteSinere.Federation;
using AbsoluteSinere.Infrastructure;
using AbsoluteSinere.Users;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using Microsoft.AspNetCore.RateLimiting;
using Microsoft.Extensions.Options;

namespace AbsoluteSinere.Pages.Password;

/// <summary>Shared logic for the one-time invite and reset links. GET never consumes the link (safe against link scanners).</summary>
[EnableRateLimiting(RateLimits.Login)]
public abstract class SetPasswordModel(UserAccountService accounts, IOptions<SinereOptions> options) : PageModel
{
    protected abstract UserTokenPurpose Purpose { get; }

    [BindProperty(SupportsGet = true)] public string? Token { get; set; }
    [BindProperty, StringLength(PasswordPolicy.MaxLength)] public string NewPassword { get; set; } = "";
    [BindProperty, StringLength(PasswordPolicy.MaxLength)] public string ConfirmPassword { get; set; } = "";

    public string? Username { get; private set; }
    public string? ErrorCode { get; private set; }
    public string? ErrorMessage { get; private set; }
    public int MinLength => options.Value.PasswordMinLength;
    public bool IsInvite => Purpose == UserTokenPurpose.Invite;

    public async Task<IActionResult> OnGetAsync()
    {
        var user = await accounts.FindByLinkAsync(Token, Purpose, HttpContext.RequestAborted);
        if (user is null) return Redirect("/error?code=" + Messages.LinkInvalid);
        Username = user.Username;
        return Page();
    }

    public async Task<IActionResult> OnPostAsync()
    {
        var ct = HttpContext.RequestAborted;
        var user = await accounts.FindByLinkAsync(Token, Purpose, ct);
        if (user is null) return Redirect("/error?code=" + Messages.LinkInvalid);
        Username = user.Username;
        if (!string.Equals(NewPassword, ConfirmPassword, StringComparison.Ordinal))
            return Fail(Messages.PasswordPolicy, "The two passwords do not match.");
        var (result, reason) = await accounts.RedeemLinkAsync(Token, Purpose, NewPassword, ct);
        return result switch
        {
            TokenRedeemResult.Ok => Redirect("/login?notice=" + Messages.PasswordSet),
            TokenRedeemResult.PasswordRejected => Fail(Messages.PasswordPolicy, reason),
            _ => Redirect("/error?code=" + Messages.LinkInvalid),
        };
    }

    private PageResult Fail(string code, string? message)
    {
        ErrorCode = code;
        ErrorMessage = message ?? Messages.Get(code).Message;
        NewPassword = ConfirmPassword = "";
        return Page();
    }
}

public sealed class InviteModel(UserAccountService accounts, IOptions<SinereOptions> options) : SetPasswordModel(accounts, options)
{
    protected override UserTokenPurpose Purpose => UserTokenPurpose.Invite;
}

public sealed class ResetPasswordModel(UserAccountService accounts, IOptions<SinereOptions> options) : SetPasswordModel(accounts, options)
{
    protected override UserTokenPurpose Purpose => UserTokenPurpose.PasswordReset;
}

/// <summary>
/// /password/change: self-service change for a signed-in local user, or the required change after a temporary password
/// (identified by <see cref="PasswordChangeTicket"/>, before any session exists).
/// </summary>
[EnableRateLimiting(RateLimits.Login)]
public sealed class ChangePasswordModel(UserAccountService accounts, SessionService sessions, IOptions<SinereOptions> options) : PageModel
{
    [BindProperty, StringLength(PasswordPolicy.MaxLength)] public string CurrentPassword { get; set; } = "";
    [BindProperty, StringLength(PasswordPolicy.MaxLength)] public string NewPassword { get; set; } = "";
    [BindProperty, StringLength(PasswordPolicy.MaxLength)] public string ConfirmPassword { get; set; } = "";

    public bool Required { get; private set; }
    public bool Done { get; private set; }
    public string? ErrorCode { get; private set; }
    public string? ErrorMessage { get; private set; }
    public int MinLength => options.Value.PasswordMinLength;

    public async Task<IActionResult> OnGetAsync()
    {
        if (PasswordChangeTicket.Read(HttpContext) is not null) { Required = true; return Page(); }
        return await sessions.GetCurrentPrimaryAsync(HttpContext) is null ? Redirect("/login?returnUrl=%2Fpassword%2Fchange") : Page();
    }

    public async Task<IActionResult> OnPostAsync()
    {
        var ct = HttpContext.RequestAborted;
        if (!string.Equals(NewPassword, ConfirmPassword, StringComparison.Ordinal))
        {
            Required = PasswordChangeTicket.Read(HttpContext) is not null;
            return Fail(Messages.PasswordPolicy, "The two passwords do not match.");
        }

        if (PasswordChangeTicket.Read(HttpContext) is { } ticket)
        {
            Required = true;
            var (user, reason) = await accounts.CompleteRequiredChangeAsync(ticket.UserId, NewPassword, ct);
            if (user is null) { PasswordChangeTicket.Clear(HttpContext); return Redirect("/error?code=" + Messages.SessionExpired); }
            if (reason is not null) return Fail(Messages.PasswordPolicy, reason);
            PasswordChangeTicket.Clear(HttpContext);
            await sessions.CreateAndSignInAsync(HttpContext, user, "pwd", null, ct);
            return Redirect(FederationModule.LocalUrl(ticket.Continuation));
        }

        var session = await sessions.GetCurrentPrimaryAsync(HttpContext);
        if (session is null) return Redirect("/login?returnUrl=%2Fpassword%2Fchange");
        var (ok, code, why) = await accounts.ChangePasswordAsync(session.UserId, CurrentPassword, NewPassword, session.SessionId, ct);
        if (!ok) return Fail(code!, why);
        Done = true;
        return Page();
    }

    private PageResult Fail(string code, string? message)
    {
        ErrorCode = code;
        ErrorMessage = message ?? Messages.Get(code).Message;
        CurrentPassword = NewPassword = ConfirmPassword = "";
        return Page();
    }
}
