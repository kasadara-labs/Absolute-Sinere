using AbsoluteSinere.CrossDevice;
using AbsoluteSinere.Infrastructure;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using Microsoft.AspNetCore.RateLimiting;

namespace AbsoluteSinere.Pages;

/// <summary>RFC 8628 verification page: manual or QR-prefilled user code, explicit approval (DC-03..05).</summary>
[EnableRateLimiting(RateLimits.UserCode)]
public sealed class ActivateModel(SessionService sessions, DeviceActivationService devices) : PageModel
{
    [BindProperty(SupportsGet = true, Name = "user_code")] public string? UserCode { get; set; }
    public DevicePending? Pending { get; private set; }
    public string? Outcome { get; private set; }
    public string? ErrorMessage { get; private set; }

    public async Task<IActionResult> OnGetAsync()
    {
        if (await sessions.GetCurrentPrimaryAsync(HttpContext) is null) return RedirectToLogin();
        if (!string.IsNullOrEmpty(UserCode)) await LookupAsync();
        return Page();
    }

    public async Task<IActionResult> OnPostLookupAsync()
    {
        if (await sessions.GetCurrentPrimaryAsync(HttpContext) is null) return RedirectToLogin();
        await LookupAsync();
        return Page();
    }

    public async Task<IActionResult> OnPostDecideAsync(string decision)
    {
        var session = await sessions.GetCurrentPrimaryAsync(HttpContext);
        if (session is null) return RedirectToLogin();
        var approve = decision == "approve";
        var ok = await devices.DecideAsync(UserCode, approve, session, HttpContext.RequestAborted);
        Outcome = !ok ? "expired" : approve ? "approved" : "denied";
        return Page();
    }

    private async Task LookupAsync()
    {
        Pending = await devices.FindAsync(UserCode, HttpContext.RequestAborted);
        if (Pending is null) ErrorMessage = Messages.Get(Messages.DeviceCodeInvalid).Message;
        else UserCode = Pending.UserCode;
    }

    private IActionResult RedirectToLogin()
    {
        var target = "/activate" + (string.IsNullOrEmpty(UserCode) ? "" : "?user_code=" + Uri.EscapeDataString(UserCode));
        return Redirect("/login?returnUrl=" + Uri.EscapeDataString(target));
    }
}
