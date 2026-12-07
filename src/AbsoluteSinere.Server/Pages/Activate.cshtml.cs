using AbsoluteSinere.CrossDevice;
using AbsoluteSinere.Infrastructure;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using Microsoft.AspNetCore.RateLimiting;
using Microsoft.Extensions.Caching.Memory;

namespace AbsoluteSinere.Pages;

/// <summary>RFC 8628 verification page: manual or QR-prefilled user code, explicit approval (DC-03..05).</summary>
[EnableRateLimiting(RateLimits.UserCode)]
public sealed class ActivateModel(SessionService sessions, DeviceActivationService devices, IMemoryCache cache) : PageModel
{
    /// <summary>Wrong codes allowed per signed-in user per hour, on top of the per-IP limit (RFC 8628 section 5.1, distributed guessing).</summary>
    internal const int MaxWrongCodesPerUser = 20;
    private sealed class Counter { public int Value; }
    private static readonly object CounterGate = new();

    [BindProperty(SupportsGet = true, Name = "user_code")] public string? UserCode { get; set; }
    public DevicePending? Pending { get; private set; }
    public string? Outcome { get; private set; }
    public string? ErrorMessage { get; private set; }

    public async Task<IActionResult> OnGetAsync()
    {
        if (await sessions.GetCurrentPrimaryAsync(HttpContext) is null) return RedirectToLogin();
        if (!string.IsNullOrEmpty(UserCode)) await LookupAsync(await sessions.GetCurrentPrimaryAsync(HttpContext));
        return Page();
    }

    public async Task<IActionResult> OnPostLookupAsync()
    {
        if (await sessions.GetCurrentPrimaryAsync(HttpContext) is not { } session) return RedirectToLogin();
        await LookupAsync(session);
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

    public string DeviceSummary => CrossDeviceModule.DescribeDevice(Pending?.Authorization.RequestUserAgent);
    public bool DifferentNetwork => Pending?.Authorization.RequestIp is { } ip && ip != HttpContext.ClientIp();

    private async Task LookupAsync(SessionInfo? session)
    {
        if (session is null) return;
        Counter counter;
        lock (CounterGate) counter = cache.GetOrCreate("activate-miss:" + session.UserId, e => { e.AbsoluteExpirationRelativeToNow = TimeSpan.FromHours(1); return new Counter(); })!;
        if (Volatile.Read(ref counter.Value) >= MaxWrongCodesPerUser)
        {
            ErrorMessage = "Too many wrong codes. Wait an hour, then start again on your device.";
            return;
        }
        Pending = await devices.FindAsync(UserCode, HttpContext.RequestAborted);
        if (Pending is null)
        {
            Interlocked.Increment(ref counter.Value);
            ErrorMessage = Messages.Get(Messages.DeviceCodeInvalid).Message;
        }
        else UserCode = Pending.UserCode;
    }

    private IActionResult RedirectToLogin()
    {
        var target = "/activate" + (string.IsNullOrEmpty(UserCode) ? "" : "?user_code=" + Uri.EscapeDataString(UserCode));
        return Redirect("/login?returnUrl=" + Uri.EscapeDataString(target));
    }
}
