using AbsoluteSinere.CrossDevice;
using AbsoluteSinere.Infrastructure;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using Microsoft.AspNetCore.RateLimiting;

namespace AbsoluteSinere.Pages;

/// <summary>Phone-side approval of a QR login challenge (QL-04, QL-05). Requires an authenticated session; scanning alone grants nothing.</summary>
[EnableRateLimiting(RateLimits.Qr)]
public sealed class QrApproveModel(SessionService sessions, QrLoginService qr) : PageModel
{
    [BindProperty(SupportsGet = true, Name = "ref")] public string? Reference { get; set; }
    public QrApprovalView? View { get; private set; }
    public string? Outcome { get; private set; }

    public async Task<IActionResult> OnGetAsync()
    {
        if (await sessions.GetCurrentPrimaryAsync(HttpContext) is null)
            return Redirect("/login?returnUrl=" + Uri.EscapeDataString("/login/qr/approve?ref=" + Reference));
        View = await qr.GetForApprovalAsync(HttpContext, Reference, HttpContext.RequestAborted);
        if (View is null) Outcome = "expired";
        return Page();
    }

    public async Task<IActionResult> OnPostAsync(string decision, string? code)
    {
        var session = await sessions.GetCurrentPrimaryAsync(HttpContext);
        if (session is null) return Redirect("/login?returnUrl=" + Uri.EscapeDataString("/login/qr/approve?ref=" + Reference));
        Outcome = await qr.DecideAsync(HttpContext, Reference, decision == "approve", decision == "approve" ? code : null, session, HttpContext.RequestAborted);
        return Page();
    }
}
