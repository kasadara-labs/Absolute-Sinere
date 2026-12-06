using System.ComponentModel.DataAnnotations;
using AbsoluteSinere.Infrastructure;
using AbsoluteSinere.Users;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using Microsoft.AspNetCore.RateLimiting;
using Microsoft.Extensions.Options;

namespace AbsoluteSinere.Pages.Password;

/// <summary>Self-service reset request. Always the same answer, whatever was entered (no account enumeration).</summary>
[EnableRateLimiting(RateLimits.Login)]
public sealed class ForgotPasswordModel(ForgotPasswordQueue queue, EmailOutbox outbox, IOptions<SinereOptions> options) : PageModel
{
    [BindProperty, StringLength(320)] public string Identifier { get; set; } = "";
    public bool Submitted { get; private set; }
    public string? ErrorMessage { get; private set; }

    public static bool IsAvailable(SinereOptions o, EmailOutbox outbox) => o.LocalLoginEnabled && o.SelfServicePasswordReset && outbox.Enabled;

    public IActionResult OnGet() => IsAvailable(options.Value, outbox) ? Page() : Redirect("/login");

    public IActionResult OnPost()
    {
        if (!IsAvailable(options.Value, outbox)) return Redirect("/login");
        var id = Identifier?.Trim() ?? "";
        if (id.Length is 0 or > 320 || id.Any(char.IsControl) || !ModelState.IsValid)
        {
            ErrorMessage = "Enter your username or email address.";
            return Page();
        }
        queue.Enqueue(id);
        Submitted = true;
        Identifier = "";
        return Page();
    }
}
