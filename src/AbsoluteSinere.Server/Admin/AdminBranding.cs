using AbsoluteSinere.Branding;
using static AbsoluteSinere.Admin.AdminModule;

namespace AbsoluteSinere.Admin;

/// <summary>White-label configuration (product name, texts, colours, font, logo).</summary>
public static class AdminBranding
{
    public static void Map(RouteGroupBuilder api)
    {
        api.MapGet("/branding", async (BrandingService svc, CancellationToken ct) => Results.Json(ToDto(await svc.GetAsync(ct))));

        api.MapPut("/branding", async (HttpContext ctx, BrandingSettings body, BrandingService svc, CancellationToken ct) =>
        {
            var normalized = body with
            {
                ProductName = body.ProductName?.Trim() ?? "",
                Tagline = body.Tagline?.Trim() ?? "",
                SignInText = body.SignInText?.Trim() ?? "",
                SignInFooter = body.SignInFooter?.Trim() ?? "",
                SecurityNotice = body.SecurityNotice?.Trim() ?? "",
                SupportUrl = string.IsNullOrWhiteSpace(body.SupportUrl) ? null : body.SupportUrl.Trim(),
                SupportEmail = string.IsNullOrWhiteSpace(body.SupportEmail) ? null : body.SupportEmail.Trim(),
                FontFamily = string.IsNullOrWhiteSpace(body.FontFamily) ? null : body.FontFamily.Trim(),
                PrimaryColor = body.PrimaryColor?.Trim().ToUpperInvariant() ?? "",
                BrandColor = body.BrandColor?.Trim().ToUpperInvariant() ?? "",
                AccentColor = body.AccentColor?.Trim().ToUpperInvariant() ?? "",
            };
            var errors = BrandingService.Validate(normalized);
            if (errors.Count > 0) return Invalid(errors);
            await svc.SaveAsync(normalized, ct);
            Audit(ctx, "update", "branding", null, new { normalized.ProductName });
            return Results.Json(ToDto(await svc.GetAsync(ct)));
        });

        api.MapPost("/branding/logo", [Microsoft.AspNetCore.Mvc.RequestSizeLimit(BrandingService.MaxLogoBytes + 16 * 1024)] async (HttpContext ctx, IFormFile? file, BrandingService svc, CancellationToken ct) =>
        {
            if (file is null) return Invalid("logo", "Choose an image file.");
            if (file.Length > BrandingService.MaxLogoBytes) return Invalid("logo", "The logo must be 256 KB or smaller.");
            using var ms = new MemoryStream();
            await file.CopyToAsync(ms, ct);
            var (logo, error) = BrandingService.ValidateLogo(ms.ToArray());
            if (logo is null) return Invalid("logo", error!);
            await svc.SaveLogoAsync(logo, ct);
            Audit(ctx, "update_logo", "branding", null, new { logo.ContentType, bytes = logo.Content.Length });
            return Results.Json(ToDto(await svc.GetAsync(ct)));
        });

        api.MapDelete("/branding/logo", async (HttpContext ctx, BrandingService svc, CancellationToken ct) =>
        {
            await svc.DeleteLogoAsync(ct);
            Audit(ctx, "delete_logo", "branding", null);
            return Results.Json(ToDto(await svc.GetAsync(ct)));
        });

        api.MapPost("/branding/reset", async (HttpContext ctx, BrandingService svc, CancellationToken ct) =>
        {
            await svc.ResetAsync(ct);
            Audit(ctx, "reset", "branding", null);
            return Results.Json(ToDto(await svc.GetAsync(ct)));
        });
    }

    private static object ToDto(BrandingService.Snapshot s) => new
    {
        s.Settings.ProductName, s.Settings.Tagline, s.Settings.SignInText, s.Settings.SignInFooter, s.Settings.SecurityNotice,
        s.Settings.SupportUrl, s.Settings.SupportEmail, s.Settings.PrimaryColor, s.Settings.BrandColor, s.Settings.AccentColor,
        s.Settings.FontFamily, s.Settings.ShowPoweredBy, s.Settings.UpdatedAt, s.HasLogo, s.Version,
        logoUrl = "/branding/logo?v=" + s.Version,
        cssUrl = "/branding.css?v=" + s.Version,
    };
}
