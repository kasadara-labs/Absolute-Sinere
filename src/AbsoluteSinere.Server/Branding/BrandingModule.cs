using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using System.Xml;
using AbsoluteSinere.Data;
using AbsoluteSinere.Infrastructure;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Caching.Memory;

namespace AbsoluteSinere.Branding;

/// <summary>White-label settings applied to every end-user page and the admin portal.</summary>
public sealed record BrandingSettings
{
    public string ProductName { get; init; } = "AbsoluteSinere";
    public string Tagline { get; init; } = "One Identity. Absolute Trust.";
    public string SignInText { get; init; } = "Secure, standards-based sign-in for every application your organisation runs.";
    public string SignInFooter { get; init; } = "Your Identity. Your Infrastructure. Your Control.";
    public string SecurityNotice { get; init; } = "Never share codes or approve requests you did not start.";
    public string? SupportUrl { get; init; }
    public string? SupportEmail { get; init; }
    public string PrimaryColor { get; init; } = "#2563EB";
    public string BrandColor { get; init; } = "#102A56";
    public string AccentColor { get; init; } = "#38BDF8";
    public string? FontFamily { get; init; }
    public bool ShowPoweredBy { get; init; } = false;
    public DateTimeOffset UpdatedAt { get; init; } = DateTimeOffset.UnixEpoch;

    public static readonly BrandingSettings Default = new();
}

public sealed record BrandingLogo(byte[] Content, string ContentType);

/// <summary>Cached branding (30 s across instances; immediate on the instance that saved).</summary>
public sealed partial class BrandingService(IDbContextFactory<SinereDbContext> factory, IMemoryCache cache)
{
    private const string SettingsKey = "branding";
    private const string LogoKey = "branding.logo";
    private static readonly TimeSpan Ttl = TimeSpan.FromSeconds(30);
    public const int MaxLogoBytes = 256 * 1024;
    private static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web);

    public sealed record Snapshot(BrandingSettings Settings, bool HasLogo, string Version, string Css);

    public async Task<Snapshot> GetAsync(CancellationToken ct)
    {
        if (cache.TryGetValue(SettingsKey, out Snapshot? s) && s is not null) return s;
        await using var db = await factory.CreateDbContextAsync(ct);
        var rows = await db.PlatformSettings.AsNoTracking().Where(x => x.Key == SettingsKey || x.Key == LogoKey)
            .Select(x => new { x.Key, x.Value, x.UpdatedAt }).ToListAsync(ct);
        var settingsRow = rows.FirstOrDefault(r => r.Key == SettingsKey);
        var settings = settingsRow is null ? BrandingSettings.Default : JsonSerializer.Deserialize<BrandingSettings>(settingsRow.Value, Json) ?? BrandingSettings.Default;
        var logoRow = rows.FirstOrDefault(r => r.Key == LogoKey);
        var version = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes($"{settingsRow?.UpdatedAt.UtcTicks}|{logoRow?.UpdatedAt.UtcTicks}")))[..12].ToLowerInvariant();
        s = new Snapshot(settings, logoRow is not null, version, BuildCss(settings));
        cache.Set(SettingsKey, s, Ttl);
        return s;
    }

    public async Task<BrandingLogo?> GetLogoAsync(CancellationToken ct)
    {
        if (cache.TryGetValue(LogoKey, out BrandingLogo? logo)) return logo;
        await using var db = await factory.CreateDbContextAsync(ct);
        var row = await db.PlatformSettings.AsNoTracking().FirstOrDefaultAsync(x => x.Key == LogoKey, ct);
        if (row is not null)
        {
            var sep = row.Value.IndexOf(';');
            logo = new BrandingLogo(Convert.FromBase64String(row.Value[(sep + 1)..]), row.Value[..sep]);
        }
        cache.Set(LogoKey, logo, Ttl);
        return logo;
    }

    public async Task SaveAsync(BrandingSettings settings, CancellationToken ct)
    {
        await UpsertAsync(SettingsKey, JsonSerializer.Serialize(settings with { UpdatedAt = DateTimeOffset.UtcNow }, Json), ct);
        cache.Remove(SettingsKey);
    }

    public async Task ResetAsync(CancellationToken ct)
    {
        await using var db = await factory.CreateDbContextAsync(ct);
        await db.PlatformSettings.Where(x => x.Key == SettingsKey || x.Key == LogoKey).ExecuteDeleteAsync(ct);
        cache.Remove(SettingsKey);
        cache.Remove(LogoKey);
    }

    public async Task SaveLogoAsync(BrandingLogo logo, CancellationToken ct)
    {
        await UpsertAsync(LogoKey, logo.ContentType + ";" + Convert.ToBase64String(logo.Content), ct);
        cache.Remove(LogoKey);
        cache.Remove(SettingsKey);
    }

    public async Task DeleteLogoAsync(CancellationToken ct)
    {
        await using var db = await factory.CreateDbContextAsync(ct);
        await db.PlatformSettings.Where(x => x.Key == LogoKey).ExecuteDeleteAsync(ct);
        cache.Remove(LogoKey);
        cache.Remove(SettingsKey);
    }

    private async Task UpsertAsync(string key, string value, CancellationToken ct)
    {
        await using var db = await factory.CreateDbContextAsync(ct);
        var now = DateTimeOffset.UtcNow;
        if (await db.PlatformSettings.Where(x => x.Key == key).ExecuteUpdateAsync(s => s.SetProperty(x => x.Value, value).SetProperty(x => x.UpdatedAt, now), ct) == 0)
        {
            db.PlatformSettings.Add(new PlatformSetting { Key = key, Value = value, UpdatedAt = now });
            await db.SaveChangesAsync(ct);
        }
    }

    // ---------------- validation ----------------

    [GeneratedRegex("^#[0-9A-Fa-f]{6}$")]
    private static partial Regex HexColor();

    [GeneratedRegex("^[A-Za-z0-9][A-Za-z0-9 \\-]{0,39}$")]
    private static partial Regex FontName();

    /// <summary>Validates and normalises settings. All values are later HTML-encoded; colours and font names are allowlisted to prevent CSS injection.</summary>
    public static Dictionary<string, string[]> Validate(BrandingSettings b)
    {
        var e = new Dictionary<string, string[]>();
        void Text(string field, string? value, int max, bool required)
        {
            if (required && string.IsNullOrWhiteSpace(value)) e[field] = ["Required."];
            else if (value is { Length: > 0 } v && (v.Length > max || v.Any(char.IsControl))) e[field] = [$"Max {max} characters, no control characters."];
        }
        Text("productName", b.ProductName, 60, true);
        Text("tagline", b.Tagline, 120, false);
        Text("signInText", b.SignInText, 300, false);
        Text("signInFooter", b.SignInFooter, 120, false);
        Text("securityNotice", b.SecurityNotice, 200, false);
        foreach (var (f, v) in new[] { ("primaryColor", b.PrimaryColor), ("brandColor", b.BrandColor), ("accentColor", b.AccentColor) })
            if (v is null || !HexColor().IsMatch(v)) e[f] = ["Use a hex colour such as #2563EB."];
        if (b.FontFamily is { Length: > 0 } font && !FontName().IsMatch(font)) e["fontFamily"] = ["Letters, digits, spaces and hyphens only (max 40). The font must be installed on users' devices."];
        if (b.SupportUrl is { Length: > 0 } url && (!Uri.TryCreate(url, UriKind.Absolute, out var u) || u.Scheme != Uri.UriSchemeHttps || url.Length > 300))
            e["supportUrl"] = ["Must be an absolute https URL."];
        if (b.SupportEmail is { Length: > 0 } mail && (mail.Length > 200 || !Regex.IsMatch(mail, "^[A-Za-z0-9._+-]+@[A-Za-z0-9-]+(\\.[A-Za-z0-9-]+)+$")))
            e["supportEmail"] = ["Enter a valid email address."];
        return e;
    }

    /// <summary>Validates an uploaded logo by content (magic bytes / hardened SVG inspection), never by file name.</summary>
    public static (BrandingLogo? Logo, string? Error) ValidateLogo(byte[] data)
    {
        if (data.Length == 0) return (null, "The file is empty.");
        if (data.Length > MaxLogoBytes) return (null, "The logo must be 256 KB or smaller.");
        if (data.AsSpan().StartsWith(new byte[] { 0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A })) return (new BrandingLogo(data, "image/png"), null);
        if (data.AsSpan().StartsWith(new byte[] { 0xFF, 0xD8, 0xFF })) return (new BrandingLogo(data, "image/jpeg"), null);
        if (data.Length > 12 && Encoding.ASCII.GetString(data, 0, 4) == "RIFF" && Encoding.ASCII.GetString(data, 8, 4) == "WEBP") return (new BrandingLogo(data, "image/webp"), null);
        return SafeSvg(data) is { } err ? (null, err) : (new BrandingLogo(data, "image/svg+xml"), null);
    }

    // Allowlist validation (audit A-M8): only plain vector drawing elements and presentation attributes are accepted.
    private static readonly HashSet<string> AllowedSvgElements = new(StringComparer.Ordinal)
    {
        "svg", "g", "path", "rect", "circle", "ellipse", "line", "polyline", "polygon", "defs", "linearGradient", "radialGradient",
        "stop", "title", "desc", "clipPath", "mask", "text", "tspan", "symbol", "use",
    };

    private static readonly HashSet<string> AllowedSvgAttributes = new(StringComparer.Ordinal)
    {
        "id", "class", "viewBox", "width", "height", "x", "y", "x1", "y1", "x2", "y2", "cx", "cy", "r", "rx", "ry", "d", "points",
        "fill", "fill-opacity", "fill-rule", "clip-rule", "stroke", "stroke-width", "stroke-linecap", "stroke-linejoin", "stroke-opacity",
        "stroke-dasharray", "stroke-dashoffset", "stroke-miterlimit", "opacity", "transform", "gradientUnits", "gradientTransform",
        "offset", "stop-color", "stop-opacity", "fx", "fy", "spreadMethod", "clip-path", "mask", "font-family", "font-size", "font-weight",
        "text-anchor", "dominant-baseline", "letter-spacing", "preserveAspectRatio", "version", "role", "aria-label", "aria-hidden",
        "focusable", "href", "maskUnits", "maskContentUnits", "clipPathUnits", "patternUnits", "vector-effect", "shape-rendering",
    };

    private const string SvgNs = "http://www.w3.org/2000/svg";
    private const string XlinkNs = "http://www.w3.org/1999/xlink";

    /// <summary>Returns an error unless the document is a self-contained SVG made only of allowlisted elements and attributes.</summary>
    private static string? SafeSvg(byte[] data)
    {
        System.Xml.Linq.XDocument doc;
        try
        {
            using var reader = XmlReader.Create(new MemoryStream(data), new XmlReaderSettings
            {
                DtdProcessing = DtdProcessing.Prohibit, XmlResolver = null, MaxCharactersInDocument = MaxLogoBytes * 2,
                IgnoreComments = true, IgnoreProcessingInstructions = false,
            });
            doc = System.Xml.Linq.XDocument.Load(reader);
        }
        catch (XmlException)
        {
            return "Upload a PNG, JPEG, WebP or SVG image.";
        }
        if (doc.Root is null || doc.Root.Name != System.Xml.Linq.XName.Get("svg", SvgNs)) return "Upload a PNG, JPEG, WebP or SVG image.";
        if (doc.Nodes().OfType<System.Xml.Linq.XProcessingInstruction>().Any() || doc.Descendants().Any(e => e.Nodes().OfType<System.Xml.Linq.XProcessingInstruction>().Any()))
            return "Processing instructions are not allowed in SVG logos.";
        foreach (var el in doc.Root.DescendantsAndSelf())
        {
            if (el.Name.NamespaceName != SvgNs || !AllowedSvgElements.Contains(el.Name.LocalName))
                return $"SVG logos must not contain <{el.Name.LocalName}> elements.";
            foreach (var attr in el.Attributes())
            {
                if (attr.IsNamespaceDeclaration) continue;
                var ns = attr.Name.NamespaceName;
                var name = attr.Name.LocalName;
                var value = attr.Value.Trim();
                var isHref = name == "href" && (ns.Length == 0 || ns == XlinkNs);
                if (ns.Length > 0 && !isHref) return $"SVG logos must not use the attribute {attr.Name}.";
                if (!AllowedSvgAttributes.Contains(name)) return $"SVG logos must not use the attribute {name}.";
                if (isHref && !value.StartsWith('#')) return "SVG logos must not reference external resources.";
                if (value.Any(char.IsControl) || value.Contains('\\') || value.Contains("javascript:", StringComparison.OrdinalIgnoreCase)
                    || (value.Contains("url(", StringComparison.OrdinalIgnoreCase) && !Regex.IsMatch(value, "^url\\(#[A-Za-z0-9_-]+\\)$")))
                    return "SVG logos must not reference external resources.";
            }
        }
        return null;
    }

    // ---------------- theme generation (WCAG-aware) ----------------

    /// <summary>Builds CSS variable overrides; text colours on brand surfaces and links are derived to keep WCAG AA contrast.</summary>
    public static string BuildCss(BrandingSettings b)
    {
        var primary = Rgb.Parse(b.PrimaryColor);
        var brand = Rgb.Parse(b.BrandColor);
        var accent = Rgb.Parse(b.AccentColor);
        var white = new Rgb(255, 255, 255);
        var ink = new Rgb(11, 18, 32);
        var onPrimary = Rgb.Contrast(primary, white) >= Rgb.Contrast(primary, ink) ? white : ink;
        var onBrand = Rgb.Contrast(brand, white) >= Rgb.Contrast(brand, ink) ? white : ink;
        var onBrandMuted = onBrand.Mix(brand, 0.82);
        var link = primary;
        for (var i = 0; i < 20 && Rgb.Contrast(link, new Rgb(248, 250, 252)) < 4.5; i++) link = link.Mix(ink, 0.88); // darken until AA on the page background
        var hover = primary.Mix(onPrimary == white ? ink : white, 0.88);
        var darkPrimary = primary;
        var darkBg = new Rgb(11, 18, 32);
        for (var i = 0; i < 20 && Rgb.Contrast(darkPrimary, darkBg) < 4.5; i++) darkPrimary = darkPrimary.Mix(white, 0.88);
        var darkOnPrimary = Rgb.Contrast(darkPrimary, white) >= Rgb.Contrast(darkPrimary, ink) ? white : ink;
        var font = string.IsNullOrWhiteSpace(b.FontFamily) ? null : $"\"{b.FontFamily}\", ";

        var sb = new StringBuilder("/* Generated white-label theme. */\n:root {\n");
        void V(string name, string value) => sb.Append(CultureInfo.InvariantCulture, $"  {name}: {value};\n");
        V("--color-primary", primary.Hex); V("--color-primary-hover", hover.Hex); V("--color-primary-contrast", onPrimary.Hex);
        V("--color-link", link.Hex); V("--color-focus", primary.Hex);
        V("--color-brand-surface", brand.Hex); V("--color-on-brand", onBrand.Hex); V("--color-on-brand-muted", onBrandMuted.Hex);
        V("--color-nav-bg", brand.Hex); V("--color-nav-text", onBrandMuted.Hex); V("--color-nav-active", accent.Hex); V("--color-signal", accent.Hex);
        if (font is not null) V("--font-family", font + "system-ui, -apple-system, \"Segoe UI\", Roboto, sans-serif");
        sb.Append("}\n:root:not([data-theme=\"dark\"]) { ");
        sb.Append(CultureInfo.InvariantCulture, $"--color-brand: {brand.Hex}; }}\n");
        var dark = $"--color-primary: {darkPrimary.Hex}; --color-primary-hover: {darkPrimary.Mix(white, 0.85).Hex}; --color-primary-contrast: {darkOnPrimary.Hex}; --color-link: {darkPrimary.Hex}; --color-focus: {darkPrimary.Hex};";
        sb.Append(CultureInfo.InvariantCulture, $"@media (prefers-color-scheme: dark) {{ :root:not([data-theme=\"light\"]) {{ {dark} --color-brand: #e2e8f0; }} }}\n");
        sb.Append(CultureInfo.InvariantCulture, $":root[data-theme=\"dark\"] {{ {dark} --color-brand: #e2e8f0; }}\n");
        return sb.ToString();
    }

    private readonly record struct Rgb(int R, int G, int B)
    {
        public static Rgb Parse(string hex) => new(Convert.ToInt32(hex[1..3], 16), Convert.ToInt32(hex[3..5], 16), Convert.ToInt32(hex[5..7], 16));
        public string Hex => $"#{R:X2}{G:X2}{B:X2}";
        public Rgb Mix(Rgb other, double keep) => new((int)Math.Round(R * keep + other.R * (1 - keep)), (int)Math.Round(G * keep + other.G * (1 - keep)), (int)Math.Round(B * keep + other.B * (1 - keep)));
        private double Luminance()
        {
            static double C(int v) { var c = v / 255.0; return c <= 0.03928 ? c / 12.92 : Math.Pow((c + 0.055) / 1.055, 2.4); }
            return 0.2126 * C(R) + 0.7152 * C(G) + 0.0722 * C(B);
        }
        public static double Contrast(Rgb a, Rgb b)
        {
            var (l1, l2) = (a.Luminance(), b.Luminance());
            return (Math.Max(l1, l2) + 0.05) / (Math.Min(l1, l2) + 0.05);
        }
    }
}

public static class BrandingModule
{
    public static void AddBranding(IServiceCollection services) => services.AddSingleton<BrandingService>();

    public static void MapBranding(IEndpointRouteBuilder app)
    {
        app.MapGet("/branding.css", async (HttpContext ctx, BrandingService svc) =>
        {
            var s = await svc.GetAsync(ctx.RequestAborted);
            ctx.Response.Headers.CacheControl = "public, max-age=60";
            ctx.Response.Headers.ETag = $"\"{s.Version}\"";
            return Results.Text(s.Css, "text/css; charset=utf-8");
        }).AllowAnonymous();

        app.MapGet("/branding/logo", async (HttpContext ctx, BrandingService svc, IWebHostEnvironment env) =>
        {
            var logo = await svc.GetLogoAsync(ctx.RequestAborted);
            ctx.Response.Headers.CacheControl = "public, max-age=300";
            // Defence in depth for SVG: no script execution even when opened directly.
            ctx.Response.Headers.ContentSecurityPolicy = "default-src 'none'; img-src data:; style-src 'unsafe-inline'; sandbox";
            if (logo is null)
            {
                var file = env.WebRootFileProvider.GetFileInfo("img/logo.png");
                return Results.Stream(file.CreateReadStream(), "image/png");
            }
            return Results.File(logo.Content, logo.ContentType);
        }).AllowAnonymous();

        app.MapGet("/api/branding", async (HttpContext ctx, BrandingService svc) =>
        {
            var s = await svc.GetAsync(ctx.RequestAborted);
            ctx.Response.Headers.CacheControl = "public, max-age=60";
            return Results.Json(new
            {
                s.Settings.ProductName, s.Settings.Tagline, s.Settings.SignInText, s.Settings.SignInFooter, s.Settings.SecurityNotice,
                s.Settings.SupportUrl, s.Settings.SupportEmail, s.Settings.PrimaryColor, s.Settings.BrandColor, s.Settings.AccentColor,
                s.Settings.FontFamily, s.Settings.ShowPoweredBy, s.HasLogo, s.Version,
                logoUrl = "/branding/logo?v=" + s.Version,
                cssUrl = "/branding.css?v=" + s.Version,
            });
        }).AllowAnonymous();
    }
}
