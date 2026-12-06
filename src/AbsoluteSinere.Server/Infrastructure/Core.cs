using System.Buffers.Text;
using System.ComponentModel.DataAnnotations;
using System.Security.Cryptography;
using System.Text;
using AbsoluteSinere.Data;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;

namespace AbsoluteSinere.Infrastructure;

public sealed class SinereOptions
{
    public const string Section = "Sinere";

    /// <summary>Absolute HTTPS issuer URL without trailing slash, e.g. https://id.example.com.</summary>
    [Required, Url] public string Issuer { get; set; } = "";

    /// <summary>Base64 secret (>= 32 bytes) for HMAC verifiers of codes, tokens, client secrets and API keys. Rotating it invalidates all stored verifiers.</summary>
    [Required, MinLength(44)] public string Pepper { get; set; } = "";

    public int AccessTokenLifetimeSeconds { get; set; } = 600;
    public int IdTokenLifetimeSeconds { get; set; } = 300;
    public int AuthorizationCodeLifetimeSeconds { get; set; } = 60;
    public int RefreshTokenLifetimeSeconds { get; set; } = 30 * 24 * 3600;
    public int RefreshTokenIdleSeconds { get; set; } = 7 * 24 * 3600;
    public int SessionIdleSeconds { get; set; } = 2 * 3600;
    public int SessionAbsoluteSeconds { get; set; } = 12 * 3600;
    public int LoginTransactionLifetimeSeconds { get; set; } = 900;
    public int DeviceCodeLifetimeSeconds { get; set; } = 600;
    public int DeviceCodeIntervalSeconds { get; set; } = 5;
    public int QrChallengeLifetimeSeconds { get; set; } = 120;
    public int SamlClockSkewSeconds { get; set; } = 120;
    public int KeyLifetimeDays { get; set; } = 365;
    public int KeyRefreshSeconds { get; set; } = 60;
    public int ClientCacheSeconds { get; set; } = 30;
    public bool LocalLoginEnabled { get; set; } = true;
    public int LocalLoginMaxFailures { get; set; } = 5;
    public int LocalLoginLockoutSeconds { get; set; } = 900;
    /// <summary>Account-wide failure threshold across all sources (distributed guessing). Per-source throttling uses LocalLoginMaxFailures.</summary>
    public int LocalLoginGlobalMaxFailures { get; set; } = 50;
    public int AuditRetentionDays { get; set; } = 365;
    /// <summary>NIST SP 800-63B style: length over composition rules. Applies to every password a local user chooses.</summary>
    public int PasswordMinLength { get; set; } = 12;
    public int InviteLifetimeHours { get; set; } = 72;
    public int PasswordResetLifetimeMinutes { get; set; } = 60;
    public int UserImportMaxRows { get; set; } = 1000;
    /// <summary>Shows "Forgot password?" on the sign-in page when email is configured.</summary>
    public bool SelfServicePasswordReset { get; set; } = true;
    /// <summary>Lax supports top-level redirect flows; None is only needed for iframe silent auth (not recommended, SI-06).</summary>
    public SameSiteMode SessionCookieSameSite { get; set; } = SameSiteMode.Lax;

    public string IssuerUri(string path) => Issuer.TrimEnd('/') + path;
}

/// <summary>Verifier and random-token helpers built only on .NET cryptographic primitives.</summary>
public sealed class SecretHasher
{
    private readonly byte[] _pepper;

    public SecretHasher(IOptions<SinereOptions> options)
    {
        _pepper = Convert.FromBase64String(options.Value.Pepper);
        if (_pepper.Length < 32) throw new InvalidOperationException("Sinere:Pepper must decode to at least 32 bytes.");
    }

    /// <summary>Purpose-separated HMAC-SHA256 verifier (64 hex chars). Only for high-entropy secrets.</summary>
    public string Verifier(string purpose, string value)
    {
        Span<byte> mac = stackalloc byte[32];
        HMACSHA256.HashData(_pepper, Encoding.UTF8.GetBytes(purpose + "\u001f" + value), mac);
        return Convert.ToHexString(mac);
    }

    public bool Verify(string purpose, string value, string verifier) =>
        CryptographicOperations.FixedTimeEquals(Encoding.ASCII.GetBytes(Verifier(purpose, value)), Encoding.ASCII.GetBytes(verifier));

    public static string NewToken(int bytes = 32) => Base64Url.EncodeToString(RandomNumberGenerator.GetBytes(bytes));

    public static string Sha256Base64Url(string ascii) => Base64Url.EncodeToString(SHA256.HashData(Encoding.ASCII.GetBytes(ascii)));

    public static string RandomString(string charset, int length)
    {
        var chars = new char[length];
        for (var i = 0; i < length; i++) chars[i] = charset[RandomNumberGenerator.GetInt32(charset.Length)];
        return new string(chars);
    }

    public static bool FixedTimeEquals(string a, string b) =>
        CryptographicOperations.FixedTimeEquals(Encoding.UTF8.GetBytes(a), Encoding.UTF8.GetBytes(b));
}

public static class Purposes
{
    public const string ClientSecret = "client_secret";
    public const string AuthorizationCode = "authorization_code";
    public const string RefreshToken = "refresh_token";
    public const string DeviceCode = "device_code";
    public const string UserToken = "user_token";
    public const string UserCode = "user_code";
    public const string ApiKey = "api_key";
    public const string QrReference = "qr_reference";
    public const string QrBinding = "qr_binding";
}

public static class HttpContextExtensions
{
    public static string? ClientIp(this HttpContext ctx) => ctx.Connection.RemoteIpAddress?.ToString();

    /// <summary>Rate-limit / throttling partition: IPv4 address, or the IPv6 /64 network (A-L14).</summary>
    public static string ClientPartition(this HttpContext ctx)
    {
        var ip = ctx.Connection.RemoteIpAddress;
        if (ip is null) return "unknown";
        if (ip.IsIPv4MappedToIPv6) ip = ip.MapToIPv4();
        if (ip.AddressFamily != System.Net.Sockets.AddressFamily.InterNetworkV6) return ip.ToString();
        var b = ip.GetAddressBytes();
        return Convert.ToHexString(b, 0, 8) + "::/64";
    }

    public static string? UserAgentSummary(this HttpContext ctx)
    {
        var ua = ctx.Request.Headers.UserAgent.ToString();
        return string.IsNullOrEmpty(ua) ? null : ua.Length > 300 ? ua[..300] : ua;
    }

    public static void NoStore(this HttpResponse response)
    {
        response.Headers.CacheControl = "no-store";
        response.Headers.Pragma = "no-cache";
    }
}

/// <summary>Atomic replay prevention backed by a primary-key insert (safe across instances).</summary>
public sealed class ReplayCache(SinereDbContext db)
{
    /// <returns>true when newly recorded; false when already present (replay).</returns>
    public async Task<bool> TryAddAsync(string key, DateTimeOffset expiresAt, CancellationToken ct)
    {
        if (key.Length > 400) key = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(key)));
        try
        {
            var affected = await db.Database.ExecuteSqlInterpolatedAsync(
                $"INSERT INTO [sinere].[ReplayCache] ([Key],[ExpiresAt]) VALUES ({key},{expiresAt})", ct);
            return affected == 1;
        }
        catch (Microsoft.Data.SqlClient.SqlException ex) when (ex.Number is 2627 or 2601)
        {
            return false;
        }
    }
}

public static class SpaceList
{
    private static readonly char[] Ws = [' ', '\n', '\r', '\t'];

    public static string[] Split(string? value) =>
        string.IsNullOrWhiteSpace(value) ? [] : value.Split(Ws, StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries).Distinct(StringComparer.Ordinal).ToArray();

    public static string Join(IEnumerable<string> values) => string.Join(' ', values.Distinct(StringComparer.Ordinal));

    public static string[] Lines(string? value) =>
        string.IsNullOrWhiteSpace(value) ? [] : value.Split(['\n', '\r'], StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries).Distinct(StringComparer.Ordinal).ToArray();
}

public static class DbTransactions
{
    /// <summary>Runs <paramref name="operation"/> in a transaction that is compatible with the SQL Server retrying execution strategy.</summary>
    public static Task<T> InTransactionAsync<T>(this SinereDbContext db, Func<CancellationToken, Task<T>> operation, CancellationToken ct) =>
        db.Database.CreateExecutionStrategy().ExecuteAsync(async () =>
        {
            db.ChangeTracker.Clear();
            await using var tx = await db.Database.BeginTransactionAsync(ct);
            var result = await operation(ct);
            await tx.CommitAsync(ct);
            return result;
        });
}
