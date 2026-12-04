using System.Collections.Frozen;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using AbsoluteSinere.Data;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Caching.Memory;

namespace AbsoluteSinere.Protocols.Saml;

/// <summary>Registered HTTP-POST AssertionConsumerService endpoint.</summary>
public sealed record SamlAcs(int Index, string Url, bool IsDefault);

/// <summary>Attribute release rule: internal claim -> SAML attribute name (allowlist, SA-12).</summary>
public sealed record SamlAttributeRule(string Claim, string Name);

/// <summary>Immutable, validated view of a <see cref="SamlServiceProvider"/> row. Also hosts JSON column helpers for the admin API.</summary>
public sealed class SamlSpConfig
{
    private static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web);

    public static readonly FrozenSet<string> ReleasableClaims =
        new[] { "email", "name", "given_name", "family_name", "username", "roles", "permissions", "sub" }.ToFrozenSet(StringComparer.Ordinal);

    public required Guid Id { get; init; }
    public required Guid ApplicationId { get; init; }
    public required string ApplicationName { get; init; }
    public required string EntityId { get; init; }
    public required string DisplayName { get; init; }
    /// <summary>SP and its application are both Active.</summary>
    public required bool Enabled { get; init; }
    public required IReadOnlyList<SamlAcs> AcsEndpoints { get; init; }
    public required IReadOnlyList<X509Certificate2> SigningCertificates { get; init; }
    public required bool RequireSignedAuthnRequests { get; init; }
    public required bool SignAssertion { get; init; }
    public required bool SignResponse { get; init; }
    public required string NameIdFormat { get; init; }
    public required IReadOnlyList<SamlAttributeRule> AttributeRelease { get; init; }
    public required bool IncludeRoles { get; init; }
    /// <summary>Clamped to 30..3600 seconds (SA-14).</summary>
    public required int AssertionLifetimeSeconds { get; init; }

    /// <summary>Exact (ordinal) URL or index match against registered endpoints only (SA-04); null when neither matches.</summary>
    public SamlAcs? ResolveAcs(string? url, int? index)
    {
        if (url is not null) return AcsEndpoints.FirstOrDefault(a => string.Equals(a.Url, url, StringComparison.Ordinal));
        if (index is not null) return AcsEndpoints.FirstOrDefault(a => a.Index == index);
        return AcsEndpoints.FirstOrDefault(a => a.IsDefault) ?? AcsEndpoints.FirstOrDefault();
    }

    public static SamlSpConfig From(SamlServiceProvider sp)
    {
        var certs = ParseSigningCertificates(sp.SigningCertificates).Select(b => X509CertificateLoader.LoadCertificate(Convert.FromBase64String(b))).ToList();
        return new SamlSpConfig
        {
            Id = sp.Id,
            ApplicationId = sp.ApplicationId,
            ApplicationName = sp.Application?.Name ?? sp.DisplayName,
            EntityId = sp.EntityId,
            DisplayName = sp.DisplayName,
            Enabled = sp.Status == EntityStatus.Active && sp.Application?.Status == EntityStatus.Active,
            AcsEndpoints = ParseAcsEndpoints(sp.AcsEndpoints),
            SigningCertificates = certs,
            RequireSignedAuthnRequests = sp.RequireSignedAuthnRequests,
            SignAssertion = sp.SignAssertion,
            SignResponse = sp.SignResponse,
            NameIdFormat = sp.NameIdFormat,
            AttributeRelease = ParseAttributeRelease(sp.AttributeRelease),
            IncludeRoles = sp.IncludeRoles,
            AssertionLifetimeSeconds = Math.Clamp(sp.AssertionLifetimeSeconds, 30, 3600),
        };
    }

    /// <summary>Parses and validates the AcsEndpoints JSON column. Throws <see cref="FormatException"/> on invalid content.</summary>
    public static IReadOnlyList<SamlAcs> ParseAcsEndpoints(string? json)
    {
        var list = Deserialize<List<SamlAcs>>(json, "AcsEndpoints");
        foreach (var a in list)
        {
            if (a.Index is < 0 or > 65535) throw new FormatException("ACS index must be 0..65535.");
            if (!IsAllowedAcsUrl(a.Url)) throw new FormatException("ACS URL must be an absolute https URL (http only for localhost).");
        }
        if (list.Select(a => a.Index).Distinct().Count() != list.Count) throw new FormatException("ACS indexes must be unique.");
        if (list.Count(a => a.IsDefault) > 1) throw new FormatException("At most one ACS may be the default.");
        return list;
    }

    /// <summary>Parses the SigningCertificates JSON column (base64 DER) and checks each is an RSA X.509 certificate.</summary>
    public static IReadOnlyList<string> ParseSigningCertificates(string? json)
    {
        var list = Deserialize<List<string>>(json, "SigningCertificates");
        for (var i = 0; i < list.Count; i++)
        {
            var b64 = string.Concat(list[i].Where(c => !char.IsWhiteSpace(c)));
            X509Certificate2 cert;
            try
            {
                cert = X509CertificateLoader.LoadCertificate(Convert.FromBase64String(b64));
            }
            catch (Exception ex) when (ex is CryptographicException or FormatException)
            {
                throw new FormatException("Invalid signing certificate.");
            }
            using (cert)
            {
                using var rsa = cert.GetRSAPublicKey() ?? throw new FormatException("Signing certificates must contain an RSA key.");
                if (rsa.KeySize < 2048) throw new FormatException("Signing certificate RSA keys must be at least 2048 bits.");
            }
            list[i] = b64;
        }
        return list;
    }

    /// <summary>Parses AttributeRelease rules; only allowlisted claims with non-empty names are accepted.</summary>
    public static IReadOnlyList<SamlAttributeRule> ParseAttributeRelease(string? json)
    {
        var list = Deserialize<List<SamlAttributeRule>>(json, "AttributeRelease");
        foreach (var r in list)
        {
            if (r.Claim is null || !ReleasableClaims.Contains(r.Claim)) throw new FormatException("Unsupported attribute release claim.");
            if (string.IsNullOrWhiteSpace(r.Name) || r.Name.Length > 256) throw new FormatException("Attribute name is required (max 256 chars).");
        }
        if (list.Select(r => r.Name).Distinct(StringComparer.Ordinal).Count() != list.Count) throw new FormatException("Attribute names must be unique.");
        return list;
    }

    public static string Serialize<T>(T value) => JsonSerializer.Serialize(value, Json);

    public static bool IsAllowedAcsUrl(string? url) =>
        url is not null && !url.Any(c => char.IsControl(c) || char.IsWhiteSpace(c))
        && Uri.TryCreate(url, UriKind.Absolute, out var u) && string.IsNullOrEmpty(u.UserInfo) && string.IsNullOrEmpty(u.Fragment)
        && (u.Scheme == Uri.UriSchemeHttps || (u.Scheme == Uri.UriSchemeHttp && u.IsLoopback));

    private static T Deserialize<T>(string? json, string column) where T : new()
    {
        if (string.IsNullOrWhiteSpace(json)) return new T();
        try
        {
            return JsonSerializer.Deserialize<T>(json, Json) ?? new T();
        }
        catch (JsonException)
        {
            throw new FormatException($"{column} is not valid JSON.");
        }
    }

}

/// <summary>Hot-path SP configuration cache (30 s). Admin writes must call <see cref="InvalidateSp"/>.</summary>
public sealed class SamlSpStore(IDbContextFactory<SinereDbContext> factory, IMemoryCache cache, ILogger<SamlSpStore> logger)
{
    private static readonly TimeSpan Ttl = TimeSpan.FromSeconds(30);
    private static string Key(string entityId) => "saml-sp:" + entityId;

    public static void InvalidateSp(IMemoryCache cache, string entityId) => cache.Remove(Key(entityId));

    public async Task<SamlSpConfig?> FindAsync(string? entityId, bool bypassCache, CancellationToken ct)
    {
        if (string.IsNullOrEmpty(entityId) || entityId.Length > 400) return null;
        if (!bypassCache && cache.TryGetValue(Key(entityId), out SamlSpConfig? cached)) return cached;

        await using var db = await factory.CreateDbContextAsync(ct);
        var row = await db.SamlServiceProviders.AsNoTracking().Include(x => x.Application).FirstOrDefaultAsync(x => x.EntityId == entityId, ct);
        SamlSpConfig? config = null;
        if (row is not null)
        {
            try
            {
                config = SamlSpConfig.From(row);
            }
            catch (FormatException ex)
            {
                // Misconfigured SPs are treated as unknown (fail closed).
                logger.LogWarning("SAML SP {EntityId} has invalid configuration: {Message}", entityId, ex.Message);
            }
        }
        if (config is not null) cache.Set(Key(entityId), config, Ttl); // misses are not cached (A-L13)
        return config;
    }
}
