using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using AbsoluteSinere.Data;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;
using Microsoft.IdentityModel.Tokens;

namespace AbsoluteSinere.Infrastructure;

public sealed record PublishedKey(string Kid, KeyUse Use, KeyStatus Status, RsaSecurityKey Key, X509Certificate2? Certificate, DateTimeOffset ExpiresAt, DateTimeOffset CreatedAt);

public sealed class KeySnapshot
{
    public required SigningCredentials Signing { get; init; }
    public required X509Certificate2 SamlCertificate { get; init; }
    /// <summary>Pending + Active + Retiring JWT signing keys (validation and JWKS).</summary>
    public required IReadOnlyList<SecurityKey> ValidationKeys { get; init; }
    public required IReadOnlyList<PublishedKey> Published { get; init; }
    public required string JwksJson { get; init; }
    public required string Version { get; init; }
}

/// <summary>
/// Owns signing-key material. Private keys are stored encrypted with ASP.NET Core Data Protection
/// and cached in memory; the cache refreshes periodically so multi-instance rotations converge.
/// </summary>
public sealed class KeyStore(IDbContextFactory<SinereDbContext> factory, IDataProtectionProvider dp, IOptions<SinereOptions> options, ILogger<KeyStore> logger)
{
    private readonly IDataProtector _protector = dp.CreateProtector("AbsoluteSinere.SigningKeys.v1");
    private readonly SemaphoreSlim _lock = new(1, 1);
    private volatile KeySnapshot? _snapshot;

    public KeySnapshot Current
    {
        get
        {
            // Refreshed by KeyRefreshService and after every lifecycle change; loaded at startup by EnsureKeysAsync.
            var s = _snapshot;
            if (s is not null) return s;
            RefreshAsync(CancellationToken.None).GetAwaiter().GetResult();
            return _snapshot!;
        }
    }

    public async Task EnsureKeysAsync(CancellationToken ct)
    {
        await using var db = await factory.CreateDbContextAsync(ct);
        foreach (var use in new[] { KeyUse.Signing, KeyUse.Saml })
        {
            if (!await db.SigningKeys.AnyAsync(k => k.Use == use && k.Status == KeyStatus.Active, ct))
            {
                var key = CreateKey(use);
                key.Status = KeyStatus.Active;
                key.ActivatedAt = DateTimeOffset.UtcNow;
                db.SigningKeys.Add(key);
                logger.LogInformation("Generated initial {Use} key {Kid}", use, key.Kid);
            }
        }
        try
        {
            await db.SaveChangesAsync(ct);
        }
        catch (DbUpdateException)
        {
            // Another instance initialised the same key use concurrently (unique filtered index on active keys): use theirs.
            logger.LogInformation("Initial key creation raced with another instance; using the existing active key");
        }
        await RefreshAsync(ct);
    }

    public async Task RefreshAsync(CancellationToken ct)
    {
        await _lock.WaitAsync(ct);
        try
        {
            await using var db = await factory.CreateDbContextAsync(ct);
            var rows = await db.SigningKeys.AsNoTracking()
                .Where(k => k.Status != KeyStatus.Retired)
                .OrderByDescending(k => k.ActivatedAt ?? k.CreatedAt)
                .ToListAsync(ct);
            var version = string.Join(',', rows.Select(r => r.Kid + ":" + r.Status));
            foreach (var expired in rows.Where(r => r.Status == KeyStatus.Active && r.ExpiresAt <= DateTimeOffset.UtcNow.AddDays(30)))
                logger.LogWarning("{Use} key {Kid} expires {ExpiresAt:u}; create and activate a replacement", expired.Use, expired.Kid, expired.ExpiresAt);
            // A-L19: rebuilding decrypts private keys and allocates native handles - only do it when the key set changed.
            if (_snapshot is not null && _snapshot.Version == version) return;
            var previous = _snapshot;
            _snapshot = Build(rows);
            if (previous is not null) _ = Task.Delay(TimeSpan.FromMinutes(2)).ContinueWith(_ => Dispose(previous), TaskScheduler.Default);
        }
        finally
        {
            _lock.Release();
        }
    }

    private static void Dispose(KeySnapshot snapshot)
    {
        foreach (var p in snapshot.Published)
        {
            p.Key.Rsa?.Dispose();
            p.Certificate?.Dispose();
        }
    }

    private KeySnapshot Build(List<SigningKey> rows)
    {
        var published = new List<PublishedKey>();
        SigningCredentials? signing = null;
        X509Certificate2? samlCert = null;

        foreach (var row in rows)
        {
            var rsa = RSA.Create();
            if (row.Status == KeyStatus.Active)
                rsa.ImportFromPem(_protector.Unprotect(row.PrivateKeyProtected));
            else
                rsa.ImportFromPem(row.PublicKeyPem);
            var sk = new RsaSecurityKey(rsa) { KeyId = row.Kid };
            X509Certificate2? cert = null;
            if (row.CertificateDer is not null)
            {
                cert = X509CertificateLoader.LoadCertificate(Convert.FromBase64String(row.CertificateDer));
                if (row.Status == KeyStatus.Active) cert = cert.CopyWithPrivateKey(rsa);
            }
            published.Add(new PublishedKey(row.Kid, row.Use, row.Status, sk, cert, row.ExpiresAt, row.CreatedAt));

            if (row.Status == KeyStatus.Active && row.Use == KeyUse.Signing && signing is null)
                signing = new SigningCredentials(sk, SecurityAlgorithms.RsaSha256);
            if (row.Status == KeyStatus.Active && row.Use == KeyUse.Saml && samlCert is null)
                samlCert = cert;
        }

        if (signing is null || samlCert is null)
            throw new InvalidOperationException("No active signing/SAML key. Run key initialization (EnsureKeysAsync).");

        var jwtKeys = published.Where(p => p.Use == KeyUse.Signing).ToList();
        return new KeySnapshot
        {
            Signing = signing,
            SamlCertificate = samlCert,
            ValidationKeys = jwtKeys.Select(p => (SecurityKey)p.Key).ToList(),
            Published = published,
            JwksJson = BuildJwks(jwtKeys),
            Version = string.Join(',', published.Select(p => p.Kid + ":" + p.Status)),
        };
    }

    private static string BuildJwks(IEnumerable<PublishedKey> keys)
    {
        var list = keys.Select(k =>
        {
            var p = k.Key.Rsa.ExportParameters(false);
            return new Dictionary<string, string>
            {
                ["kty"] = "RSA",
                ["use"] = "sig",
                ["alg"] = "RS256",
                ["kid"] = k.Kid,
                ["n"] = Base64UrlEncoder.Encode(p.Modulus!),
                ["e"] = Base64UrlEncoder.Encode(p.Exponent!),
            };
        });
        return JsonSerializer.Serialize(new { keys = list });
    }

    public SigningKey CreateKey(KeyUse use)
    {
        using var rsa = RSA.Create(3072);
        var now = DateTimeOffset.UtcNow;
        var expires = now.AddDays(options.Value.KeyLifetimeDays);
        var kid = Base64UrlEncoder.Encode(RandomNumberGenerator.GetBytes(12));
        string? certDer = null;
        if (use == KeyUse.Saml)
        {
            var req = new CertificateRequest($"CN=SAML Signing {kid}", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
            req.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, true));
            using var cert = req.CreateSelfSigned(now.AddMinutes(-5), expires);
            certDer = Convert.ToBase64String(cert.Export(X509ContentType.Cert));
        }
        return new SigningKey
        {
            Kid = kid,
            Use = use,
            Algorithm = "RS256",
            Status = KeyStatus.Pending,
            PrivateKeyProtected = _protector.Protect(rsa.ExportPkcs8PrivateKeyPem()),
            PublicKeyPem = rsa.ExportSubjectPublicKeyInfoPem(),
            CertificateDer = certDer,
            ExpiresAt = expires,
        };
    }

    /// <summary>Promote a pending key: the previous active key of that use becomes Retiring (still published for validation).</summary>
    public async Task ActivateAsync(Guid id, CancellationToken ct)
    {
        await using var db = await factory.CreateDbContextAsync(ct);
        await db.InTransactionAsync(async c =>
        {
            var key = await db.SigningKeys.SingleAsync(k => k.Id == id, c);
            if (key.Status != KeyStatus.Pending) throw new InvalidOperationException("Only pending keys can be activated.");
            await db.SigningKeys.Where(k => k.Use == key.Use && k.Status == KeyStatus.Active)
                .ExecuteUpdateAsync(x => x.SetProperty(k => k.Status, KeyStatus.Retiring), c);
            key.Status = KeyStatus.Active;
            key.ActivatedAt = DateTimeOffset.UtcNow;
            await db.SaveChangesAsync(c);
            return true;
        }, ct);
        await RefreshAsync(ct);
    }

    public async Task RetireAsync(Guid id, CancellationToken ct)
    {
        await using var db = await factory.CreateDbContextAsync(ct);
        var key = await db.SigningKeys.SingleAsync(k => k.Id == id, ct);
        if (key.Status == KeyStatus.Active) throw new InvalidOperationException("Activate a replacement before retiring the active key.");
        key.Status = KeyStatus.Retired;
        key.RetiredAt = DateTimeOffset.UtcNow;
        await db.SaveChangesAsync(ct);
        await RefreshAsync(ct);
    }

    public async Task<SigningKey> CreatePendingAsync(KeyUse use, CancellationToken ct)
    {
        if (use == KeyUse.Encryption) throw new InvalidOperationException("Server encryption keys are not used in V1.");
        await using var db = await factory.CreateDbContextAsync(ct);
        var key = CreateKey(use);
        db.SigningKeys.Add(key);
        await db.SaveChangesAsync(ct);
        await RefreshAsync(ct);
        return key;
    }
}

public sealed class KeyRefreshService(KeyStore store, IOptions<SinereOptions> options, ILogger<KeyRefreshService> logger) : BackgroundService
{
    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        using var timer = new PeriodicTimer(TimeSpan.FromSeconds(Math.Max(10, options.Value.KeyRefreshSeconds)));
        while (await timer.WaitForNextTickAsync(stoppingToken))
        {
            try { await store.RefreshAsync(stoppingToken); }
            catch (Exception ex) when (ex is not OperationCanceledException) { logger.LogError(ex, "Key refresh failed"); }
        }
    }
}
