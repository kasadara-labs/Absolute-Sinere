using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using Microsoft.IdentityModel.Tokens;

namespace AbsoluteSinere.Infrastructure;

public sealed record EncryptionKeyInfo(string Kty, string? Kid, int KeySize, string Thumbprint);

/// <summary>
/// Parses RSA public keys supplied for token encryption (JWE) as JWK JSON, PEM "PUBLIC KEY"/"RSA PUBLIC KEY",
/// or an X.509 certificate (PEM or base64 DER), and normalises them to a public JWK.
/// </summary>
public static class EncryptionKeys
{
    public const string KeyManagement = SecurityAlgorithms.RsaOAEP;              // RSA-OAEP
    public const string ContentEncryption = SecurityAlgorithms.Aes256CbcHmacSha512; // A256CBC-HS512

    public static (string? Jwk, string? Error) Normalize(string input)
    {
        var text = input.Trim();
        if (text.Length > 16_000) return (null, "The key is too large.");
        RSA? rsa = null;
        string? kid = null;
        try
        {
            if (text.StartsWith('{'))
            {
                var jwk = new JsonWebKey(text);
                if (jwk.Kty != "RSA" || string.IsNullOrEmpty(jwk.N) || string.IsNullOrEmpty(jwk.E)) return (null, "Use an RSA public key (JWK with kty, n and e).");
                if (jwk.HasPrivateKey) return (null, "Never upload private key material. Provide the public key only.");
                rsa = RSA.Create();
                rsa.ImportParameters(new RSAParameters { Modulus = Base64UrlEncoder.DecodeBytes(jwk.N), Exponent = Base64UrlEncoder.DecodeBytes(jwk.E) });
                kid = jwk.Kid;
            }
            else if (text.Contains("PRIVATE KEY", StringComparison.Ordinal))
            {
                return (null, "Never upload private key material. Provide the public key or certificate only.");
            }
            else if (text.StartsWith("-----BEGIN CERTIFICATE-----", StringComparison.Ordinal) || !text.StartsWith("-----", StringComparison.Ordinal))
            {
                using var cert = text.StartsWith("-----", StringComparison.Ordinal)
                    ? X509Certificate2.CreateFromPem(text)
                    : X509CertificateLoader.LoadCertificate(Convert.FromBase64String(string.Concat(text.Where(c => !char.IsWhiteSpace(c)))));
                rsa = cert.GetRSAPublicKey();
                if (rsa is null) return (null, "The certificate does not contain an RSA key.");
            }
            else
            {
                rsa = RSA.Create();
                rsa.ImportFromPem(text);
            }

            if (rsa.KeySize < 2048) return (null, "RSA keys must be at least 2048 bits.");
            var p = rsa.ExportParameters(false);
            var n = Base64UrlEncoder.Encode(p.Modulus!);
            var e = Base64UrlEncoder.Encode(p.Exponent!);
            kid ??= Thumbprint(n, e)[..16];
            return (JsonSerializer.Serialize(new Dictionary<string, string> { ["kty"] = "RSA", ["use"] = "enc", ["alg"] = KeyManagement, ["kid"] = kid, ["n"] = n, ["e"] = e }), null);
        }
        catch (Exception ex) when (ex is FormatException or CryptographicException or ArgumentException or JsonException)
        {
            return (null, "Provide an RSA public key as JWK JSON, PEM public key, or X.509 certificate.");
        }
        finally
        {
            rsa?.Dispose();
        }
    }

    /// <summary>Loads a stored (normalised) JWK as a security key; null when absent or invalid.</summary>
    public static RsaSecurityKey? Load(string? jwkJson)
    {
        if (string.IsNullOrWhiteSpace(jwkJson)) return null;
        try
        {
            var jwk = new JsonWebKey(jwkJson);
            if (jwk.Kty != "RSA" || jwk.HasPrivateKey) return null;
            var rsa = RSA.Create();
            rsa.ImportParameters(new RSAParameters { Modulus = Base64UrlEncoder.DecodeBytes(jwk.N), Exponent = Base64UrlEncoder.DecodeBytes(jwk.E) });
            return new RsaSecurityKey(rsa) { KeyId = jwk.Kid };
        }
        catch (Exception ex) when (ex is FormatException or CryptographicException or ArgumentException)
        {
            return null;
        }
    }

    public static EncryptionKeyInfo? Info(string? jwkJson)
    {
        if (string.IsNullOrWhiteSpace(jwkJson)) return null;
        try
        {
            var jwk = new JsonWebKey(jwkJson);
            return new EncryptionKeyInfo(jwk.Kty, jwk.Kid, Base64UrlEncoder.DecodeBytes(jwk.N).Length * 8, Thumbprint(jwk.N, jwk.E));
        }
        catch (Exception ex) when (ex is FormatException or ArgumentException)
        {
            return null;
        }
    }

    /// <summary>RFC 7638 JWK thumbprint (SHA-256, base64url).</summary>
    private static string Thumbprint(string n, string e) =>
        Base64UrlEncoder.Encode(SHA256.HashData(System.Text.Encoding.UTF8.GetBytes($"{{\"e\":\"{e}\",\"kty\":\"RSA\",\"n\":\"{n}\"}}")));
}
