using System.Text;
using AbsoluteSinere.Data;
using AbsoluteSinere.Infrastructure;

namespace AbsoluteSinere.Protocols.Oidc;

public sealed record ClientAuthResult(ClientInfo? Client, string? Error, string? Description, bool UsedBasic)
{
    public bool Succeeded => Client is not null && Error is null;
}

/// <summary>RFC 6749 section 2.3 client authentication: client_secret_basic, client_secret_post, or none (public clients).</summary>
public sealed class ClientAuthenticator(ClientStore clients, SecretHasher hasher, AuditLog audit)
{
    public async Task<ClientAuthResult> AuthenticateAsync(HttpContext ctx, IFormCollection form, CancellationToken ct)
    {
        string? clientId = null, secret = null;
        var usedBasic = false;
        var header = ctx.Request.Headers.Authorization.ToString();
        if (header.StartsWith("Basic ", StringComparison.OrdinalIgnoreCase))
        {
            usedBasic = true;
            try
            {
                var decoded = Encoding.UTF8.GetString(Convert.FromBase64String(header[6..].Trim()));
                var idx = decoded.IndexOf(':');
                if (idx <= 0) return Fail("Malformed Basic credentials.", true);
                clientId = FormDecode(decoded[..idx]);
                secret = FormDecode(decoded[(idx + 1)..]);
            }
            catch (FormatException)
            {
                return Fail("Malformed Basic credentials.", true);
            }
            if (form.ContainsKey("client_secret"))
                return new ClientAuthResult(null, OAuthErrors.InvalidRequest, "Multiple client authentication methods are not allowed.", true);
            if (form.TryGetValue("client_id", out var bodyId) && bodyId.ToString() != clientId)
                return new ClientAuthResult(null, OAuthErrors.InvalidRequest, "client_id mismatch.", true);
        }
        else
        {
            if (form["client_id"].Count > 1 || form["client_secret"].Count > 1)
                return new ClientAuthResult(null, OAuthErrors.InvalidRequest, "Duplicate parameters.", false);
            clientId = form["client_id"].ToString();
            secret = form.TryGetValue("client_secret", out var s) ? s.ToString() : null;
        }

        if (string.IsNullOrEmpty(clientId)) return Fail("Client authentication is required.", usedBasic);
        var client = await clients.FindAsync(clientId, ct);
        if (client is null || !client.Enabled) return Fail("Unknown or disabled client.", usedBasic, clientId);

        if (client.ClientType == ClientType.Public)
        {
            if (!string.IsNullOrEmpty(secret)) return Fail("Public clients must not present a secret.", usedBasic, clientId);
            return new ClientAuthResult(client, null, null, usedBasic);
        }

        if (string.IsNullOrEmpty(secret) || secret.Length > 512) return Fail("Client authentication failed.", usedBasic, clientId);
        var now = DateTimeOffset.UtcNow;
        var verifier = hasher.Verifier(Purposes.ClientSecret, secret);
        var ok = false;
        foreach (var s in client.Secrets)
        {
            if (s.RevokedAt is not null || (s.ExpiresAt is { } exp && exp <= now)) continue;
            ok |= SecretHasher.FixedTimeEquals(s.Verifier, verifier);
        }
        return ok ? new ClientAuthResult(client, null, null, usedBasic) : Fail("Client authentication failed.", usedBasic, clientId);
    }

    private ClientAuthResult Fail(string description, bool basic, string? clientId = null)
    {
        audit.Write(AuditEvents.TokenRequestFailed, "failure", targetType: "client", targetId: clientId, clientId: clientId, details: new { reason = "invalid_client" });
        return new ClientAuthResult(null, OAuthErrors.InvalidClient, description, basic);
    }

    private static string FormDecode(string value) => Uri.UnescapeDataString(value.Replace('+', ' '));
}
