using System.Globalization;
using System.IO.Compression;
using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Encodings.Web;
using System.Xml;
using AbsoluteSinere.Infrastructure;
using Microsoft.Extensions.Options;

namespace AbsoluteSinere.Protocols.Saml;

/// <summary>
/// SP-initiated Web Browser SSO: HTTP-Redirect inbound AuthnRequest, HTTP-POST outbound Response
/// (SAML Profiles section 4.1, Bindings section 3.4/section 3.5; requirements SA-01..07, SA-13/14, SW-01..08).
/// </summary>
public sealed class SamlSsoHandler(
    SamlSpStore spStore, SessionService sessions, LoginTransactionService transactions, ReplayCache replay,
    SamlResponseIssuer issuer, AuditLog audit, IOptions<SinereOptions> options)
{
    public const int MaxQueryLength = 16 * 1024;
    public const int MaxInflatedBytes = 64 * 1024;
    public const int MaxRelayStateBytes = 80;
    public static readonly TimeSpan MaxRequestAge = TimeSpan.FromMinutes(5);
    private const string DeflateEncoding = "urn:oasis:names:tc:SAML:2.0:bindings:URL-Encoding:DEFLATE";

    public async Task<IResult> SsoAsync(HttpContext ctx)
    {
        var ct = ctx.RequestAborted;
        ctx.Response.NoStore();
        var o = options.Value;

        var rawQuery = ctx.Request.QueryString.Value ?? "";
        if (rawQuery.Length > MaxQueryLength) return Reject(ctx, null, "request_too_large");
        if (!TryParseQuery(rawQuery, out var q)) return Reject(ctx, null, "malformed_query");
        if (!q.TryGetValue("SAMLRequest", out var samlRequest) || samlRequest.Value.Length == 0) return Reject(ctx, null, "missing_saml_request");
        if (q.TryGetValue("SAMLEncoding", out var encoding) && encoding.Value != DeflateEncoding) return Reject(ctx, null, "unsupported_encoding");

        string? relayState = q.TryGetValue("RelayState", out var rs) && rs.Value.Length > 0 ? rs.Value : null;
        if (relayState is not null && Encoding.UTF8.GetByteCount(relayState) > MaxRelayStateBytes) return Reject(ctx, null, "relay_state_too_long");

        XmlDocument doc;
        try
        {
            doc = SamlXml.LoadSecure(Inflate(samlRequest.Value), MaxInflatedBytes, strict: true);
        }
        catch (SamlXmlException ex) { return Reject(ctx, null, ex.Message); }
        catch (FormatException) { return Reject(ctx, null, "malformed_encoding"); }
        catch (InvalidDataException) { return Reject(ctx, null, "malformed_encoding"); }

        var root = doc.DocumentElement;
        if (root is null || root.LocalName != "AuthnRequest" || root.NamespaceURI != SamlConstants.Protocol) return Reject(ctx, null, "not_authn_request");
        // Redirect binding: the query-string signature is the only trust source; embedded XML signatures MUST be absent (Bindings section 3.4.4.1).
        if (doc.GetElementsByTagName("Signature", SamlConstants.DSig).Count > 0) return Reject(ctx, null, "embedded_signature_not_allowed");

        string issuerValue;
        try
        {
            var issuerEl = SamlXml.SingleChild(root, SamlConstants.Assertion, "Issuer");
            if (issuerEl is null) return Reject(ctx, null, "missing_issuer");
            var format = SamlXml.Attr(issuerEl, "Format");
            if (format is not null && format != SamlConstants.NameIdEntity) return Reject(ctx, null, "invalid_issuer_format");
            issuerValue = SamlXml.Text(issuerEl);
        }
        catch (SamlXmlException ex) { return Reject(ctx, null, ex.Message); }

        var sp = await spStore.FindAsync(issuerValue, bypassCache: false, ct);
        if (sp is null || !sp.Enabled) return Reject(ctx, Truncate(issuerValue), "unknown_sp");

        // Binding-level signature against registered SP keys only (SW-02).
        var hasSignature = q.ContainsKey("Signature") || q.ContainsKey("SigAlg");
        if (sp.RequireSignedAuthnRequests && !hasSignature) return Reject(ctx, sp.EntityId, "signature_required");
        if (hasSignature && VerifyRedirectSignature(q, sp) is { } sigError) return Reject(ctx, sp.EntityId, sigError);

        if (root.GetAttribute("Version") != "2.0") return Reject(ctx, sp.EntityId, "unsupported_version");
        var requestId = root.GetAttribute("ID");
        if (!IsNcName(requestId)) return Reject(ctx, sp.EntityId, "invalid_id");
        if (!TryParseInstant(root.GetAttribute("IssueInstant"), out var issueInstant)) return Reject(ctx, sp.EntityId, "invalid_issue_instant");
        var now = DateTimeOffset.UtcNow;
        var skew = TimeSpan.FromSeconds(Math.Max(0, o.SamlClockSkewSeconds));
        if (issueInstant > now + skew || issueInstant < now - MaxRequestAge - skew) return Reject(ctx, sp.EntityId, "stale_request");

        // Destination is mandatory for signed requests (Bindings section 3.4.5.2) and must be this endpoint when present.
        var destination = SamlXml.Attr(root, "Destination");
        if (destination is null ? hasSignature : !string.Equals(destination, o.IssuerUri("/saml/sso"), StringComparison.Ordinal))
            return Reject(ctx, sp.EntityId, "invalid_destination");

        var binding = SamlXml.Attr(root, "ProtocolBinding");
        if (binding is not null && binding != SamlConstants.HttpPost) return Reject(ctx, sp.EntityId, "unsupported_protocol_binding");

        var acsUrl = SamlXml.Attr(root, "AssertionConsumerServiceURL");
        var acsIndexRaw = SamlXml.Attr(root, "AssertionConsumerServiceIndex");
        if (acsUrl is not null && acsIndexRaw is not null) return Reject(ctx, sp.EntityId, "ambiguous_acs");
        int? acsIndex = null;
        if (acsIndexRaw is not null)
        {
            if (!int.TryParse(acsIndexRaw, NumberStyles.None, CultureInfo.InvariantCulture, out var idx)) return Reject(ctx, sp.EntityId, "invalid_acs_index");
            acsIndex = idx;
        }
        var acs = sp.ResolveAcs(acsUrl, acsIndex);
        if (acs is null) return Reject(ctx, sp.EntityId, "unregistered_acs");

        bool forceAuthn, isPassive;
        string[] requestedContexts;
        string? comparison;
        SamlPolicyError? policyError;
        try
        {
            forceAuthn = SamlXml.Bool(root, "ForceAuthn") ?? false;
            isPassive = SamlXml.Bool(root, "IsPassive") ?? false;
            policyError = CheckPolicy(root, sp, out requestedContexts, out comparison);
        }
        catch (SamlXmlException ex) { return Reject(ctx, sp.EntityId, ex.Message); }

        // Replay: each (issuer, ID) is accepted once while it could still pass the freshness window (SW-05).
        if (!await replay.TryAddAsync("saml-req:" + sp.EntityId + ":" + requestId, now + MaxRequestAge + skew + skew, ct))
            return Reject(ctx, sp.EntityId, "replayed_request");

        // ---- SP and ACS are now trusted: further failures are returned to the ACS as SAML status responses. ----
        var pending = new SamlPendingRequest(sp.EntityId, requestId, acs.Url, relayState, forceAuthn, isPassive, requestedContexts, comparison, now);
        if (policyError is { } pe) return Post(ctx, issuer.Error(sp, pending, SamlConstants.StatusRequester, pe.SubStatus, pe.Reason));

        var session = await sessions.GetCurrentForApplicationAsync(ctx, sp.ApplicationId);
        if (isPassive && (session is null || forceAuthn))
            return Post(ctx, issuer.Error(sp, pending, SamlConstants.StatusResponder, SamlConstants.StatusNoPassive, "no_passive"));

        if (session is not null && !forceAuthn)
            return Post(ctx, await issuer.IssueAsync(sp, pending, session, ct));

        var tx = await transactions.CreateAsync("saml", pending, sp.ApplicationName, sp.ApplicationId, ct);
        return Results.Redirect("/login?tx=" + tx.Id.ToString("N"));
    }

    /// <summary>Continues a pending AuthnRequest after the user authenticated (LoginTransaction).</summary>
    public async Task<IResult> ResumeAsync(HttpContext ctx)
    {
        var ct = ctx.RequestAborted;
        ctx.Response.NoStore();
        var txValues = ctx.Request.Query["tx"];
        if (txValues.Count != 1 || !Guid.TryParseExact(txValues[0], "N", out var txId)) return Reject(ctx, null, "invalid_transaction");
        var tx = await transactions.GetActiveAsync(txId, ct);
        if (tx is null || tx.Protocol != "saml") return Reject(ctx, null, "expired_transaction");

        SamlPendingRequest pending;
        try { pending = LoginTransactionService.Read<SamlPendingRequest>(tx); }
        catch (Exception ex) when (ex is System.Text.Json.JsonException or InvalidOperationException) { return Reject(ctx, null, "corrupt_transaction"); }

        var session = tx.ApplicationId is { } appId ? await sessions.GetCurrentForApplicationAsync(ctx, appId) : await sessions.GetCurrentAsync(ctx);
        // ForceAuthn: the authentication must have happened after the request was received (auth_time has 1 s resolution).
        if (session is null || (pending.ForceAuthn && session.AuthTime.ToUnixTimeSeconds() < tx.CreatedAt.ToUnixTimeSeconds()))
            return Results.Redirect("/login?tx=" + txId.ToString("N"));

        if (!await transactions.CompleteAsync(txId, ct)) return Reject(ctx, pending.SpEntityId, "transaction_replayed");

        var sp = await spStore.FindAsync(pending.SpEntityId, bypassCache: true, ct);
        if (sp is null || !sp.Enabled) return Reject(ctx, pending.SpEntityId, "unknown_sp");
        if (!sp.AcsEndpoints.Any(a => string.Equals(a.Url, pending.AcsUrl, StringComparison.Ordinal))) return Reject(ctx, sp.EntityId, "unregistered_acs");

        return Post(ctx, await issuer.IssueAsync(sp, pending, session, ct));
    }

    private sealed record SamlPolicyError(string SubStatus, string Reason);

    private static SamlPolicyError? CheckPolicy(XmlElement root, SamlSpConfig sp, out string[] requestedContexts, out string? comparison)
    {
        requestedContexts = [];
        comparison = null;

        if (SamlXml.SingleChild(root, SamlConstants.Assertion, "Subject") is not null)
            return new(SamlConstants.StatusRequestUnsupported, "subject_not_supported");

        if (SamlXml.SingleChild(root, SamlConstants.Protocol, "NameIDPolicy") is { } policy)
        {
            var format = SamlXml.Attr(policy, "Format");
            if (format is not null && format != SamlConstants.NameIdUnspecified && format != sp.NameIdFormat)
                return new(SamlConstants.StatusInvalidNameIdPolicy, "nameid_format_unsupported");
            var spNameQualifier = SamlXml.Attr(policy, "SPNameQualifier");
            if (spNameQualifier is not null && spNameQualifier != sp.EntityId)
                return new(SamlConstants.StatusInvalidNameIdPolicy, "sp_name_qualifier_unsupported");
        }

        if (SamlXml.SingleChild(root, SamlConstants.Protocol, "RequestedAuthnContext") is { } rac)
        {
            comparison = SamlXml.Attr(rac, "Comparison") ?? "exact";
            if (comparison is not ("exact" or "minimum" or "maximum" or "better")) throw new SamlXmlException("invalid_authn_context_comparison");
            if (SamlXml.Children(rac, SamlConstants.Assertion, "AuthnContextDeclRef").Any())
                return new(SamlConstants.StatusNoAuthnContext, "authn_context_decl_unsupported");
            requestedContexts = SamlXml.Children(rac, SamlConstants.Assertion, "AuthnContextClassRef").Select(SamlXml.Text).Take(16).ToArray();
        }
        return null;
    }

    /// <summary>
    /// Verifies the HTTP-Redirect signature over the raw (still URL-encoded) query octets
    /// "SAMLRequest=...[&amp;RelayState=...]&amp;SigAlg=..." exactly as received (Bindings section 3.4.4.1). Returns an error code or null.
    /// </summary>
    private static string? VerifyRedirectSignature(Dictionary<string, (string Raw, string Value)> q, SamlSpConfig sp)
    {
        if (!q.TryGetValue("SigAlg", out var sigAlg) || !q.TryGetValue("Signature", out var signature)) return "signature_incomplete";
        HashAlgorithmName hash;
        switch (sigAlg.Value)
        {
            case SamlConstants.SigRsaSha256: hash = HashAlgorithmName.SHA256; break;
            case SamlConstants.SigRsaSha512: hash = HashAlgorithmName.SHA512; break;
            default: return "unsupported_sig_alg";
        }

        byte[] sigBytes;
        try { sigBytes = Convert.FromBase64String(signature.Value); }
        catch (FormatException) { return "malformed_signature"; }

        var octets = new StringBuilder("SAMLRequest=").Append(q["SAMLRequest"].Raw);
        if (q.TryGetValue("RelayState", out var relay)) octets.Append("&RelayState=").Append(relay.Raw);
        octets.Append("&SigAlg=").Append(sigAlg.Raw);
        var data = Encoding.UTF8.GetBytes(octets.ToString());

        foreach (var cert in sp.SigningCertificates)
        {
            using var rsa = cert.GetRSAPublicKey();
            if (rsa is not null && rsa.VerifyData(data, sigBytes, hash, RSASignaturePadding.Pkcs1)) return null;
        }
        return "invalid_signature";
    }

    /// <summary>Parses the raw query string, keeping each value's original encoding; rejects duplicate parameters.</summary>
    private static bool TryParseQuery(string rawQuery, out Dictionary<string, (string Raw, string Value)> result)
    {
        result = new Dictionary<string, (string, string)>(StringComparer.Ordinal);
        var s = rawQuery.StartsWith('?') ? rawQuery[1..] : rawQuery;
        foreach (var part in s.Split('&'))
        {
            if (part.Length == 0) continue;
            var eq = part.IndexOf('=');
            var name = WebUtility.UrlDecode(eq < 0 ? part : part[..eq]);
            var raw = eq < 0 ? "" : part[(eq + 1)..];
            if (!result.TryAdd(name, (raw, WebUtility.UrlDecode(raw)))) return false;
        }
        return true;
    }

    /// <summary>Base64 -> raw DEFLATE with a hard output bound (decompression-bomb defence, SW-01).</summary>
    private static byte[] Inflate(string base64)
    {
        var compressed = Convert.FromBase64String(base64);
        using var input = new DeflateStream(new MemoryStream(compressed, writable: false), CompressionMode.Decompress);
        using var output = new MemoryStream();
        var buffer = new byte[8192];
        int read;
        while ((read = input.Read(buffer, 0, buffer.Length)) > 0)
        {
            if (output.Length + read > MaxInflatedBytes) throw new SamlXmlException("request_too_large");
            output.Write(buffer, 0, read);
        }
        return output.ToArray();
    }

    private static bool IsNcName(string id)
    {
        if (string.IsNullOrEmpty(id) || id.Length > 256) return false;
        try { XmlConvert.VerifyNCName(id); return true; }
        catch (XmlException) { return false; }
    }

    private static bool TryParseInstant(string value, out DateTimeOffset instant)
    {
        instant = default;
        // SAML Core section 1.3.3: UTC with "Z".
        if (string.IsNullOrEmpty(value) || value.Length > 40 || !value.EndsWith('Z')) return false;
        try
        {
            instant = XmlConvert.ToDateTimeOffset(value);
            return true;
        }
        catch (FormatException) { return false; }
    }

    private static string Truncate(string s) => s.Length <= 200 ? s : s[..200];

    private IResult Reject(HttpContext ctx, string? spEntityId, string reason)
    {
        var code = reason switch
        {
            "unknown_sp" => Messages.UnknownServiceProvider,
            "unregistered_acs" or "invalid_acs_index" or "ambiguous_acs" => Messages.SamlAcsNotRegistered,
            "replayed_request" or "transaction_replayed" => Messages.SamlReplay,
            "invalid_transaction" or "expired_transaction" or "corrupt_transaction" => Messages.RequestExpired,
            _ when reason.Contains("signature", StringComparison.OrdinalIgnoreCase) || reason.Contains("sigalg", StringComparison.OrdinalIgnoreCase) => Messages.SamlSignatureInvalid,
            _ => Messages.SamlRequestInvalid,
        };
        audit.Write(AuditEvents.SamlRequestRejected, "failure", targetType: "saml_sp", targetId: spEntityId, clientId: spEntityId, details: new { reason }, code: code);
        return SamlPages.Error(ctx, code);
    }

    private static IResult Post(HttpContext ctx, SamlOutbound outbound) => SamlPages.AutoPost(ctx, outbound);
}

/// <summary>Minimal end-user pages for the SAML endpoints (shared stylesheet, nonce-based CSP, everything HTML-encoded).</summary>
public static class SamlPages
{
    /// <summary>Generic error page: never redirects or POSTs to an untrusted destination, never echoes request content.</summary>
    public static IResult Error(HttpContext ctx, string code)
    {
        var enc = HtmlEncoder.Default;
        var m = Messages.Get(code);
        var html = $"""
            <!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
            <title>{enc.Encode(m.Title)}</title><link rel="stylesheet" href="/css/sinere.css"><link rel="stylesheet" href="/branding.css"></head>
            <body><main class="auth-main"><div class="auth-card card"><h1>{enc.Encode(m.Title)}</h1>
            <div class="alert alert-error" role="alert"><div>{enc.Encode(m.Message)} Return to the application and try again.</div></div>
            <p class="small muted mb-0">Error code (quote it when you report the problem)</p>
            <p class="code-display">{enc.Encode(m.Code)}</p></div></main></body></html>
            """;
        return Results.Content(html, "text/html; charset=utf-8", Encoding.UTF8, StatusCodes.Status400BadRequest);
    }

    /// <summary>HTTP-POST binding (Bindings section 3.5): auto-submitting form to the registered ACS with a response-specific CSP.</summary>
    public static IResult AutoPost(HttpContext ctx, SamlOutbound outbound)
    {
        var nonce = SecurityHeadersMiddleware.Nonce(ctx);
        var origin = new Uri(outbound.AcsUrl).GetLeftPart(UriPartial.Authority);
        ctx.Response.Headers.ContentSecurityPolicy = SecurityHeadersMiddleware.Csp(nonce, "'self' " + origin);
        ctx.Response.NoStore();
        var enc = HtmlEncoder.Default;
        var samlResponse = Convert.ToBase64String(Encoding.UTF8.GetBytes(outbound.ResponseXml));
        var relay = outbound.RelayState is null ? "" : $"<input type=\"hidden\" name=\"RelayState\" value=\"{enc.Encode(outbound.RelayState)}\">";
        var html = $"""
            <!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
            <title>Continuing...</title><link rel="stylesheet" href="/css/sinere.css"><link rel="stylesheet" href="/branding.css"></head>
            <body><main class="auth-main"><div class="auth-card card"><h1>Signing you in...</h1>
            <form method="post" action="{enc.Encode(outbound.AcsUrl)}" id="saml-post">
            <input type="hidden" name="SAMLResponse" value="{enc.Encode(samlResponse)}">{relay}
            <noscript><p>JavaScript is disabled. Select Continue to finish signing in.</p></noscript>
            <button class="btn btn-primary btn-block" type="submit">Continue</button></form></div></main>
            <script nonce="{enc.Encode(nonce)}">document.getElementById('saml-post').submit();</script></body></html>
            """;
        return Results.Content(html, "text/html; charset=utf-8", Encoding.UTF8);
    }
}
