using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Xml;
using AbsoluteSinere.Data;
using AbsoluteSinere.Infrastructure;
using Microsoft.Extensions.Caching.Memory;
using Microsoft.Extensions.Options;

namespace AbsoluteSinere.Protocols.Saml;

/// <summary>Signed IdP metadata (SA-10): every published SAML certificate (Pending/Active/Retiring) for rollover.</summary>
public sealed class SamlMetadataBuilder(KeyStore keys, IOptions<SinereOptions> options, IMemoryCache cache)
{
    private static readonly TimeSpan CacheTtl = TimeSpan.FromMinutes(10);

    public string GetMetadataXml()
    {
        var snapshot = keys.Current;
        var key = "saml-idp-metadata:" + snapshot.Version;
        if (cache.TryGetValue(key, out string? xml) && xml is not null) return xml;
        xml = Build(snapshot);
        cache.Set(key, xml, CacheTtl);
        return xml;
    }

    private string Build(KeySnapshot snapshot)
    {
        var o = options.Value;
        var doc = new XmlDocument { PreserveWhitespace = true, XmlResolver = null };
        var ed = doc.CreateElement("md", "EntityDescriptor", SamlConstants.Metadata);
        doc.AppendChild(ed);
        ed.SetAttribute("xmlns:ds", SamlConstants.DSig);
        ed.SetAttribute("ID", SamlXml.NewId());
        ed.SetAttribute("entityID", o.IssuerUri("/saml/metadata"));
        ed.SetAttribute("validUntil", SamlXml.Instant(DateTimeOffset.UtcNow.AddDays(7)));

        var idp = Md(doc, ed, "IDPSSODescriptor");
        // Signed AuthnRequests are enforced per SP (RequireSignedAuthnRequests), not globally.
        idp.SetAttribute("WantAuthnRequestsSigned", "false");
        idp.SetAttribute("protocolSupportEnumeration", SamlConstants.Protocol);

        var certs = snapshot.Published
            .Where(p => p.Use == KeyUse.Saml && p.Status is KeyStatus.Pending or KeyStatus.Active or KeyStatus.Retiring && p.Certificate is not null)
            .OrderBy(p => p.Status == KeyStatus.Active ? 0 : 1);
        foreach (var p in certs)
        {
            var kd = Md(doc, idp, "KeyDescriptor");
            kd.SetAttribute("use", "signing");
            var ki = doc.CreateElement("ds", "KeyInfo", SamlConstants.DSig);
            kd.AppendChild(ki);
            var x509 = doc.CreateElement("ds", "X509Data", SamlConstants.DSig);
            ki.AppendChild(x509);
            var c = doc.CreateElement("ds", "X509Certificate", SamlConstants.DSig);
            c.AppendChild(doc.CreateTextNode(Convert.ToBase64String(p.Certificate!.RawData)));
            x509.AppendChild(c);
        }
        foreach (var f in SamlConstants.SupportedNameIdFormats)
            Md(doc, idp, "NameIDFormat").AppendChild(doc.CreateTextNode(f));
        var sso = Md(doc, idp, "SingleSignOnService");
        sso.SetAttribute("Binding", SamlConstants.HttpRedirect);
        sso.SetAttribute("Location", o.IssuerUri("/saml/sso"));

        SamlXml.SignEnveloped(doc, ed, snapshot.SamlCertificate);
        return "<?xml version=\"1.0\" encoding=\"UTF-8\"?>" + doc.OuterXml;
    }

    private static XmlElement Md(XmlDocument doc, XmlElement parent, string name)
    {
        var e = doc.CreateElement("md", name, SamlConstants.Metadata);
        parent.AppendChild(e);
        return e;
    }
}

/// <summary>Draft SP registration extracted from SP metadata; must be reviewed/approved by an administrator (SW-07).</summary>
public sealed record SamlSpDraft(
    string EntityId, string? DisplayName, IReadOnlyList<SamlAcs> AcsEndpoints, IReadOnlyList<string> SigningCertificatesBase64,
    bool AuthnRequestsSigned, string? NameIdFormat);

/// <summary>Raised when SP metadata cannot be fetched or does not meet the import policy. Message is safe to show to administrators.</summary>
public sealed class SamlMetadataException(string message) : Exception(message);

/// <summary>Imports SP metadata from XML text or an HTTPS URL using the hardened parser (SA-10, SW-01, SW-07).</summary>
public sealed class SamlMetadataImporter(IHttpClientFactory httpClientFactory)
{
    public const int MaxBytes = 1024 * 1024;
    public static readonly TimeSpan FetchTimeout = TimeSpan.FromSeconds(10);

    public async Task<SamlSpDraft> ParseAsync(string? xml, string? url, CancellationToken ct)
    {
        if (string.IsNullOrWhiteSpace(xml) == string.IsNullOrWhiteSpace(url))
            throw new SamlMetadataException("Provide either metadata XML or a metadata URL.");

        byte[] bytes;
        if (!string.IsNullOrWhiteSpace(xml))
        {
            bytes = Encoding.UTF8.GetBytes(xml);
            if (bytes.Length > MaxBytes) throw new SamlMetadataException("Metadata exceeds 1 MB.");
        }
        else
        {
            bytes = await FetchAsync(url!, ct);
        }

        XmlDocument doc;
        try
        {
            doc = SamlXml.LoadSecure(bytes, MaxBytes, strict: false);
        }
        catch (SamlXmlException ex)
        {
            throw new SamlMetadataException("Metadata XML rejected: " + ex.Message);
        }
        return Extract(doc);
    }

    private async Task<byte[]> FetchAsync(string url, CancellationToken ct)
    {
        if (!Uri.TryCreate(url, UriKind.Absolute, out var uri) || uri.Scheme != Uri.UriSchemeHttps || !string.IsNullOrEmpty(uri.UserInfo))
            throw new SamlMetadataException("Metadata URL must be an absolute https URL.");

        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(ct);
        timeout.CancelAfter(FetchTimeout);
        var client = httpClientFactory.CreateClient(nameof(SamlMetadataImporter));
        client.Timeout = FetchTimeout;
        try
        {
            using var request = new HttpRequestMessage(HttpMethod.Get, uri);
            request.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/samlmetadata+xml"));
            request.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/xml", 0.9));
            using var response = await client.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, timeout.Token);
            if (response.RequestMessage?.RequestUri?.Scheme != Uri.UriSchemeHttps) throw new SamlMetadataException("Metadata URL redirected to a non-https location.");
            // Generic message: never reveal the remote status code (port/service oracle, audit A-M4).
            if (!response.IsSuccessStatusCode) throw new SamlMetadataException("Metadata could not be downloaded from that URL.");
            if (response.Content.Headers.ContentLength > MaxBytes) throw new SamlMetadataException("Metadata exceeds 1 MB.");

            await using var stream = await response.Content.ReadAsStreamAsync(timeout.Token);
            using var buffer = new MemoryStream();
            var chunk = new byte[16 * 1024];
            int read;
            while ((read = await stream.ReadAsync(chunk, timeout.Token)) > 0)
            {
                if (buffer.Length + read > MaxBytes) throw new SamlMetadataException("Metadata exceeds 1 MB.");
                buffer.Write(chunk, 0, read);
            }
            return buffer.ToArray();
        }
        catch (OperationCanceledException) when (!ct.IsCancellationRequested)
        {
            throw new SamlMetadataException("Metadata download timed out.");
        }
        catch (HttpRequestException)
        {
            throw new SamlMetadataException("Metadata download failed.");
        }
    }

    private static SamlSpDraft Extract(XmlDocument doc)
    {
        var ed = doc.DocumentElement;
        if (ed is null || ed.LocalName != "EntityDescriptor" || ed.NamespaceURI != SamlConstants.Metadata)
            throw new SamlMetadataException("Metadata must contain a single md:EntityDescriptor root element.");

        var entityId = SamlXml.Attr(ed, "entityID")?.Trim();
        if (string.IsNullOrEmpty(entityId) || entityId.Length > 400) throw new SamlMetadataException("entityID is missing or too long (max 400).");
        if (SamlXml.Attr(ed, "validUntil") is { } vu &&
            (!DateTimeOffset.TryParse(vu, System.Globalization.CultureInfo.InvariantCulture, System.Globalization.DateTimeStyles.AssumeUniversal, out var until) || until < DateTimeOffset.UtcNow))
            throw new SamlMetadataException("Metadata has expired (validUntil).");

        try
        {
            var spsso = SamlXml.Children(ed, SamlConstants.Metadata, "SPSSODescriptor")
                .FirstOrDefault(e => (SamlXml.Attr(e, "protocolSupportEnumeration") ?? "").Split(' ', StringSplitOptions.RemoveEmptyEntries).Contains(SamlConstants.Protocol))
                ?? throw new SamlMetadataException("No SAML 2.0 SPSSODescriptor found.");

            var acs = new List<SamlAcs>();
            foreach (var e in SamlXml.Children(spsso, SamlConstants.Metadata, "AssertionConsumerService"))
            {
                if (SamlXml.Attr(e, "Binding") != SamlConstants.HttpPost) continue;
                var location = SamlXml.Attr(e, "Location")?.Trim();
                if (!SamlSpConfig.IsAllowedAcsUrl(location)) continue;
                if (!int.TryParse(SamlXml.Attr(e, "index"), System.Globalization.NumberStyles.None, System.Globalization.CultureInfo.InvariantCulture, out var index) || index > 65535)
                    continue;
                if (acs.Any(a => a.Index == index)) throw new SamlMetadataException("Duplicate AssertionConsumerService index.");
                acs.Add(new SamlAcs(index, location!, SamlXml.Bool(e, "isDefault") == true));
            }
            if (acs.Count == 0) throw new SamlMetadataException("No usable HTTP-POST AssertionConsumerService (https required; http only for localhost).");
            if (acs.Count(a => a.IsDefault) > 1) throw new SamlMetadataException("More than one default AssertionConsumerService.");

            var certs = new List<string>();
            foreach (var kd in SamlXml.Children(spsso, SamlConstants.Metadata, "KeyDescriptor"))
            {
                var use = SamlXml.Attr(kd, "use");
                if (use is not null && use != "signing") continue;
                foreach (var ki in SamlXml.Children(kd, SamlConstants.DSig, "KeyInfo"))
                foreach (var x509 in SamlXml.Children(ki, SamlConstants.DSig, "X509Data"))
                foreach (var c in SamlXml.Children(x509, SamlConstants.DSig, "X509Certificate"))
                {
                    var b64 = string.Concat(SamlXml.Text(c).Where(ch => !char.IsWhiteSpace(ch)));
                    try
                    {
                        using var cert = X509CertificateLoader.LoadCertificate(Convert.FromBase64String(b64));
                        using var rsa = cert.GetRSAPublicKey();
                        if (rsa is null || rsa.KeySize < 2048) throw new SamlMetadataException("Signing certificates must be RSA with at least 2048 bits.");
                    }
                    catch (Exception ex) when (ex is CryptographicException or FormatException)
                    {
                        throw new SamlMetadataException("Invalid X509Certificate in metadata.");
                    }
                    if (!certs.Contains(b64, StringComparer.Ordinal)) certs.Add(b64);
                }
            }

            var nameIdFormat = SamlXml.Children(spsso, SamlConstants.Metadata, "NameIDFormat").Select(SamlXml.Text).FirstOrDefault(f => f.Length > 0);
            return new SamlSpDraft(entityId, DisplayNameOf(ed, spsso), acs, certs, SamlXml.Bool(spsso, "AuthnRequestsSigned") == true, nameIdFormat);
        }
        catch (SamlXmlException ex)
        {
            throw new SamlMetadataException("Metadata XML rejected: " + ex.Message);
        }
    }

    private static string? DisplayNameOf(XmlElement ed, XmlElement spsso)
    {
        var ui = SamlXml.Children(spsso, SamlConstants.Metadata, "Extensions")
            .SelectMany(x => SamlXml.Children(x, SamlConstants.MdUi, "UIInfo"))
            .SelectMany(x => SamlXml.Children(x, SamlConstants.MdUi, "DisplayName"))
            .Select(SamlXml.Text).FirstOrDefault(s => s.Length > 0);
        var name = ui ?? SamlXml.Children(ed, SamlConstants.Metadata, "Organization")
            .SelectMany(x => SamlXml.Children(x, SamlConstants.Metadata, "OrganizationDisplayName"))
            .Select(SamlXml.Text).FirstOrDefault(s => s.Length > 0);
        return name is { Length: > 200 } ? name[..200] : name;
    }
}
