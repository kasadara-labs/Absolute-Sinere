using System.Net;
using System.Net.Sockets;

namespace AbsoluteSinere.Infrastructure;

/// <summary>
/// Hardened outbound HTTP for every server-side fetch (SAML metadata import, federation discovery/JWKS/token calls).
/// The IP actually connected to is validated in the connect callback (defeats DNS rebinding), redirects are never
/// followed, and private, loopback, link-local, CGNAT, benchmark, multicast and NAT64/6to4 ranges are refused
/// unless Sinere:AllowPrivateNetworkOutbound is true (audit A-M4).
/// </summary>
public static class OutboundHttp
{
    public const string ClientName = "sinere-outbound";
    private static readonly TimeSpan Timeout = TimeSpan.FromSeconds(10);

    public static bool AllowPrivate(IConfiguration config) => config.GetValue("Sinere:AllowPrivateNetworkOutbound", false);

    public static void Register(IServiceCollection services, IConfiguration config)
    {
        var allowPrivate = AllowPrivate(config);
        foreach (var name in new[] { ClientName, "SamlMetadataImporter" })
            services.AddHttpClient(name, c => c.Timeout = Timeout).ConfigurePrimaryHttpMessageHandler(() => CreateHandler(allowPrivate));
    }

    public static SocketsHttpHandler CreateHandler(bool allowPrivate) => new()
    {
        AllowAutoRedirect = false,
        ConnectTimeout = Timeout,
        PooledConnectionLifetime = TimeSpan.FromMinutes(5),
        AutomaticDecompression = DecompressionMethods.None,
        ConnectCallback = async (context, ct) =>
        {
            var addresses = await Dns.GetHostAddressesAsync(context.DnsEndPoint.Host, ct);
            if (addresses.Length == 0) throw new HttpRequestException("Host could not be resolved.");
            if (!allowPrivate && addresses.Any(IsBlocked)) throw new HttpRequestException("Destination address is not allowed.");
            var socket = new Socket(SocketType.Stream, ProtocolType.Tcp) { NoDelay = true };
            try
            {
                await socket.ConnectAsync(new IPEndPoint(addresses[0], context.DnsEndPoint.Port), ct);
                return new NetworkStream(socket, ownsSocket: true);
            }
            catch
            {
                socket.Dispose();
                throw;
            }
        },
    };

    /// <summary>Early, user-friendly validation (scheme and resolved addresses). Enforcement happens again at connect time.</summary>
    public static async Task<string?> CheckUrlAsync(string? url, bool allowPrivate, CancellationToken ct)
    {
        if (!Uri.TryCreate(url, UriKind.Absolute, out var u) || u.Scheme != Uri.UriSchemeHttps || !string.IsNullOrEmpty(u.UserInfo))
            return "The URL must be an absolute https URL without credentials.";
        if (url!.Any(char.IsControl)) return "The URL must not contain control characters.";
        if (allowPrivate) return null;
        try
        {
            var addresses = await Dns.GetHostAddressesAsync(u.DnsSafeHost, ct);
            if (addresses.Length == 0) return "The host could not be resolved.";
            return addresses.Any(IsBlocked) ? "Hosts on internal or reserved networks are not allowed." : null;
        }
        catch (SocketException)
        {
            return "The host could not be resolved.";
        }
    }

    public static bool IsBlocked(IPAddress ip)
    {
        if (ip.IsIPv4MappedToIPv6) ip = ip.MapToIPv4();
        if (IPAddress.IsLoopback(ip) || ip.Equals(IPAddress.Any) || ip.Equals(IPAddress.IPv6Any) || ip.Equals(IPAddress.IPv6None)) return true;
        var b = ip.GetAddressBytes();
        if (ip.AddressFamily == AddressFamily.InterNetwork)
        {
            return b[0] == 0 || b[0] == 10 || b[0] == 127
                || (b[0] == 100 && b[1] >= 64 && b[1] <= 127)          // 100.64.0.0/10 CGNAT
                || (b[0] == 169 && b[1] == 254)                         // link-local / cloud metadata
                || (b[0] == 172 && b[1] >= 16 && b[1] <= 31)
                || (b[0] == 192 && b[1] == 168)
                || (b[0] == 192 && b[1] == 0 && b[2] == 0)              // 192.0.0.0/24
                || (b[0] == 198 && (b[1] == 18 || b[1] == 19))          // 198.18.0.0/15 benchmarking
                || b[0] >= 224;                                         // multicast and reserved
        }
        if (ip.IsIPv6LinkLocal || ip.IsIPv6SiteLocal || ip.IsIPv6UniqueLocal || ip.IsIPv6Multicast) return true;
        if (b[0] == 0x20 && b[1] == 0x02) return true;                            // 2002::/16 6to4
        if (b[0] == 0x00 && b[1] == 0x64 && b[2] == 0xff && b[3] == 0x9b) return true; // 64:ff9b::/96 NAT64
        return b.Take(10).All(x => x == 0);                                          // IPv4-compatible / unspecified forms
    }
}
