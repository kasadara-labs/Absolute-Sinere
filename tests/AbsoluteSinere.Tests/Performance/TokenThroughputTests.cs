using System.Diagnostics;
using System.Net;
using AbsoluteSinere.Data;
using AbsoluteSinere.Tests.Infrastructure;
using static AbsoluteSinere.Tests.Infrastructure.TestFlows;

namespace AbsoluteSinere.Tests.Performance;

/// <summary>Smoke-level throughput check of the hot token path (in-process TestServer, real SQL Server). Not a substitute for section 9 SLO benchmarking.</summary>
[TestClass]
public sealed class TokenThroughputTests
{
    [TestMethod]
    [TestCategory("Performance")]
    public async Task ClientCredentials_ConcurrentThroughput()
    {
        using var f = new SinereWebFactory();
        var client = await CreateClientAsync(f, ClientType.Confidential, "client_credentials", extraScopes: "");
        var form = new Dictionary<string, string> { ["grant_type"] = "client_credentials", ["scope"] = client.ApiScope };
        for (var i = 0; i < 20; i++) await TokenAsync(f.CreateClient(), new(form), client.ClientId, client.Secret); // warm-up

        const int total = 1000, concurrency = 16;
        var latencies = new double[total];
        var next = -1;
        var sw = Stopwatch.StartNew();
        await Task.WhenAll(Enumerable.Range(0, concurrency).Select(async _ =>
        {
            var http = f.CreateClient();
            int i;
            while ((i = Interlocked.Increment(ref next)) < total)
            {
                var t = Stopwatch.GetTimestamp();
                var (status, _) = await TokenAsync(http, new(form), client.ClientId, client.Secret);
                latencies[i] = Stopwatch.GetElapsedTime(t).TotalMilliseconds;
                Assert.AreEqual(HttpStatusCode.OK, status);
            }
        }));
        sw.Stop();
        Array.Sort(latencies);
        var rps = total / sw.Elapsed.TotalSeconds;
        var p50 = latencies[total / 2];
        var p95 = latencies[(int)(total * 0.95)];
        var summary = $"client_credentials: {rps:F0} req/s, p50 {p50:F1} ms, p95 {p95:F1} ms (concurrency {concurrency})";
        Console.WriteLine(summary);
        File.WriteAllText(Path.Combine(Path.GetTempPath(), "sinere-perf.txt"), summary);
        Assert.IsGreaterThan(100, rps, $"throughput {rps:F0} req/s");
        Assert.IsLessThan(250, p95, $"p95 {p95:F1} ms");
    }
}
