using System.Security.Cryptography;
using AbsoluteSinere.Data;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;

namespace AbsoluteSinere.Tests.Infrastructure;

/// <summary>
/// Integration host against a dedicated SQL Server test database (recreated once per test run).
/// Override the connection with env var SINERE_TEST_CONNECTION.
/// </summary>
public sealed class SinereWebFactory : WebApplicationFactory<Program>
{
    public const string Issuer = "https://localhost";
    private static readonly object Gate = new();
    private static bool _databaseReady;
    public static readonly string Pepper = Convert.ToBase64String(RandomNumberGenerator.GetBytes(32));

    public static string ConnectionString =>
        Environment.GetEnvironmentVariable("SINERE_TEST_CONNECTION")
        ?? "Server=TETRUS0023;Database=AbsoluteSinereTestDb;Integrated Security=true;TrustServerCertificate=true;MultipleActiveResultSets=false";

    private readonly IReadOnlyDictionary<string, string?> _extra;

    /// <param name="extraSettings">Additional host settings (visible before Build(), e.g. Sinere:Email:*).</param>
    public SinereWebFactory(IReadOnlyDictionary<string, string?>? extraSettings = null)
    {
        _extra = extraSettings ?? new Dictionary<string, string?>();
        ClientOptions.BaseAddress = new Uri(Issuer);
        ClientOptions.AllowAutoRedirect = false;
        EnsureDatabase();
    }

    private static void EnsureDatabase()
    {
        lock (Gate)
        {
            if (_databaseReady) return;
            // Safety: this factory drops and recreates the database, so it only ever targets a dedicated test database (A-I5).
            var dbName = new Microsoft.Data.SqlClient.SqlConnectionStringBuilder(ConnectionString).InitialCatalog;
            if (!dbName.EndsWith("TestDb", StringComparison.OrdinalIgnoreCase))
                throw new InvalidOperationException($"Refusing to recreate database '{dbName}': test databases must end with 'TestDb'.");
            var options = new DbContextOptionsBuilder<SinereDbContext>().UseSqlServer(ConnectionString).Options;
            using var db = new SinereDbContext(options);
            db.Database.EnsureDeleted();
            db.Database.EnsureCreated();
            _databaseReady = true;
        }
    }

    protected override void ConfigureWebHost(IWebHostBuilder builder)
    {
        builder.UseEnvironment("Testing");
        // Read before Build() in Program.cs, so they must be host settings rather than app configuration.
        builder.UseSetting("Sinere:AllowUnprotectedKeyRing", "true");
        builder.UseSetting("Sinere:NoReverseProxy", "true");
        foreach (var (key, value) in _extra) builder.UseSetting(key, value);
        builder.ConfigureAppConfiguration((_, cfg) => cfg.AddInMemoryCollection(new Dictionary<string, string?>
        {
            ["ConnectionStrings:Sinere"] = ConnectionString,
            ["Sinere:Issuer"] = Issuer,
            ["Sinere:Pepper"] = Pepper,
            ["Sinere:AutoMigrate"] = "false",
            ["Sinere:RateLimitScale"] = "1000",
            ["Sinere:AllowUnprotectedKeyRing"] = "true",
            ["Sinere:NoReverseProxy"] = "true",
        }));
        // Federation tests use this server as its own upstream OIDC provider through the in-memory TestServer handler.
        builder.ConfigureServices(s => s.AddSingleton(new AbsoluteSinere.Federation.FederationBackchannel(() => Server.CreateHandler())));
    }

    public async Task WithDbAsync(Func<SinereDbContext, Task> action)
    {
        await using var scope = Services.CreateAsyncScope();
        await action(scope.ServiceProvider.GetRequiredService<SinereDbContext>());
    }

    public async Task<T> WithDbAsync<T>(Func<SinereDbContext, Task<T>> action)
    {
        await using var scope = Services.CreateAsyncScope();
        return await action(scope.ServiceProvider.GetRequiredService<SinereDbContext>());
    }

    public static string Unique(string prefix) => prefix + "-" + Guid.NewGuid().ToString("N")[..10];
}
