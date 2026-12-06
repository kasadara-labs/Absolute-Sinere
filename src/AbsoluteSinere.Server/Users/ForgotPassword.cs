using System.Threading.Channels;
using AbsoluteSinere.Data;
using AbsoluteSinere.Infrastructure;
using Microsoft.EntityFrameworkCore;

namespace AbsoluteSinere.Users;

/// <summary>
/// Self-service reset requests. The page only queues the identifier and always shows the same answer, so neither the
/// response nor its timing reveals whether an account exists. The work happens here, in the background.
/// </summary>
public sealed class ForgotPasswordQueue
{
    private readonly Channel<string> _channel = Channel.CreateBounded<string>(new BoundedChannelOptions(1000) { FullMode = BoundedChannelFullMode.DropWrite });
    public void Enqueue(string identifier) => _channel.Writer.TryWrite(identifier);
    public ChannelReader<string> Reader => _channel.Reader;
}

public sealed class ForgotPasswordWorker(ForgotPasswordQueue queue, IServiceScopeFactory scopes, ILogger<ForgotPasswordWorker> logger) : BackgroundService
{
    /// <summary>At most one self-service email per account in this window, so the form cannot be used to flood a mailbox.</summary>
    internal static readonly TimeSpan PerUserInterval = TimeSpan.FromMinutes(5);

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        await foreach (var identifier in queue.Reader.ReadAllAsync(stoppingToken))
        {
            try { await ProcessAsync(identifier, stoppingToken); }
            catch (Exception ex) when (ex is not OperationCanceledException) { logger.LogError(ex, "Self-service password reset failed"); }
        }
    }

    public async Task ProcessAsync(string identifier, CancellationToken ct)
    {
        await using var scope = scopes.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<SinereDbContext>();
        var accounts = scope.ServiceProvider.GetRequiredService<UserAccountService>();
        var audit = scope.ServiceProvider.GetRequiredService<AuditLog>();
        if (!accounts.EmailEnabled) return;

        var id = identifier.Trim();
        var candidates = await db.Users.AsNoTracking()
            .Where(u => u.IsLocal && u.Status == EntityStatus.Active && u.LockedAt == null && u.Email != null && (u.Username == id || u.Email == id))
            .Take(3).ToListAsync(ct);
        // Username wins; an email address must identify exactly one account, otherwise nothing is sent.
        var user = candidates.FirstOrDefault(u => string.Equals(u.Username, id, StringComparison.OrdinalIgnoreCase))
            ?? (candidates.Count == 1 ? candidates[0] : null);
        if (user is null) return;

        var since = DateTimeOffset.UtcNow - PerUserInterval;
        if (await db.UserTokens.AnyAsync(t => t.UserId == user.Id && t.Purpose == UserTokenPurpose.PasswordReset && t.CreatedBy == UserAccountService.SelfServiceActor && t.CreatedAt > since, ct))
            return;

        var (_, emailed) = await accounts.IssueLinkAsync(user, UserTokenPurpose.PasswordReset, UserAccountService.SelfServiceActor, email: true, ct);
        audit.Write(AuditEvents.UserManagement, targetType: "user", targetId: user.Id.ToString(), details: new { action = "self_service_reset", emailed });
    }
}
