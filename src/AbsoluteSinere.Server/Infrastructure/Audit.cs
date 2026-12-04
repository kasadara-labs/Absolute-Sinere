using System.Diagnostics;
using System.Security.Claims;
using System.Text.Json;
using System.Threading.Channels;
using AbsoluteSinere.Data;
using Microsoft.EntityFrameworkCore;

namespace AbsoluteSinere.Infrastructure;

public static class AuditEvents
{
    public const string LoginSucceeded = "LoginSucceeded";
    public const string LoginFailed = "LoginFailed";
    public const string Logout = "Logout";
    public const string SessionRevoked = "SessionRevoked";
    public const string TokenIssued = "TokenIssued";
    public const string TokenRequestFailed = "TokenRequestFailed";
    public const string RefreshTokenReuse = "RefreshTokenReuseDetected";
    public const string AuthorizationCodeReuse = "AuthorizationCodeReuseDetected";
    public const string TokenRevoked = "TokenRevoked";
    public const string AuthorizeFailed = "AuthorizeFailed";
    public const string FederationLogin = "FederationLogin";
    public const string FederationFailed = "FederationFailed";
    public const string SamlResponseIssued = "SamlResponseIssued";
    public const string SamlRequestRejected = "SamlRequestRejected";
    public const string DeviceAuthorizationCreated = "DeviceAuthorizationCreated";
    public const string DeviceAuthorizationApproved = "DeviceAuthorizationApproved";
    public const string DeviceAuthorizationDenied = "DeviceAuthorizationDenied";
    public const string DeviceCodeGuessFailed = "DeviceUserCodeInvalid";
    public const string QrLoginCreated = "QrLoginCreated";
    public const string QrLoginScanned = "QrLoginScanned";
    public const string QrLoginApproved = "QrLoginApproved";
    public const string QrLoginDenied = "QrLoginDenied";
    public const string QrLoginExpired = "QrLoginExpired";
    public const string QrLoginConsumed = "QrLoginConsumed";
    public const string QrLoginSuspicious = "QrLoginSuspicious";
    public const string ApiKeyValidated = "ApiKeyValidated";
    public const string ApiKeyRejected = "ApiKeyRejected";
    public const string AdminChange = "AdminChange";
    public const string KeyLifecycle = "KeyLifecycle";
    public const string UserManagement = "UserManagement";
    public const string PasswordChanged = "PasswordChanged";
}

/// <summary>
/// Non-blocking audit writer: events are queued and persisted in batches by <see cref="AuditWriter"/>.
/// Never pass secrets, raw tokens, codes or assertions in <c>details</c>.
/// </summary>
public sealed class AuditLog(Channel<AuditEvent> channel, IHttpContextAccessor accessor, ILogger<AuditLog> logger)
{
    /// <summary>Default dictionary code per event type (callers may pass a more specific code).</summary>
    private static readonly Dictionary<string, string> DefaultCodes = new()
    {
        [AuditEvents.LoginFailed] = Messages.SignInFailed,
        [AuditEvents.LoginSucceeded] = Messages.SignInSucceeded,
        [AuditEvents.Logout] = Messages.SignedOut,
        [AuditEvents.AuthorizeFailed] = Messages.InvalidRequest,
        [AuditEvents.TokenRequestFailed] = Messages.InvalidGrant,
        [AuditEvents.RefreshTokenReuse] = Messages.TokenReuseDetected,
        [AuditEvents.AuthorizationCodeReuse] = Messages.TokenReuseDetected,
        [AuditEvents.SamlRequestRejected] = Messages.SamlRequestInvalid,
        [AuditEvents.DeviceCodeGuessFailed] = Messages.DeviceCodeInvalid,
        [AuditEvents.DeviceAuthorizationApproved] = Messages.DeviceApproved,
        [AuditEvents.DeviceAuthorizationDenied] = Messages.DeviceDenied,
        [AuditEvents.QrLoginApproved] = Messages.QrApproved,
        [AuditEvents.QrLoginDenied] = Messages.QrDenied,
        [AuditEvents.QrLoginExpired] = Messages.QrExpired,
        [AuditEvents.QrLoginSuspicious] = Messages.QrNumberMismatch,
        [AuditEvents.FederationFailed] = Messages.FederationFailed,
        [AuditEvents.ApiKeyRejected] = Messages.ApiKeyInvalid,
    };

    public void Write(string eventType, string outcome = "success", string? targetType = null, string? targetId = null,
        string? clientId = null, object? details = null, string? actorId = null, string? actorName = null, string? actorType = null, string? code = null)
    {
        var ctx = accessor.HttpContext;
        var user = ctx?.User;
        var evt = new AuditEvent
        {
            EventType = eventType,
            Code = code ?? DefaultCodes.GetValueOrDefault(eventType),
            Outcome = outcome,
            TargetType = targetType,
            TargetId = targetId,
            ClientId = clientId,
            ActorId = actorId ?? user?.FindFirstValue("sub"),
            ActorName = actorName ?? user?.FindFirstValue("name"),
            ActorType = actorType ?? (user?.Identity?.IsAuthenticated == true ? "user" : null),
            IpAddress = ctx?.ClientIp(),
            CorrelationId = Activity.Current?.TraceId.ToString() ?? ctx?.TraceIdentifier,
            Details = details is null ? null : Truncate(JsonSerializer.Serialize(details), actorId is null && user?.Identity?.IsAuthenticated != true ? 1000 : 4000),
        };
        if (!channel.Writer.TryWrite(evt))
            logger.LogWarning("Audit queue full; event {EventType} written to log only", eventType);
        logger.LogInformation("Audit {EventType} {Outcome} target={TargetType}/{TargetId} client={ClientId}", eventType, outcome, targetType, targetId, clientId);
    }

    private static string Truncate(string s, int max) => s.Length <= max ? s : s[..max];
}

public sealed class AuditWriter(Channel<AuditEvent> channel, IDbContextFactory<SinereDbContext> factory, ILogger<AuditWriter> logger) : BackgroundService
{
    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        var batch = new List<AuditEvent>(256);
        var reader = channel.Reader;
        try
        {
            while (await reader.WaitToReadAsync(stoppingToken))
            {
                while (batch.Count < 256 && reader.TryRead(out var e)) batch.Add(e);
                await FlushAsync(batch, CancellationToken.None);
            }
        }
        catch (OperationCanceledException) { }
        // Drain on shutdown.
        while (reader.TryRead(out var e)) batch.Add(e);
        await FlushAsync(batch, CancellationToken.None);
    }

    private async Task FlushAsync(List<AuditEvent> batch, CancellationToken ct)
    {
        if (batch.Count == 0) return;
        // A-L8: transient database failures must not silently lose audit records.
        for (var attempt = 1; attempt <= 5; attempt++)
        {
            try
            {
                await using var db = await factory.CreateDbContextAsync(ct);
                db.AuditEvents.AddRange(batch.Select(e => { e.Id = 0; return e; }));
                await db.SaveChangesAsync(ct);
                batch.Clear();
                return;
            }
            catch (Exception ex) when (attempt < 5)
            {
                logger.LogWarning(ex, "Persisting {Count} audit events failed (attempt {Attempt}); retrying", batch.Count, attempt);
                await Task.Delay(TimeSpan.FromSeconds(attempt * 2), CancellationToken.None);
            }
            catch (Exception ex)
            {
                logger.LogCritical(ex, "AUDIT LOSS: {Count} audit events could not be persisted after retries", batch.Count);
            }
        }
        batch.Clear();
    }
}
