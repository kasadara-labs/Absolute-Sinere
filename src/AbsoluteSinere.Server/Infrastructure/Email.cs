using System.ComponentModel.DataAnnotations;
using System.Net;
using System.Net.Mail;
using System.Text.Encodings.Web;
using System.Text.Json;
using AbsoluteSinere.Data;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;

namespace AbsoluteSinere.Infrastructure;

/// <summary>SMTP settings (section <c>Sinere:Email</c>). STARTTLS is always required; there is no plain-text mode.</summary>
public sealed class EmailOptions
{
    public const string Section = "Sinere:Email";
    public bool Enabled { get; set; }
    public string? Host { get; set; }
    [Range(1, 65535)] public int Port { get; set; } = 587;
    public string? Username { get; set; }
    /// <summary>Supply from a secret store or environment variable (Sinere__Email__Password), never from source.</summary>
    public string? Password { get; set; }
    public string? FromAddress { get; set; }
    public string? FromName { get; set; }
    [Range(5, 300)] public int TimeoutSeconds { get; set; } = 30;
    [Range(1, 20)] public int MaxAttempts { get; set; } = 8;
    /// <summary>Development and automated tests only: write .eml files to this folder instead of connecting to a server.</summary>
    public string? PickupDirectory { get; set; }

    public bool UsesPickup => !string.IsNullOrWhiteSpace(PickupDirectory);

    /// <summary>Configuration problems, or null when usable. Called at startup when <see cref="Enabled"/>.</summary>
    public string? Problem(bool allowPickup)
    {
        if (string.IsNullOrWhiteSpace(FromAddress) || !MailAddress.TryCreate(FromAddress, out _)) return "Sinere:Email:FromAddress must be a valid email address.";
        if (UsesPickup) return allowPickup ? null : "Sinere:Email:PickupDirectory is only allowed in Development.";
        if (string.IsNullOrWhiteSpace(Host) || Uri.CheckHostName(Host) == UriHostNameType.Unknown) return "Sinere:Email:Host is required.";
        if (Port == 465) return "Port 465 (implicit TLS) is not supported by System.Net.Mail. Use the STARTTLS submission port (587).";
        if (string.IsNullOrEmpty(Username) != string.IsNullOrEmpty(Password)) return "Set both Sinere:Email:Username and Sinere:Email:Password, or neither.";
        return null;
    }
}

public enum EmailStatus { Pending = 0, Sent = 1, Failed = 2 }

/// <summary>Outbox row. The body (which can contain a one-time link) is encrypted with Data Protection and wiped once sent or abandoned.</summary>
public sealed class EmailMessage
{
    public Guid Id { get; set; } = Guid.NewGuid();
    public required string ToAddress { get; set; }
    public required string Subject { get; set; }
    public required string Kind { get; set; }
    public Guid? UserId { get; set; }
    public string? BodyProtected { get; set; }
    public EmailStatus Status { get; set; }
    public DateTimeOffset CreatedAt { get; set; } = DateTimeOffset.UtcNow;
    /// <summary>Not sent after this time (for example when the link inside has expired).</summary>
    public DateTimeOffset ExpiresAt { get; set; }
    public DateTimeOffset NextAttemptAt { get; set; } = DateTimeOffset.UtcNow;
    public int Attempts { get; set; }
    public Guid? LockId { get; set; }
    public DateTimeOffset? LockedUntil { get; set; }
    public DateTimeOffset? SentAt { get; set; }
    public string? LastError { get; set; }
}

/// <summary>Wakes the sender right after a message is queued (other instances pick it up on their next poll).</summary>
public sealed class EmailSignal
{
    private readonly SemaphoreSlim _signal = new(0, 1);
    public void Notify() { try { if (_signal.CurrentCount == 0) _signal.Release(); } catch (SemaphoreFullException) { } }
    public Task<bool> WaitAsync(TimeSpan timeout, CancellationToken ct) => _signal.WaitAsync(timeout, ct);
}

/// <summary>Queues email in the caller's DbContext so the message commits (or rolls back) with the change that caused it.</summary>
public sealed class EmailOutbox(IOptions<EmailOptions> options, IDataProtectionProvider dp, EmailSignal signal)
{
    internal const string ProtectorPurpose = "AbsoluteSinere.Email.v1";
    private static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web);

    public bool Enabled => options.Value.Enabled;

    /// <summary>Adds the message to <paramref name="db"/> (caller saves). Returns false when email is disabled or the address is unusable.</summary>
    public bool Enqueue(SinereDbContext db, string? to, EmailContent content, string kind, Guid? userId, DateTimeOffset? expiresAt = null)
    {
        if (!Enabled || string.IsNullOrWhiteSpace(to) || !MailAddress.TryCreate(to.Trim(), out var address)) return false;
        var body = JsonSerializer.Serialize(new StoredBody(content.Text, content.Html), Json);
        db.EmailMessages.Add(new EmailMessage
        {
            ToAddress = address.Address, Subject = EmailContent.CleanHeader(content.Subject), Kind = kind, UserId = userId,
            BodyProtected = dp.CreateProtector(ProtectorPurpose).Protect(body),
            ExpiresAt = expiresAt ?? DateTimeOffset.UtcNow.AddDays(2),
        });
        return true;
    }

    /// <summary>Call after SaveChanges so the local sender runs immediately.</summary>
    public void Flush() => signal.Notify();

    internal sealed record StoredBody(string Text, string Html);
}

/// <summary>Subject plus plain-text and HTML bodies. Build with <see cref="EmailTemplates"/>; every inserted value is HTML-encoded there.</summary>
public sealed record EmailContent(string Subject, string Text, string Html)
{
    internal static string CleanHeader(string value) => new string(value.Where(c => !char.IsControl(c)).ToArray()).Trim() is var s && s.Length > 250 ? s[..250] : s;
}

/// <summary>Plain ASCII templates. Values are encoded for HTML; the text part never contains markup.</summary>
public static class EmailTemplates
{
    private static string H(string v) => HtmlEncoder.Default.Encode(v);

    private static EmailContent Build(string product, string subject, string greeting, IReadOnlyList<string> paragraphs, (string Label, string Url)? action, string footer)
    {
        var text = new System.Text.StringBuilder().AppendLine(greeting).AppendLine();
        var html = new System.Text.StringBuilder()
            .Append("<!DOCTYPE html><html><body style=\"margin:0;padding:24px;background:#f6f7f9;font-family:Segoe UI,Arial,sans-serif;color:#1f2933\">")
            .Append("<table role=\"presentation\" style=\"max-width:560px;margin:0 auto;background:#ffffff;border:1px solid #e3e7ec;border-radius:8px\"><tr><td style=\"padding:28px\">")
            .Append("<p style=\"margin:0 0 16px;font-size:13px;color:#52606d\">").Append(H(product)).Append("</p>")
            .Append("<p style=\"margin:0 0 16px\">").Append(H(greeting)).Append("</p>");
        foreach (var p in paragraphs)
        {
            text.AppendLine(p).AppendLine();
            html.Append("<p style=\"margin:0 0 16px;line-height:1.5\">").Append(H(p)).Append("</p>");
        }
        if (action is { } a)
        {
            text.AppendLine(a.Label + ":").AppendLine(a.Url).AppendLine();
            html.Append("<p style=\"margin:24px 0\"><a href=\"").Append(H(a.Url)).Append("\" style=\"background:#1d5fd1;color:#ffffff;padding:10px 18px;border-radius:6px;text-decoration:none;display:inline-block\">")
                .Append(H(a.Label)).Append("</a></p><p style=\"margin:0 0 16px;font-size:13px;color:#52606d;word-break:break-all\">")
                .Append(H("If the button does not work, copy this address into your browser: ")).Append(H(a.Url)).Append("</p>");
        }
        text.AppendLine(footer);
        html.Append("<p style=\"margin:24px 0 0;font-size:12px;color:#7b8794\">").Append(H(footer)).Append("</p></td></tr></table></body></html>");
        return new EmailContent($"{product}: {subject}", text.ToString(), html.ToString());
    }

    private static string Name(User u) => u.DisplayName ?? u.GivenName ?? u.Username ?? "there";
    private static string Utc(DateTimeOffset t) => t.UtcDateTime.ToString("yyyy-MM-dd HH:mm") + " UTC";
    private const string NotYou = "If you did not expect this message, you can ignore it. Never share this link with anyone.";

    public static EmailContent Invite(string product, User u, string url, DateTimeOffset expires) => Build(product, "You have been invited",
        $"Hello {Name(u)},",
        [$"An account has been created for you. Your username is {u.Username}.", $"Choose your password using the link below. The link works once and expires at {Utc(expires)}."],
        ("Set your password", url), NotYou);

    public static EmailContent PasswordReset(string product, User u, string url, DateTimeOffset expires, bool selfService) => Build(product, "Reset your password",
        $"Hello {Name(u)},",
        [selfService ? "We received a request to reset the password for your account." : "An administrator started a password reset for your account.",
         $"Choose a new password using the link below. The link works once and expires at {Utc(expires)}. All your existing sign-ins will be ended."],
        ("Reset your password", url), NotYou);

    public static EmailContent PasswordChanged(string product, User u, DateTimeOffset at) => Build(product, "Your password was changed",
        $"Hello {Name(u)},",
        [$"The password for your account ({u.Username}) was changed at {Utc(at)}.", "If you did not do this, contact your administrator immediately."],
        null, "This is an automatic security notification.");

    public static EmailContent Test(string product, string server) => Build(product, "Test message",
        "Hello,", [$"This is a test message from {product}, sent through {server}.", "If you can read this, invite and password reset emails will be delivered."],
        null, "This is an automatic message.");

    public static EmailContent AccountLocked(string product, User u, DateTimeOffset at) => Build(product, "Your account was locked",
        $"Hello {Name(u)},",
        [$"Your account ({u.Username}) was locked by an administrator at {Utc(at)}. You cannot sign in until it is unlocked.", "Contact your administrator if you have questions."],
        null, "This is an automatic security notification.");
}

/// <summary>
/// Sends queued email with System.Net.Mail (STARTTLS required, certificate validated by the platform).
/// Rows are claimed with a lease, so several instances never send the same message twice concurrently.
/// </summary>
public sealed class EmailSender(IDbContextFactory<SinereDbContext> factory, IOptions<EmailOptions> options, IDataProtectionProvider dp, EmailSignal signal, ILogger<EmailSender> logger) : BackgroundService
{
    private const int BatchSize = 20;
    private static readonly TimeSpan Poll = TimeSpan.FromSeconds(15);
    private static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web);

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        if (!options.Value.Enabled) return;
        while (!stoppingToken.IsCancellationRequested)
        {
            try
            {
                while (await SendBatchAsync(stoppingToken) == BatchSize) { }
            }
            catch (Exception ex) when (ex is not OperationCanceledException) { logger.LogError(ex, "Email sender failed"); }
            try { await signal.WaitAsync(Poll, stoppingToken); }
            catch (OperationCanceledException) { return; }
        }
    }

    /// <summary>Claims and sends one batch; returns the number claimed.</summary>
    public async Task<int> SendBatchAsync(CancellationToken ct)
    {
        var o = options.Value;
        await using var db = await factory.CreateDbContextAsync(ct);
        var now = DateTimeOffset.UtcNow;
        var lockId = Guid.NewGuid();
        var lease = now.AddSeconds(o.TimeoutSeconds * 2 + 30);
        var claimed = await db.EmailMessages
            .Where(m => m.Status == EmailStatus.Pending && m.NextAttemptAt <= now && (m.LockedUntil == null || m.LockedUntil < now))
            .OrderBy(m => m.NextAttemptAt).Take(BatchSize)
            .ExecuteUpdateAsync(s => s.SetProperty(m => m.LockId, lockId).SetProperty(m => m.LockedUntil, lease), ct);
        if (claimed == 0) return 0;

        var batch = await db.EmailMessages.Where(m => m.LockId == lockId).ToListAsync(ct);
        using var client = CreateClient(o);
        var protector = dp.CreateProtector(EmailOutbox.ProtectorPurpose);
        foreach (var m in batch)
        {
            now = DateTimeOffset.UtcNow;
            if (m.ExpiresAt <= now || m.BodyProtected is null) { Finish(m, EmailStatus.Failed, "Expired before it could be sent."); continue; }
            try
            {
                var body = JsonSerializer.Deserialize<EmailOutbox.StoredBody>(protector.Unprotect(m.BodyProtected), Json)
                    ?? throw new InvalidOperationException("Empty message body.");
                using var message = new MailMessage { From = new MailAddress(o.FromAddress!, o.FromName), Subject = m.Subject, Body = body.Text, IsBodyHtml = false };
                message.To.Add(new MailAddress(m.ToAddress));
                message.AlternateViews.Add(AlternateView.CreateAlternateViewFromString(body.Html, System.Text.Encoding.UTF8, "text/html"));
                using var timeout = CancellationTokenSource.CreateLinkedTokenSource(ct);
                timeout.CancelAfter(TimeSpan.FromSeconds(o.TimeoutSeconds));
                await client.SendMailAsync(message, timeout.Token);
                Finish(m, EmailStatus.Sent, null);
                m.SentAt = now;
            }
            catch (Exception ex) when (ex is not OperationCanceledException || !ct.IsCancellationRequested)
            {
                m.Attempts++;
                var error = $"{ex.GetType().Name}: {ex.Message}";
                if (m.Attempts >= o.MaxAttempts || ex is System.Security.Cryptography.CryptographicException or FormatException) Finish(m, EmailStatus.Failed, error);
                else
                {
                    m.LastError = Truncate(error);
                    m.NextAttemptAt = now.AddSeconds(Math.Min(3600, 30 * Math.Pow(2, m.Attempts - 1)));
                    m.LockId = null; m.LockedUntil = null;
                }
                logger.LogWarning("Email {Id} ({Kind}) attempt {Attempt} failed: {Error}", m.Id, m.Kind, m.Attempts, error);
            }
        }
        await db.SaveChangesAsync(CancellationToken.None);
        return claimed;
    }

    private static void Finish(EmailMessage m, EmailStatus status, string? error)
    {
        m.Status = status;
        m.BodyProtected = null; // the one-time link is not kept once the message is done
        m.LastError = Truncate(error);
        m.LockId = null; m.LockedUntil = null;
    }

    private static string? Truncate(string? v) => v is null ? null : v.Length > 500 ? v[..500] : v;

    /// <summary>Sends one message immediately, bypassing the outbox (the send-test-email command). Throws on failure.</summary>
    public static async Task SendDirectAsync(EmailOptions o, string to, EmailContent content, CancellationToken ct)
    {
        using var client = CreateClient(o);
        using var message = new MailMessage { From = new MailAddress(o.FromAddress!, o.FromName), Subject = content.Subject, Body = content.Text, IsBodyHtml = false };
        message.To.Add(new MailAddress(to));
        message.AlternateViews.Add(AlternateView.CreateAlternateViewFromString(content.Html, System.Text.Encoding.UTF8, "text/html"));
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(ct);
        timeout.CancelAfter(TimeSpan.FromSeconds(o.TimeoutSeconds));
        await client.SendMailAsync(message, timeout.Token);
    }

    private static SmtpClient CreateClient(EmailOptions o)
    {
        if (o.UsesPickup)
        {
            Directory.CreateDirectory(o.PickupDirectory!);
            return new SmtpClient { DeliveryMethod = SmtpDeliveryMethod.SpecifiedPickupDirectory, PickupDirectoryLocation = Path.GetFullPath(o.PickupDirectory!) };
        }
        var client = new SmtpClient(o.Host, o.Port) { EnableSsl = true, DeliveryMethod = SmtpDeliveryMethod.Network, Timeout = o.TimeoutSeconds * 1000, UseDefaultCredentials = false };
        if (!string.IsNullOrEmpty(o.Username)) client.Credentials = new NetworkCredential(o.Username, o.Password);
        return client;
    }
}

public static class EmailModule
{
    public static void AddEmail(IServiceCollection services, IConfiguration config, IHostEnvironment env)
    {
        var allowPickup = env.IsDevelopment() || env.IsEnvironment("Testing");
        services.AddOptions<EmailOptions>().Bind(config.GetSection(EmailOptions.Section)).ValidateDataAnnotations()
            .Validate(o => !o.Enabled || o.Problem(allowPickup) is null, "Invalid Sinere:Email configuration (see the startup error).").ValidateOnStart();
        var probe = config.GetSection(EmailOptions.Section).Get<EmailOptions>() ?? new EmailOptions();
        if (probe.Enabled && probe.Problem(allowPickup) is { } problem) throw new InvalidOperationException(problem);
        services.AddSingleton<EmailSignal>();
        services.AddSingleton<EmailOutbox>();
        services.AddHostedService<EmailSender>();
    }
}
