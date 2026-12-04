using System.Text;
using AbsoluteSinere.ApiKeys;
using AbsoluteSinere.Data;
using AbsoluteSinere.Infrastructure;
using Microsoft.EntityFrameworkCore;
using static AbsoluteSinere.Admin.AdminModule;

namespace AbsoluteSinere.Admin;

/// <summary>API keys, signing keys, sessions, audit, device-code and QR-login monitoring.</summary>
public static class AdminSecurity
{
    public sealed record ApiKeyCreate(string Name, Guid ApplicationId, Guid ServicePrincipalId, string[] Scopes, int? ExpiresInDays);
    public sealed record ApiKeyRotate(int? ExpiresInDays, int? RevokeOldAfterMinutes);
    public sealed record KeyCreate(KeyUse Use);

    public static void Map(RouteGroupBuilder api)
    {
        // ---- API keys ----
        api.MapGet("/api-keys", async (SinereDbContext db, Guid? applicationId, string? q, int? page, int? pageSize, CancellationToken ct) =>
        {
            var query = db.ApiKeys.AsNoTracking().AsQueryable();
            if (applicationId is { } aid) query = query.Where(k => k.ApplicationId == aid);
            if (!string.IsNullOrWhiteSpace(q)) query = query.Where(k => k.Name.Contains(q) || k.Prefix.Contains(q));
            var paged = await PageAsync(ApiKeys(query.OrderByDescending(k => k.CreatedAt)), page, pageSize, ct);
            return Results.Json(new Paged<object>(paged.Items.Select(WithState).ToList(), paged.Total, paged.Page, paged.PageSize));
        });
        api.MapPost("/api-keys", async (HttpContext ctx, ApiKeyCreate body, SinereDbContext db, ApiKeyService keys, ClientStore clients, CancellationToken ct) =>
        {
            var e = new Dictionary<string, string[]>();
            if (string.IsNullOrWhiteSpace(body.Name) || body.Name.Length > 200 || HasControl(body.Name)) e["name"] = ["Name is required (max 200 characters, no control characters)."];
            var app = await db.Applications.AsNoTracking().FirstOrDefaultAsync(a => a.Id == body.ApplicationId && a.Kind != ApplicationKind.Platform, ct);
            if (app is null) e["applicationId"] = ["Select the application (API) the key may call."];
            if (!await db.ServicePrincipals.AnyAsync(s => s.Id == body.ServicePrincipalId && s.Status == EntityStatus.Active, ct)) e["servicePrincipalId"] = ["Select an active service principal."];
            if (body.ExpiresInDays is < 1 or > 730) e["expiresInDays"] = ["Choose between 1 and 730 days."];
            var catalog = await clients.GetScopesAsync(ct);
            var scopes = (body.Scopes ?? []).Distinct().ToArray();
            if (scopes.Any(s => !catalog.TryGetValue(s, out var info) || info.ApplicationId != body.ApplicationId))
                e["scopes"] = ["Scopes must be resource scopes registered for the selected application."];
            if (e.Count > 0) return Invalid(e);
            var (key, entity) = await keys.CreateAsync(body.Name.Trim(), body.ApplicationId, body.ServicePrincipalId, scopes, body.ExpiresInDays ?? 365, Actor(ctx), null, ct);
            return Results.Json(new { key, info = WithState(await ApiKeys(db.ApiKeys.Where(k => k.Id == entity.Id)).FirstAsync(ct)) }, statusCode: 201);
        });
        api.MapPost("/api-keys/{id:guid}/rotate", async (Guid id, ApiKeyRotate body, SinereDbContext db, ApiKeyService keys, HttpContext ctx, CancellationToken ct) =>
        {
            if (body.ExpiresInDays is < 1 or > 730) return Invalid("expiresInDays", "Choose between 1 and 730 days.");
            var result = await keys.RotateAsync(id, body.ExpiresInDays ?? 365, body.RevokeOldAfterMinutes ?? 60, Actor(ctx), ct);
            if (result is null) return Results.NotFound();
            return Results.Json(new { key = result.Value.Key, info = WithState(await ApiKeys(db.ApiKeys.Where(k => k.Id == result.Value.Entity.Id)).FirstAsync(ct)) });
        });
        api.MapPost("/api-keys/{id:guid}/revoke", async (Guid id, SinereDbContext db, ApiKeyService keys, CancellationToken ct) =>
            await keys.RevokeAsync(id, ct) is null ? Results.NotFound() : Results.Json(WithState(await ApiKeys(db.ApiKeys.Where(k => k.Id == id)).FirstAsync(ct))));

        // ---- Signing keys ----
        api.MapGet("/keys", async (SinereDbContext db, CancellationToken ct) =>
            Results.Json((await db.SigningKeys.AsNoTracking().OrderByDescending(k => k.CreatedAt).ToListAsync(ct)).Select(ToKeyInfo)));
        api.MapPost("/keys", async (HttpContext ctx, KeyCreate body, KeyStore store, CancellationToken ct) =>
        {
            if (body.Use is not (KeyUse.Signing or KeyUse.Saml)) return Invalid("use", "Choose Signing or Saml.");
            var key = await store.CreatePendingAsync(body.Use, ct);
            ctx.RequestServices.GetRequiredService<AuditLog>().Write(AuditEvents.KeyLifecycle, targetType: "key", targetId: key.Kid, details: new { action = "create", use = body.Use.ToString() });
            return Results.Json(ToKeyInfo(key), statusCode: 201);
        });
        api.MapPost("/keys/{id:guid}/{action:regex(^(activate|retire)$)}", async (HttpContext ctx, Guid id, string action, KeyStore store, SinereDbContext db, CancellationToken ct) =>
        {
            if (!await db.SigningKeys.AnyAsync(k => k.Id == id, ct)) return Problem(Messages.NotFound, 404); // A-I9
            try
            {
                if (action == "activate") await store.ActivateAsync(id, ct); else await store.RetireAsync(id, ct);
            }
            catch (InvalidOperationException ex) { return Problem(Messages.ValidationFailed, 400, ex.Message); }
            var key = await db.SigningKeys.AsNoTracking().FirstOrDefaultAsync(k => k.Id == id, ct);
            if (key is null) return Results.NotFound();
            ctx.RequestServices.GetRequiredService<AuditLog>().Write(AuditEvents.KeyLifecycle, targetType: "key", targetId: key.Kid, details: new { action });
            return Results.Json(ToKeyInfo(key));
        });

        // ---- Sessions ----
        api.MapGet("/sessions", async (SinereDbContext db, Guid? userId, bool? activeOnly, int? page, int? pageSize, CancellationToken ct) =>
        {
            var now = DateTimeOffset.UtcNow;
            var q = db.Sessions.AsNoTracking().AsQueryable();
            if (userId is { } uid) q = q.Where(s => s.UserId == uid);
            if (activeOnly != false) q = q.Where(s => s.RevokedAt == null && s.AbsoluteExpiresAt > now);
            return Results.Json(await PageAsync(q.OrderByDescending(s => s.LastSeenAt).Select(s => new
            {
                s.Id, s.UserId, userName = s.User!.DisplayName ?? s.User.Username ?? s.User.Email ?? "", s.CreatedAt, s.LastSeenAt, s.AbsoluteExpiresAt, s.Amr,
                s.IpAddress, s.UserAgent, s.RevokedAt, active = s.RevokedAt == null && s.AbsoluteExpiresAt > now,
            }), page, pageSize, ct));
        });
        api.MapPost("/sessions/{id:guid}/revoke", async (HttpContext ctx, Guid id, SessionService sessions, SinereDbContext db, CancellationToken ct) =>
        {
            if (!await db.Sessions.AnyAsync(s => s.Id == id, ct)) return Results.NotFound();
            await sessions.RevokeAsync(id, "admin", ct);
            Audit(ctx, "revoke", "session", id);
            return Results.NoContent();
        });

        // ---- Audit ----
        api.MapGet("/audit", async (SinereDbContext db, string? eventType, string? outcome, string? code, DateTimeOffset? from, DateTimeOffset? to, string? q, int? page, int? pageSize, CancellationToken ct) =>
            Results.Json(await PageAsync(Filter(db, eventType, outcome, code, from, to, q).OrderByDescending(e => e.Id), page, pageSize, ct))).RequireRateLimiting(RateLimits.Search);
        api.MapGet("/audit/event-types", async (SinereDbContext db, CancellationToken ct) =>
            Results.Json(await db.AuditEvents.AsNoTracking().Select(e => e.EventType).Distinct().OrderBy(e => e).ToListAsync(ct)));
        api.MapGet("/audit/export", async (HttpContext ctx, SinereDbContext db, string? eventType, string? outcome, string? code, DateTimeOffset? from, DateTimeOffset? to, string? q, CancellationToken ct) =>
        {
            var rows = await Filter(db, eventType, outcome, code, from, to, q).OrderByDescending(e => e.Id).Take(10_000).ToListAsync(ct);
            var sb = new StringBuilder("id,timestamp,code,eventType,outcome,actorType,actorId,actorName,targetType,targetId,clientId,ipAddress,correlationId,details\r\n");
            foreach (var e in rows)
                sb.AppendJoin(',', new[] { e.Id.ToString(), e.Timestamp.ToString("O"), e.Code, e.EventType, e.Outcome, e.ActorType, e.ActorId, e.ActorName, e.TargetType, e.TargetId, e.ClientId, e.IpAddress, e.CorrelationId, e.Details }.Select(Csv)).Append("\r\n");
            return Results.File(Encoding.UTF8.GetBytes(sb.ToString()), "text/csv", $"audit-{DateTimeOffset.UtcNow:yyyyMMddHHmmss}.csv");
        }).RequireRateLimiting(RateLimits.Export);

        // ---- Cross-device monitoring ----
        api.MapGet("/device-authorizations", async (SinereDbContext db, CrossDeviceStatus? status, int? page, int? pageSize, CancellationToken ct) =>
        {
            var q = db.DeviceAuthorizations.AsNoTracking().AsQueryable();
            if (status is { } s) q = q.Where(d => d.Status == s);
            return Results.Json(await PageAsync(q.OrderByDescending(d => d.CreatedAt).Select(d => new
            {
                d.Id, clientId = d.OAuthClient!.ClientId, clientName = d.OAuthClient.DisplayName, scopes = d.Scopes, d.Status, d.CreatedAt, d.ExpiresAt,
                d.UserId, userName = db.Users.Where(u => u.Id == d.UserId).Select(u => u.DisplayName ?? u.Username).FirstOrDefault(),
                d.DecidedAt, d.ConsumedAt, d.RequestIp,
            }), page, pageSize, ct));
        });
        api.MapGet("/qr-logins", async (SinereDbContext db, CrossDeviceStatus? status, int? page, int? pageSize, CancellationToken ct) =>
        {
            var q = db.QrLoginChallenges.AsNoTracking().AsQueryable();
            if (status is { } s) q = q.Where(c => c.Status == s);
            return Results.Json(await PageAsync(q.OrderByDescending(c => c.CreatedAt).Select(c => new
            {
                c.Id, c.ApplicationName, c.Status, c.CreatedAt, c.ExpiresAt, c.ScannedAt, c.ApprovedUserId,
                approvedUserName = db.Users.Where(u => u.Id == c.ApprovedUserId).Select(u => u.DisplayName ?? u.Username).FirstOrDefault(),
                c.DecidedAt, c.ConsumedAt, c.RequestIp,
            }), page, pageSize, ct));
        });
    }

    public static object ToKeyInfo(SigningKey k) => new { k.Id, k.Kid, k.Use, k.Status, k.Algorithm, k.CreatedAt, k.ActivatedAt, k.ExpiresAt, k.RetiredAt };

    private sealed record ApiKeyRow(Guid Id, string Name, string Prefix, Guid ServicePrincipalId, string ServicePrincipalName, Guid ApplicationId, string ApplicationName,
        string Scopes, string? CreatedBy, DateTimeOffset CreatedAt, DateTimeOffset? ExpiresAt, DateTimeOffset? RevokedAt, DateTimeOffset? LastUsedAt);

    private static IQueryable<ApiKeyRow> ApiKeys(IQueryable<ApiKey> q) => q.Select(k => new ApiKeyRow(k.Id, k.Name, k.Prefix, k.ServicePrincipalId, k.ServicePrincipal!.Name,
        k.ApplicationId, k.Application!.Name, k.Scopes, k.CreatedBy, k.CreatedAt, k.ExpiresAt, k.RevokedAt, k.LastUsedAt));

    private static object WithState(ApiKeyRow k) => new
    {
        k.Id, k.Name, k.Prefix, k.ServicePrincipalId, k.ServicePrincipalName, k.ApplicationId, k.ApplicationName, scopes = SpaceList.Split(k.Scopes),
        k.CreatedBy, k.CreatedAt, k.ExpiresAt, k.RevokedAt, k.LastUsedAt,
        state = k.RevokedAt is not null ? "Revoked" : k.ExpiresAt is { } e && e <= DateTimeOffset.UtcNow ? "Expired" : "Active",
    };

    private static IQueryable<AuditEvent> Filter(SinereDbContext db, string? eventType, string? outcome, string? code, DateTimeOffset? from, DateTimeOffset? to, string? q)
    {
        var query = db.AuditEvents.AsNoTracking().AsQueryable();
        if (!string.IsNullOrWhiteSpace(code)) query = query.Where(e => e.Code == code.Trim().ToUpperInvariant());
        if (!string.IsNullOrWhiteSpace(eventType)) query = query.Where(e => e.EventType == eventType);
        if (!string.IsNullOrWhiteSpace(outcome)) query = query.Where(e => e.Outcome == outcome);
        if (from is { } f) query = query.Where(e => e.Timestamp >= f);
        if (to is { } t) query = query.Where(e => e.Timestamp <= t);
        if (!string.IsNullOrWhiteSpace(q))
            query = query.Where(e => (e.ActorName != null && e.ActorName.Contains(q)) || (e.TargetId != null && e.TargetId.Contains(q)) || (e.ClientId != null && e.ClientId.Contains(q))
                                     || (e.IpAddress != null && e.IpAddress.Contains(q)) || (e.CorrelationId != null && e.CorrelationId.Contains(q)));
        return query;
    }

    /// <summary>CSV escaping with formula-injection neutralisation for spreadsheet consumers.</summary>
    private static string Csv(string? v)
    {
        if (string.IsNullOrEmpty(v)) return "";
        if (v[0] is '=' or '+' or '-' or '@' or '\t' or '\r') v = "'" + v;
        return v.IndexOfAny([',', '"', '\n', '\r']) >= 0 ? "\"" + v.Replace("\"", "\"\"") + "\"" : v;
    }
}
