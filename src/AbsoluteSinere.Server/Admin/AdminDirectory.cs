using AbsoluteSinere.Data;
using AbsoluteSinere.Infrastructure;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Caching.Memory;
using static AbsoluteSinere.Admin.AdminModule;

namespace AbsoluteSinere.Admin;

/// <summary>Users, service principals, roles, permissions and assignments (RB-01..08).</summary>
public static class AdminDirectory
{
    public sealed record RoleCreate(Guid ApplicationId, string Name, string? Description);
    public sealed record RoleUpdate(string Name, string? Description, EntityStatus Status);
    public sealed record RolePermissionsUpdate(Guid[] PermissionIds);
    public sealed record PermissionCreate(Guid ApplicationId, string Name, string? Description);
    public sealed record AssignmentCreate(Guid RoleId, PrincipalType PrincipalType, Guid PrincipalId);
    public sealed record ServicePrincipalCreate(string Name, string? Owner);
    public sealed record UserTypeChange(UserType UserType);
    public sealed record PermissionBulkCreate(Guid ApplicationId, string[] Names, string? Description);

    public static void Map(RouteGroupBuilder api)
    {
        // ---- Users ----
        api.MapGet("/users", async (SinereDbContext db, string? q, EntityStatus? status, UserType? type, int? page, int? pageSize, CancellationToken ct) =>
        {
            var query = db.Users.AsNoTracking();
            if (type is { } ut) query = query.Where(u => u.UserType == ut);
            if (q?.Length > 200) return Invalid("q", "Search text is limited to 200 characters.");
            if (!string.IsNullOrWhiteSpace(q)) query = query.Where(u => (u.Username != null && u.Username.Contains(q)) || (u.Email != null && u.Email.Contains(q)) || (u.DisplayName != null && u.DisplayName.Contains(q)));
            if (status is { } s) query = query.Where(u => u.Status == s);
            return Results.Json(await PageAsync(UserSummaries(db, query.OrderBy(u => u.DisplayName ?? u.Username)), page, pageSize, ct));
        });
        api.MapGet("/users/{id:guid}", async (Guid id, SinereDbContext db, CancellationToken ct) =>
        {
            var summary = await UserSummaries(db, db.Users.AsNoTracking().Where(u => u.Id == id)).FirstOrDefaultAsync(ct);
            if (summary is null) return Results.NotFound();
            var now = DateTimeOffset.UtcNow;
            var external = await (from e in db.ExternalIdentities.AsNoTracking()
                                  join p in db.FederationProviders on e.ProviderId equals p.Id into pj
                                  from p in pj.DefaultIfEmpty()
                                  where e.UserId == id
                                  select new { providerName = p == null ? "(deleted provider)" : p.DisplayName, e.Issuer, e.Subject, e.Email, e.LinkedAt, e.LastLoginAt }).ToListAsync(ct);
            var account = await db.Users.AsNoTracking().Where(u => u.Id == id).Select(u => new
            {
                u.EmailVerified, u.GivenName, u.FamilyName, u.CreatedBy, u.LockedAt, u.LockReason, lockoutEnd = u.LockoutEnd > now ? u.LockoutEnd : null,
                u.MustChangePassword, u.PasswordChangedAt, hasPassword = u.PasswordHash != null,
                pendingInviteExpiresAt = db.UserTokens.Where(t => t.UserId == u.Id && t.Purpose == UserTokenPurpose.Invite && t.ConsumedAt == null && t.ExpiresAt > now)
                    .Select(t => (DateTimeOffset?)t.ExpiresAt).FirstOrDefault(),
            }).FirstAsync(ct);
            return Results.Json(new
            {
                summary.Id, summary.Username, summary.Email, summary.DisplayName, summary.Status, summary.IsLocal, summary.CreatedAt, summary.LastLoginAt, summary.Source, summary.UserType,
                summary.Locked, account.EmailVerified, account.GivenName, account.FamilyName, account.CreatedBy, account.LockedAt, account.LockReason, account.lockoutEnd,
                account.MustChangePassword, account.PasswordChangedAt, account.hasPassword, account.pendingInviteExpiresAt,
                externalIdentities = external,
                roles = await Assignments(db, db.PrincipalRoles.Where(r => r.PrincipalType == PrincipalType.User && r.PrincipalId == id)).ToListAsync(ct),
                activeSessions = await db.Sessions.CountAsync(s => s.UserId == id && s.RevokedAt == null && s.AbsoluteExpiresAt > now, ct),
            });
        });
        api.MapPost("/users/{id:guid}/{action:regex(^(enable|disable)$)}", async (HttpContext ctx, Guid id, string action, SinereDbContext db, SessionService sessions, CancellationToken ct) =>
        {
            var self = SessionService.FromPrincipal(ctx.User)!.UserId;
            if (id == self && action == "disable") return Problem(Messages.ValidationFailed, 400, "You cannot disable your own account.");
            var status = action == "enable" ? EntityStatus.Active : EntityStatus.Disabled;
            // A-L6: check and write under one exclusive application lock so concurrent admin removals cannot both pass.
            var outcome = await db.InTransactionAsync(async c =>
            {
                await AdminGuardLockAsync(db, c);
                if (status == EntityStatus.Disabled && await IsLastActiveAdminAsync(db, id, c)) return "last";
                return await db.Users.Where(u => u.Id == id).ExecuteUpdateAsync(s => s.SetProperty(u => u.Status, status), c) == 0 ? "missing" : "ok";
            }, ct);
            if (outcome == "last") return Problem(Messages.LastAdmin, 400, "At least one active platform administrator must remain.");
            if (outcome == "missing") return Results.NotFound();
            if (status == EntityStatus.Disabled) await sessions.RevokeAllForUserAsync(id, "user_disabled", ct);
            Audit(ctx, action, "user", id);
            return Results.Json(await UserSummaries(db, db.Users.Where(u => u.Id == id)).FirstAsync(ct));
        });
        api.MapPost("/users/{id:guid}/type", async (HttpContext ctx, Guid id, UserTypeChange body, SinereDbContext db, IMemoryCache cache, CancellationToken ct) =>
        {
            // A-M6: only defined values; integers are rejected by the JSON converter as well.
            if (!Enum.IsDefined(body.UserType)) return Invalid("userType", "Choose IdpUser or AppUser.");
            var outcome = await db.InTransactionAsync(async c =>
            {
                await AdminGuardLockAsync(db, c);
                var user = await db.Users.FirstOrDefaultAsync(u => u.Id == id, c);
                if (user is null) return "missing";
                if (user.UserType == body.UserType) return "ok";
                if (body.UserType != UserType.IdpUser)
                {
                    if (id == SessionService.FromPrincipal(ctx.User)!.UserId) return "self";
                    if (await IsLastActiveAdminAsync(db, id, c)) return "last";
                    // App users never hold platform roles.
                    await db.PrincipalRoles.Where(r => r.PrincipalType == PrincipalType.User && r.PrincipalId == id
                        && (r.RoleId == Platform.AdminRoleId || r.RoleId == Platform.AuditorRoleId)).ExecuteDeleteAsync(c);
                }
                user.UserType = body.UserType;
                await db.SaveChangesAsync(c);
                return "ok";
            }, ct);
            if (outcome == "missing") return Problem(Messages.NotFound, 404);
            if (outcome == "self") return Problem(Messages.LastAdmin, 400, "You cannot change your own user type.");
            if (outcome == "last") return Problem(Messages.LastAdmin, 400);
            foreach (var roles in new[] { $"{Platform.AdminRole}", $"{Platform.AdminRole},{Platform.AuditorRole}" }) cache.Remove($"platform-roles:{id}:{roles}");
            Audit(ctx, "change_type", "user", id, new { userType = body.UserType.ToString() });
            return Results.Json(await UserSummaries(db, db.Users.Where(u => u.Id == id)).FirstAsync(ct));
        });
        api.MapPost("/users/{id:guid}/sessions/revoke", async (HttpContext ctx, Guid id, SessionService sessions, CancellationToken ct) =>
        {
            var revoked = await sessions.RevokeAllForUserAsync(id, "admin", ct);
            Audit(ctx, "revoke_sessions", "user", id, new { revoked });
            return Results.Json(new { revoked });
        });

        // ---- Service principals ----
        api.MapGet("/service-principals", async (SinereDbContext db, CancellationToken ct) =>
            Results.Json(await db.ServicePrincipals.AsNoTracking().OrderBy(s => s.Name)
                .Select(s => new { s.Id, s.Name, s.Owner, s.Status, s.OAuthClientId, s.CreatedAt }).ToListAsync(ct)));
        api.MapPost("/service-principals", async (HttpContext ctx, ServicePrincipalCreate body, SinereDbContext db, CancellationToken ct) =>
        {
            if (string.IsNullOrWhiteSpace(body.Name) || body.Name.Length > 200 || HasControl(body.Name)) return Invalid("name", "Name is required (max 200 characters, no control characters).");
            if (body.Owner?.Length > 400 || HasControl(body.Owner)) return Invalid("owner", "Max 400 characters, no control characters.");
            var sp = new ServicePrincipal { Name = body.Name.Trim(), Owner = body.Owner };
            db.ServicePrincipals.Add(sp);
            await db.SaveChangesAsync(ct);
            Audit(ctx, "create", "service_principal", sp.Id, new { sp.Name });
            return Results.Json(new { sp.Id, sp.Name, sp.Owner, sp.Status, sp.OAuthClientId, sp.CreatedAt }, statusCode: 201);
        });

        // ---- Principal search ----
        api.MapGet("/principals/search", async (SinereDbContext db, string? q, CancellationToken ct) =>
        {
            if (string.IsNullOrWhiteSpace(q) || q.Length < 2 || q.Length > 200) return Results.Json(Array.Empty<object>());
            var users = await db.Users.AsNoTracking()
                .Where(u => (u.Username != null && u.Username.Contains(q)) || (u.Email != null && u.Email.Contains(q)) || (u.DisplayName != null && u.DisplayName.Contains(q)))
                .OrderBy(u => u.DisplayName).Take(15)
                .Select(u => new { type = PrincipalType.User, id = u.Id, name = u.DisplayName ?? u.Username ?? u.Email ?? u.Id.ToString(), detail = (string?)((u.UserType == UserType.IdpUser ? "IdP user" : "App user") + " | " + (u.Email ?? u.Username)) }).ToListAsync(ct);
            var sps = await db.ServicePrincipals.AsNoTracking().Where(s => s.Name.Contains(q)).OrderBy(s => s.Name).Take(5)
                .Select(s => new { type = PrincipalType.ServicePrincipal, id = s.Id, name = s.Name, detail = s.Owner }).ToListAsync(ct);
            return Results.Json(users.Concat(sps).Take(20));
        });

        // ---- Roles ----
        api.MapGet("/roles", async (SinereDbContext db, Guid? applicationId, CancellationToken ct) =>
        {
            var q = db.Roles.AsNoTracking().AsQueryable();
            if (applicationId is { } aid) q = q.Where(r => r.ApplicationId == aid);
            return Results.Json(await Roles(db, q.OrderBy(r => r.Application!.Name).ThenBy(r => r.Name)).ToListAsync(ct));
        });
        api.MapGet("/roles/{id:guid}", async (Guid id, SinereDbContext db, CancellationToken ct) =>
            await Roles(db, db.Roles.AsNoTracking().Where(r => r.Id == id)).FirstOrDefaultAsync(ct) is { } r ? Results.Json(r) : Results.NotFound());
        api.MapPost("/roles", async (HttpContext ctx, RoleCreate body, SinereDbContext db, CancellationToken ct) =>
        {
            if (body.ApplicationId == Platform.ApplicationId) return Invalid("applicationId", "Platform roles are built in.");
            if (await ValidateNameAsync(body.Name) is { } err) return err;
            if (body.Description?.Length > 400) return Invalid("description", "Max 400 characters.");
            if (!await db.Applications.AnyAsync(a => a.Id == body.ApplicationId, ct)) return Invalid("applicationId", "Unknown application.");
            if (await db.Roles.AnyAsync(r => r.ApplicationId == body.ApplicationId && r.Name == body.Name.Trim(), ct)) return Invalid("name", "A role with this name already exists in the application.");
            var role = new Role { ApplicationId = body.ApplicationId, Name = body.Name.Trim(), Description = body.Description };
            db.Roles.Add(role);
            await db.SaveChangesAsync(ct);
            Audit(ctx, "create", "role", role.Id, new { role.Name, body.ApplicationId });
            return Results.Json(await Roles(db, db.Roles.Where(r => r.Id == role.Id)).FirstAsync(ct), statusCode: 201);
        });
        api.MapPut("/roles/{id:guid}", async (HttpContext ctx, Guid id, RoleUpdate body, SinereDbContext db, CancellationToken ct) =>
        {
            var role = await db.Roles.FirstOrDefaultAsync(r => r.Id == id, ct);
            if (role is null) return Results.NotFound();
            if (role.ApplicationId == Platform.ApplicationId) return Problem(Messages.ProtectedObject, 400, "Platform roles cannot be modified.");
            if (await ValidateNameAsync(body.Name) is { } err) return err;
            if (await db.Roles.AnyAsync(r => r.ApplicationId == role.ApplicationId && r.Name == body.Name.Trim() && r.Id != id, ct)) return Invalid("name", "A role with this name already exists in the application.");
            (role.Name, role.Description, role.Status) = (body.Name.Trim(), body.Description, body.Status);
            await db.SaveChangesAsync(ct);
            Audit(ctx, "update", "role", id, new { role.Name, status = role.Status.ToString() });
            return Results.Json(await Roles(db, db.Roles.Where(r => r.Id == id)).FirstAsync(ct));
        });
        api.MapDelete("/roles/{id:guid}", async (HttpContext ctx, Guid id, SinereDbContext db, CancellationToken ct) =>
        {
            var role = await db.Roles.FirstOrDefaultAsync(r => r.Id == id, ct);
            if (role is null) return Results.NotFound();
            if (role.ApplicationId == Platform.ApplicationId) return Problem(Messages.ProtectedObject, 400, "Platform roles cannot be deleted.");
            await db.ExternalGroupRoleMappings.Where(m => m.RoleId == id).ExecuteDeleteAsync(ct);
            await db.RolePermissions.Where(m => m.RoleId == id).ExecuteDeleteAsync(ct);
            db.Roles.Remove(role);
            await db.SaveChangesAsync(ct);
            Audit(ctx, "delete", "role", id, new { role.Name });
            return Results.NoContent();
        });
        api.MapPut("/roles/{id:guid}/permissions", async (HttpContext ctx, Guid id, RolePermissionsUpdate body, SinereDbContext db, CancellationToken ct) =>
        {
            var role = await db.Roles.Include(r => r.Permissions).FirstOrDefaultAsync(r => r.Id == id, ct);
            if (role is null) return Results.NotFound();
            if (role.ApplicationId == Platform.ApplicationId) return Problem(Messages.ProtectedObject, 400, "Platform roles cannot be modified.");
            var ids = (body.PermissionIds ?? []).Distinct().ToArray();
            var valid = await db.Permissions.Where(p => ids.Contains(p.Id) && p.ApplicationId == role.ApplicationId).Select(p => p.Id).ToListAsync(ct);
            if (valid.Count != ids.Length) return Invalid("permissionIds", "Permissions must belong to the role's application.");
            role.Permissions.RemoveAll(p => !ids.Contains(p.PermissionId));
            foreach (var pid in ids.Where(p => role.Permissions.All(x => x.PermissionId != p))) role.Permissions.Add(new RolePermission { RoleId = id, PermissionId = pid });
            await db.SaveChangesAsync(ct);
            Audit(ctx, "set_permissions", "role", id, new { permissions = ids });
            return Results.Json(await Roles(db, db.Roles.Where(r => r.Id == id)).FirstAsync(ct));
        });

        // ---- Permissions ----
        api.MapGet("/permissions", async (SinereDbContext db, Guid? applicationId, string? q, CancellationToken ct) =>
        {
            var query = db.Permissions.AsNoTracking().AsQueryable();
            if (applicationId is { } aid) query = query.Where(p => p.ApplicationId == aid);
            if (!string.IsNullOrWhiteSpace(q)) query = query.Where(p => p.Name.Contains(q) || (p.Description != null && p.Description.Contains(q)));
            return Results.Json(await query.OrderBy(p => p.Name).Select(p => new { p.Id, p.ApplicationId, p.Name, p.Description }).ToListAsync(ct));
        });
        api.MapPost("/permissions", async (HttpContext ctx, PermissionCreate body, SinereDbContext db, CancellationToken ct) =>
        {
            if (body.ApplicationId == Platform.ApplicationId) return Invalid("applicationId", "Platform permissions are built in.");
            if (await ValidateNameAsync(body.Name) is { } err) return err;
            if (!await db.Applications.AnyAsync(a => a.Id == body.ApplicationId, ct)) return Invalid("applicationId", "Unknown application.");
            if (await db.Permissions.AnyAsync(p => p.ApplicationId == body.ApplicationId && p.Name == body.Name.Trim(), ct)) return Invalid("name", "This permission already exists.");
            var p = new Permission { ApplicationId = body.ApplicationId, Name = body.Name.Trim(), Description = body.Description };
            db.Permissions.Add(p);
            await db.SaveChangesAsync(ct);
            Audit(ctx, "create", "permission", p.Id, new { p.Name, body.ApplicationId });
            return Results.Json(new { p.Id, p.ApplicationId, p.Name, p.Description }, statusCode: 201);
        });
        api.MapPost("/permissions/bulk", async (HttpContext ctx, PermissionBulkCreate body, SinereDbContext db, CancellationToken ct) =>
        {
            if (body.ApplicationId == Platform.ApplicationId) return Invalid("applicationId", "Platform permissions are built in.");
            if (!await db.Applications.AnyAsync(a => a.Id == body.ApplicationId, ct)) return Invalid("applicationId", "Unknown application.");
            var names = (body.Names ?? []).Select(n => n.Trim()).Where(n => n.Length > 0).Distinct(StringComparer.Ordinal).ToList();
            if (names.Count == 0) return Invalid("names", "Enter at least one permission name.");
            if (names.Count > 1000) return Invalid("names", "At most 1000 permissions per request.");
            var bad = names.FirstOrDefault(n => n.Length > 200 || !System.Text.RegularExpressions.Regex.IsMatch(n, "^[A-Za-z0-9._:-]+$"));
            if (bad is not null) return Invalid("names", $"Invalid name: {bad}. Use letters, digits, . _ : -");
            var existing = await db.Permissions.Where(p => p.ApplicationId == body.ApplicationId && names.Contains(p.Name)).Select(p => p.Name).ToListAsync(ct);
            var created = names.Except(existing, StringComparer.Ordinal).Select(n => new Permission { ApplicationId = body.ApplicationId, Name = n, Description = body.Description }).ToList();
            db.Permissions.AddRange(created);
            await db.SaveChangesAsync(ct);
            Audit(ctx, "bulk_create", "permission", body.ApplicationId, new { created = created.Count, skipped = existing.Count });
            return Results.Json(new { created = created.Select(p => new { p.Id, p.ApplicationId, p.Name, p.Description }), skipped = existing }, statusCode: 201);
        });
        api.MapDelete("/permissions/{id:guid}", async (HttpContext ctx, Guid id, SinereDbContext db, CancellationToken ct) =>
        {
            if (!await db.Permissions.AnyAsync(p => p.Id == id && p.ApplicationId != Platform.ApplicationId, ct)) return Results.NotFound(); // A-I10
            await db.RolePermissions.Where(rp => rp.PermissionId == id).ExecuteDeleteAsync(ct);
            await db.UserPermissionOverrides.Where(o => o.PermissionId == id).ExecuteDeleteAsync(ct);
            await db.Permissions.Where(p => p.Id == id).ExecuteDeleteAsync(ct);
            Audit(ctx, "delete", "permission", id);
            return Results.NoContent();
        });

        // ---- Assignments ----
        api.MapGet("/role-assignments", async (SinereDbContext db, Guid? roleId, Guid? principalId, CancellationToken ct) =>
        {
            var q = db.PrincipalRoles.AsNoTracking().AsQueryable();
            if (roleId is { } rid) q = q.Where(r => r.RoleId == rid);
            if (principalId is { } pid) q = q.Where(r => r.PrincipalId == pid);
            return Results.Json(await Assignments(db, q).Take(500).ToListAsync(ct));
        });
        api.MapPost("/role-assignments", async (HttpContext ctx, AssignmentCreate body, SinereDbContext db, CancellationToken ct) =>
        {
            var role = await db.Roles.AsNoTracking().FirstOrDefaultAsync(r => r.Id == body.RoleId, ct);
            if (role is null) return Invalid("roleId", "Unknown role.");
            var exists = body.PrincipalType == PrincipalType.User
                ? await db.Users.AnyAsync(u => u.Id == body.PrincipalId, ct)
                : await db.ServicePrincipals.AnyAsync(s => s.Id == body.PrincipalId, ct);
            if (!exists) return Invalid("principalId", "Unknown principal.");
            if (role.ApplicationId == Platform.ApplicationId && body.PrincipalType != PrincipalType.User) return Invalid("principalType", "Platform roles can only be assigned to users.");
            if (role.ApplicationId == Platform.ApplicationId && !await db.Users.AnyAsync(u => u.Id == body.PrincipalId && u.UserType == UserType.IdpUser, ct))
                return Invalid("principalId", "Platform roles can only be assigned to IdP users. Change the user type first.");
            if (await db.PrincipalRoles.AnyAsync(r => r.RoleId == body.RoleId && r.PrincipalId == body.PrincipalId && r.PrincipalType == body.PrincipalType, ct))
                return Invalid("roleId", "The principal already has this role.");
            var a = new PrincipalRole { RoleId = body.RoleId, PrincipalType = body.PrincipalType, PrincipalId = body.PrincipalId, GrantedBy = Actor(ctx) };
            db.PrincipalRoles.Add(a);
            await db.SaveChangesAsync(ct);
            Audit(ctx, "grant_role", body.PrincipalType.ToString().ToLowerInvariant(), body.PrincipalId, new { role = role.Name, roleId = role.Id, applicationId = role.ApplicationId });
            return Results.Json(await Assignments(db, db.PrincipalRoles.Where(r => r.Id == a.Id)).FirstAsync(ct), statusCode: 201);
        });
        api.MapDelete("/role-assignments/{id:guid}", async (HttpContext ctx, Guid id, SinereDbContext db, CancellationToken ct) =>
        {
            var self = SessionService.FromPrincipal(ctx.User)!.UserId;
            PrincipalRole? a = null;
            var outcome = await db.InTransactionAsync(async c =>
            {
                await AdminGuardLockAsync(db, c);
                a = await db.PrincipalRoles.Include(r => r.Role).FirstOrDefaultAsync(r => r.Id == id, c);
                if (a is null) return "missing";
                if (a.RoleId == Platform.AdminRoleId && a.PrincipalId == self) return "self";
                if (a.RoleId == Platform.AdminRoleId && await IsLastActiveAdminAsync(db, a.PrincipalId, c)) return "last";
                db.PrincipalRoles.Remove(a);
                await db.SaveChangesAsync(c);
                return "ok";
            }, ct);
            if (outcome == "missing") return Results.NotFound();
            if (outcome == "self") return Problem(Messages.ValidationFailed, 400, "You cannot remove your own administrator role.");
            if (outcome == "last") return Problem(Messages.LastAdmin, 400, "At least one platform administrator must remain.");
            Audit(ctx, "revoke_role", a!.PrincipalType.ToString().ToLowerInvariant(), a.PrincipalId, new { role = a.Role?.Name, roleId = a.RoleId });
            return Results.NoContent();
        });
    }

    /// <summary>Serialises last-admin checks across requests and instances (SQL Server application lock, released at commit).</summary>
    internal static Task AdminGuardLockAsync(SinereDbContext db, CancellationToken ct) =>
        db.Database.ExecuteSqlRawAsync("EXEC sp_getapplock @Resource = N'sinere-platform-admin-guard', @LockMode = N'Exclusive', @LockOwner = N'Transaction', @LockTimeout = 10000", ct);

    /// <summary>True when the user is the only active holder of platform.admin (security review L1).</summary>
    internal static async Task<bool> IsLastActiveAdminAsync(SinereDbContext db, Guid userId, CancellationToken ct)
    {
        var activeAdmins = await (from pr in db.PrincipalRoles
                                  join u in db.Users on pr.PrincipalId equals u.Id
                                  where pr.RoleId == Platform.AdminRoleId && pr.PrincipalType == PrincipalType.User && u.Status == EntityStatus.Active && u.LockedAt == null
                                        && u.UserType == UserType.IdpUser
                                  select u.Id).ToListAsync(ct);
        return activeAdmins.Contains(userId) && activeAdmins.Count <= 1;
    }

    private sealed record UserSummaryRow(Guid Id, string? Username, string? Email, string? DisplayName, EntityStatus Status, bool IsLocal, DateTimeOffset CreatedAt, DateTimeOffset? LastLoginAt, string Source, UserType UserType, bool Locked);

    private static IQueryable<UserSummaryRow> UserSummaries(SinereDbContext db, IQueryable<User> q) => q.Select(u => new UserSummaryRow(
        u.Id, u.Username, u.Email, u.DisplayName, u.Status, u.IsLocal, u.CreatedAt, u.LastLoginAt,
        u.IsLocal ? "local" : db.ExternalIdentities.Where(e => e.UserId == u.Id).Join(db.FederationProviders, e => e.ProviderId, p => p.Id, (e, p) => p.DisplayName).FirstOrDefault() ?? "federated",
        u.UserType, u.LockedAt != null));

    private static IQueryable<object> Roles(SinereDbContext db, IQueryable<Role> q) => q.Select(r => new
    {
        r.Id, r.ApplicationId, applicationName = r.Application!.Name, r.Name, r.Description, r.Status,
        permissions = r.Permissions.Select(p => new { id = p.PermissionId, name = p.Permission!.Name }),
        assignmentCount = db.PrincipalRoles.Count(a => a.RoleId == r.Id),
    });

    public static IQueryable<object> Assignments(SinereDbContext db, IQueryable<PrincipalRole> q) => q.Select(a => new
    {
        a.Id, a.RoleId, roleName = a.Role!.Name, applicationId = a.Role.ApplicationId, applicationName = a.Role.Application!.Name,
        a.PrincipalType, a.PrincipalId,
        principalName = a.PrincipalType == PrincipalType.User
            ? db.Users.Where(u => u.Id == a.PrincipalId).Select(u => u.DisplayName ?? u.Username ?? u.Email).FirstOrDefault()
            : db.ServicePrincipals.Where(s => s.Id == a.PrincipalId).Select(s => s.Name).FirstOrDefault(),
        a.Source, a.GrantedAt, a.GrantedBy,
    });

    private static Task<IResult?> ValidateNameAsync(string? name) =>
        Task.FromResult<IResult?>(string.IsNullOrWhiteSpace(name) || name.Length > 200 || !System.Text.RegularExpressions.Regex.IsMatch(name.Trim(), "^[A-Za-z0-9._:-]+$")
            ? Invalid("name", "1-200 characters: letters, digits, . _ : -") : null);
}
