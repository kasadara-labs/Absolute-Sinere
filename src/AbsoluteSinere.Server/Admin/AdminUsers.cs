using System.Text;
using System.Text.RegularExpressions;
using AbsoluteSinere.Data;
using AbsoluteSinere.Infrastructure;
using AbsoluteSinere.Users;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;
using static AbsoluteSinere.Admin.AdminModule;

namespace AbsoluteSinere.Admin;

/// <summary>Local user lifecycle (create, import, invite, reset, lock) and user-level permission overrides.</summary>
public static partial class AdminUsers
{
    public sealed record UserCreate(string? Username, string? Email, string? DisplayName, string? GivenName, string? FamilyName, UserType UserType,
        string? Mode, string? Password, Guid[]? RoleIds, string? Delivery = null);
    public sealed record UserUpdate(string? Username, string? Email, string? DisplayName, string? GivenName, string? FamilyName);
    public sealed record PasswordReset(string? Mode, string? Password, string? Delivery = null);
    public sealed record InviteRequest(string? Delivery);
    public sealed record LockRequest(string? Reason);
    public sealed record OverrideItem(Guid PermissionId, PermissionEffect? Effect, string? Reason);
    public sealed record OverridesUpdate(Guid ApplicationId, OverrideItem[]? Overrides);
    public sealed record ImportRequest(string? Csv, bool DryRun, bool SendInvites, string? Delivery = null);
    public sealed record ImportRow(int Row, string? Username, string Status, string? Message, string? InviteUrl = null, bool Emailed = false);

    /// <summary>Email is the default when configured; "link" hands the link to the administrator instead.</summary>
    private static bool WantsEmail(string? delivery, UserAccountService accounts) => accounts.EmailEnabled && delivery is not "link";

    private static IResult LinkResult(IssuedLink link, bool emailed, string code) => emailed
        ? Results.Json(new { emailed = true, expiresAt = link.ExpiresAt, code = Messages.LinkEmailed })
        : Results.Json(new { url = link.Url, expiresAt = link.ExpiresAt, code });

    private const string PlatformCredentialRule = "Administrators and auditors reset their own password (Forgot password or Change password), or use the bootstrap-admin command. Another administrator cannot set it, so every action stays attributable.";

    /// <summary>True when the target holds a platform role and is not the caller (one admin must not be able to take over another admin's account).</summary>
    private static async Task<bool> IsOtherPlatformMemberAsync(HttpContext ctx, SinereDbContext db, Guid id, CancellationToken ct) =>
        id != SessionService.FromPrincipal(ctx.User)?.UserId
        && await db.PrincipalRoles.AnyAsync(r => r.PrincipalId == id && r.PrincipalType == PrincipalType.User
            && (r.RoleId == Platform.AdminRoleId || r.RoleId == Platform.AuditorRoleId), ct);

    private static readonly string[] ImportColumns = ["username", "email", "displayName", "givenName", "familyName", "userType", "roles"];

    [GeneratedRegex("^[A-Za-z0-9._@-]{3,100}$")]
    private static partial Regex UsernamePattern();

    [GeneratedRegex("^[^@\\s<>\"']{1,64}@[^@\\s<>\"']{1,250}\\.[A-Za-z]{2,}$")]
    private static partial Regex EmailPattern();

    public static void Map(RouteGroupBuilder api)
    {
        api.MapPost("/users", CreateAsync);
        api.MapPut("/users/{id:guid}", UpdateAsync);
        api.MapPost("/users/{id:guid}/invite", async (HttpContext ctx, Guid id, InviteRequest? body, SinereDbContext db, UserAccountService accounts, CancellationToken ct) =>
        {
            var user = await db.Users.AsNoTracking().FirstOrDefaultAsync(u => u.Id == id, ct);
            if (user is null) return Problem(Messages.NotFound, 404);
            if (!user.IsLocal) return Problem(Messages.NotLocalUser, 400);
            if (await IsOtherPlatformMemberAsync(ctx, db, id, ct)) return Problem(Messages.ProtectedObject, 400, PlatformCredentialRule);
            var (link, emailed) = await accounts.IssueLinkAsync(user, UserTokenPurpose.Invite, Actor(ctx), WantsEmail(body?.Delivery, accounts), ct);
            Audit(ctx, "invite", "user", id, new { expiresAt = link.ExpiresAt, emailed });
            return LinkResult(link, emailed, Messages.InviteCreated);
        });
        api.MapPost("/users/{id:guid}/password-reset", async (HttpContext ctx, Guid id, PasswordReset body, SinereDbContext db, UserAccountService accounts, CancellationToken ct) =>
        {
            var user = await db.Users.FirstOrDefaultAsync(u => u.Id == id, ct);
            if (user is null) return Problem(Messages.NotFound, 404);
            if (!user.IsLocal) return Problem(Messages.NotLocalUser, 400);
            if (await IsOtherPlatformMemberAsync(ctx, db, id, ct)) return Problem(Messages.ProtectedObject, 400, PlatformCredentialRule);
            if (body.Mode == "temporary")
            {
                if (await accounts.SetTemporaryPasswordAsync(user, body.Password ?? "", Actor(ctx), ct) is { } reason) return Invalid("password", reason);
                Audit(ctx, "set_temporary_password", "user", id);
                return Results.Json(new { mustChangePassword = true, code = Messages.Saved });
            }
            if (body.Mode is not (null or "link")) return Invalid("mode", "Choose link or temporary.");
            var (link, emailed) = await accounts.IssueLinkAsync(user, UserTokenPurpose.PasswordReset, Actor(ctx), WantsEmail(body.Delivery, accounts), ct);
            Audit(ctx, "issue_reset_link", "user", id, new { expiresAt = link.ExpiresAt, emailed });
            return LinkResult(link, emailed, Messages.ResetLinkCreated);
        });
        api.MapPost("/users/{id:guid}/lock", async (HttpContext ctx, Guid id, LockRequest body, SinereDbContext db, UserAccountService accounts, CancellationToken ct) =>
        {
            if (body.Reason?.Length > 400 || HasControl(body.Reason)) return Invalid("reason", "Max 400 characters, no control characters.");
            if (id == SessionService.FromPrincipal(ctx.User)!.UserId) return Problem(Messages.ValidationFailed, 400, "You cannot lock your own account.");
            var outcome = await db.InTransactionAsync(async c =>
            {
                await AdminDirectory.AdminGuardLockAsync(db, c);
                if (!await db.Users.AnyAsync(u => u.Id == id, c)) return "missing";
                if (await AdminDirectory.IsLastActiveAdminAsync(db, id, c)) return "last";
                var now = DateTimeOffset.UtcNow;
                await db.Users.Where(u => u.Id == id).ExecuteUpdateAsync(s => s.SetProperty(u => u.LockedAt, now).SetProperty(u => u.LockReason, body.Reason), c);
                return "ok";
            }, ct);
            if (outcome == "missing") return Problem(Messages.NotFound, 404);
            if (outcome == "last") return Problem(Messages.LastAdmin, 400);
            await accounts.LockAsync(id, body.Reason, ct); // revokes sessions and refresh tokens, clears role caches
            Audit(ctx, "lock", "user", id, new { reason = body.Reason });
            return Results.Json(await DetailAsync(db, id, ct));
        });
        api.MapPost("/users/{id:guid}/unlock", async (HttpContext ctx, Guid id, SinereDbContext db, UserAccountService accounts, CancellationToken ct) =>
        {
            if (!await accounts.UnlockAsync(id, ct)) return Problem(Messages.NotFound, 404);
            Audit(ctx, "unlock", "user", id);
            return Results.Json(await DetailAsync(db, id, ct));
        });

        api.MapGet("/users/{id:guid}/access", AccessAsync);
        api.MapPut("/users/{id:guid}/permission-overrides", SetOverridesAsync);
        api.MapGet("/users/{id:guid}/permission-overrides", async (Guid id, SinereDbContext db, CancellationToken ct) =>
            Results.Json(await db.UserPermissionOverrides.AsNoTracking().Where(o => o.UserId == id)
                .OrderBy(o => o.Permission!.ApplicationId).ThenBy(o => o.Permission!.Name)
                .Select(o => new
                {
                    o.Id, o.PermissionId, permissionName = o.Permission!.Name, applicationId = o.Permission.ApplicationId,
                    applicationName = db.Applications.Where(a => a.Id == o.Permission.ApplicationId).Select(a => a.Name).FirstOrDefault(),
                    effect = o.Effect.ToString(), o.Reason, o.GrantedAt, o.GrantedBy,
                }).ToListAsync(ct)));

        api.MapPost("/users/import", ImportAsync).WithMetadata(new Microsoft.AspNetCore.Mvc.RequestSizeLimitAttribute(2_000_000));
        api.MapGet("/users/import/template", () =>
            Results.File(Encoding.ASCII.GetBytes(string.Join(",", ImportColumns) + "\r\njdoe,jdoe@example.com,Jane Doe,Jane,Doe,AppUser,Orders Portal/orders.reader\r\n"),
                "text/csv", "users-template.csv"));
    }

    // ---- create / update ----

    private static async Task<IResult> CreateAsync(HttpContext ctx, UserCreate body, SinereDbContext db, UserAccountService accounts, CancellationToken ct)
    {
        var errors = ValidateProfile(body.Username, body.Email, body.DisplayName, body.GivenName, body.FamilyName);
        if (!Enum.IsDefined(body.UserType)) errors["userType"] = ["Choose IdpUser or AppUser."];
        var mode = body.Mode ?? "invite";
        if (mode is not ("invite" or "password" or "none")) errors["mode"] = ["Choose invite, password or none."];
        var username = body.Username?.Trim();
        if (username is not null && await db.Users.AnyAsync(u => u.Username == username, ct)) errors["username"] = ["This username is already used."];
        var roleIds = (body.RoleIds ?? []).Distinct().ToArray();
        var roles = await db.Roles.AsNoTracking().Where(r => roleIds.Contains(r.Id)).Select(r => new { r.Id, r.ApplicationId, r.Name }).ToListAsync(ct);
        if (roles.Count != roleIds.Length) errors["roleIds"] = ["Unknown role."];
        else if (body.UserType != UserType.IdpUser && roles.Any(r => r.ApplicationId == Platform.ApplicationId)) errors["roleIds"] = ["Platform roles can only be assigned to IdP users."];
        if (errors.Count > 0) return Invalid(errors);

        var user = new User
        {
            Username = username, Email = Clean(body.Email), DisplayName = Clean(body.DisplayName) ?? username, GivenName = Clean(body.GivenName),
            FamilyName = Clean(body.FamilyName), UserType = body.UserType, IsLocal = true, CreatedBy = Actor(ctx),
        };
        if (mode == "password")
        {
            if (accounts.CheckPassword(user, body.Password) is { } reason) return Invalid("password", reason);
            user.PasswordHash = UserAccountService.Hasher.HashPassword(user, body.Password!);
            user.MustChangePassword = true; // an administrator chose it, so the user replaces it at first sign-in
            user.PasswordChangedAt = DateTimeOffset.UtcNow;
        }
        db.Users.Add(user);
        foreach (var r in roles) db.PrincipalRoles.Add(new PrincipalRole { RoleId = r.Id, PrincipalType = PrincipalType.User, PrincipalId = user.Id, GrantedBy = Actor(ctx) });
        IssuedLink? link = null;
        var emailed = false;
        if (mode == "invite")
        {
            var (entity, l) = accounts.NewLink(user.Id, UserTokenPurpose.Invite, Actor(ctx));
            db.UserTokens.Add(entity);
            link = l;
            if (WantsEmail(body.Delivery, accounts)) emailed = accounts.QueueLinkEmail(user, UserTokenPurpose.Invite, l, await accounts.ProductNameAsync(ct));
        }
        await db.SaveChangesAsync(ct);
        if (emailed) accounts.FlushEmail();
        Audit(ctx, "create", "user", user.Id, new { user.Username, userType = user.UserType.ToString(), mode, emailed, roles = roles.Select(r => r.Name) });
        return Results.Json(new { user = await DetailAsync(db, user.Id, ct), inviteUrl = emailed ? null : link?.Url, inviteExpiresAt = link?.ExpiresAt, inviteEmailed = emailed }, statusCode: 201);
    }

    private static async Task<IResult> UpdateAsync(HttpContext ctx, Guid id, UserUpdate body, SinereDbContext db, CancellationToken ct)
    {
        var user = await db.Users.FirstOrDefaultAsync(u => u.Id == id, ct);
        if (user is null) return Problem(Messages.NotFound, 404);
        // Federated profiles are refreshed from the provider at every sign-in, so edits would be overwritten.
        if (!user.IsLocal) return Problem(Messages.NotLocalUser, 400, "Federated profiles come from the sign-in provider and are updated at each sign-in.");
        var errors = ValidateProfile(body.Username, body.Email, body.DisplayName, body.GivenName, body.FamilyName);
        var username = body.Username?.Trim();
        if (username is not null && await db.Users.AnyAsync(u => u.Username == username && u.Id != id, ct)) errors["username"] = ["This username is already used."];
        if (errors.Count > 0) return Invalid(errors);
        var before = new Dictionary<string, object?> { ["username"] = user.Username, ["email"] = user.Email, ["displayName"] = user.DisplayName };
        if (!string.Equals(user.Email, Clean(body.Email), StringComparison.OrdinalIgnoreCase)) user.EmailVerified = false;
        (user.Username, user.Email, user.DisplayName, user.GivenName, user.FamilyName) =
            (username, Clean(body.Email), Clean(body.DisplayName) ?? username, Clean(body.GivenName), Clean(body.FamilyName));
        await db.SaveChangesAsync(ct);
        Audit(ctx, "update", "user", id, new { changes = Diff(before, new() { ["username"] = user.Username, ["email"] = user.Email, ["displayName"] = user.DisplayName }) });
        return Results.Json(await DetailAsync(db, id, ct));
    }

    private static Dictionary<string, string[]> ValidateProfile(string? username, string? email, string? displayName, string? given, string? family)
    {
        var e = new Dictionary<string, string[]>();
        if (string.IsNullOrWhiteSpace(username) || !UsernamePattern().IsMatch(username.Trim())) e["username"] = ["3-100 characters: letters, digits, . _ @ -"];
        if (!string.IsNullOrWhiteSpace(email) && (email.Trim().Length > 320 || !EmailPattern().IsMatch(email.Trim()))) e["email"] = ["Enter a valid email address."];
        foreach (var (field, value) in new[] { ("displayName", displayName), ("givenName", given), ("familyName", family) })
            if (value is { } v && (v.Length > 200 || HasControl(v))) e[field] = ["Max 200 characters, no control characters."];
        return e;
    }

    private static string? Clean(string? v) => string.IsNullOrWhiteSpace(v) ? null : v.Trim();

    /// <summary>Account-state fields shown on the user page (the base summary comes from AdminDirectory).</summary>
    internal static async Task<object?> DetailAsync(SinereDbContext db, Guid id, CancellationToken ct)
    {
        var now = DateTimeOffset.UtcNow;
        return await db.Users.AsNoTracking().Where(u => u.Id == id).Select(u => new
        {
            u.Id, u.Username, u.Email, u.EmailVerified, u.DisplayName, u.GivenName, u.FamilyName, u.Status, u.IsLocal, u.UserType, u.CreatedAt, u.CreatedBy, u.LastLoginAt,
            u.LockedAt, u.LockReason, lockoutEnd = u.LockoutEnd > now ? u.LockoutEnd : null, u.MustChangePassword, u.PasswordChangedAt,
            hasPassword = u.PasswordHash != null,
            pendingInviteExpiresAt = db.UserTokens.Where(t => t.UserId == u.Id && t.Purpose == UserTokenPurpose.Invite && t.ConsumedAt == null && t.ExpiresAt > now)
                .Select(t => (DateTimeOffset?)t.ExpiresAt).FirstOrDefault(),
        }).FirstOrDefaultAsync(ct);
    }

    // ---- effective access and overrides ----

    private static async Task<IResult> AccessAsync(Guid id, Guid applicationId, SinereDbContext db, CancellationToken ct)
    {
        if (!await db.Users.AnyAsync(u => u.Id == id, ct)) return Problem(Messages.NotFound, 404);
        var roles = await (from pr in db.PrincipalRoles.AsNoTracking()
                           join r in db.Roles on pr.RoleId equals r.Id
                           where pr.PrincipalType == PrincipalType.User && pr.PrincipalId == id && r.ApplicationId == applicationId
                           select new { r.Id, r.Name, r.Status, pr.Source }).ToListAsync(ct);
        var activeRoleIds = roles.Where(r => r.Status == EntityStatus.Active).Select(r => r.Id).ToList();
        var inherited = await db.RolePermissions.AsNoTracking().Where(rp => activeRoleIds.Contains(rp.RoleId))
            .Select(rp => new { rp.PermissionId, rp.RoleId }).ToListAsync(ct);
        var overrides = await db.UserPermissionOverrides.AsNoTracking().Where(o => o.UserId == id && o.Permission!.ApplicationId == applicationId)
            .ToDictionaryAsync(o => o.PermissionId, ct);
        var permissions = await db.Permissions.AsNoTracking().Where(p => p.ApplicationId == applicationId).OrderBy(p => p.Name)
            .Select(p => new { p.Id, p.Name, p.Description }).ToListAsync(ct);
        var roleNames = roles.ToDictionary(r => r.Id, r => r.Name);
        return Results.Json(new
        {
            roles = roles.Select(r => new { r.Id, r.Name, r.Status, r.Source }),
            permissions = permissions.Select(p =>
            {
                var via = inherited.Where(i => i.PermissionId == p.Id).Select(i => roleNames[i.RoleId]).Distinct().Order(StringComparer.Ordinal).ToList();
                var o = overrides.GetValueOrDefault(p.Id);
                var effective = o?.Effect switch { PermissionEffect.Deny => false, PermissionEffect.Allow => true, _ => via.Count > 0 };
                return new { p.Id, p.Name, p.Description, inheritedFrom = via, @override = o?.Effect.ToString(), overrideReason = o?.Reason, effective };
            }),
        });
    }

    private static async Task<IResult> SetOverridesAsync(HttpContext ctx, Guid id, OverridesUpdate body, SinereDbContext db, CancellationToken ct)
    {
        if (!await db.Users.AnyAsync(u => u.Id == id, ct)) return Problem(Messages.NotFound, 404);
        if (body.ApplicationId == Platform.ApplicationId) return Problem(Messages.ProtectedObject, 400, "Platform access is controlled by platform roles only.");
        var items = body.Overrides ?? [];
        if (items.Length > 2000) return Invalid("overrides", "At most 2000 changes per request.");
        if (items.Any(i => i.Effect is { } e && !Enum.IsDefined(e))) return Invalid("overrides", "Effect must be Allow, Deny or null.");
        if (items.Any(i => i.Reason?.Length > 400 || HasControl(i.Reason))) return Invalid("overrides", "Reason: max 400 characters, no control characters.");
        var ids = items.Select(i => i.PermissionId).Distinct().ToList();
        if (ids.Count != items.Length) return Invalid("overrides", "Each permission may appear once.");
        var valid = await db.Permissions.Where(p => ids.Contains(p.Id) && p.ApplicationId == body.ApplicationId).Select(p => p.Id).ToListAsync(ct);
        if (valid.Count != ids.Count) return Invalid("overrides", "Permissions must belong to the selected application.");

        var existing = await db.UserPermissionOverrides.Where(o => o.UserId == id && ids.Contains(o.PermissionId)).ToDictionaryAsync(o => o.PermissionId, ct);
        var changes = new List<object>();
        foreach (var i in items)
        {
            var current = existing.GetValueOrDefault(i.PermissionId);
            if (i.Effect is null)
            {
                if (current is null) continue;
                db.UserPermissionOverrides.Remove(current);
                changes.Add(new { permissionId = i.PermissionId, from = current.Effect.ToString(), to = "Inherit" });
            }
            else if (current is null)
            {
                db.UserPermissionOverrides.Add(new UserPermissionOverride { UserId = id, PermissionId = i.PermissionId, Effect = i.Effect.Value, Reason = Clean(i.Reason), GrantedBy = Actor(ctx) });
                changes.Add(new { permissionId = i.PermissionId, from = "Inherit", to = i.Effect.Value.ToString() });
            }
            else if (current.Effect != i.Effect || current.Reason != Clean(i.Reason))
            {
                changes.Add(new { permissionId = i.PermissionId, from = current.Effect.ToString(), to = i.Effect.Value.ToString() });
                (current.Effect, current.Reason, current.GrantedBy, current.GrantedAt) = (i.Effect.Value, Clean(i.Reason), Actor(ctx), DateTimeOffset.UtcNow);
            }
        }
        await db.SaveChangesAsync(ct);
        if (changes.Count > 0) Audit(ctx, "set_permission_overrides", "user", id, new { applicationId = body.ApplicationId, changes });
        return await AccessAsync(id, body.ApplicationId, db, ct);
    }

    // ---- bulk import ----

    private static async Task<IResult> ImportAsync(HttpContext ctx, ImportRequest body, SinereDbContext db, UserAccountService accounts, IOptions<SinereOptions> options, CancellationToken ct)
    {
        if (string.IsNullOrWhiteSpace(body.Csv)) return Invalid("csv", "Paste or upload a CSV file.");
        List<string[]> rows;
        try { rows = Csv.Parse(body.Csv.TrimStart((char)0xFEFF), options.Value.UserImportMaxRows + 1); }
        catch (FormatException ex) { return Invalid("csv", ex.Message); }
        if (rows.Count < 2) return Invalid("csv", "The file needs a header row and at least one user.");

        var header = rows[0].Select(h => h.Trim()).ToArray();
        var col = ImportColumns.ToDictionary(c => c, c => Array.FindIndex(header, h => string.Equals(h, c, StringComparison.OrdinalIgnoreCase)));
        if (col["username"] < 0) return Invalid("csv", "The header must include a username column. Columns: " + string.Join(", ", ImportColumns));
        var unknown = header.Where(h => !ImportColumns.Contains(h, StringComparer.OrdinalIgnoreCase)).ToList();
        if (unknown.Count > 0) return Invalid("csv", "Unknown columns: " + string.Join(", ", unknown));
        string? Get(string[] r, string c) => col[c] >= 0 && col[c] < r.Length ? Clean(r[col[c]]) : null;

        var names = rows.Skip(1).Select(r => Get(r, "username")).Where(n => n is not null).ToList();
        var taken = (await db.Users.Where(u => u.Username != null && names.Contains(u.Username)).Select(u => u.Username!).ToListAsync(ct)).ToHashSet(StringComparer.OrdinalIgnoreCase);
        var roleIndex = (await db.Roles.AsNoTracking().Where(r => r.ApplicationId != Platform.ApplicationId && r.Status == EntityStatus.Active)
                .Select(r => new { r.Id, r.Name, App = r.Application!.Name }).ToListAsync(ct))
            .GroupBy(r => r.App + "/" + r.Name, StringComparer.OrdinalIgnoreCase).ToDictionary(g => g.Key, g => g.First().Id, StringComparer.OrdinalIgnoreCase);

        var results = new List<ImportRow>();
        var toCreate = new List<(int Row, User User, List<Guid> Roles)>();
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        for (var i = 1; i < rows.Count; i++)
        {
            var r = rows[i];
            var username = Get(r, "username");
            var errors = ValidateProfile(username, Get(r, "email"), Get(r, "displayName"), Get(r, "givenName"), Get(r, "familyName"));
            var typeText = Get(r, "userType") ?? "AppUser";
            if (!Enum.TryParse<UserType>(typeText, ignoreCase: true, out var userType) || !Enum.IsDefined(userType) || int.TryParse(typeText, out _))
                errors["userType"] = ["Use AppUser or IdpUser."];
            var roleIds = new List<Guid>();
            foreach (var spec in (Get(r, "roles") ?? "").Split(';', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
            {
                if (roleIndex.TryGetValue(spec, out var rid)) roleIds.Add(rid);
                else errors["roles"] = [$"Unknown role '{spec}'. Use Application name/role name; platform roles cannot be imported."];
            }
            if (username is not null && taken.Contains(username)) { results.Add(new(i, username, "skipped", "Username already exists.")); continue; }
            if (username is not null && !seen.Add(username)) { results.Add(new(i, username, "error", "Duplicate username in the file.")); continue; }
            if (errors.Count > 0) { results.Add(new(i, username, "error", string.Join(" ", errors.Select(e => e.Key + ": " + e.Value[0])))); continue; }
            var user = new User
            {
                Username = username, Email = Get(r, "email"), DisplayName = Get(r, "displayName") ?? username, GivenName = Get(r, "givenName"),
                FamilyName = Get(r, "familyName"), UserType = userType, IsLocal = true, CreatedBy = Actor(ctx),
            };
            toCreate.Add((i, user, roleIds.Distinct().ToList()));
            results.Add(new(i, username, body.DryRun ? "valid" : "created", null));
        }

        if (!body.DryRun && toCreate.Count > 0)
        {
            var links = new Dictionary<int, IssuedLink>();
            var emailedRows = new HashSet<int>();
            var email = body.SendInvites && WantsEmail(body.Delivery, accounts);
            var product = email ? await accounts.ProductNameAsync(ct) : "";
            foreach (var (row, user, roleIds) in toCreate)
            {
                db.Users.Add(user);
                foreach (var rid in roleIds) db.PrincipalRoles.Add(new PrincipalRole { RoleId = rid, PrincipalType = PrincipalType.User, PrincipalId = user.Id, GrantedBy = Actor(ctx) });
                if (body.SendInvites)
                {
                    var (entity, link) = accounts.NewLink(user.Id, UserTokenPurpose.Invite, Actor(ctx));
                    db.UserTokens.Add(entity);
                    if (email && accounts.QueueLinkEmail(user, UserTokenPurpose.Invite, link, product)) emailedRows.Add(row);
                    else links[row] = link;
                }
            }
            try { await db.SaveChangesAsync(ct); }
            catch (DbUpdateException)
            {
                // A concurrent request created one of the usernames; nothing from this import was saved.
                return Problem(Messages.Conflict, 409, "A username was created by someone else during the import. Run the import again.");
            }
            if (emailedRows.Count > 0) accounts.FlushEmail();
            results = results.Select(r => links.TryGetValue(r.Row, out var l) ? r with { InviteUrl = l.Url } : emailedRows.Contains(r.Row) ? r with { Emailed = true } : r).ToList();
            Audit(ctx, "import", "user", null, new { created = toCreate.Count, skipped = results.Count(r => r.Status == "skipped"), errors = results.Count(r => r.Status == "error"), invites = body.SendInvites, emailed = emailedRows.Count });
        }
        return Results.Json(new
        {
            dryRun = body.DryRun,
            total = rows.Count - 1,
            created = body.DryRun ? 0 : toCreate.Count,
            valid = toCreate.Count,
            skipped = results.Count(r => r.Status == "skipped"),
            errors = results.Count(r => r.Status == "error"),
            rows = results,
            code = body.DryRun ? (results.Any(r => r.Status == "error") ? Messages.ImportInvalid : null) : Messages.ImportCompleted,
        });
    }
}
