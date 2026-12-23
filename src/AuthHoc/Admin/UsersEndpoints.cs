using AuthHoc.Authentication;
using AuthHoc.Authentication.UserTokens;
using AuthHoc.Data;
using AuthHoc.Domain;
using AuthHoc.Oidc;
using AuthHoc.Oidc.Extensions;
using AuthHoc.Pages.Shared;
using Microsoft.AspNetCore.Identity;
using Microsoft.EntityFrameworkCore;

namespace AuthHoc.Admin;

/// <summary>
/// /api/admin/users — list, read, create, partial update, delete, and passkey setup links. <c>{id}</c> is a user Id
/// or username.
/// </summary>
public static class UsersEndpoints
{
    private const int DefaultTake = 50;
    private const int MaxTake = 500;
    private const int MaxUsernameLength = 256;

    public static readonly TimeSpan DefaultSetupLinkLifetime = TimeSpan.FromHours(24);
    public static readonly TimeSpan MaxSetupLinkLifetime = TimeSpan.FromDays(30);

    public static RouteGroupBuilder Map(RouteGroupBuilder admin)
    {
        var users = admin.MapGroup("/users").WithTags("Admin: Users");
        users.MapGet("", List).WithName("AdminListUsers");
        users.MapGet("/{id}", Get).WithName("AdminGetUser");
        users.MapPost("", Create).WithName("AdminCreateUser");
        users.MapPatch("/{id}", Patch).WithName("AdminPatchUser");
        users.MapDelete("/{id}", Delete).WithName("AdminDeleteUser");
        users.MapPost("/{id}/setup-link", CreateSetupLink).WithName("AdminCreateUserSetupLink");
        users.MapDelete("/{id}/setup-link", RevokeSetupLink).WithName("AdminRevokeUserSetupLink");
        return users;
    }

    private static async Task<IResult> List(
        AuthHocDbContext db,
        CancellationToken ct,
        string? status = null,
        string? q = null,
        int skip = 0,
        int take = DefaultTake)
    {
        UserStatus? statusFilter = null;
        if (!string.IsNullOrWhiteSpace(status))
        {
            if (!Enum.TryParse<UserStatus>(status, ignoreCase: true, out var parsed))
                return new AdminValidation().Add("status", $"'{status}' is not one of {string.Join(", ", Enum.GetNames<UserStatus>())}.").ToProblem();
            statusFilter = parsed;
        }

        skip = Math.Max(0, skip);
        take = Math.Clamp(take, 1, MaxTake);

        var query = db.Users.AsNoTracking();
        if (statusFilter is { } s)
            query = query.Where(u => u.Status == s);
        if (!string.IsNullOrWhiteSpace(q))
        {
            var needle = User.Normalize(q);
            query = query.Where(u => u.NormalizedUsername.Contains(needle));
        }

        var total = await query.CountAsync(ct);
        var page = await query.OrderBy(u => u.Username).Skip(skip).Take(take).ToListAsync(ct);

        return TypedResults.Ok(new PagedResult<UserDto>(page.Select(AdminUserLookup.ToDto).ToList(), total, skip, take));
    }

    private static async Task<IResult> Get(string id, AuthHocDbContext db, CancellationToken ct)
    {
        var user = await AdminUserLookup.FindAsync(db, id, ct);
        return user is null ? TypedResults.NotFound() : TypedResults.Ok(AdminUserLookup.ToDto(user));
    }

    private static async Task<IResult> Create(
        CreateUserRequest request,
        AuthHocDbContext db,
        IPasswordHasher<User> hasher,
        AuthenticationOptions auth,
        TimeProvider time,
        CancellationToken ct)
    {
        var v = new AdminValidation();
        var username = request.Username?.Trim();
        if (string.IsNullOrEmpty(username))
            v.Add("username", "username is required.");
        else
            v.RequireMaxLength("username", username, MaxUsernameLength);
        RequirePasswordPolicy(v, request.Password, auth);
        if (v.HasErrors)
            return v.ToProblem();

        if (await db.Users.AnyAsync(u => u.NormalizedUsername == User.Normalize(username), ct))
            return Conflict($"A user named '{username}' already exists.");

        var user = new User
        {
            Username = username!,
            Status = request.Status ?? UserStatus.Active,
            Roles = NormalizeTokens(request.Roles),
            CertificateThumbprint = NullIfBlank(request.CertificateThumbprint),
            CertificateSubject = NullIfBlank(request.CertificateSubject),
            CreatedAt = time.GetUtcNow(),
        };
        if (request.Password is not null)
            user.PasswordHash = hasher.HashPassword(user, request.Password);

        db.Users.Add(user);
        try
        {
            await db.SaveChangesAsync(ct);
        }
        catch (DbUpdateException)
        {
            return Conflict($"A user named '{username}' already exists.");
        }

        return TypedResults.Created($"/api/admin/users/{user.Id}", AdminUserLookup.ToDto(user));
    }

    private static async Task<IResult> Patch(
        string id,
        PatchUserRequest request,
        AuthHocDbContext db,
        IPasswordHasher<User> hasher,
        AuthenticationOptions auth,
        CancellationToken ct)
    {
        var v = new AdminValidation();
        RequirePasswordPolicy(v, request.Password, auth);
        if (v.HasErrors)
            return v.ToProblem();

        var user = await AdminUserLookup.FindAsync(db, id, ct);
        if (user is null)
            return TypedResults.NotFound();

        if (request.Status is { } status)
            user.Status = status;
        if (request.Roles is not null)
            user.Roles = NormalizeTokens(request.Roles);
        if (request.Password is not null)
            user.PasswordHash = hasher.HashPassword(user, request.Password);
        if (request.ClearTotp == true)
        {
            user.TotpSecretProtected = null;
            user.TotpEnabled = false;
        }
        if (request.CertificateThumbprint is not null)
            user.CertificateThumbprint = NullIfBlank(request.CertificateThumbprint);
        if (request.CertificateSubject is not null)
            user.CertificateSubject = NullIfBlank(request.CertificateSubject);

        await db.SaveChangesAsync(ct);
        return TypedResults.Ok(AdminUserLookup.ToDto(user));
    }

    private static async Task<IResult> Delete(string id, AuthHocDbContext db, CancellationToken ct)
    {
        var user = await AdminUserLookup.FindAsync(db, id, ct);
        if (user is null)
            return TypedResults.NotFound();

        // Explicit cascade: the JSON/InMemory providers do not reliably cascade, and there are no navigations.
        db.UserClaims.RemoveRange(await db.UserClaims.Where(c => c.UserId == user.Id).ToListAsync(ct));
        db.Grants.RemoveRange(await db.Grants.Where(g => g.UserId == user.Id).ToListAsync(ct));
        db.PasskeyCredentials.RemoveRange(await db.PasskeyCredentials.Where(c => c.UserId == user.Id).ToListAsync(ct));
        db.UserTokens.RemoveRange(await db.UserTokens.Where(t => t.UserId == user.Id).ToListAsync(ct));
        db.Users.Remove(user);
        await db.SaveChangesAsync(ct);

        return TypedResults.NoContent();
    }

    /// <summary>
    /// Issues a link that lets whoever opens it register a passkey for this account without signing in: the way
    /// into an account created here without a password, or back into one whose passkeys are lost. The token is in
    /// the response and nowhere else; issuing another withdraws this one.
    /// </summary>
    private static async Task<IResult> CreateSetupLink(
        string id,
        CreateSetupLinkRequest? request,
        AuthHocDbContext db,
        UserTokenService tokens,
        PasskeyOptions passkeys,
        OidcOptions oidc,
        TimeProvider time,
        HttpContext http,
        CancellationToken ct)
    {
        var user = await AdminUserLookup.FindAsync(db, id, ct);
        if (user is null)
            return TypedResults.NotFound();

        if (!passkeys.Enabled)
            return Conflict("Passkeys are turned off (Authentication:Passkey:Enabled), so a setup link would lead nowhere.");
        if (user.Status == UserStatus.Disabled)
            return Conflict($"'{user.Username}' is disabled; enable the account before sending it a setup link.");

        var now = time.GetUtcNow();
        var expiresAt = request?.ExpiresAt ?? now + DefaultSetupLinkLifetime;
        var v = new AdminValidation();
        if (expiresAt <= now)
            v.Add("expiresAt", "expiresAt must be in the future.");
        else if (expiresAt > now + MaxSetupLinkLifetime)
            v.Add("expiresAt", $"expiresAt can be at most {MaxSetupLinkLifetime.TotalDays:0} days away.");
        if (v.HasErrors)
            return v.ToProblem();

        var issued = await tokens.IssueAsync(user.Id, UserTokenPurpose.PasskeySetup, expiresAt, http.User.UserId(), ct);
        await db.SaveChangesAsync(ct);

        var url = $"{RequestIssuer.From(http.Request, oidc)}/Setup?token={Uri.EscapeDataString(issued.Token)}";
        return TypedResults.Ok(new SetupLinkDto(url, issued.Token, issued.Entity.ExpiresAt));
    }

    /// <summary>Withdraws the account's unspent setup link, if it has one. A spent link is already dead.</summary>
    private static async Task<IResult> RevokeSetupLink(string id, AuthHocDbContext db, UserTokenService tokens, CancellationToken ct)
    {
        var user = await AdminUserLookup.FindAsync(db, id, ct);
        if (user is null)
            return TypedResults.NotFound();

        if (await tokens.RevokeAsync(user.Id, UserTokenPurpose.PasskeySetup, ct) == 0)
            return TypedResults.NotFound();

        await db.SaveChangesAsync(ct);
        return TypedResults.NoContent();
    }

    private static IResult Conflict(string detail) =>
        TypedResults.Problem(statusCode: StatusCodes.Status409Conflict, title: "Conflict", detail: detail);

    /// <summary>Null means "leave the password alone"; anything else must satisfy <c>Authentication:Password:MinLength</c>.</summary>
    private static void RequirePasswordPolicy(AdminValidation v, string? password, AuthenticationOptions auth)
    {
        if (password is null)
            return;
        if (password.Length == 0)
            v.Add("password", "password must not be empty.");
        else if (password.Length < auth.Password.MinLength)
            v.Add("password", $"password must be at least {auth.Password.MinLength} characters.");
    }

    private static string NormalizeTokens(string? tokens) => ScopeTokens.Join(tokens.Tokens());

    private static string? NullIfBlank(string? value) => string.IsNullOrWhiteSpace(value) ? null : value.Trim();
}
