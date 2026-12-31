using AuthHoc.Data;
using AuthHoc.Domain;
using AuthHoc.Pages.Shared;
using Microsoft.EntityFrameworkCore;

namespace AuthHoc.Admin;

/// <summary>
/// /api/admin/users — list, read, create, partial update, delete, passkeys and setup links. <c>{id}</c> is a user Id
/// or username. The rules live in <see cref="AdminUsers"/>, shared with the admin pages.
/// </summary>
public static class UsersEndpoints
{
    private const int DefaultTake = 50;
    private const int MaxTake = 500;

    public static RouteGroupBuilder Map(RouteGroupBuilder admin)
    {
        var users = admin.MapGroup("/users").WithTags("Admin: Users");
        users.MapGet("", List).WithName("AdminListUsers");
        users.MapGet("/{id}", Get).WithName("AdminGetUser");
        users.MapPost("", Create).WithName("AdminCreateUser");
        users.MapPatch("/{id}", Patch).WithName("AdminPatchUser");
        users.MapDelete("/{id}", Delete).WithName("AdminDeleteUser");
        users.MapGet("/{id}/passkeys", ListPasskeys).WithName("AdminListUserPasskeys");
        users.MapDelete("/{id}/passkeys/{passkeyId}", RemovePasskey).WithName("AdminRemoveUserPasskey");
        users.MapPost("/{id}/setup-link", CreateSetupLink).WithName("AdminCreateUserSetupLink");
        users.MapDelete("/{id}/setup-link", RevokeSetupLink).WithName("AdminRevokeUserSetupLink");
        return users;
    }

    private static async Task<IResult> List(
        AdminUsers users,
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

        var query = users.Search(statusFilter, q);
        var total = await query.CountAsync(ct);
        var page = await query.OrderBy(u => u.Username).Skip(skip).Take(take).ToListAsync(ct);

        return TypedResults.Ok(new PagedResult<UserDto>(page.Select(AdminUserLookup.ToDto).ToList(), total, skip, take));
    }

    private static async Task<IResult> Get(string id, AuthHocDbContext db, CancellationToken ct)
    {
        var user = await AdminUserLookup.FindAsync(db, id, ct);
        return user is null ? TypedResults.NotFound() : TypedResults.Ok(AdminUserLookup.ToDto(user));
    }

    private static async Task<IResult> Create(CreateUserRequest request, AdminUsers users, HttpContext http, CancellationToken ct) =>
        Respond(await users.CreateAsync(request, ct),
            user => TypedResults.Created($"{http.Request.PathBase}/api/admin/users/{user.Id}", AdminUserLookup.ToDto(user)));

    private static async Task<IResult> Patch(string id, PatchUserRequest request, AuthHocDbContext db, AdminUsers users, CancellationToken ct)
    {
        var user = await AdminUserLookup.FindAsync(db, id, ct);
        if (user is null)
            return TypedResults.NotFound();

        return Respond(await users.UpdateAsync(user, request, ct), u => TypedResults.Ok(AdminUserLookup.ToDto(u)));
    }

    private static async Task<IResult> Delete(string id, AuthHocDbContext db, AdminUsers users, CancellationToken ct)
    {
        var user = await AdminUserLookup.FindAsync(db, id, ct);
        if (user is null)
            return TypedResults.NotFound();

        await users.DeleteAsync(user, ct);
        return TypedResults.NoContent();
    }

    private static async Task<IResult> ListPasskeys(string id, AuthHocDbContext db, AdminUsers users, CancellationToken ct)
    {
        var user = await AdminUserLookup.FindAsync(db, id, ct);
        if (user is null)
            return TypedResults.NotFound();

        var passkeys = await users.PasskeysAsync(user.Id, ct);
        return TypedResults.Ok(passkeys.Select(c => new PasskeyDto(c.Id, c.Label, c.CreatedAt, c.LastUsedAt, c.BackupEligible)).ToList());
    }

    private static async Task<IResult> RemovePasskey(string id, string passkeyId, AuthHocDbContext db, AdminUsers users, CancellationToken ct)
    {
        var user = await AdminUserLookup.FindAsync(db, id, ct);
        if (user is null || !await users.RemovePasskeyAsync(user.Id, passkeyId, ct))
            return TypedResults.NotFound();

        return TypedResults.NoContent();
    }

    private static async Task<IResult> CreateSetupLink(
        string id,
        CreateSetupLinkRequest? request,
        AuthHocDbContext db,
        AdminUsers users,
        HttpContext http,
        CancellationToken ct)
    {
        var user = await AdminUserLookup.FindAsync(db, id, ct);
        if (user is null)
            return TypedResults.NotFound();

        return Respond(await users.IssueSetupLinkAsync(user, request?.ExpiresAt, http.User.UserId(), http.Request, ct), TypedResults.Ok);
    }

    /// <summary>Withdraws the account's unspent setup link, if it has one. A spent link is already dead.</summary>
    private static async Task<IResult> RevokeSetupLink(string id, AuthHocDbContext db, AdminUsers users, CancellationToken ct)
    {
        var user = await AdminUserLookup.FindAsync(db, id, ct);
        if (user is null || !await users.RevokeSetupLinkAsync(user.Id, ct))
            return TypedResults.NotFound();

        return TypedResults.NoContent();
    }

    private static IResult Respond<T>(AdminResult<T> result, Func<T, IResult> ok) =>
        result.Errors is { } errors ? TypedResults.ValidationProblem(errors)
        : result.Conflict is { } conflict ? TypedResults.Problem(statusCode: StatusCodes.Status409Conflict, title: "Conflict", detail: conflict)
        : ok(result.Value!);
}
