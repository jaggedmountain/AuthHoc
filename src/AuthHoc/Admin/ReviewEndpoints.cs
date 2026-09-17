using AuthHoc.Data;
using AuthHoc.Domain;
using Microsoft.EntityFrameworkCore;

namespace AuthHoc.Admin;

/// <summary>/api/admin/review — users created from an unknown client certificate, awaiting an admin decision.</summary>
public static class ReviewEndpoints
{
    public static RouteGroupBuilder Map(RouteGroupBuilder admin)
    {
        var review = admin.MapGroup("/review").WithTags("Admin: Review");
        review.MapGet("", List).WithName("AdminListReview");
        review.MapPost("/{id}/approve", Approve).WithName("AdminApproveUser");
        review.MapPost("/{id}/reject", Reject).WithName("AdminRejectUser");
        return review;
    }

    private static async Task<IResult> List(AuthHocDbContext db, CancellationToken ct)
    {
        var pending = await db.Users.AsNoTracking()
            .Where(u => u.Status == UserStatus.PendingReview)
            .OrderBy(u => u.CreatedAt).ThenBy(u => u.Username)
            .Select(u => new ReviewUserDto(u.Id, u.Username, u.CertificateSubject, u.CertificateThumbprint, u.CreatedAt))
            .ToListAsync(ct);

        return TypedResults.Ok(pending);
    }

    private static Task<IResult> Approve(string id, AuthHocDbContext db, CancellationToken ct) =>
        Transition(id, UserStatus.Active, db, ct);

    private static Task<IResult> Reject(string id, AuthHocDbContext db, CancellationToken ct) =>
        Transition(id, UserStatus.Disabled, db, ct);

    private static async Task<IResult> Transition(string id, UserStatus target, AuthHocDbContext db, CancellationToken ct)
    {
        var user = await AdminUserLookup.FindAsync(db, id, ct);
        if (user is null)
            return TypedResults.NotFound();

        if (user.Status != UserStatus.PendingReview)
        {
            return TypedResults.Problem(
                statusCode: StatusCodes.Status409Conflict,
                title: "Conflict",
                detail: $"User '{user.Username}' is {user.Status}, not {UserStatus.PendingReview}.");
        }

        user.Status = target;
        await db.SaveChangesAsync(ct);
        return TypedResults.Ok(AdminUserLookup.ToDto(user));
    }
}
