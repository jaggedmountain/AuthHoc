using System.Text.Json.Serialization;
using AuthHoc.Authentication.Invitations;
using AuthHoc.Data;
using AuthHoc.Domain;
using AuthHoc.Pages.Shared;
using Microsoft.EntityFrameworkCore;

namespace AuthHoc.Admin;

/// <summary>
/// /api/admin/invitations — tokens that pre-approve a self-registration. The token is returned exactly once,
/// from <c>POST /invitations</c>; only its hash is stored, so a lost token has to be reissued.
/// </summary>
public static class InvitationsEndpoints
{

    public static RouteGroupBuilder Map(RouteGroupBuilder admin)
    {
        var invitations = admin.MapGroup("/invitations").WithTags("Admin: Invitations");
        invitations.MapGet("", List).WithName("AdminListInvitations");
        invitations.MapGet("/{id}", Get).WithName("AdminGetInvitation");
        invitations.MapPost("", Create).WithName("AdminCreateInvitation");
        invitations.MapPost("/{id}/revoke", Revoke).WithName("AdminRevokeInvitation");
        invitations.MapDelete("/{id}", Delete).WithName("AdminDeleteInvitation");
        return invitations;
    }

    private static async Task<IResult> List(
        AuthHocDbContext db,
        TimeProvider time,
        InvitationStatus? status,
        CancellationToken ct)
    {
        var all = await db.Invitations.AsNoTracking().OrderByDescending(i => i.CreatedAt).ToListAsync(ct);
        var now = time.GetUtcNow();

        var dtos = all
            .Where(i => status is null || i.StatusAt(now) == status)
            .Select(i => Dto(i, now))
            .ToList();

        return TypedResults.Ok(dtos);
    }

    private static async Task<IResult> Get(string id, AuthHocDbContext db, TimeProvider time, CancellationToken ct)
    {
        var invitation = await db.Invitations.AsNoTracking().FirstOrDefaultAsync(i => i.Id == id, ct);
        return invitation is null ? TypedResults.NotFound() : TypedResults.Ok(Dto(invitation, time.GetUtcNow()));
    }

    private static async Task<IResult> Create(
        CreateInvitationRequest? request,
        AuthHocDbContext db,
        InvitationService invitations,
        TimeProvider time,
        HttpContext http,
        CancellationToken ct)
    {
        var uses = request?.Uses ?? 1;
        var v = new AdminValidation();

        if (uses is < 1 or > InvitationService.MaxUses)
            v.Add("uses", $"uses must be between 1 and {InvitationService.MaxUses}.");
        if (request?.ExpiresAt is { } expires && expires <= time.GetUtcNow())
            v.Add("expiresAt", "expiresAt must be in the future.");
        v.RequireMaxLength("label", request?.Label, InvitationService.MaxLabelLength);

        if (v.HasErrors)
            return v.ToProblem();

        var issued = invitations.Issue(uses, request?.ExpiresAt, request?.Label, http.User.UserId());
        await db.SaveChangesAsync(ct);

        var dto = Dto(issued.Invitation, time.GetUtcNow());
        return TypedResults.Created(
            $"{http.Request.PathBase}/api/admin/invitations/{issued.Invitation.Id}",
            new CreatedInvitationDto(dto, issued.Token));
    }

    private static async Task<IResult> Revoke(string id, AuthHocDbContext db, TimeProvider time, CancellationToken ct)
    {
        var invitation = await db.Invitations.FirstOrDefaultAsync(i => i.Id == id, ct);
        if (invitation is null)
            return TypedResults.NotFound();

        var now = time.GetUtcNow();
        if (invitation.IsRevoked)
            return TypedResults.Problem(statusCode: StatusCodes.Status409Conflict, title: "Conflict",
                detail: "That invitation is already revoked.");

        invitation.RevokedAt = now;
        await db.SaveChangesAsync(ct);

        return TypedResults.Ok(Dto(invitation, now));
    }

    private static async Task<IResult> Delete(string id, AuthHocDbContext db, CancellationToken ct)
    {
        var invitation = await db.Invitations.FirstOrDefaultAsync(i => i.Id == id, ct);
        if (invitation is null)
            return TypedResults.NotFound();

        db.Invitations.Remove(invitation);
        await db.SaveChangesAsync(ct);

        return TypedResults.NoContent();
    }

    private static InvitationDto Dto(Invitation i, DateTimeOffset now) => new(
        i.Id, i.Label, i.CreatedByUserId, i.CreatedAt, i.ExpiresAt,
        i.UsesTotal, i.UsesRemaining, i.UsesTotal - i.UsesRemaining, i.RevokedAt, i.StatusAt(now));
}

/// <param name="Uses">How many registrations it covers. Omitted means 1 — a single-use invitation.</param>
/// <param name="ExpiresAt">Omitted never expires.</param>
public sealed record CreateInvitationRequest(int? Uses, DateTimeOffset? ExpiresAt, string? Label);

/// <summary>Never carries the token or its hash.</summary>
public sealed record InvitationDto(
    string Id,
    string? Label,
    string? CreatedByUserId,
    DateTimeOffset CreatedAt,
    DateTimeOffset? ExpiresAt,
    int UsesTotal,
    int UsesRemaining,
    int UsesSpent,
    DateTimeOffset? RevokedAt,
    [property: JsonConverter(typeof(JsonStringEnumConverter<InvitationStatus>))] InvitationStatus Status);

/// <param name="Token">The plaintext, shown here and nowhere else again.</param>
public sealed record CreatedInvitationDto(InvitationDto Invitation, string Token);
