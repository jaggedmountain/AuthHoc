using System.Security.Claims;
using AuthHoc.Abstractions;
using AuthHoc.Domain;

namespace AuthHoc.Claims.Api;

/// <summary>
/// <c>/api/me/claims</c> — a user maintains their own (<c>__authhoc__</c>) claims. The user is the
/// <c>sub</c> claim. Other clients' claims are never exposed here except through the read-only
/// composed view at <c>/api/me/claims/composed?client_id=</c>. Requires <see cref="AuthHocPolicies.UserApi"/>.
/// </summary>
public static class MeClaimsEndpoints
{
    public static void Map(IEndpointRouteBuilder endpoints)
    {
        var group = endpoints.MapGroup("/api/me/claims")
            .RequireAuthorization(AuthHocPolicies.UserApi)
            .WithTags("Claims");

        group.MapGet("", List);
        group.MapPut("", Replace);
        group.MapPatch("", Add);
        group.MapDelete("/{type}", Remove);
        group.MapGet("/composed", Composed);
    }

    private static async Task<IResult> List(ClaimsPrincipal principal, ClaimsStore store, CancellationToken ct)
    {
        var (user, failure) = await Current(principal, store, ct);
        if (user is null)
            return failure!;

        return Results.Ok(ClientClaimsEndpoints.Dtos(await store.ListAsync(user.Id, Constants.AuthHocClientId, ct)));
    }

    private static async Task<IResult> Replace(
        ClaimsPrincipal principal, IReadOnlyList<ClaimDto>? body, ClaimsStore store, CancellationToken ct)
    {
        if (ValidateSelfAsserted(body) is { } errors)
            return Results.ValidationProblem(errors);

        var (user, failure) = await Current(principal, store, ct);
        if (user is null)
            return failure!;

        return Results.Ok(ClientClaimsEndpoints.Dtos(
            await store.ReplaceAsync(user.Id, Constants.AuthHocClientId, body!.Select(c => c.ToPair()), ct)));
    }

    private static async Task<IResult> Add(
        ClaimsPrincipal principal, IReadOnlyList<ClaimDto>? body, ClaimsStore store, CancellationToken ct)
    {
        if (ValidateSelfAsserted(body) is { } errors)
            return Results.ValidationProblem(errors);

        var (user, failure) = await Current(principal, store, ct);
        if (user is null)
            return failure!;

        return Results.Ok(ClientClaimsEndpoints.Dtos(
            await store.AddAsync(user.Id, Constants.AuthHocClientId, body!.Select(c => c.ToPair()), ct)));
    }

    private static async Task<IResult> Remove(
        string type, string? value, ClaimsPrincipal principal, ClaimsStore store, CancellationToken ct)
    {
        var (user, failure) = await Current(principal, store, ct);
        if (user is null)
            return failure!;

        await store.RemoveAsync(user.Id, Constants.AuthHocClientId, type, value, ct);
        return Results.NoContent();
    }

    /// <summary>Read-only: what <c>client_id</c> would see for the current user after composition.</summary>
    private static async Task<IResult> Composed(
        string? client_id, ClaimsPrincipal principal, ClaimsStore store, IClaimsComposer composer, CancellationToken ct)
    {
        if (string.IsNullOrWhiteSpace(client_id))
            return Results.ValidationProblem(new Dictionary<string, string[]> { ["client_id"] = ["client_id is required."] });

        var (user, failure) = await Current(principal, store, ct);
        if (user is null)
            return failure!;

        var composed = await composer.ComposeAsync(user.Id, client_id, [], ct);
        return Results.Ok<IReadOnlyList<ClaimDto>>(composed.Select(c => new ClaimDto(c.Type, c.Value)).ToList());
    }

    /// <summary>
    /// Shape validation plus the self-assertion rule. These claims are written by the user about themselves and are
    /// released to relying clients, so the types the server is authoritative for (identity, session, token envelope,
    /// authorization) are refused here — not just hidden in the UI.
    /// </summary>
    private static Dictionary<string, string[]>? ValidateSelfAsserted(IReadOnlyList<ClaimDto>? body)
    {
        if (ClaimDto.Validate(body) is { } errors)
            return errors;

        var reserved = body!
            .Select(c => c.Type.Trim())
            .Where(ReservedClaimTypes.IsReserved)
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .ToArray();

        return reserved.Length == 0
            ? null
            : new Dictionary<string, string[]>
            {
                ["type"] = [$"These claim types are maintained by the server and cannot be self-asserted: {string.Join(", ", reserved)}."],
            };
    }

    /// <summary>The <c>sub</c> user, or the failure to return: 401 without a <c>sub</c>, 404 when the user no longer exists.</summary>
    private static async Task<(User? User, IResult? Failure)> Current(ClaimsPrincipal principal, ClaimsStore store, CancellationToken ct)
    {
        var sub = principal.Subject();
        if (sub is null)
            return (null, Results.Unauthorized());

        var user = await store.FindUserAsync(sub, ct);
        return user is null ? (null, Results.NotFound()) : (user, null);
    }
}
