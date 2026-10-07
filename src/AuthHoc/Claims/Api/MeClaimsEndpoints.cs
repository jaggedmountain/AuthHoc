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

        // PATCH adds to what is already there, so the single-value rule has to count the stored claims too.
        // Re-adding the identical value is a no-op in the store, so only a *different* value clashes.
        var stored = await store.ListAsync(user.Id, Constants.AuthHocClientId, ct);
        var clashes = body!
            .Where(incoming => stored.Any(existing =>
                string.Equals(existing.Type, incoming.Type.Trim(), StringComparison.OrdinalIgnoreCase)
                && !string.Equals(existing.Value, incoming.Value, StringComparison.Ordinal)))
            .Select(incoming => incoming.Type.Trim())
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .ToArray();
        if (clashes.Length > 0)
        {
            return Results.ValidationProblem(new Dictionary<string, string[]>
            {
                ["type"] = [$"You already have a value for: {string.Join(", ", clashes)}. Remove it first, or use PUT to replace the set."],
            });
        }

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
    /// Shape validation plus the self-assertion rules: only <see cref="SelfAssertedClaimTypes.Allowed"/> types, and
    /// at most one value each, since those claims are single-valued. Clients are not held to either — they may store
    /// any claim type for a user through <see cref="ClientClaimsEndpoints"/>.
    /// </summary>
    private static Dictionary<string, string[]>? ValidateSelfAsserted(IReadOnlyList<ClaimDto>? body)
    {
        if (ClaimDto.Validate(body) is { } errors)
            return errors;

        var types = body!.Select(c => c.Type.Trim()).ToArray();

        var refused = types.Where(t => !SelfAssertedClaimTypes.IsAllowed(t)).Distinct(StringComparer.OrdinalIgnoreCase).ToArray();
        if (refused.Length > 0)
        {
            return new Dictionary<string, string[]>
            {
                ["type"] = [$"You can only set these claims about yourself: {string.Join(", ", SelfAssertedClaimTypes.Allowed)}. " +
                            $"Refused: {string.Join(", ", refused)}."],
            };
        }

        var repeated = types
            .GroupBy(t => t, StringComparer.OrdinalIgnoreCase)
            .Where(g => g.Count() > 1)
            .Select(g => g.Key)
            .ToArray();

        return repeated.Length == 0
            ? null
            : new Dictionary<string, string[]>
            {
                ["type"] = [$"These claims hold a single value, so they can be given only once: {string.Join(", ", repeated)}."],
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
