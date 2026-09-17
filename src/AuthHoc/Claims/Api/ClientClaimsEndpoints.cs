using AuthHoc.Abstractions;
using AuthHoc.Domain;

namespace AuthHoc.Claims.Api;

/// <summary>
/// <c>/api/clients/{clientId}/users/{userId}/claims</c> — a client maintains its own claims about a user.
/// Requires <see cref="AuthHocPolicies.ClientApi"/> and passes <see cref="ClientAccessFilter"/>.
/// <c>{userId}</c> is a user Id or a username; unknown → 404.
/// </summary>
public static class ClientClaimsEndpoints
{
    public static void Map(IEndpointRouteBuilder endpoints)
    {
        var group = endpoints.MapGroup("/api/clients/{clientId}/users/{userId}/claims")
            .RequireAuthorization(AuthHocPolicies.ClientApi)
            .AddEndpointFilter<ClientAccessFilter>()
            .WithTags("Claims");

        group.MapGet("", List);
        group.MapPut("", Replace);
        group.MapPatch("", Add);
        group.MapDelete("/{type}", Remove);
    }

    private static async Task<IResult> List(string clientId, string userId, ClaimsStore store, CancellationToken ct)
    {
        var user = await store.FindUserAsync(userId, ct);
        if (user is null)
            return Results.NotFound();

        return Results.Ok(Dtos(await store.ListAsync(user.Id, clientId, ct)));
    }

    private static async Task<IResult> Replace(
        string clientId, string userId, IReadOnlyList<ClaimDto>? body, ClaimsStore store, CancellationToken ct)
    {
        if (ClaimDto.Validate(body) is { } errors)
            return Results.ValidationProblem(errors);

        var user = await store.FindUserAsync(userId, ct);
        if (user is null)
            return Results.NotFound();

        return Results.Ok(Dtos(await store.ReplaceAsync(user.Id, clientId, body!.Select(c => c.ToPair()), ct)));
    }

    private static async Task<IResult> Add(
        string clientId, string userId, IReadOnlyList<ClaimDto>? body, ClaimsStore store, CancellationToken ct)
    {
        if (ClaimDto.Validate(body) is { } errors)
            return Results.ValidationProblem(errors);

        var user = await store.FindUserAsync(userId, ct);
        if (user is null)
            return Results.NotFound();

        return Results.Ok(Dtos(await store.AddAsync(user.Id, clientId, body!.Select(c => c.ToPair()), ct)));
    }

    private static async Task<IResult> Remove(
        string clientId, string userId, string type, string? value, ClaimsStore store, CancellationToken ct)
    {
        var user = await store.FindUserAsync(userId, ct);
        if (user is null)
            return Results.NotFound();

        await store.RemoveAsync(user.Id, clientId, type, value, ct);
        return Results.NoContent();
    }

    internal static IReadOnlyList<ClaimDto> Dtos(IEnumerable<UserClaim> rows) => rows.Select(ClaimDto.From).ToList();
}
