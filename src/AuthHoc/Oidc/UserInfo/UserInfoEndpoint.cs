using System.Security.Claims;
using AuthHoc.Abstractions;
using AuthHoc.Domain;
using AuthHoc.Oidc.Grants;
using Microsoft.AspNetCore.Http;

namespace AuthHoc.Oidc.UserInfo;

/// <summary>
/// <c>{Oidc:Path}/userinfo</c> (GET/POST, bearer). Returns the claims composed for the token's <c>sub</c> and
/// <c>client_id</c>, limited to the claim types its <c>scope</c> releases.
/// </summary>
public sealed class UserInfoEndpoint(IClaimsComposer composer, ScopeResolver scopes)
{
    public async Task<IResult> HandleAsync(HttpContext ctx, CancellationToken ct)
    {
        var user = ctx.User;
        var subject = user.FindFirstValue(Constants.ClaimTypes.Subject) ?? user.FindFirstValue(ClaimTypes.NameIdentifier);
        var clientId = user.FindFirstValue(Constants.ClaimTypes.ClientId);

        if (string.IsNullOrEmpty(subject) || string.IsNullOrEmpty(clientId))
        {
            ctx.Response.Headers.WWWAuthenticate = "Bearer error=\"invalid_token\"";
            return Results.Unauthorized();
        }

        // The bearer scheme may surface scope as one space-delimited claim or as several claims.
        var scope = string.Join(' ', user.FindAll(Constants.ClaimTypes.Scope).Select(c => c.Value));
        var resolution = await scopes.ResolveAsync(scope, ct);

        IReadOnlyList<Claim> claims = resolution.ClaimTypes.Count > 0
            ? await composer.ComposeAsync(subject, clientId, resolution.ClaimTypes, ct)
            : [];

        ctx.Response.Headers.CacheControl = "no-store";
        return Results.Json(UserInfoResponse.Build(subject, claims));
    }
}
