using System.Security.Claims;
using AuthHoc.Abstractions;
using AuthHoc.Data;
using AuthHoc.Domain;
using AuthHoc.Oidc.Authorize;
using AuthHoc.Oidc.Grants;
using Microsoft.AspNetCore.Http;
using Microsoft.EntityFrameworkCore;

namespace AuthHoc.Oidc.UserInfo;

/// <summary>
/// <c>{Oidc:Path}/userinfo</c> (GET/POST, bearer). Returns the claims composed for the token's <c>sub</c> and
/// <c>client_id</c>, limited to the claim types its <c>scope</c> releases plus any the authorization request's
/// <c>claims</c> parameter named for userinfo.
/// </summary>
public sealed class UserInfoEndpoint(IClaimsComposer composer, ScopeResolver scopes, AuthHocDbContext db)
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
        var types = resolution.ClaimTypes.Union(await RequestedClaimTypesAsync(user, clientId, ct), StringComparer.Ordinal).ToArray();

        IReadOnlyList<Claim> claims = types.Length > 0
            ? await composer.ComposeAsync(subject, clientId, types, ct)
            : [];

        ctx.Response.Headers.CacheControl = "no-store";
        return Results.Json(UserInfoResponse.Build(subject, claims));
    }

    /// <summary>
    /// <c>userinfo</c> claims the authorization request asked for by name (OIDC Core §5.5), found through the access
    /// token's grant chain and limited to what the client's allowed scopes could release.
    /// </summary>
    private async Task<IEnumerable<string>> RequestedClaimTypesAsync(ClaimsPrincipal user, string clientId, CancellationToken ct)
    {
        var chain = user.FindFirstValue(Constants.ClaimTypes.GrantChain);
        if (string.IsNullOrEmpty(chain))
            return [];

        var stored = await db.Grants.AsNoTracking().Where(g => g.Id == chain).Select(g => g.ClaimsRequest).FirstOrDefaultAsync(ct);
        var requested = ClaimsRequest.Deserialize(stored).UserInfo;
        if (requested.Count == 0)
            return [];

        var client = await db.Clients.AsNoTracking().FirstOrDefaultAsync(c => c.Id == clientId, ct);
        if (client is null)
            return [];

        var permitted = await scopes.PermittedClaimTypesAsync(client, ct);
        return requested.Where(permitted.Contains);
    }
}
