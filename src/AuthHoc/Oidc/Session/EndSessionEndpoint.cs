using AuthHoc.Abstractions;
using AuthHoc.Data;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.WebUtilities;
using Microsoft.EntityFrameworkCore;

namespace AuthHoc.Oidc.Session;

/// <summary>
/// <c>{Oidc:Path}/endsession</c> (GET/POST). Signs the cookie session out, then redirects to a registered
/// <c>post_logout_redirect_uri</c> (with <c>state</c>) or to the local <c>/Logout</c> page when none applies.
/// </summary>
public sealed class EndSessionEndpoint(AuthHocDbContext db)
{
    public async Task<IResult> HandleAsync(EndSessionRequest request, HttpContext ctx, CancellationToken ct)
    {
        ctx.Response.Headers.CacheControl = "no-store";

        var target = await ResolveRedirectAsync(request, ct);

        await ctx.SignOutAsync(AuthHocSchemes.Cookie);

        if (target is null)
            return Results.LocalRedirect("~/Logout");

        return Results.Redirect(request.State is null ? target : QueryHelpers.AddQueryString(target, "state", request.State));
    }

    private async Task<string?> ResolveRedirectAsync(EndSessionRequest request, CancellationToken ct)
    {
        if (string.IsNullOrEmpty(request.PostLogoutRedirectUri))
            return null;

        var clientId = request.ClientId ?? IdTokenHint.Audience(request.IdTokenHint);
        if (clientId is null)
            return null;

        var client = await db.Clients.AsNoTracking().FirstOrDefaultAsync(c => c.Id == clientId, ct);
        if (client is null || !client.Enabled)
            return null;

        return client.PostLogoutRedirectUris.Contains(request.PostLogoutRedirectUri, StringComparer.Ordinal)
            ? request.PostLogoutRedirectUri
            : null;
    }
}
