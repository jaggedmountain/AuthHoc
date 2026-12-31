using AuthHoc.Domain;
using AuthHoc.Abstractions;
using AuthHoc.Data;
using AuthHoc.Oidc.Extensions;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.WebUtilities;
using Microsoft.EntityFrameworkCore;

namespace AuthHoc.Oidc.Session;

/// <summary>
/// <c>{Oidc:Path}/endsession</c> (GET/POST). Signs the cookie session out, then redirects to a registered
/// <c>post_logout_redirect_uri</c> (with <c>state</c>) or to the local <c>/Logout</c> page when none applies. When clients in
/// the session registered front-channel logout, the browser passes through <see cref="FrontchannelLogoutPage"/> on the
/// way; back-channel logout is queued by the sign-out itself (see <c>SessionRecorder</c>).
/// </summary>
public sealed class EndSessionEndpoint(AuthHocDbContext db, IdTokenHint hints, ClientLogout logout, OidcOptions options)
{
    public async Task<IResult> HandleAsync(EndSessionRequest request, HttpContext ctx, CancellationToken ct)
    {
        ctx.Response.Headers.CacheControl = "no-store";

        var issuer = RequestIssuer.From(ctx.Request, options);
        var target = await ResolveRedirectAsync(request, issuer, ct);

        // Read before signing out: afterwards the request no longer names a session.
        var frontchannel = await logout.FrontchannelUrisAsync(ctx.User.FindFirst(Constants.ClaimTypes.SessionId)?.Value, issuer, ct);

        await ctx.SignOutAsync(AuthHocSchemes.Cookie);

        var next = target is null
            ? null
            : request.State is null ? target : QueryHelpers.AddQueryString(target, "state", request.State);

        if (frontchannel.Count > 0)
            return FrontchannelLogoutPage.Result(frontchannel, next ?? $"{ctx.Request.PathBase}/Logout");

        return next is null ? Results.LocalRedirect("~/Logout") : Results.Redirect(next);
    }

    /// <summary>
    /// The registered post-logout URI to send the browser to, or null for the local page. Any failed check means null:
    /// RP-Initiated Logout §3 forbids post-logout redirection when validation fails. The session is ended either way.
    /// </summary>
    private async Task<string?> ResolveRedirectAsync(EndSessionRequest request, string issuer, CancellationToken ct)
    {
        if (string.IsNullOrEmpty(request.PostLogoutRedirectUri))
            return null;

        string? hintAudience = null;
        if (request.IdTokenHint is not null)
        {
            // A hint that is present but not ours is a failed validation, not a missing hint.
            hintAudience = await hints.AudienceAsync(request.IdTokenHint, issuer, ct);
            if (hintAudience is null)
                return null;

            // §2: when both are sent, client_id must be the hint's audience.
            if (request.ClientId is not null && !string.Equals(request.ClientId, hintAudience, StringComparison.Ordinal))
                return null;
        }

        var clientId = request.ClientId ?? hintAudience;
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
