using AuthHoc.Oidc.Extensions;
using AuthHoc.Oidc.Grants;
using Microsoft.AspNetCore.Http;

namespace AuthHoc.Oidc.Token;

/// <summary><c>POST {Oidc:Path}/token</c>: authenticate the client, then dispatch on <c>grant_type</c>.</summary>
public sealed class TokenEndpoint(ClientAuthenticator authenticator, IEnumerable<IGrantHandler> handlers, OidcOptions options)
{
    public async Task<IResult> HandleAsync(TokenRequest request, HttpContext ctx, CancellationToken ct)
    {
        ctx.Response.Headers.CacheControl = "no-store";
        ctx.Response.Headers.Pragma = "no-cache";

        try
        {
            if (string.IsNullOrEmpty(request.GrantType))
                throw TokenError.InvalidRequest("grant_type is required");

            var client = await authenticator.AuthenticateAsync(request, ct);

            var handler = handlers.FirstOrDefault(h => h.GrantType == request.GrantType)
                ?? throw TokenError.UnsupportedGrantType($"grant_type '{request.GrantType}' is not supported");

            if (!client.AllowedGrants.HasToken(request.GrantType))
                throw TokenError.UnauthorizedClient("Client is not allowed to use this grant type");

            var response = await handler.HandleAsync(client, request, RequestIssuer.From(ctx.Request, options), ct);
            return Results.Json(response);
        }
        catch (TokenError error)
        {
            return error.ToResult();
        }
    }
}
