using AuthHoc.Oidc.Extensions;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;

namespace AuthHoc.Oidc.Discovery;

/// <summary>GET /.well-known/openid-configuration — metadata for the issuer derived from this request.</summary>
public static class DiscoveryEndpoint
{
    public const string Path = "/.well-known/openid-configuration";

    public static IEndpointConventionBuilder Map(IEndpointRouteBuilder endpoints) =>
        endpoints.MapGet(Path, HandleAsync).AllowAnonymous();

    private static async Task<IResult> HandleAsync(HttpContext context, DiscoveryDocumentCache cache, OidcOptions options, CancellationToken ct)
    {
        var issuer = RequestIssuer.From(context.Request, options);
        var document = await cache.GetAsync(issuer, ct);
        return Results.Ok(document);
    }
}
