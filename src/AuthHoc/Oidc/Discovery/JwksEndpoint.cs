using AuthHoc.Abstractions;
using AuthHoc.Oidc.Keys;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;

namespace AuthHoc.Oidc.Discovery;

/// <summary>GET /.well-known/jwks — every public key still valid for verification, newest first.</summary>
public static class JwksEndpoint
{
    public const string Path = "/.well-known/jwks";

    public static IEndpointConventionBuilder Map(IEndpointRouteBuilder endpoints) =>
        endpoints.MapGet(Path, HandleAsync).AllowAnonymous();

    private static async Task<IResult> HandleAsync(ISigningKeyRing ring, CancellationToken ct)
    {
        var keys = await ring.GetPublicKeysAsync(ct);
        return Results.Ok(new JwksDocument(keys.Select(PublicJwk.FromJsonWebKey).ToList()));
    }
}
