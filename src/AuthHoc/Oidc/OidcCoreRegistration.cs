using AuthHoc.Oidc;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Routing;

namespace Microsoft.Extensions.DependencyInjection;

/// <summary>Owned by Agent B: signing keys, rotation, discovery, token issuer, bearer scheme.</summary>
public static class OidcCoreRegistration
{
    public static IServiceCollection AddOidcCore(this IServiceCollection services, OidcOptions options)
    {
        return services;
    }

    /// <summary>/.well-known/openid-configuration and /.well-known/jwks.</summary>
    public static IEndpointRouteBuilder MapOidcWellKnown(this IEndpointRouteBuilder endpoints)
    {
        return endpoints;
    }
}
