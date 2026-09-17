using Microsoft.Extensions.DependencyInjection;

namespace Microsoft.AspNetCore.Builder;

public static class OidcEndpointRouteBuilderExtensions
{
    /// <summary>Composition of the two Oidc sub-maps. Do not add routes here; use MapOidcWellKnown / MapOidcFlows.</summary>
    public static IEndpointRouteBuilder MapOidc(this IEndpointRouteBuilder endpoints)
    {
        endpoints.MapOidcWellKnown();
        endpoints.MapOidcFlows();
        return endpoints;
    }
}
