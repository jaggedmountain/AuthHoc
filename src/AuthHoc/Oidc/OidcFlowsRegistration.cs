using AuthHoc.Oidc;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Routing;

namespace Microsoft.Extensions.DependencyInjection;

/// <summary>Owned by Agent C: authorize, token, userinfo, endsession endpoints, grant handlers, consent store.</summary>
public static class OidcFlowsRegistration
{
    public static IServiceCollection AddOidcFlows(this IServiceCollection services, OidcOptions options)
    {
        return services;
    }

    /// <summary>{Oidc:Path}/authorize, /token, /userinfo, /endsession.</summary>
    public static IEndpointRouteBuilder MapOidcFlows(this IEndpointRouteBuilder endpoints)
    {
        return endpoints;
    }
}
