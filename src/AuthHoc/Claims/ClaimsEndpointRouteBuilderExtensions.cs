using AuthHoc.Claims.Api;

namespace Microsoft.AspNetCore.Builder;

public static class ClaimsEndpointRouteBuilderExtensions
{
    /// <summary>Maps <c>/api/clients/{clientId}/users/{userId}/claims</c> and <c>/api/me/claims</c>.</summary>
    public static IEndpointRouteBuilder MapClaims(this IEndpointRouteBuilder endpoints)
    {
        ClientClaimsEndpoints.Map(endpoints);
        MeClaimsEndpoints.Map(endpoints);
        return endpoints;
    }
}
