using AuthHoc.Abstractions;
using AuthHoc.Admin;

namespace Microsoft.AspNetCore.Builder;

public static class AdminEndpointRouteBuilderExtensions
{
    /// <summary>Maps /api/admin/{users,clients,resources,review}, all behind <see cref="AuthHocPolicies.Admin"/>.</summary>
    public static IEndpointRouteBuilder MapAdmin(this IEndpointRouteBuilder endpoints)
    {
        var admin = endpoints.MapGroup("/api/admin")
            .RequireAuthorization(AuthHocPolicies.Admin)
            .WithTags("Admin");

        UsersEndpoints.Map(admin);
        ClientsEndpoints.Map(admin);
        ResourcesEndpoints.Map(admin);
        ReviewEndpoints.Map(admin);
        InvitationsEndpoints.Map(admin);

        return endpoints;
    }
}
