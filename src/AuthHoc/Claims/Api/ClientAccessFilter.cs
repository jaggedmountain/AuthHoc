using AuthHoc.Oidc.Extensions;

namespace AuthHoc.Claims.Api;

/// <summary>
/// Gate for <c>/api/clients/{clientId}/...</c>: the caller's <c>client_id</c> claim must equal the route
/// <c>clientId</c>, unless the caller's <c>scope</c> carries <see cref="AdminOptions.Scope"/>. Otherwise 403.
/// </summary>
public sealed class ClientAccessFilter(AdminOptions admin) : IEndpointFilter
{
    public const string RouteParameter = "clientId";

    public ValueTask<object?> InvokeAsync(EndpointFilterInvocationContext context, EndpointFilterDelegate next)
    {
        var http = context.HttpContext;
        var routeClientId = http.GetRouteValue(RouteParameter) as string;
        var user = http.User;

        var isOwnClient = routeClientId is not null && string.Equals(user.ClientId(), routeClientId, StringComparison.Ordinal);
        var isAdmin = user.Scope().HasToken(admin.Scope);

        if (isOwnClient || isAdmin)
            return next(context);

        return ValueTask.FromResult<object?>(Results.Problem(
            statusCode: StatusCodes.Status403Forbidden,
            title: "Forbidden",
            detail: "The token's client_id does not match the requested client."));
    }
}
