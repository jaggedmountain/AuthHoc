using AuthHoc.Abstractions;
using AuthHoc.Oidc;
using AuthHoc.Oidc.Authorize;
using AuthHoc.Oidc.Device;
using AuthHoc.Oidc.Grants;
using AuthHoc.Oidc.Session;
using AuthHoc.Oidc.Token;
using AuthHoc.Oidc.UserInfo;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;

namespace Microsoft.Extensions.DependencyInjection;

/// <summary>Owned by Agent C: authorize, token, userinfo, endsession endpoints, grant handlers, consent store.</summary>
public static class OidcFlowsRegistration
{
    public static IServiceCollection AddOidcFlows(this IServiceCollection services, OidcOptions options)
    {
        services.AddScoped<GrantStore>();
        services.AddScoped<IConsentStore, ConsentStore>();
        services.AddScoped<ScopeResolver>();
        services.AddScoped<TokenResponseFactory>();

        services.AddScoped<AuthorizeRequestValidator>();
        services.AddScoped<AuthorizeEndpoint>();

        services.AddScoped<ClientAuthenticator>();
        services.AddScoped<IGrantHandler, CodeGrantHandler>();
        services.AddScoped<IGrantHandler, ClientCredentialsGrantHandler>();
        services.AddScoped<IGrantHandler, RefreshTokenGrantHandler>();
        services.AddScoped<IGrantHandler, DeviceCodeGrantHandler>();
        services.AddScoped<TokenEndpoint>();
        services.AddScoped<DeviceAuthorizationEndpoint>();

        services.AddScoped<UserInfoEndpoint>();
        services.AddSingleton<IdTokenHint>();
        services.AddScoped<EndSessionEndpoint>();
        services.AddSingleton<BackchannelLogoutQueue>();
        services.AddSingleton<LogoutTokenFactory>();
        services.AddScoped<ClientLogout>();
        services.AddHttpClient(BackchannelLogoutSender.HttpClientName, c => c.Timeout = TimeSpan.FromSeconds(10));
        services.AddHostedService<BackchannelLogoutSender>();
        return services;
    }

    /// <summary>{Oidc:Path}/authorize, /token, /userinfo, /endsession.</summary>
    public static IEndpointRouteBuilder MapOidcFlows(this IEndpointRouteBuilder endpoints)
    {
        var options = endpoints.ServiceProvider.GetRequiredService<OidcOptions>();
        var group = endpoints.MapGroup("/" + options.Path.Trim('/')).DisableAntiforgery();
        string[] getOrPost = ["GET", "POST"];

        group.MapMethods("/authorize", getOrPost,
            (AuthorizeRequest request, HttpContext ctx, AuthorizeEndpoint endpoint) => endpoint.HandleAsync(request, ctx, ctx.RequestAborted));

        group.MapPost("/token",
            (TokenRequest request, HttpContext ctx, TokenEndpoint endpoint) => endpoint.HandleAsync(request, ctx, ctx.RequestAborted));

        group.MapPost(DeviceAuthorizationEndpoint.Path,
            (TokenRequest request, HttpContext ctx, DeviceAuthorizationEndpoint endpoint) => endpoint.HandleAsync(request, ctx, ctx.RequestAborted));

        group.MapMethods("/userinfo", getOrPost,
            (HttpContext ctx, UserInfoEndpoint endpoint) => endpoint.HandleAsync(ctx, ctx.RequestAborted))
            .RequireAuthorization(p => p.AddAuthenticationSchemes(AuthHocSchemes.Bearer).RequireAuthenticatedUser());

        group.MapMethods("/endsession", getOrPost,
            (EndSessionRequest request, HttpContext ctx, EndSessionEndpoint endpoint) => endpoint.HandleAsync(request, ctx, ctx.RequestAborted));

        return endpoints;
    }
}
