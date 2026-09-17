using AuthHoc.Abstractions;
using AuthHoc.Oidc;
using AuthHoc.Oidc.Bearer;
using AuthHoc.Oidc.Discovery;
using AuthHoc.Oidc.Keys;
using AuthHoc.Oidc.Tokens;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.Options;

namespace Microsoft.Extensions.DependencyInjection;

/// <summary>Owned by Agent B: signing keys, rotation, discovery, token issuer, bearer scheme.</summary>
public static class OidcCoreRegistration
{
    public static IServiceCollection AddOidcCore(this IServiceCollection services, OidcOptions options)
    {
        services.AddDataProtection();
        services.AddHttpContextAccessor();

        services.AddSingleton<KeyMaterialProtector>();
        services.AddSingleton<SigningKeyRing>();
        services.AddSingleton<ISigningKeyRing>(sp => sp.GetRequiredService<SigningKeyRing>());
        services.AddHostedService<KeyRotationService>();

        services.AddSingleton<DiscoveryDocumentCache>();
        services.AddSingleton<ITokenIssuer, TokenIssuer>();

        // No default scheme here: Agent E owns authentication defaults.
        services.AddAuthentication().AddJwtBearer(AuthHocSchemes.Bearer, _ => { });
        services.AddSingleton<IConfigureOptions<JwtBearerOptions>, AuthHocBearerConfigurator>();

        return services;
    }

    /// <summary>/.well-known/openid-configuration and /.well-known/jwks.</summary>
    public static IEndpointRouteBuilder MapOidcWellKnown(this IEndpointRouteBuilder endpoints)
    {
        DiscoveryEndpoint.Map(endpoints);
        JwksEndpoint.Map(endpoints);
        return endpoints;
    }
}
