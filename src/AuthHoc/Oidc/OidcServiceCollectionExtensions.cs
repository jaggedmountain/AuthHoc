using AuthHoc.Oidc;

namespace Microsoft.Extensions.DependencyInjection;

public static class OidcServiceCollectionExtensions
{
    /// <summary>Composition of the two Oidc sub-registrations. Do not add registrations here; use AddOidcCore / AddOidcFlows.</summary>
    public static IServiceCollection AddOidc(this IServiceCollection services, OidcOptions options)
    {
        services.AddSingleton(options);
        services.AddMemoryCache();
        services.AddOidcCore(options);
        services.AddOidcFlows(options);
        return services;
    }
}
