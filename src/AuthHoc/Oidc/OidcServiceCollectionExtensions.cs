using AuthHoc.Oidc;

namespace Microsoft.Extensions.DependencyInjection;

public static class OidcServiceCollectionExtensions
{
    /// <summary>Phase-0 stub. Agents B and C register keys, discovery, token issuer, grant handlers, bearer scheme.</summary>
    public static IServiceCollection AddOidc(this IServiceCollection services, OidcOptions options)
    {
        services.AddSingleton(options);
        services.AddMemoryCache();
        return services;
    }
}
