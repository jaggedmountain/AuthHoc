using AuthHoc;
using AuthHoc.Admin;

namespace Microsoft.Extensions.DependencyInjection;

public static class AdminServiceCollectionExtensions
{
    /// <summary>Phase-0 stub. Admin endpoints are mapped in <c>MapAdmin</c>; policy defined by Agent E/Phase 2.</summary>
    public static IServiceCollection AddAdmin(this IServiceCollection services, AdminOptions options)
    {
        services.AddSingleton(options);
        services.AddScoped<AdminRevocation>();
        services.AddScoped<AdminUsers>();
        services.AddScoped<AdminClients>();
        services.AddScoped<AdminResources>();
        return services;
    }
}
