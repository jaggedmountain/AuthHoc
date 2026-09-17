using AuthHoc.Abstractions;
using AuthHoc.Claims;

namespace Microsoft.Extensions.DependencyInjection;

public static class ClaimsServiceCollectionExtensions
{
    /// <summary>Registers the Claims slice: <see cref="ClaimsStore"/> and <see cref="IClaimsComposer"/> (both scoped, over the scoped DbContext).</summary>
    public static IServiceCollection AddClaims(this IServiceCollection services)
    {
        services.AddScoped<ClaimsStore>();
        services.AddScoped<IClaimsComposer, ClaimsComposer>();
        return services;
    }
}
