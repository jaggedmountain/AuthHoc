using AuthHoc;
using AuthHoc.Data;
using Microsoft.EntityFrameworkCore;

namespace Microsoft.Extensions.DependencyInjection;

public static class DataServiceCollectionExtensions
{
    /// <summary>
    /// Phase-0 stub: always InMemory. Agent A replaces this with ConnectionStringParser + DatabaseInitializer + seeding.
    /// </summary>
    public static IServiceCollection AddAuthHocData(this IServiceCollection services, DatabaseOptions database, SeedOptions seed)
    {
        services.AddSingleton(database);
        services.AddSingleton(seed);
        services.AddDbContext<AuthHocDbContext>(o => o.UseInMemoryDatabase("authhoc"));
        return services;
    }
}
