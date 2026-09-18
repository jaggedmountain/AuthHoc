using AuthHoc;
using AuthHoc.Data;
using AuthHoc.Data.Seeding;
using AuthHoc.Domain;
using Microsoft.AspNetCore.Identity;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection.Extensions;

namespace Microsoft.Extensions.DependencyInjection;

public static class DataServiceCollectionExtensions
{
    /// <summary>
    /// Registers <see cref="AuthHocDbContext"/> on the provider resolved by <see cref="ConnectionStringParser"/>,
    /// the seed pipeline, and <see cref="DatabaseInitializer"/> (create + seed at startup; honors <c>Database:InitOnly</c>).
    /// Throws at registration time when the connection string is malformed so misconfiguration fails fast.
    /// </summary>
    public static IServiceCollection AddAuthHocData(this IServiceCollection services, DatabaseOptions database, SeedOptions seed)
    {
        ArgumentNullException.ThrowIfNull(database);
        ArgumentNullException.ThrowIfNull(seed);

        var target = ConnectionStringParser.Parse(database);

        services.AddSingleton(database);
        services.AddSingleton(seed);
        services.AddSingleton(target);

        // Resolved from DI (not captured) so tests can swap the DatabaseTarget singleton after registration.
        services.AddDbContext<AuthHocDbContext>((sp, o) => Configure(o, sp.GetRequiredService<DatabaseTarget>()));

        services.AddSingleton<DatabaseMigrator>();
        services.TryAddSingleton<IPasswordHasher<User>, PasswordHasher<User>>();
        services.AddSingleton<SeedLoader>();
        services.AddScoped<SeedImporter>();
        services.AddHostedService<DatabaseInitializer>();

        return services;
    }

    private static void Configure(DbContextOptionsBuilder options, DatabaseTarget target)
    {
        switch (target.Provider)
        {
            case DatabaseProvider.InMemory:
                options.UseInMemoryDatabase(target.ConnectionString);
                break;
            case DatabaseProvider.PostgreSQL:
                options.UseNpgsql(target.ConnectionString);
                break;
            case DatabaseProvider.SqlServer:
                options.UseSqlServer(target.ConnectionString);
                break;
            default:
                throw new InvalidOperationException($"Unsupported database provider {target.Provider}.");
        }
    }
}
