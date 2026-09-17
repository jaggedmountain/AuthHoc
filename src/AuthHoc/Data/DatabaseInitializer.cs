using AuthHoc.Data.Seeding;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;

namespace AuthHoc.Data;

/// <summary>
/// Startup step: <c>EnsureCreated</c>, then import the merged seed (<c>Seed:File</c> + <c>Seed:Inline</c>).
/// Registered first among hosted services so every other slice sees a ready database.
/// With <c>Database:InitOnly</c> the host is stopped as soon as it has finished starting. (Stopping from inside
/// <see cref="StartAsync"/> would cancel the start token handed to Kestrel and crash the host instead of exiting cleanly.)
/// </summary>
public sealed class DatabaseInitializer(
    IServiceScopeFactory scopes,
    DatabaseOptions options,
    DatabaseTarget target,
    SeedLoader seeds,
    IHostApplicationLifetime lifetime,
    ILogger<DatabaseInitializer> logger) : IHostedService
{
    public async Task StartAsync(CancellationToken cancellationToken)
    {
        await InitializeAsync(cancellationToken);

        if (options.InitOnly)
        {
            logger.LogInformation("Database:InitOnly is set; the application will stop once started.");
            lifetime.ApplicationStarted.Register(lifetime.StopApplication);
        }
    }

    public Task StopAsync(CancellationToken cancellationToken) => Task.CompletedTask;

    /// <summary>Creates the schema if missing and applies the seed. Safe to call repeatedly.</summary>
    public async Task<SeedImportResult> InitializeAsync(CancellationToken cancellationToken)
    {
        using var scope = scopes.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<AuthHocDbContext>();

        var created = await db.Database.EnsureCreatedAsync(cancellationToken);
        logger.LogInformation("Database ready on {Provider} ({Created}).", target.Provider, created ? "schema created" : "schema existed");

        var seed = seeds.Load();
        if (seed is null)
            return SeedImportResult.Empty;

        var importer = scope.ServiceProvider.GetRequiredService<SeedImporter>();
        var result = await importer.ImportAsync(seed, cancellationToken);
        logger.LogInformation("Seed applied: {Result}.", result);
        return result;
    }
}
