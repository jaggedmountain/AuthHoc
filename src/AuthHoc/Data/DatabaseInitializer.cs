using AuthHoc.Data.Seeding;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;

namespace AuthHoc.Data;

/// <summary>
/// Startup step: bring the schema up to date, then import the merged seed (<c>Seed:File</c> + <c>Seed:Inline</c>).
/// Registered first among hosted services so every other slice sees a ready database.
/// </summary>
/// <remarks>
/// <c>Database:InitOnly</c> stops the host once it has finished starting, to migrate and seed as a one-off job.
/// (Stopping from inside <see cref="StartAsync"/> would cancel the start token handed to Kestrel and crash the
/// host rather than exiting cleanly, so the stop is deferred to <c>ApplicationStarted</c>.)
/// <c>Database:MigrateOnly</c> never reaches here — see <see cref="DatabaseMigrationJob"/>.
/// </remarks>
public sealed class DatabaseInitializer(
    IServiceScopeFactory scopes,
    DatabaseOptions options,
    DatabaseMigrator migrator,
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

    /// <summary>Migrates, then seeds. Safe to call repeatedly.</summary>
    public async Task<SeedImportResult> InitializeAsync(CancellationToken cancellationToken)
    {
        using var scope = scopes.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<AuthHocDbContext>();

        await migrator.MigrateAsync(db, cancellationToken);

        var seed = seeds.Load();
        if (seed is null)
            return SeedImportResult.Empty;

        var importer = scope.ServiceProvider.GetRequiredService<SeedImporter>();
        var result = await importer.ImportAsync(seed, cancellationToken);
        logger.LogInformation("Seed applied: {Result}.", result);
        return result;
    }
}
