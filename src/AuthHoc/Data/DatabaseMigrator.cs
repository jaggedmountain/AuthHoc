using AuthHoc.Data.Migrations;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging;

namespace AuthHoc.Data;

/// <summary>
/// Brings the schema up to date for whichever provider is configured.
/// </summary>
/// <remarks>
/// Migrations are provider-specific, and EF ties a migration set to a context type, so the set is applied
/// through a throwaway subclass of <see cref="AuthHocDbContext"/> built for this connection. The in-memory
/// provider has no migrations and no schema worth versioning, so it gets <c>EnsureCreated</c> instead.
/// </remarks>
public sealed class DatabaseMigrator(DatabaseTarget target, ILogger<DatabaseMigrator> logger)
{
    /// <summary>
    /// Applies whatever is outstanding. Safe to run concurrently with an already-migrated database.
    /// <paramref name="runtimeContext"/> is only needed for the in-memory provider, which has no migrations;
    /// <see cref="DatabaseMigrationJob"/> passes null because it never builds one.
    /// </summary>
    public async Task<MigrationOutcome> MigrateAsync(AuthHocDbContext? runtimeContext, CancellationToken ct)
    {
        if (target.Provider == DatabaseProvider.InMemory)
        {
            var created = runtimeContext is not null && await runtimeContext.Database.EnsureCreatedAsync(ct);
            return new MigrationOutcome(DatabaseProvider.InMemory, [], created);
        }

        await using var context = ForMigrations();

        var pending = (await context.Database.GetPendingMigrationsAsync(ct)).ToList();
        if (pending.Count == 0)
        {
            logger.LogInformation("Schema is up to date on {Provider}.", target.Provider);
            return new MigrationOutcome(target.Provider, [], Created: false);
        }

        logger.LogInformation("Applying {Count} migration(s) on {Provider}: {Migrations}",
            pending.Count, target.Provider, string.Join(", ", pending));

        await context.Database.MigrateAsync(ct);

        logger.LogInformation("Schema is now at {Migration}.", pending[^1]);
        return new MigrationOutcome(target.Provider, pending, Created: false);
    }

    /// <summary>The context that owns this provider's migration set, on the configured connection.</summary>
    private AuthHocDbContext ForMigrations() => target.Provider switch
    {
        DatabaseProvider.PostgreSQL => new PostgresAuthHocDbContext(
            new DbContextOptionsBuilder<PostgresAuthHocDbContext>().UseNpgsql(target.ConnectionString).Options),

        DatabaseProvider.SqlServer => new SqlServerAuthHocDbContext(
            new DbContextOptionsBuilder<SqlServerAuthHocDbContext>().UseSqlServer(target.ConnectionString).Options),

        _ => throw new InvalidOperationException($"No migration set for provider {target.Provider}."),
    };
}

/// <param name="Applied">Migrations applied by this run; empty when there was nothing to do.</param>
/// <param name="Created">The in-memory store was created rather than migrated.</param>
public sealed record MigrationOutcome(DatabaseProvider Provider, IReadOnlyList<string> Applied, bool Created);
