using Microsoft.Extensions.Logging;

namespace AuthHoc.Data;

/// <summary>
/// <c>Database:MigrateOnly</c>: apply migrations and exit, as a job rather than a server.
/// </summary>
/// <remarks>
/// This deliberately does not build the application. An init container has DDL credentials and none of the
/// runtime secrets, and its job is the schema — so it must not bind a port, mint a signing key, or write a
/// Data Protection ring, all of which would be wrapped by a throwaway data-at-rest key and left unreadable.
/// The exit code is what the container orchestrator reads: 0 applied or already current, 1 failed.
/// </remarks>
public static class DatabaseMigrationJob
{
    public static async Task<int> RunAsync(DatabaseOptions database, CancellationToken ct = default)
    {
        using var loggerFactory = LoggerFactory.Create(builder => builder
            .SetMinimumLevel(LogLevel.Information)
            .AddSimpleConsole(o => o.SingleLine = true));

        var logger = loggerFactory.CreateLogger(typeof(DatabaseMigrationJob));

        try
        {
            var target = ConnectionStringParser.Parse(database);
            var migrator = new DatabaseMigrator(target, loggerFactory.CreateLogger<DatabaseMigrator>());

            if (target.Provider == DatabaseProvider.InMemory)
            {
                logger.LogWarning(
                    "Database:MigrateOnly with an in-memory database has nothing to do — it has no schema that outlives the process.");
                return 0;
            }

            var outcome = await migrator.MigrateAsync(runtimeContext: null, ct);

            logger.LogInformation(outcome.Applied.Count == 0
                ? "Nothing to apply; the schema was already current."
                : $"Applied {outcome.Applied.Count} migration(s).");

            return 0;
        }
        catch (Exception ex)
        {
            // Non-zero so an init container fails the pod rather than letting the app start on a stale schema.
            logger.LogError(ex, "Migration failed.");
            return 1;
        }
    }
}
