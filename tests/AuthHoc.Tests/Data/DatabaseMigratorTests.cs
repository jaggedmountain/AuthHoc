using AuthHoc.Data;
using AuthHoc.Data.Migrations;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Infrastructure;
using Microsoft.EntityFrameworkCore.Migrations;
using Microsoft.Extensions.Logging.Abstractions;

namespace AuthHoc.Tests.Data;

public class DatabaseMigratorTests
{
    private static DatabaseMigrator Migrator(DatabaseProvider provider) =>
        new(new DatabaseTarget(provider, provider == DatabaseProvider.InMemory ? "store" : "Host=nowhere;Database=x"),
            NullLogger<DatabaseMigrator>.Instance);

    [Fact]
    public async Task An_in_memory_store_is_created_rather_than_migrated()
    {
        using var db = DbContextFactory.Create();

        var outcome = await Migrator(DatabaseProvider.InMemory).MigrateAsync(db, default);

        outcome.Provider.Should().Be(DatabaseProvider.InMemory);
        outcome.Created.Should().BeTrue();
        outcome.Applied.Should().BeEmpty("the in-memory provider has no migrations");
    }

    [Theory]
    [InlineData(typeof(PostgresAuthHocDbContext))]
    [InlineData(typeof(SqlServerAuthHocDbContext))]
    public void Each_provider_context_carries_its_own_migration_set(Type contextType)
    {
        // EF ties migrations to a context type, which is what keeps both sets in one assembly from colliding.
        var migrations = typeof(AuthHocDbContext).Assembly.GetTypes()
            .Where(t => t.IsSubclassOf(typeof(Migration)))
            .Where(t => t.GetCustomAttributes(typeof(DbContextAttribute), false)
                .Cast<DbContextAttribute>().Any(a => a.ContextType == contextType))
            .ToList();

        migrations.Should().NotBeEmpty($"{contextType.Name} should own at least the initial migration");
    }

    [Fact]
    public void The_two_migration_sets_are_distinct()
    {
        var all = typeof(AuthHocDbContext).Assembly.GetTypes()
            .Where(t => t.IsSubclassOf(typeof(Migration)))
            .SelectMany(t => t.GetCustomAttributes(typeof(DbContextAttribute), false).Cast<DbContextAttribute>())
            .Select(a => a.ContextType)
            .ToList();

        all.Should().Contain(typeof(PostgresAuthHocDbContext)).And.Contain(typeof(SqlServerAuthHocDbContext));
    }

    [Theory]
    [InlineData(DatabaseProvider.PostgreSQL)]
    [InlineData(DatabaseProvider.SqlServer)]
    public void A_relational_provider_resolves_a_context_that_knows_its_migrations(DatabaseProvider provider)
    {
        // No connection is opened: this only asserts the right migration set is discoverable for the provider.
        using var context = provider == DatabaseProvider.PostgreSQL
            ? new PostgresDesignTimeFactory().CreateDbContext([]) as AuthHocDbContext
            : new SqlServerDesignTimeFactory().CreateDbContext([]);

        context.Database.GetMigrations().Should().NotBeEmpty();
    }

    [Fact]
    public void Both_providers_model_every_table_the_runtime_context_declares()
    {
        using var postgres = new PostgresDesignTimeFactory().CreateDbContext([]);
        using var sqlServer = new SqlServerDesignTimeFactory().CreateDbContext([]);

        var expected = new[]
        {
            "Users", "Clients", "Resources", "UserClaims", "Grants",
            "SigningKeys", "PasskeyCredentials", "Invitations", "DataProtectionKeys",
        };

        foreach (var context in new AuthHocDbContext[] { postgres, sqlServer })
        {
            var tables = context.Model.GetEntityTypes().Select(e => e.GetTableName()).ToList();
            tables.Should().Contain(expected);
        }
    }
}
