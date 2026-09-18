using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Design;

namespace AuthHoc.Data.Migrations;

/// <summary>
/// Owns the PostgreSQL migration set.
/// </summary>
/// <remarks>
/// EF generates provider-specific SQL, so two providers need two sets of migrations. EF ties each migration to
/// a context type through <c>[DbContext]</c>, so a subclass per provider keeps both sets in this one assembly
/// without them colliding. Nothing uses these at runtime except <see cref="DatabaseMigrator"/>, which builds one
/// to apply the right set; the model comes entirely from <see cref="AuthHocDbContext"/>.
/// </remarks>
public sealed class PostgresAuthHocDbContext(DbContextOptions<PostgresAuthHocDbContext> options)
    : AuthHocDbContext(options);

/// <summary>Lets <c>dotnet ef</c> build the context without starting the app. The connection string is never opened.</summary>
public sealed class PostgresDesignTimeFactory : IDesignTimeDbContextFactory<PostgresAuthHocDbContext>
{
    public PostgresAuthHocDbContext CreateDbContext(string[] args) =>
        new(new DbContextOptionsBuilder<PostgresAuthHocDbContext>()
            .UseNpgsql("Host=design-time;Database=authhoc")
            .Options);
}
