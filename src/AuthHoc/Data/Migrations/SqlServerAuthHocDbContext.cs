using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Design;

namespace AuthHoc.Data.Migrations;

/// <summary>Owns the SQL Server migration set. See <see cref="PostgresAuthHocDbContext"/> for why there are two.</summary>
public sealed class SqlServerAuthHocDbContext(DbContextOptions<SqlServerAuthHocDbContext> options)
    : AuthHocDbContext(options);

/// <summary>Lets <c>dotnet ef</c> build the context without starting the app. The connection string is never opened.</summary>
public sealed class SqlServerDesignTimeFactory : IDesignTimeDbContextFactory<SqlServerAuthHocDbContext>
{
    public SqlServerAuthHocDbContext CreateDbContext(string[] args) =>
        new(new DbContextOptionsBuilder<SqlServerAuthHocDbContext>()
            .UseSqlServer("Server=design-time;Database=authhoc")
            .Options);
}
