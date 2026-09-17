using AuthHoc.Data;
using Microsoft.EntityFrameworkCore;

namespace AuthHoc.Tests.TestSupport;

public static class DbContextFactory
{
    /// <summary>Fresh InMemory context with a unique store per call.</summary>
    public static AuthHocDbContext Create(string? name = null)
    {
        var options = new DbContextOptionsBuilder<AuthHocDbContext>()
            .UseInMemoryDatabase(name ?? Guid.NewGuid().ToString("n"))
            .Options;
        return new AuthHocDbContext(options);
    }
}
