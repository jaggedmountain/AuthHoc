using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;

namespace AuthHoc.Tests.TestSupport;

/// <summary>
/// Boots the real app against a private InMemory database with no seed file.
/// Override services via <see cref="ConfigureServices"/> (e.g. substitute an interface with NSubstitute).
/// </summary>
public class AppFactory : WebApplicationFactory<Program>
{
    private readonly string _dbName = Guid.NewGuid().ToString("n");

    public Action<IServiceCollection>? ConfigureServices { get; init; }
    public Dictionary<string, string?> Settings { get; init; } = [];

    protected override void ConfigureWebHost(IWebHostBuilder builder)
    {
        builder.UseEnvironment("Testing");
        builder.ConfigureAppConfiguration((_, config) =>
        {
            var overrides = new Dictionary<string, string?>
            {
                ["Database:ConnectionString"] = $"memory://{_dbName}",
                ["Seed:File"] = null,
                ["Oidc:RequireHttps"] = "false",
            };
            foreach (var (k, v) in Settings)
                overrides[k] = v;
            config.AddInMemoryCollection(overrides);
        });
        builder.ConfigureServices(services => ConfigureServices?.Invoke(services));
    }
}
