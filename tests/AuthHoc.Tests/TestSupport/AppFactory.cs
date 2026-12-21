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

    /// <summary>
    /// Keeps test hosts off inotify. Every host would otherwise watch appsettings.json for changes, and dozens of
    /// hosts start in parallel; on Linux they share a per-user limit of inotify instances (often 128, much of it
    /// already held by editors and the desktop). Exhausting it fails whichever hosts start next with an IOException
    /// — a different, random set of tests each run. Tests never need config hot-reload, and polling covers any
    /// file watching that remains. Set once, before the first host is built; host configuration reads DOTNET_ vars.
    /// </summary>
    static AppFactory()
    {
        Environment.SetEnvironmentVariable("DOTNET_hostBuilder__reloadConfigOnChange", "false");
        Environment.SetEnvironmentVariable("DOTNET_USE_POLLING_FILE_WATCHER", "true");
    }

    public Action<IServiceCollection>? ConfigureServices { get; init; }
    public Dictionary<string, string?> Settings { get; init; } = [];

    protected override void ConfigureWebHost(IWebHostBuilder builder)
    {
        builder.UseEnvironment("Testing");

        // What Development does at startup and "Testing" otherwise skips: build every registration now. A service
        // that can't be constructed — an ambiguous constructor, a scoped service in a singleton — then fails here
        // rather than at the first `dotnet run`.
        builder.UseDefaultServiceProvider(o =>
        {
            o.ValidateOnBuild = true;
            o.ValidateScopes = true;
        });

        // Program.cs binds AppSettings from builder.Configuration before WAF's ConfigureAppConfiguration
        // callbacks run, so overrides must go in via UseSetting (host configuration) to be seen at all.
        var overrides = new Dictionary<string, string?>
        {
            ["Database:ConnectionString"] = $"memory://{_dbName}",
            ["Seed:File"] = null,
            ["Oidc:RequireHttps"] = "false",
            // Many tests post to /Login from one (absent) client IP; tests that exercise the limiter turn it back on.
            ["Authentication:RateLimit:Enabled"] = "false",
            // Outside Development startup refuses AllowedHosts=* with no Oidc:Issuer (HostTrust). These are the hosts
            // the tests send; the issuer stays host-derived, as in a multi-issuer deployment.
            ["AllowedHosts"] = "localhost;example.test;*.example.test",
        };
        foreach (var (k, v) in Settings)
            overrides[k] = v;
        foreach (var (k, v) in overrides)
            builder.UseSetting(k, v);
        builder.ConfigureServices(services => ConfigureServices?.Invoke(services));
    }
}
