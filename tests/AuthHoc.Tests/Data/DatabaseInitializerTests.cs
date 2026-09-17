using AuthHoc.Data;
using AuthHoc.Data.Seeding;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.Identity;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using NSubstitute;

namespace AuthHoc.Tests.Data;

public class DatabaseInitializerTests
{
    private static ServiceProvider BuildServices(DatabaseOptions database, SeedOptions seed, IHostApplicationLifetime? lifetime = null)
    {
        var env = Substitute.For<IHostEnvironment>();
        env.ContentRootPath.Returns(Path.GetTempPath());

        return new ServiceCollection()
            .AddLogging()
            .AddDataProtection().Services
            .AddSingleton<TimeProvider>(FakeTime.At())
            .AddSingleton(env)
            .AddSingleton(lifetime ?? Substitute.For<IHostApplicationLifetime>())
            .AddAuthHocData(database, seed)
            .BuildServiceProvider();
    }

    [Fact]
    public void AddAuthHocData_registers_context_target_and_hosted_initializer()
    {
        using var services = BuildServices(new DatabaseOptions { ConnectionString = "memory://reg-test" }, new SeedOptions());

        services.GetRequiredService<DatabaseTarget>().Should().Be(new DatabaseTarget(DatabaseProvider.InMemory, "reg-test"));
        services.GetRequiredService<IHostedService>().Should().BeOfType<DatabaseInitializer>();
        services.GetRequiredService<IPasswordHasher<User>>().Should().BeOfType<PasswordHasher<User>>();
        using var scope = services.CreateScope();
        scope.ServiceProvider.GetRequiredService<AuthHocDbContext>().Database.ProviderName.Should().Contain("InMemory");
        scope.ServiceProvider.GetRequiredService<SeedImporter>().Should().NotBeNull();
    }

    [Theory]
    [InlineData("postgres://u:p@h/db", "Npgsql")]
    [InlineData("sqlserver://u:p@h/db", "SqlServer")]
    public void AddAuthHocData_selects_relational_provider_from_scheme(string connectionString, string providerFragment)
    {
        using var services = BuildServices(new DatabaseOptions { ConnectionString = connectionString }, new SeedOptions());

        using var scope = services.CreateScope();
        scope.ServiceProvider.GetRequiredService<AuthHocDbContext>().Database.ProviderName.Should().Contain(providerFragment);
    }

    [Fact]
    public void AddAuthHocData_fails_fast_on_a_bad_connection_string()
    {
        var act = () => new ServiceCollection().AddAuthHocData(new DatabaseOptions { ConnectionString = "bogus" }, new SeedOptions());

        act.Should().Throw<InvalidOperationException>().WithMessage("*Database:Provider is required*");
    }

    [Fact]
    public async Task StartAsync_creates_the_database_and_applies_the_seed()
    {
        var lifetime = Substitute.For<IHostApplicationLifetime>();
        var seed = new SeedOptions
        {
            Inline = new SeedModel
            {
                Users = [new SeedUser { Username = "seeded", Password = "seeded-password-1" }],
                Claims = [new SeedClaim { Username = "seeded", Type = "name", Value = "Seeded" }],
            },
        };
        using var services = BuildServices(new DatabaseOptions { ConnectionString = $"memory://{Guid.NewGuid():n}" }, seed, lifetime);

        await services.GetRequiredService<IHostedService>().StartAsync(CancellationToken.None);

        using var scope = services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<AuthHocDbContext>();
        var user = await db.Users.SingleAsync();
        user.Username.Should().Be("seeded");
        user.PasswordHash.Should().NotBeNull();
        (await db.UserClaims.CountAsync()).Should().Be(1);
        lifetime.DidNotReceive().StopApplication();
    }

    [Fact]
    public async Task InitializeAsync_is_idempotent_across_runs()
    {
        var seed = new SeedOptions { Inline = new SeedModel { Clients = [new SeedClient { Id = "c", Secrets = ["s"] }] } };
        using var services = BuildServices(new DatabaseOptions { ConnectionString = $"memory://{Guid.NewGuid():n}" }, seed);
        var initializer = (DatabaseInitializer)services.GetRequiredService<IHostedService>();

        var first = await initializer.InitializeAsync(CancellationToken.None);
        var second = await initializer.InitializeAsync(CancellationToken.None);

        first.Should().Be(new SeedImportResult(1, 0));
        second.Should().Be(SeedImportResult.Empty);
    }

    [Fact]
    public async Task InitOnly_stops_the_application_once_it_has_started()
    {
        using var started = new CancellationTokenSource();
        var lifetime = Substitute.For<IHostApplicationLifetime>();
        lifetime.ApplicationStarted.Returns(started.Token);
        using var services = BuildServices(new DatabaseOptions { ConnectionString = $"memory://{Guid.NewGuid():n}", InitOnly = true }, new SeedOptions(), lifetime);

        await services.GetRequiredService<IHostedService>().StartAsync(CancellationToken.None);
        lifetime.DidNotReceive().StopApplication();

        await started.CancelAsync();

        lifetime.Received(1).StopApplication();
    }

    [Fact]
    public async Task InitOnly_in_the_real_host_initializes_then_requests_shutdown_without_crashing()
    {
        var store = $"init-only-{Guid.NewGuid():n}";
        using var factory = new AppFactory
        {
            ConfigureServices = services =>
            {
                services.RemoveAll<DatabaseTarget>().AddSingleton(new DatabaseTarget(DatabaseProvider.InMemory, store));
                services.RemoveAll<DatabaseOptions>().AddSingleton(new DatabaseOptions { ConnectionString = $"memory://{store}", InitOnly = true });
                services.RemoveAll<SeedOptions>().AddSingleton(new SeedOptions { Inline = new SeedModel { Users = [new SeedUser { Username = "init" }] } });
            },
        };

        _ = factory.Server;

        using var direct = DbContextFactory.Create(store);
        (await direct.Users.SingleAsync()).Username.Should().Be("init");
        // WebApplicationFactory tears the host down when it stops itself; a disposed provider is the shutdown signal.
        var act = () => factory.Services.GetRequiredService<IHostApplicationLifetime>();
        act.Should().Throw<ObjectDisposedException>();
    }

    [Fact]
    public async Task Without_seed_sources_nothing_is_imported()
    {
        using var services = BuildServices(new DatabaseOptions { ConnectionString = $"memory://{Guid.NewGuid():n}" }, new SeedOptions());
        var initializer = (DatabaseInitializer)services.GetRequiredService<IHostedService>();

        var result = await initializer.InitializeAsync(CancellationToken.None);

        result.Should().Be(SeedImportResult.Empty);
    }

    [Fact]
    public void Inline_seed_binds_from_configuration()
    {
        var config = new ConfigurationBuilder().AddInMemoryCollection(new Dictionary<string, string?>
        {
            ["Seed:Inline:Users:0:Username"] = "cfg-user",
            ["Seed:Inline:Users:0:Password"] = "cfg-password-123",
            ["Seed:Inline:Users:0:Status"] = "Disabled",
            ["Seed:Inline:Clients:0:Id"] = "cfg-client",
            ["Seed:Inline:Clients:0:Secrets:0"] = "cfg-secret",
            ["Seed:Inline:Resources:0:Id"] = "api",
            ["Seed:Inline:Resources:0:Scopes:0:Name"] = "api.read",
            ["Seed:Inline:Claims:0:Username"] = "cfg-user",
            ["Seed:Inline:Claims:0:Type"] = "name",
            ["Seed:Inline:Claims:0:Value"] = "Cfg",
        }).Build();

        var settings = config.Get<AppSettings>()!;

        settings.Seed.Inline.Should().NotBeNull();
        var inline = settings.Seed.Inline!;
        inline.Users.Should().ContainSingle().Which.Should().BeEquivalentTo(new { Username = "cfg-user", Password = "cfg-password-123", Status = UserStatus.Disabled });
        inline.Clients.Should().ContainSingle().Which.Secrets.Should().Equal("cfg-secret");
        inline.Resources.Should().ContainSingle().Which.Scopes.Should().ContainSingle().Which.Name.Should().Be("api.read");
        inline.Claims.Should().ContainSingle().Which.Value.Should().Be("Cfg");
    }

    /// <summary>
    /// Boots the real host. Options are swapped as singletons because AppFactory's configuration overrides land
    /// after Program.cs has bound <see cref="AppSettings"/> (see report); DatabaseTarget is resolved from DI so the swap works.
    /// </summary>
    [Fact]
    public async Task App_boots_creates_the_store_and_applies_the_seed()
    {
        var store = $"app-{Guid.NewGuid():n}";
        var seed = new SeedOptions
        {
            Inline = new SeedModel
            {
                Users = [new SeedUser { Username = "cfg-user", Password = "cfg-password-123" }],
                Clients = [new SeedClient { Id = "cfg-client", Secrets = ["cfg-secret"] }],
            },
        };
        using var factory = new AppFactory
        {
            ConfigureServices = services =>
            {
                services.RemoveAll<DatabaseTarget>().AddSingleton(new DatabaseTarget(DatabaseProvider.InMemory, store));
                services.RemoveAll<SeedOptions>().AddSingleton(seed);
            },
        };
        _ = factory.Server;

        using var scope = factory.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<AuthHocDbContext>();
        (await db.Users.SingleAsync()).Username.Should().Be("cfg-user");
        (await db.Clients.SingleAsync()).Secrets.Should().ContainSingle();
        using var direct = DbContextFactory.Create(store);
        (await direct.Users.CountAsync()).Should().Be(1);
        factory.Services.GetRequiredService<IHostApplicationLifetime>().ApplicationStopping.IsCancellationRequested.Should().BeFalse();
    }
}
