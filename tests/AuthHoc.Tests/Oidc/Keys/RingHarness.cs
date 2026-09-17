using AuthHoc.Data;
using AuthHoc.Oidc;
using AuthHoc.Oidc.Keys;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Time.Testing;

namespace AuthHoc.Tests.Oidc.Keys;

/// <summary>A <see cref="SigningKeyRing"/> over a private InMemory database, fake time and an ephemeral protector.</summary>
public sealed class RingHarness : IDisposable
{
    private readonly ServiceProvider _provider;
    private readonly DbContextOptions<AuthHocDbContext> _dbOptions;

    public RingHarness(Action<OidcOptions>? configure = null)
    {
        Options = new OidcOptions { KeyLifetimeDays = 10 };
        configure?.Invoke(Options);

        _dbOptions = new DbContextOptionsBuilder<AuthHocDbContext>()
            .UseInMemoryDatabase(Guid.NewGuid().ToString("n"))
            .Options;

        var services = new ServiceCollection();
        services.AddScoped(_ => new AuthHocDbContext(_dbOptions));
        _provider = services.BuildServiceProvider();

        Protector = new KeyMaterialProtector(new EphemeralDataProtectionProvider());
        Ring = NewRing();
    }

    public FakeTimeProvider Time { get; } = FakeTime.At();
    public OidcOptions Options { get; }
    public KeyMaterialProtector Protector { get; }
    public SigningKeyRing Ring { get; }
    public TimeSpan Lifetime => TimeSpan.FromDays(Options.KeyLifetimeDays);

    /// <summary>A second ring instance sharing the same store — simulates another process or a restart.</summary>
    public SigningKeyRing NewRing() =>
        new(_provider.GetRequiredService<IServiceScopeFactory>(), Protector, Options, Time, NullLogger<SigningKeyRing>.Instance);

    public AuthHocDbContext Db() => new(_dbOptions);

    public List<SigningKey> Keys() => Db().SigningKeys.AsNoTracking().OrderByDescending(k => k.CreatedAt).ToList();

    public void Dispose() => _provider.Dispose();
}
