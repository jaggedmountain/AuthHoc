using AuthHoc.Data;
using AuthHoc.Security;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;

namespace AuthHoc.Tests.Security;

public class DataAtRestRegistrationTests
{
    private static IServiceCollection Register(string? key, DatabaseProvider provider = DatabaseProvider.InMemory) =>
        new ServiceCollection()
            .AddLogging()
            .AddScoped(_ => DbContextFactory.Create())
            .AddDataAtRestProtection(
                new DataAtRestOptions { EncryptionKey = key },
                new DatabaseTarget(provider, "store"));

    private static IReadOnlyList<Type> HostedServices(IServiceCollection services) =>
        [.. services.Where(d => d.ServiceType == typeof(IHostedService)).Select(d => d.ImplementationType!)];

    [Theory]
    [InlineData(null)]          // key generated for this process
    [InlineData(TestKeys.Base64)]
    public void The_migration_runs_whether_or_not_a_key_was_configured(string? key)
    {
        // A path that only ever runs in production is a path nobody has watched run; dev and tests take it too.
        HostedServices(Register(key)).Should().Contain(typeof(DataAtRestMigration));
    }

    [Fact]
    public void A_generated_key_is_announced_and_a_configured_one_is_not()
    {
        HostedServices(Register(null)).Should().Contain(typeof(GeneratedKeyWarning));
        HostedServices(Register(TestKeys.Base64)).Should().NotContain(typeof(GeneratedKeyWarning));
    }

    [Fact]
    public void A_generated_key_still_gives_a_working_encryptor()
    {
        using var provider = Register(null).BuildServiceProvider();

        var encryptor = provider.GetRequiredService<DataAtRestEncryptor>();
        var envelope = encryptor.Protect("JBSWY3DPEHPK3PXP", "AuthHoc.Totp");

        envelope.Should().StartWith("AH1.").And.NotContain("JBSWY3DPEHPK3PXP");
        encryptor.UnprotectString(envelope, "AuthHoc.Totp").Should().Be("JBSWY3DPEHPK3PXP");
    }

    [Fact]
    public void Each_process_generates_its_own_key()
    {
        using var first = Register(null).BuildServiceProvider();
        using var second = Register(null).BuildServiceProvider();

        first.GetRequiredService<DataAtRestEncryptor>().CurrentKeyId
            .Should().NotBe(second.GetRequiredService<DataAtRestEncryptor>().CurrentKeyId);
    }

    [Theory]
    [InlineData(DatabaseProvider.PostgreSQL)]
    [InlineData(DatabaseProvider.SqlServer)]
    public void A_database_that_persists_demands_a_real_key(DatabaseProvider provider)
    {
        var act = () => Register(null, provider);

        act.Should().Throw<InvalidOperationException>()
            .WithMessage("*DataAtRest:EncryptionKey is not set*");
    }

    [Fact]
    public void A_malformed_key_fails_fast_even_with_an_in_memory_database()
    {
        var act = () => Register("not-base64!");

        act.Should().Throw<InvalidOperationException>().WithMessage("*not valid base64*");
    }
}
