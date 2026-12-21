using System.Security.Cryptography;
using AuthHoc.Authentication;
using AuthHoc.Data;
using AuthHoc.Oidc.Keys;
using AuthHoc.Security;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;

namespace AuthHoc.Tests.Security;

/// <summary>Rotating the forever-key: put the old one in PreviousEncryptionKeys, restart, everything re-wraps.</summary>
public class DataAtRestMigrationTests : IDisposable
{
    private readonly string _store = Guid.NewGuid().ToString("n");
    private readonly ServiceProvider _services;

    public DataAtRestMigrationTests()
    {
        var services = new ServiceCollection();
        services.AddScoped(_ => DbContextFactory.Create(_store));
        _services = services.BuildServiceProvider();
    }

    public void Dispose() => _services.Dispose();

    private AuthHocDbContext Db() => DbContextFactory.Create(_store);

    private async Task RunMigrationAsync(DataAtRestEncryptor encryptor) =>
        await new DataAtRestMigration(
            _services.GetRequiredService<IServiceScopeFactory>(), encryptor, NullLogger<DataAtRestMigration>.Instance)
            .StartAsync(CancellationToken.None);

    /// <summary>Seeds a TOTP enrollment and a signing key written under <paramref name="encryptor"/>.</summary>
    private async Task SeedAsync(DataAtRestEncryptor encryptor, string secret = "JBSWY3DPEHPK3PXP")
    {
        using var rsa = RSA.Create(2048);
        using var db = Db();

        var user = Builders.AUser().WithId("alice").WithUsername("alice").Build();
        user.TotpSecretProtected = encryptor.Protect(secret, TotpSecretProtector.Purpose);
        user.TotpEnabled = true;
        db.Users.Add(user);

        db.SigningKeys.Add(new SigningKey
        {
            Id = "kid-1",
            PrivateKeyProtected = encryptor.Protect(rsa.ExportPkcs8PrivateKey(), KeyMaterialProtector.Purpose),
            PublicJwkJson = "{}",
            CreatedAt = FakeTime.Epoch,
            ExpiresAt = FakeTime.Epoch.AddDays(90),
        });

        await db.SaveChangesAsync();
    }

    [Fact]
    public async Task Rotating_the_key_re_wraps_totp_secrets_and_signing_keys()
    {
        var oldKey = TestKeys.NewBase64();
        var newKey = TestKeys.NewBase64();
        await SeedAsync(TestKeys.Encryptor(oldKey));

        // The new deployment knows the new key and keeps the old one around to migrate.
        var rotated = TestKeys.Encryptor(newKey, oldKey);
        await RunMigrationAsync(rotated);

        using var db = Db();
        var user = await db.Users.SingleAsync();
        var signing = await db.SigningKeys.SingleAsync();

        rotated.NeedsRewrap(user.TotpSecretProtected).Should().BeFalse();
        rotated.NeedsRewrap(signing.PrivateKeyProtected).Should().BeFalse();
        signing.RetiredAt.Should().BeNull();

        // And they still decrypt to the same thing.
        rotated.UnprotectString(user.TotpSecretProtected!, TotpSecretProtector.Purpose).Should().Be("JBSWY3DPEHPK3PXP");

        // A deployment carrying only the new key can now read everything, so the old one can be dropped.
        var newOnly = TestKeys.Encryptor(newKey);
        newOnly.UnprotectString(user.TotpSecretProtected!, TotpSecretProtector.Purpose).Should().Be("JBSWY3DPEHPK3PXP");
    }

    [Fact]
    public async Task Migration_is_a_no_op_when_nothing_has_moved()
    {
        var key = TestKeys.NewBase64();
        var encryptor = TestKeys.Encryptor(key);
        await SeedAsync(encryptor);

        using (var before = Db())
        {
            var original = (await before.Users.SingleAsync()).TotpSecretProtected;
            await RunMigrationAsync(encryptor);

            using var after = Db();
            (await after.Users.SingleAsync()).TotpSecretProtected.Should().Be(original, "nothing needed re-wrapping");
        }
    }

    [Fact]
    public async Task Losing_the_old_key_retires_the_signing_key_rather_than_wedging_startup()
    {
        var lost = TestKeys.NewBase64();
        await SeedAsync(TestKeys.Encryptor(lost));

        // The operator rotated but did not keep the previous key.
        var stranded = TestKeys.Encryptor(TestKeys.NewBase64());
        await RunMigrationAsync(stranded);

        using var db = Db();
        // Signing keys are regenerable, so an unreadable one is retired and the ring will mint a replacement.
        (await db.SigningKeys.SingleAsync()).RetiredAt.Should().NotBeNull();
    }

    [Fact]
    public async Task Losing_the_old_key_leaves_the_totp_secret_alone_and_says_so()
    {
        var lost = TestKeys.NewBase64();
        await SeedAsync(TestKeys.Encryptor(lost));
        var original = (await Db().Users.SingleAsync()).TotpSecretProtected;

        await RunMigrationAsync(TestKeys.Encryptor(TestKeys.NewBase64()));

        using var db = Db();
        // Nothing can be done for it, but it is not destroyed either: restore the old key and the next run fixes it.
        (await db.Users.SingleAsync()).TotpSecretProtected.Should().Be(original);
    }

    [Fact]
    public async Task A_recovered_key_lets_a_later_run_finish_the_job()
    {
        var oldKey = TestKeys.NewBase64();
        var newKey = TestKeys.NewBase64();
        await SeedAsync(TestKeys.Encryptor(oldKey));

        await RunMigrationAsync(TestKeys.Encryptor(newKey));            // old key missing: nothing migrates
        await RunMigrationAsync(TestKeys.Encryptor(newKey, oldKey));    // old key restored: it completes

        using var db = Db();
        var user = await db.Users.SingleAsync();
        TestKeys.Encryptor(newKey).UnprotectString(user.TotpSecretProtected!, TotpSecretProtector.Purpose)
            .Should().Be("JBSWY3DPEHPK3PXP");
    }

    [Fact]
    public async Task Migration_never_throws_out_of_startup()
    {
        // No database rows at all, and a scope factory that yields an empty store.
        var act = () => RunMigrationAsync(TestKeys.Encryptor());

        await act.Should().NotThrowAsync();
    }
}
