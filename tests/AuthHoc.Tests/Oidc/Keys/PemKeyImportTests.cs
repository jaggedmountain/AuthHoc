using System.Security.Cryptography;
using AuthHoc.Oidc.Keys;

namespace AuthHoc.Tests.Oidc.Keys;

public class PemKeyImportTests : IDisposable
{
    private readonly string _path = Path.Combine(Path.GetTempPath(), $"authhoc-{Guid.NewGuid():n}.pem");
    private readonly RSA _rsa = RSA.Create(2048);

    public PemKeyImportTests() => File.WriteAllText(_path, _rsa.ExportPkcs8PrivateKeyPem());

    public void Dispose()
    {
        File.Delete(_path);
        _rsa.Dispose();
    }

    [Fact]
    public void Loader_reads_pkcs8_and_pkcs1_pem()
    {
        using var pkcs8 = PemKeyLoader.Load(_path);
        pkcs8.ExportParameters(false).Modulus.Should().Equal(_rsa.ExportParameters(false).Modulus);

        var pkcs1Path = _path + ".rsa";
        File.WriteAllText(pkcs1Path, _rsa.ExportRSAPrivateKeyPem());
        try
        {
            using var pkcs1 = PemKeyLoader.Load(pkcs1Path);
            pkcs1.ExportParameters(false).Modulus.Should().Equal(_rsa.ExportParameters(false).Modulus);
        }
        finally
        {
            File.Delete(pkcs1Path);
        }
    }

    [Fact]
    public void Loader_reports_missing_file() =>
        FluentActions.Invoking(() => PemKeyLoader.Load("/nonexistent/key.pem")).Should().Throw<FileNotFoundException>();

    [Fact]
    public async Task Configured_file_becomes_the_current_key_with_a_stable_kid()
    {
        using var h = new RingHarness(o => o.SigningKeyFile = _path);

        var credentials = await h.Ring.GetCurrentAsync(CancellationToken.None);

        credentials.Key.KeyId.Should().Be(PublicJwk.Thumbprint(_rsa));
        var stored = h.Keys().Should().ContainSingle().Subject;
        stored.Id.Should().Be(PublicJwk.Thumbprint(_rsa));
        PublicJwk.Parse(stored.PublicJwkJson).N.Should().Be(PublicJwk.FromRsa(_rsa, "x").N);

        var again = await h.NewRing().GetCurrentAsync(CancellationToken.None);
        again.Key.KeyId.Should().Be(credentials.Key.KeyId);
        h.Keys().Should().ContainSingle();
    }

    [Fact]
    public async Task Configured_file_disables_rotation()
    {
        using var h = new RingHarness(o => o.SigningKeyFile = _path);
        await h.Ring.GetCurrentAsync(CancellationToken.None);

        h.Time.Advance(h.Lifetime * 3);
        await h.Ring.RotateIfDueAsync(CancellationToken.None);

        h.Keys().Should().ContainSingle().Which.RetiredAt.Should().BeNull();
        (await h.Ring.GetCurrentAsync(CancellationToken.None)).Key.KeyId.Should().Be(PublicJwk.Thumbprint(_rsa));
    }

    [Fact]
    public async Task Configured_file_retires_previously_generated_keys()
    {
        using var h = new RingHarness();
        var generated = await h.Ring.GetCurrentAsync(CancellationToken.None);

        h.Options.SigningKeyFile = _path;
        var ring = h.NewRing();
        await ring.RotateIfDueAsync(CancellationToken.None);

        var keys = h.Keys();
        keys.Should().HaveCount(2);
        keys.Single(k => k.Id == generated.Key.KeyId).RetiredAt.Should().Be(h.Time.GetUtcNow());
        (await ring.GetCurrentAsync(CancellationToken.None)).Key.KeyId.Should().Be(PublicJwk.Thumbprint(_rsa));
        (await ring.GetPublicKeysAsync(CancellationToken.None)).Select(k => k.Kid)
            .Should().Contain(generated.Key.KeyId, "retired keys stay published through the grace period");
    }
}
