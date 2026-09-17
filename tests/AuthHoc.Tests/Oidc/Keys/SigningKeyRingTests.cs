using System.Security.Cryptography;
using AuthHoc.Oidc.Keys;
using Microsoft.IdentityModel.Tokens;

namespace AuthHoc.Tests.Oidc.Keys;

public class SigningKeyRingTests
{
    [Fact]
    public async Task Creates_a_key_when_the_store_is_empty()
    {
        using var h = new RingHarness();

        var credentials = await h.Ring.GetCurrentAsync(CancellationToken.None);

        credentials.Algorithm.Should().Be(SecurityAlgorithms.RsaSha256);
        var stored = h.Keys().Should().ContainSingle().Subject;
        stored.Id.Should().Be(credentials.Key.KeyId);
        stored.Algorithm.Should().Be("RS256");
        stored.CreatedAt.Should().Be(FakeTime.Epoch);
        stored.ExpiresAt.Should().Be(FakeTime.Epoch + h.Lifetime);
        stored.RetiredAt.Should().BeNull();
        stored.PrivateKeyProtected.Should().NotContain("PRIVATE KEY");

        var published = await h.Ring.GetPublicKeysAsync(CancellationToken.None);
        published.Should().ContainSingle().Which.Kid.Should().Be(stored.Id);
    }

    [Fact]
    public async Task Public_jwk_is_rsa_signature_key_with_kid_and_alg()
    {
        using var h = new RingHarness();

        var jwk = (await h.Ring.GetPublicKeysAsync(CancellationToken.None)).Should().BeEmpty().And.Subject;
        await h.Ring.GetCurrentAsync(CancellationToken.None);
        var key = (await h.Ring.GetPublicKeysAsync(CancellationToken.None)).Single();

        key.Kty.Should().Be("RSA");
        key.Use.Should().Be("sig");
        key.Alg.Should().Be("RS256");
        key.N.Should().NotBeNullOrEmpty();
        key.E.Should().Be("AQAB");
        key.HasPrivateKey.Should().BeFalse();
        jwk.Should().BeEmpty();
    }

    [Fact]
    public async Task Private_key_survives_a_restart_and_matches_the_published_public_key()
    {
        using var h = new RingHarness();
        var first = await h.Ring.GetCurrentAsync(CancellationToken.None);

        var reloaded = await h.NewRing().GetCurrentAsync(CancellationToken.None);

        reloaded.Key.KeyId.Should().Be(first.Key.KeyId);
        var data = new byte[] { 1, 2, 3 };
        var rsa = ((RsaSecurityKey)reloaded.Key).Rsa;
        var signature = rsa.SignData(data, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);

        var published = (await h.Ring.GetPublicKeysAsync(CancellationToken.None)).Single();
        using var verifier = RSA.Create();
        verifier.ImportParameters(new RSAParameters
        {
            Modulus = Base64UrlEncoder.DecodeBytes(published.N),
            Exponent = Base64UrlEncoder.DecodeBytes(published.E),
        });
        verifier.VerifyData(data, signature, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1).Should().BeTrue();
    }

    [Fact]
    public async Task Does_not_rotate_before_half_life()
    {
        using var h = new RingHarness();
        var original = await h.Ring.GetCurrentAsync(CancellationToken.None);

        h.Time.Advance(h.Lifetime / 2 - TimeSpan.FromMinutes(1));
        await h.Ring.RotateIfDueAsync(CancellationToken.None);

        h.Keys().Should().ContainSingle();
        (await h.Ring.GetCurrentAsync(CancellationToken.None)).Key.KeyId.Should().Be(original.Key.KeyId);
    }

    [Fact]
    public async Task Rotates_at_half_life_and_the_new_key_signs_while_both_are_published()
    {
        using var h = new RingHarness();
        var original = await h.Ring.GetCurrentAsync(CancellationToken.None);

        h.Time.Advance(h.Lifetime / 2);
        await h.Ring.RotateIfDueAsync(CancellationToken.None);

        var keys = h.Keys();
        keys.Should().HaveCount(2);
        keys.Should().OnlyContain(k => k.RetiredAt == null);

        var current = await h.Ring.GetCurrentAsync(CancellationToken.None);
        current.Key.KeyId.Should().NotBe(original.Key.KeyId);
        current.Key.KeyId.Should().Be(keys[0].Id, "newest key signs");

        var published = await h.Ring.GetPublicKeysAsync(CancellationToken.None);
        published.Select(k => k.Kid).Should().Equal(current.Key.KeyId, original.Key.KeyId);
    }

    [Fact]
    public async Task Rotation_is_idempotent_within_the_same_half_life()
    {
        using var h = new RingHarness();
        await h.Ring.GetCurrentAsync(CancellationToken.None);
        h.Time.Advance(h.Lifetime / 2);

        await h.Ring.RotateIfDueAsync(CancellationToken.None);
        await h.Ring.RotateIfDueAsync(CancellationToken.None);
        h.Time.Advance(TimeSpan.FromDays(1));
        await h.Ring.RotateIfDueAsync(CancellationToken.None);

        h.Keys().Should().HaveCount(2);
    }

    [Fact]
    public async Task Expired_key_is_retired_but_stays_published_during_grace()
    {
        using var h = new RingHarness();
        var original = await h.Ring.GetCurrentAsync(CancellationToken.None);

        h.Time.Advance(h.Lifetime / 2);
        await h.Ring.RotateIfDueAsync(CancellationToken.None);
        h.Time.Advance(h.Lifetime / 2);
        await h.Ring.RotateIfDueAsync(CancellationToken.None);

        var retired = h.Keys().Single(k => k.Id == original.Key.KeyId);
        retired.RetiredAt.Should().Be(h.Time.GetUtcNow());

        var published = await h.Ring.GetPublicKeysAsync(CancellationToken.None);
        published.Select(k => k.Kid).Should().Contain(original.Key.KeyId);
        (await h.Ring.GetCurrentAsync(CancellationToken.None)).Key.KeyId.Should().NotBe(original.Key.KeyId);
    }

    [Fact]
    public async Task Retired_key_is_deleted_after_one_further_lifetime()
    {
        using var h = new RingHarness();
        var original = await h.Ring.GetCurrentAsync(CancellationToken.None);

        h.Time.Advance(h.Lifetime);
        await h.Ring.RotateIfDueAsync(CancellationToken.None);
        h.Keys().Single(k => k.Id == original.Key.KeyId).RetiredAt.Should().NotBeNull();

        h.Time.Advance(h.Lifetime - TimeSpan.FromMinutes(1));
        await h.Ring.RotateIfDueAsync(CancellationToken.None);
        h.Keys().Select(k => k.Id).Should().Contain(original.Key.KeyId, "still inside the grace period");

        h.Time.Advance(TimeSpan.FromMinutes(1));
        await h.Ring.RotateIfDueAsync(CancellationToken.None);
        h.Keys().Select(k => k.Id).Should().NotContain(original.Key.KeyId);
        (await h.Ring.GetPublicKeysAsync(CancellationToken.None)).Select(k => k.Kid).Should().NotContain(original.Key.KeyId);
    }

    [Fact]
    public async Task Creates_a_replacement_when_every_key_is_retired()
    {
        using var h = new RingHarness();
        var original = await h.Ring.GetCurrentAsync(CancellationToken.None);
        await using (var db = h.Db())
        {
            var key = await db.SigningKeys.FindAsync(original.Key.KeyId);
            key!.RetiredAt = h.Time.GetUtcNow();
            await db.SaveChangesAsync();
        }

        var current = await h.NewRing().GetCurrentAsync(CancellationToken.None);

        current.Key.KeyId.Should().NotBe(original.Key.KeyId);
    }

    [Fact]
    public async Task Concurrent_first_use_creates_exactly_one_key()
    {
        using var h = new RingHarness();

        var results = await Task.WhenAll(Enumerable.Range(0, 16).Select(_ => Task.Run(() => h.Ring.GetCurrentAsync(CancellationToken.None))));

        h.Keys().Should().ContainSingle();
        results.Select(c => c.Key.KeyId).Distinct().Should().ContainSingle();
    }

    [Fact]
    public async Task Fractional_day_lifetimes_are_honored()
    {
        using var h = new RingHarness(o => o.KeyLifetimeDays = 0.5);
        await h.Ring.GetCurrentAsync(CancellationToken.None);

        h.Time.Advance(TimeSpan.FromHours(6));
        await h.Ring.RotateIfDueAsync(CancellationToken.None);

        h.Keys().Should().HaveCount(2);
    }
}
