using AuthHoc.Data.Seeding;
using AuthHoc.Oidc.Extensions;
using Microsoft.Extensions.Configuration;

namespace AuthHoc.Tests.Data;

public class SeedSecretTests : IDisposable
{
    private const string Plain = "a-random-looking-secret-0123456789abc";   // 37 characters
    private readonly string _dir = Directory.CreateTempSubdirectory("authhoc-secret-").FullName;

    public void Dispose() => Directory.Delete(_dir, recursive: true);

    private static string ResolveHash(SeedSecret secret) => SeedSecretResolver.Resolve("orders", 0, secret).Value;

    private static Action Resolving(SeedSecret secret) => () => SeedSecretResolver.Resolve("orders", 0, secret);

    // ---- the four sources ----

    [Fact]
    public void Plaintext_string_is_stored_as_its_hash() =>
        ResolveHash(Plain).Should().Be(Plain.Sha256Hex());

    [Fact]
    public void Hash_is_stored_as_given() =>
        ResolveHash(new SeedSecret { Hash = Plain.Sha256Hex() }).Should().Be(Plain.Sha256Hex());

    [Fact]
    public void Legacy_hash_prefix_still_works() =>
        ResolveHash("{hash}" + Plain.Sha256Hex()).Should().Be(Plain.Sha256Hex());

    [Fact]
    public void Upper_case_hash_is_lowered_so_it_matches()
    {
        // PowerShell's Get-FileHash prints upper case; stored hashes are compared with lowercase hex byte for byte.
        ResolveHash(new SeedSecret { Hash = Plain.Sha256Hex().ToUpperInvariant() }).Should().Be(Plain.Sha256Hex());
        ResolveHash("{hash}" + Plain.Sha256Hex().ToUpperInvariant()).Should().Be(Plain.Sha256Hex());
    }

    [Fact]
    public void FromFile_reads_the_plaintext_and_drops_the_trailing_newline()
    {
        var path = Path.Combine(_dir, "orders-secret");
        File.WriteAllText(path, Plain + "\n");

        ResolveHash(new SeedSecret { FromFile = path }).Should().Be(Plain.Sha256Hex());
    }

    [Fact]
    public void FromEnv_reads_the_plaintext()
    {
        var name = "AUTHHOC_TEST_SECRET_" + Guid.NewGuid().ToString("n");
        Environment.SetEnvironmentVariable(name, Plain);
        try
        {
            ResolveHash(new SeedSecret { FromEnv = name }).Should().Be(Plain.Sha256Hex());
        }
        finally
        {
            Environment.SetEnvironmentVariable(name, null);
        }
    }

    [Fact]
    public void Description_and_expiry_carry_through_for_rotation()
    {
        var expires = new DateTimeOffset(2030, 1, 1, 0, 0, 0, TimeSpan.Zero);

        var stored = SeedSecretResolver.Resolve("orders", 0, new SeedSecret { Value = Plain, Description = " old ", ExpiresAt = expires });

        stored.Description.Should().Be("old");
        stored.ExpiresAt.Should().Be(expires);
    }

    // ---- what fails startup, and says why ----

    [Fact]
    public void Short_plaintext_is_refused_naming_the_client() =>
        Resolving("changeme").Should().Throw<InvalidOperationException>()
            .WithMessage("Seed client 'orders', secret #1: plaintext secrets must be at least 32 characters (this one is 8)*");

    [Fact]
    public void Short_plaintext_from_a_file_is_refused_too()
    {
        var path = Path.Combine(_dir, "short");
        File.WriteAllText(path, "changeme\n");

        Resolving(new SeedSecret { FromFile = path }).Should().Throw<InvalidOperationException>().WithMessage("*at least 32*");
    }

    [Theory]
    [InlineData("abc")]
    [InlineData("zz0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcd")]   // 64 chars, not hex
    public void Malformed_hash_is_refused(string hash) =>
        Resolving(new SeedSecret { Hash = hash }).Should().Throw<InvalidOperationException>().WithMessage("*64 hexadecimal*");

    [Fact]
    public void Missing_file_is_refused() =>
        Resolving(new SeedSecret { FromFile = Path.Combine(_dir, "nope") }).Should().Throw<InvalidOperationException>()
            .WithMessage("*does not exist*");

    [Fact]
    public void Unset_environment_variable_is_refused() =>
        Resolving(new SeedSecret { FromEnv = "AUTHHOC_SURELY_UNSET_" + Guid.NewGuid().ToString("n") })
            .Should().Throw<InvalidOperationException>().WithMessage("*is not set*");

    [Fact]
    public void More_than_one_source_is_refused() =>
        Resolving(new SeedSecret { Value = Plain, Hash = Plain.Sha256Hex() }).Should().Throw<InvalidOperationException>()
            .WithMessage("*exactly one of*(found 2)*");

    // ---- both ways in: JSON and configuration ----

    [Fact]
    public void Json_takes_strings_and_objects_in_one_list()
    {
        var seed = SeedFileReader.Parse($$"""
            { "Clients": [ { "Id": "orders", "Secrets": [
                "{{Plain}}",
                { "Hash": "{{Plain.Sha256Hex()}}", "Description": "2026-07", "ExpiresAt": "2030-01-01T00:00:00Z" },
                { "FromFile": "/run/secrets/orders" }
            ] } ] }
            """);

        var secrets = seed.Clients.Single().Secrets;
        secrets[0].Value.Should().Be(Plain);
        secrets[1].Hash.Should().Be(Plain.Sha256Hex());
        secrets[1].Description.Should().Be("2026-07");
        secrets[1].ExpiresAt.Should().Be(new DateTimeOffset(2030, 1, 1, 0, 0, 0, TimeSpan.Zero));
        secrets[2].FromFile.Should().Be("/run/secrets/orders");
    }

    [Fact]
    public void Configuration_takes_plain_values_and_objects()
    {
        var config = new ConfigurationBuilder().AddInMemoryCollection(new Dictionary<string, string?>
        {
            ["Clients:0:Id"] = "orders",
            ["Clients:0:Secrets:0"] = Plain,
            ["Clients:0:Secrets:1:FromFile"] = "/run/secrets/orders",
            ["Clients:0:Secrets:1:ExpiresAt"] = "2030-01-01T00:00:00Z",
        }).Build();

        var seed = config.Get<SeedModel>()!;

        var secrets = seed.Clients.Single().Secrets;
        secrets.Should().HaveCount(2);
        secrets[0].Value.Should().Be(Plain);
        secrets[1].FromFile.Should().Be("/run/secrets/orders");
        secrets[1].ExpiresAt.Should().Be(new DateTimeOffset(2030, 1, 1, 0, 0, 0, TimeSpan.Zero));
    }
}
