using AuthHoc.Data.Seeding;
using Microsoft.Extensions.Hosting;
using NSubstitute;

namespace AuthHoc.Tests.Data;

public class SeedLoaderTests : IDisposable
{
    private readonly string _root = Directory.CreateTempSubdirectory("authhoc-seed-").FullName;
    private readonly IHostEnvironment _env = Substitute.For<IHostEnvironment>();

    public SeedLoaderTests() => _env.ContentRootPath.Returns(_root);

    public void Dispose() => Directory.Delete(_root, recursive: true);

    private string WriteFile(string name, string json)
    {
        var path = Path.Combine(_root, name);
        File.WriteAllText(path, json);
        return path;
    }

    private const string FileJson = """
        {
          // comments are fine
          "users": [ { "username": "alice", "password": "pw", "status": "PendingReview" } ],
          "Clients": [ { "Id": "spa", "RedirectUris": [ "https://spa/cb" ], } ],
          "resources": [ { "id": "api", "scopes": [ { "name": "api.read", "claimTypes": "role" } ] } ],
          "claims": [ { "username": "alice", "type": "name", "value": "Alice" } ]
        }
        """;

    [Fact]
    public void No_sources_returns_null()
    {
        var loader = new SeedLoader(new SeedOptions(), _env);

        loader.Load().Should().BeNull();
    }

    [Fact]
    public void File_is_resolved_relative_to_content_root()
    {
        WriteFile("seed.json", FileJson);
        var loader = new SeedLoader(new SeedOptions { File = "seed.json" }, _env);

        var seed = loader.Load()!;

        seed.Users.Should().ContainSingle().Which.Should().BeEquivalentTo(new { Username = "alice", Password = "pw", Status = UserStatus.PendingReview });
        seed.Clients.Should().ContainSingle().Which.RedirectUris.Should().Equal("https://spa/cb");
        seed.Resources.Should().ContainSingle().Which.Scopes.Should().ContainSingle().Which.ClaimTypes.Should().Be("role");
        seed.Claims.Should().ContainSingle().Which.Type.Should().Be("name");
    }

    [Fact]
    public void Absolute_file_path_is_used_as_is()
    {
        var path = WriteFile("abs.json", FileJson);
        _env.ContentRootPath.Returns("/nonexistent");

        new SeedLoader(new SeedOptions { File = path }, _env).Load()!.Users.Should().HaveCount(1);
    }

    [Fact]
    public void Inline_only_is_returned()
    {
        var inline = new SeedModel { Users = [new SeedUser { Username = "inline" }] };

        var seed = new SeedLoader(new SeedOptions { Inline = inline }, _env).Load()!;

        seed.Users.Should().ContainSingle().Which.Username.Should().Be("inline");
    }

    [Fact]
    public void File_and_inline_are_merged_with_inline_last()
    {
        WriteFile("seed.json", FileJson);
        var inline = new SeedModel
        {
            Users = [new SeedUser { Username = "alice", Roles = "admin" }, new SeedUser { Username = "carol" }],
            Clients = [new SeedClient { Id = "svc" }],
            Claims = [new SeedClaim { Username = "carol", Type = "t", Value = "v" }],
        };

        var seed = new SeedLoader(new SeedOptions { File = "seed.json", Inline = inline }, _env).Load()!;

        seed.Users.Select(u => u.Username).Should().Equal("alice", "alice", "carol");
        seed.Users[1].Roles.Should().Be("admin");
        seed.Clients.Select(c => c.Id).Should().Equal("spa", "svc");
        seed.Resources.Should().HaveCount(1);
        seed.Claims.Should().HaveCount(2);
    }

    [Fact]
    public void Missing_file_throws_with_path()
    {
        var loader = new SeedLoader(new SeedOptions { File = "missing.json" }, _env);

        var act = () => loader.Load();

        act.Should().Throw<FileNotFoundException>().WithMessage($"*{Path.Combine(_root, "missing.json")}*");
    }

    [Fact]
    public void Invalid_json_throws_InvalidOperationException_naming_the_file()
    {
        WriteFile("bad.json", "{ \"users\": [ { \"password\": \"no-username\" } ] }");
        var loader = new SeedLoader(new SeedOptions { File = "bad.json" }, _env);

        var act = () => loader.Load();

        act.Should().Throw<InvalidOperationException>().WithMessage("*bad.json*is not valid*");
    }

    [Fact]
    public void Shipped_seed_example_parses()
    {
        var example = Path.GetFullPath(Path.Combine(AppContext.BaseDirectory, "seed.example.json"));

        var seed = SeedFileReader.Read(example);

        seed.Users.Should().NotBeEmpty();
        seed.Clients.Should().NotBeEmpty();
        seed.Resources.Should().NotBeEmpty();
        seed.Claims.Should().NotBeEmpty();
    }

    [Fact]
    public void Secret_FromFile_is_resolved_relative_to_content_root_and_absolute_paths_are_kept()
    {
        var inline = new SeedModel
        {
            Clients = [new SeedClient { Id = "c", Secrets = [new SeedSecret { FromFile = "secrets/c" }, new SeedSecret { FromFile = "/run/secrets/c" }] }],
        };

        var secrets = new SeedLoader(new SeedOptions { Inline = inline }, _env).Load()!.Clients.Single().Secrets;

        secrets[0].FromFile.Should().Be(Path.Combine(_root, "secrets/c"));
        secrets[1].FromFile.Should().Be("/run/secrets/c");
    }
}
