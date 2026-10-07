using System.Net;
using System.Net.Http.Json;
using AuthHoc.Admin;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;

namespace AuthHoc.Tests.Admin;

public class ResourcesEndpointsTests
{
    private const string Resources = "/api/admin/resources";

    [Fact]
    public async Task Create_then_get_round_trips_scopes()
    {
        using var factory = AdminTestHost.CreateFactory();
        using var client = factory.AdminClient();

        var created = await client.PostAsJsonAsync(Resources, new
        {
            id = "api",
            name = "Main API",
            scopes = new[]
            {
                new { name = "api.read", description = (string?)"Read things", claimTypes = (string?)"role  role email" },
                new { name = "api.write", description = (string?)null, claimTypes = (string?)null },
            },
        });

        created.StatusCode.Should().Be(HttpStatusCode.Created);
        created.Headers.Location!.ToString().Should().Be($"{Resources}/api");
        var dto = await (await client.GetAsync($"{Resources}/api")).ReadAsync<ResourceDto>();
        dto.Name.Should().Be("Main API");
        dto.Scopes.Should().BeEquivalentTo(
        [
            new ScopeDto("api.read", "Read things", "role email"),
            new ScopeDto("api.write", null, ""),
        ], o => o.WithStrictOrdering());
    }

    [Fact]
    public async Task Create_duplicate_returns_409()
    {
        using var factory = AdminTestHost.CreateFactory();
        await factory.SeedAsync(db => db.Resources.Add(Builders.AResource().WithId("api").Build()));
        using var client = factory.AdminClient();

        (await client.PostAsJsonAsync(Resources, new { id = "api" })).StatusCode.Should().Be(HttpStatusCode.Conflict);
    }

    public static TheoryData<string, object> InvalidBodies => new()
    {
        { "missing id", new { name = "x" } },
        { "id with space", new { id = "my api" } },
        { "scope without name", new { id = "api", scopes = new[] { new { name = "" } } } },
        { "scope name with whitespace", new { id = "api", scopes = new[] { new { name = "api read" } } } },
        { "duplicate scope names", new { id = "api", scopes = new[] { new { name = "api.read" }, new { name = "api.read" } } } },
    };

    [Theory]
    [MemberData(nameof(InvalidBodies))]
    public async Task Create_invalid_returns_400(string reason, object body)
    {
        using var factory = AdminTestHost.CreateFactory();
        using var client = factory.AdminClient();

        (await client.PostAsJsonAsync(Resources, body)).StatusCode.Should().Be(HttpStatusCode.BadRequest, reason);
        (await factory.QueryAsync(db => db.Resources.CountAsync())).Should().Be(0, reason);
    }

    [Fact]
    public async Task List_returns_all_resources()
    {
        using var factory = AdminTestHost.CreateFactory();
        await factory.SeedAsync(db =>
        {
            db.Resources.Add(Builders.AResource().WithId("b").Build());
            db.Resources.Add(Builders.AResource().WithId("a").Build());
        });
        using var client = factory.AdminClient();

        var list = await (await client.GetAsync(Resources)).ReadAsync<List<ResourceDto>>();

        list.Select(r => r.Id).Should().Equal("a", "b");
        list[0].Scopes.Should().ContainSingle().Which.Name.Should().Be("api.read");
    }

    [Fact]
    public async Task Get_unknown_returns_404()
    {
        using var factory = AdminTestHost.CreateFactory();
        using var client = factory.AdminClient();

        (await client.GetAsync($"{Resources}/nope")).StatusCode.Should().Be(HttpStatusCode.NotFound);
    }

    [Fact]
    public async Task Put_replaces_name_and_scopes()
    {
        using var factory = AdminTestHost.CreateFactory();
        await factory.SeedAsync(db => db.Resources.Add(Builders.AResource().WithId("api").WithScope("api.write").Build()));
        using var client = factory.AdminClient();

        var response = await client.PutAsJsonAsync($"{Resources}/api", new { name = "Renamed", scopes = new[] { new { name = "api.admin", claimTypes = "role" } } });

        response.StatusCode.Should().Be(HttpStatusCode.OK);
        var stored = await factory.QueryAsync(db => db.Resources.SingleAsync(r => r.Id == "api"));
        stored.Name.Should().Be("Renamed");
        stored.Scopes.Should().ContainSingle().Which.Name.Should().Be("api.admin");
    }

    [Fact]
    public async Task Put_with_mismatched_body_id_returns_400()
    {
        using var factory = AdminTestHost.CreateFactory();
        await factory.SeedAsync(db => db.Resources.Add(Builders.AResource().WithId("api").Build()));
        using var client = factory.AdminClient();

        (await client.PutAsJsonAsync($"{Resources}/api", new { id = "other" })).StatusCode.Should().Be(HttpStatusCode.BadRequest);
    }

    [Fact]
    public async Task Put_unknown_returns_404()
    {
        using var factory = AdminTestHost.CreateFactory();
        using var client = factory.AdminClient();

        (await client.PutAsJsonAsync($"{Resources}/ghost", new { name = "x" })).StatusCode.Should().Be(HttpStatusCode.NotFound);
    }

    [Fact]
    public async Task Delete_removes_resource()
    {
        using var factory = AdminTestHost.CreateFactory();
        await factory.SeedAsync(db => db.Resources.Add(Builders.AResource().WithId("api").Build()));
        using var client = factory.AdminClient();

        (await client.DeleteAsync($"{Resources}/api")).StatusCode.Should().Be(HttpStatusCode.NoContent);
        (await client.GetAsync($"{Resources}/api")).StatusCode.Should().Be(HttpStatusCode.NotFound);
        (await client.DeleteAsync($"{Resources}/api")).StatusCode.Should().Be(HttpStatusCode.NotFound);
    }

    [Fact]
    public async Task Seed_managed_resource_is_marked_and_refuses_changes_with_409()
    {
        using var factory = AdminTestHost.CreateFactory();
        using (var scope = factory.Services.CreateScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<AuthHoc.Data.AuthHocDbContext>();
            var resource = Builders.AResource().WithId("seeded").Build();
            resource.SeedManaged = true;
            db.Resources.Add(resource);
            await db.SaveChangesAsync();
        }
        using var client = factory.AdminClient();

        (await (await client.GetAsync($"{Resources}/seeded")).ReadAsync<ResourceDto>()).SeedManaged.Should().BeTrue();

        var attempts = new[]
        {
            await client.PutAsJsonAsync($"{Resources}/seeded", new { id = "seeded", name = "Renamed" }),
            await client.DeleteAsync($"{Resources}/seeded"),
        };

        foreach (var response in attempts)
        {
            response.StatusCode.Should().Be(HttpStatusCode.Conflict);
            (await response.Content.ReadAsStringAsync()).Should().Contain("seed configuration");
        }

        (await (await client.GetAsync($"{Resources}/seeded")).ReadAsync<ResourceDto>()).Name.Should().NotBe("Renamed");
    }
}
