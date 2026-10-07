using System.Net.Http.Json;
using System.Net;
using System.Text.Json;
using AuthHoc.Admin;
using AuthHoc.Data;
using AuthHoc.Oidc.Extensions;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;

namespace AuthHoc.Tests.Admin;

public class ClientsEndpointsTests
{
    private const string Clients = "/api/admin/clients";

    private static object ValidClient(string id = "spa") => new
    {
        id,
        name = "Single Page App",
        redirectUris = new[] { "https://spa.example/cb" },
        postLogoutRedirectUris = new[] { "https://spa.example/" },
        allowedGrants = "authorization_code refresh_token",
        allowedScopes = "openid profile offline_access",
        requirePkce = true,
        skipConsent = false,
        durations = new { accessToken = "30m", refreshAbsolute = "7d" },
    };

    [Fact]
    public async Task Create_then_get_round_trips()
    {
        using var factory = AdminTestHost.CreateFactory();
        using var client = factory.AdminClient();

        var created = await client.PostAsJsonAsync(Clients, ValidClient());

        created.StatusCode.Should().Be(HttpStatusCode.Created);
        created.Headers.Location!.ToString().Should().Be($"{Clients}/spa");
        var dto = await (await client.GetAsync($"{Clients}/spa")).ReadAsync<ClientDto>();
        dto.Name.Should().Be("Single Page App");
        dto.Enabled.Should().BeTrue();
        dto.RedirectUris.Should().Equal("https://spa.example/cb");
        dto.PostLogoutRedirectUris.Should().Equal("https://spa.example/");
        dto.AllowedGrants.Should().Be("authorization_code refresh_token");
        dto.AllowedScopes.Should().Be("openid profile offline_access");
        dto.RequirePkce.Should().BeTrue();
        dto.Secrets.Should().BeEmpty();
        dto.Durations.AccessToken.Should().Be("30m");
        dto.Durations.RefreshAbsolute.Should().Be("7d");
        dto.Durations.Code.Should().Be("5m", "unspecified durations keep their defaults");
    }

    [Fact]
    public async Task Create_accepts_custom_scheme_redirects()
    {
        using var factory = AdminTestHost.CreateFactory();
        using var client = factory.AdminClient();

        var response = await client.PostAsJsonAsync(Clients, new { id = "native", redirectUris = new[] { "myapp://callback", "http://127.0.0.1:8123/cb" } });

        response.StatusCode.Should().Be(HttpStatusCode.Created);
        (await response.ReadAsync<ClientDto>()).RedirectUris.Should().Equal("myapp://callback", "http://127.0.0.1:8123/cb");
    }

    [Fact]
    public async Task Create_duplicate_returns_409()
    {
        using var factory = AdminTestHost.CreateFactory();
        await factory.SeedAsync(db => db.Clients.Add(Builders.AClient().WithId("spa").Build()));
        using var client = factory.AdminClient();

        (await client.PostAsJsonAsync(Clients, ValidClient())).StatusCode.Should().Be(HttpStatusCode.Conflict);
    }

    public static TheoryData<string, object> InvalidBodies => new()
    {
        { "missing id", new { name = "x" } },
        { "id with space", new { id = "my client" } },
        { "id with slash", new { id = "a/b" } },
        { "overlong id", new { id = new string('a', 129) } },
        { "reserved id", new { id = "__authhoc__" } },
        { "relative redirect", new { id = "ok", redirectUris = new[] { "/cb" } } },
        { "relative post-logout", new { id = "ok", postLogoutRedirectUris = new[] { "home" } } },
        { "scheme-relative redirect", new { id = "ok", redirectUris = new[] { "//host/cb" } } },
        { "zero duration", new { id = "ok", durations = new { code = "0m" } } },
        { "garbage duration", new { id = "ok", durations = new { accessToken = "soon" } } },
    };

    [Theory]
    [MemberData(nameof(InvalidBodies))]
    public async Task Create_invalid_returns_400(string reason, object body)
    {
        using var factory = AdminTestHost.CreateFactory();
        using var client = factory.AdminClient();

        var response = await client.PostAsJsonAsync(Clients, body);

        response.StatusCode.Should().Be(HttpStatusCode.BadRequest, reason);
        (await factory.QueryAsync(db => db.Clients.CountAsync())).Should().Be(0, reason);
    }

    [Fact]
    public async Task List_returns_all_clients()
    {
        using var factory = AdminTestHost.CreateFactory();
        await factory.SeedAsync(db =>
        {
            db.Clients.Add(Builders.AClient().WithId("b").Build());
            db.Clients.Add(Builders.AClient().WithId("a").Build());
        });
        using var client = factory.AdminClient();

        var list = await (await client.GetAsync(Clients)).ReadAsync<List<ClientDto>>();

        list.Select(c => c.Id).Should().Equal("a", "b");
    }

    [Fact]
    public async Task Get_unknown_returns_404()
    {
        using var factory = AdminTestHost.CreateFactory();
        using var client = factory.AdminClient();

        (await client.GetAsync($"{Clients}/nope")).StatusCode.Should().Be(HttpStatusCode.NotFound);
    }

    [Fact]
    public async Task Put_replaces_everything_except_secrets()
    {
        using var factory = AdminTestHost.CreateFactory();
        await factory.SeedAsync(db => db.Clients.Add(Builders.AClient().WithId("spa")
            .WithSecretHash("keep-me").SkippingConsent().WithPkce(false).Build()));
        using var client = factory.AdminClient();

        var response = await client.PutAsJsonAsync($"{Clients}/spa", new { name = "Renamed", redirectUris = new[] { "https://new.example/cb" } });

        response.StatusCode.Should().Be(HttpStatusCode.OK);
        var stored = await factory.QueryAsync(db => db.Clients.SingleAsync(c => c.Id == "spa"));
        stored.Name.Should().Be("Renamed");
        stored.RedirectUris.Should().Equal("https://new.example/cb");
        stored.SkipConsent.Should().BeFalse("omitted members revert to defaults");
        stored.RequirePkce.Should().BeTrue("omitted members revert to defaults");
        stored.AllowedGrants.Should().Be(Constants.GrantTypes.AuthorizationCode);
        stored.Secrets.Should().ContainSingle().Which.Value.Should().Be("keep-me");
    }

    [Fact]
    public async Task Put_with_mismatched_body_id_returns_400()
    {
        using var factory = AdminTestHost.CreateFactory();
        await factory.SeedAsync(db => db.Clients.Add(Builders.AClient().WithId("spa").Build()));
        using var client = factory.AdminClient();

        (await client.PutAsJsonAsync($"{Clients}/spa", new { id = "other" })).StatusCode.Should().Be(HttpStatusCode.BadRequest);
    }

    [Fact]
    public async Task Put_unknown_returns_404_and_does_not_upsert()
    {
        using var factory = AdminTestHost.CreateFactory();
        using var client = factory.AdminClient();

        (await client.PutAsJsonAsync($"{Clients}/ghost", ValidClient("ghost"))).StatusCode.Should().Be(HttpStatusCode.NotFound);
        (await factory.QueryAsync(db => db.Clients.CountAsync())).Should().Be(0);
    }

    [Fact]
    public async Task Delete_removes_client_with_its_grants_and_claims()
    {
        using var factory = AdminTestHost.CreateFactory();
        await factory.SeedAsync(db =>
        {
            db.Clients.Add(Builders.AClient().WithId("spa").Build());
            db.Clients.Add(Builders.AClient().WithId("other").Build());
            db.Grants.Add(new Grant { ClientId = "spa", UserId = "u-1", Kind = GrantKind.Refresh });
            db.Grants.Add(new Grant { ClientId = "other", UserId = "u-1", Kind = GrantKind.Refresh });
            db.UserClaims.Add(new UserClaim { UserId = "u-1", ClientId = "spa", Type = "role", Value = "x" });
            db.UserClaims.Add(new UserClaim { UserId = "u-1", ClientId = Constants.AuthHocClientId, Type = "role", Value = "x" });
        });
        using var client = factory.AdminClient();

        (await client.DeleteAsync($"{Clients}/spa")).StatusCode.Should().Be(HttpStatusCode.NoContent);

        (await factory.QueryAsync(db => db.Clients.Select(c => c.Id).ToListAsync())).Should().Equal("other");
        (await factory.QueryAsync(db => db.Grants.Select(g => g.ClientId).ToListAsync())).Should().Equal("other");
        (await factory.QueryAsync(db => db.UserClaims.Select(c => c.ClientId).ToListAsync())).Should().Equal(Constants.AuthHocClientId);
        (await client.DeleteAsync($"{Clients}/spa")).StatusCode.Should().Be(HttpStatusCode.NotFound);
    }

    [Fact]
    public async Task Secret_generation_returns_plaintext_once_and_stores_only_the_hash()
    {
        using var factory = AdminTestHost.CreateFactory();
        await factory.SeedAsync(db => db.Clients.Add(Builders.AClient().WithId("svc").Build()));
        using var client = factory.AdminClient();

        var response = await client.PostAsJsonAsync($"{Clients}/svc/secrets", new { description = "ci" });

        response.StatusCode.Should().Be(HttpStatusCode.Created);
        var created = await response.ReadAsync<SecretCreatedResponse>();
        created.Index.Should().Be(0);
        created.Secret.Should().HaveLength(43, "32 random bytes as unpadded base64url");
        response.Headers.Location!.ToString().Should().Be($"{Clients}/svc/secrets/0");

        var stored = await factory.QueryAsync(db => db.Clients.SingleAsync(c => c.Id == "svc"));
        var secret = stored.Secrets.Should().ContainSingle().Subject;
        secret.Kind.Should().Be(SecretKind.Sha256);
        secret.Value.Should().Be(created.Secret.Sha256Hex());
        secret.Description.Should().Be("ci");
        secret.ExpiresAt.Should().BeNull();

        var dto = await (await client.GetAsync($"{Clients}/svc")).ReadAsync<ClientDto>();
        dto.Secrets.Should().ContainSingle().Which.Should().BeEquivalentTo(new ClientSecretDto(0, "ci", null));
        var json = await (await client.GetAsync($"{Clients}/svc")).Content.ReadAsStringAsync();
        json.Should().NotContain(created.Secret).And.NotContain(secret.Value);
    }

    [Fact]
    public async Task Secret_generation_with_empty_body_and_expiry()
    {
        using var factory = AdminTestHost.CreateFactory();
        await factory.SeedAsync(db => db.Clients.Add(Builders.AClient().WithId("svc").WithSecretHash("existing").Build()));
        using var client = factory.AdminClient();

        var noBody = await client.PostAsync($"{Clients}/svc/secrets", null);
        noBody.StatusCode.Should().Be(HttpStatusCode.Created);
        (await noBody.ReadAsync<SecretCreatedResponse>()).Index.Should().Be(1);

        var expiresAt = new DateTimeOffset(2099, 1, 1, 0, 0, 0, TimeSpan.Zero);
        var withExpiry = await client.PostAsJsonAsync($"{Clients}/svc/secrets", new { expiresAt });
        withExpiry.StatusCode.Should().Be(HttpStatusCode.Created);
        (await withExpiry.ReadAsync<SecretCreatedResponse>()).Index.Should().Be(2);

        var stored = await factory.QueryAsync(db => db.Clients.SingleAsync(c => c.Id == "svc"));
        stored.Secrets.Should().HaveCount(3);
        stored.Secrets[0].Value.Should().Be("existing");
        stored.Secrets[2].ExpiresAt.Should().Be(expiresAt);
    }

    [Fact]
    public async Task Secret_generation_rejects_past_expiry()
    {
        using var factory = AdminTestHost.CreateFactory();
        await factory.SeedAsync(db => db.Clients.Add(Builders.AClient().WithId("svc").Build()));
        using var client = factory.AdminClient();

        var response = await client.PostAsJsonAsync($"{Clients}/svc/secrets", new { expiresAt = new DateTimeOffset(2000, 1, 1, 0, 0, 0, TimeSpan.Zero) });

        response.StatusCode.Should().Be(HttpStatusCode.BadRequest);
    }

    [Fact]
    public async Task Secret_generation_for_unknown_client_returns_404()
    {
        using var factory = AdminTestHost.CreateFactory();
        using var client = factory.AdminClient();

        (await client.PostAsync($"{Clients}/ghost/secrets", null)).StatusCode.Should().Be(HttpStatusCode.NotFound);
    }

    [Fact]
    public async Task Secret_delete_by_index_removes_only_that_secret()
    {
        using var factory = AdminTestHost.CreateFactory();
        await factory.SeedAsync(db => db.Clients.Add(Builders.AClient().WithId("svc")
            .WithSecretHash("first").WithSecretHash("second").WithSecretHash("third").Build()));
        using var client = factory.AdminClient();

        (await client.DeleteAsync($"{Clients}/svc/secrets/1")).StatusCode.Should().Be(HttpStatusCode.NoContent);

        var stored = await factory.QueryAsync(db => db.Clients.SingleAsync(c => c.Id == "svc"));
        stored.Secrets.Select(s => s.Value).Should().Equal("first", "third");
        (await client.DeleteAsync($"{Clients}/svc/secrets/2")).StatusCode.Should().Be(HttpStatusCode.NotFound, "index shifted after removal");
        (await client.DeleteAsync($"{Clients}/svc/secrets/-1")).StatusCode.Should().Be(HttpStatusCode.NotFound);
        (await client.DeleteAsync($"{Clients}/ghost/secrets/0")).StatusCode.Should().Be(HttpStatusCode.NotFound);
    }

    /// <summary>A client the seed declares: every start re-applies its definition, so the Admin API must not edit it.</summary>
    private static async Task<AppFactory> WithSeedManagedClientAsync(string id)
    {
        var factory = AdminTestHost.CreateFactory();
        using var scope = factory.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<AuthHocDbContext>();
        var client = Builders.AClient().WithId(id).WithSecretHash("x".Sha256Hex()).Build();
        client.SeedManaged = true;
        db.Clients.Add(client);
        await db.SaveChangesAsync();
        return factory;
    }

    [Fact]
    public async Task Seed_managed_client_is_marked_in_the_dto()
    {
        using var factory = await WithSeedManagedClientAsync("seeded");
        using var client = factory.AdminClient();

        var json = await client.GetFromJsonAsync<JsonElement>($"{Clients}/seeded");

        json.GetProperty("seedManaged").GetBoolean().Should().BeTrue();
    }

    [Fact]
    public async Task Seed_managed_client_refuses_every_change_with_409()
    {
        using var factory = await WithSeedManagedClientAsync("seeded");
        using var client = factory.AdminClient();

        var attempts = new[]
        {
            await client.PutAsJsonAsync($"{Clients}/seeded", ValidClient("seeded")),
            await client.DeleteAsync($"{Clients}/seeded"),
            await client.PostAsJsonAsync($"{Clients}/seeded/secrets", new { description = "x" }),
            await client.DeleteAsync($"{Clients}/seeded/secrets/0"),
        };

        foreach (var response in attempts)
        {
            response.StatusCode.Should().Be(HttpStatusCode.Conflict);
            (await response.Content.ReadAsStringAsync()).Should().Contain("seed configuration");
        }

        using var scope = factory.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<AuthHocDbContext>();
        (await db.Clients.SingleAsync(c => c.Id == "seeded")).Secrets.Should().ContainSingle("nothing changed");
    }
}
