using Microsoft.EntityFrameworkCore;

namespace AuthHoc.Tests.Data;

public class JsonColumnRoundTripTests
{
    private readonly string _dbName = Guid.NewGuid().ToString("n");

    [Fact]
    public async Task Client_collections_and_durations_survive_a_round_trip()
    {
        var expires = new DateTimeOffset(2030, 6, 1, 0, 0, 0, TimeSpan.Zero);
        using (var db = DbContextFactory.Create(_dbName))
        {
            var client = Builders.AClient().WithId("rt")
                .WithSecretHash("abc").WithRedirect("https://a/cb", "https://b/cb")
                .WithDurations(d => { d.AccessToken = "90m"; d.Consent = "1d"; })
                .Build();
            client.Secrets[0].Description = "primary";
            client.Secrets[0].ExpiresAt = expires;
            client.PostLogoutRedirectUris = ["https://a/"];
            db.Clients.Add(client);
            await db.SaveChangesAsync();
        }

        using var read = DbContextFactory.Create(_dbName);
        var loaded = await read.Clients.AsNoTracking().SingleAsync(c => c.Id == "rt");

        loaded.Secrets.Should().ContainSingle().Which.Should().BeEquivalentTo(
            new ClientSecret { Kind = SecretKind.Sha256, Value = "abc", Description = "primary", ExpiresAt = expires });
        loaded.RedirectUris.Should().Equal("https://a/cb", "https://b/cb");
        loaded.PostLogoutRedirectUris.Should().Equal("https://a/");
        loaded.Durations.Should().BeEquivalentTo(new ClientDurations { AccessToken = "90m", Consent = "1d" });
        loaded.IsPublic.Should().BeFalse();
    }

    [Fact]
    public async Task Resource_scopes_survive_a_round_trip()
    {
        using (var db = DbContextFactory.Create(_dbName))
        {
            db.Resources.Add(Builders.AResource().WithId("api").WithScope("api.write", "role email", "Write").Build());
            await db.SaveChangesAsync();
        }

        using var read = DbContextFactory.Create(_dbName);
        var loaded = await read.Resources.AsNoTracking().SingleAsync();

        loaded.Scopes.Should().BeEquivalentTo(
        [
            new Scope { Name = "api.read", ClaimTypes = "role" },
            new Scope { Name = "api.write", ClaimTypes = "role email", Description = "Write" },
        ], o => o.WithStrictOrdering());
    }

    [Fact]
    public async Task Mutating_a_json_collection_in_place_is_detected_as_a_change()
    {
        using (var db = DbContextFactory.Create(_dbName))
        {
            db.Clients.Add(Builders.AClient().WithId("mut").Build());
            await db.SaveChangesAsync();
        }

        using (var db = DbContextFactory.Create(_dbName))
        {
            var client = await db.Clients.SingleAsync();
            client.RedirectUris.Add("https://added/cb");
            client.Durations.IdToken = "10m";
            db.ChangeTracker.DetectChanges();
            db.Entry(client).State.Should().Be(EntityState.Modified);
            await db.SaveChangesAsync();
        }

        using var read = DbContextFactory.Create(_dbName);
        var loaded = await read.Clients.AsNoTracking().SingleAsync();
        loaded.RedirectUris.Should().Contain("https://added/cb");
        loaded.Durations.IdToken.Should().Be("10m");
    }

    [Fact]
    public async Task Assigning_an_equal_collection_is_not_a_change()
    {
        using (var db = DbContextFactory.Create(_dbName))
        {
            db.Clients.Add(Builders.AClient().WithId("same").WithRedirect("https://a/cb").Build());
            await db.SaveChangesAsync();
        }

        using var again = DbContextFactory.Create(_dbName);
        var client = await again.Clients.SingleAsync();
        client.RedirectUris = ["https://a/cb"];
        client.Durations = new ClientDurations();
        again.ChangeTracker.DetectChanges();

        again.Entry(client).State.Should().Be(EntityState.Unchanged);
    }

    [Fact]
    public async Task Empty_collections_round_trip_as_empty_not_null()
    {
        using (var db = DbContextFactory.Create(_dbName))
        {
            db.Clients.Add(new Client { Id = "empty" });
            db.Resources.Add(new Resource { Id = "empty" });
            await db.SaveChangesAsync();
        }

        using var read = DbContextFactory.Create(_dbName);
        var client = await read.Clients.AsNoTracking().SingleAsync();
        var resource = await read.Resources.AsNoTracking().SingleAsync();

        client.Secrets.Should().NotBeNull().And.BeEmpty();
        client.RedirectUris.Should().NotBeNull().And.BeEmpty();
        client.IsPublic.Should().BeTrue();
        resource.Scopes.Should().NotBeNull().And.BeEmpty();
    }
}
