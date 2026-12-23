using AuthHoc.Authentication;
using AuthHoc.Data;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Time.Testing;

namespace AuthHoc.Tests.Authentication;

public class GrantPruningTests
{
    private readonly FakeTimeProvider _time = FakeTime.At();
    private readonly string _dbName = Guid.NewGuid().ToString("n");

    private AuthHocDbContext Db() => DbContextFactory.Create(_dbName);

    private DateTimeOffset Now => _time.GetUtcNow();

    private void Client(string accessToken)
    {
        using var db = Db();
        db.Clients.Add(Builders.AClient().WithId("c-" + accessToken).WithDurations(d => d.AccessToken = accessToken).Build());
        db.SaveChanges();
    }

    private void Grant(string id, GrantKind kind, DateTimeOffset expires, string? chainId = null, DateTimeOffset? revoked = null)
    {
        using var db = Db();
        db.Grants.Add(new Grant
        {
            Id = id, Kind = kind, ClientId = "c", UserId = "u1", ChainId = chainId,
            CreatedAt = Now - TimeSpan.FromDays(60), ExpiresAt = expires, RevokedAt = revoked,
        });
        db.SaveChanges();
    }

    private async Task<IReadOnlyCollection<string>> PruneAndList()
    {
        var services = new ServiceCollection().AddScoped(_ => Db()).BuildServiceProvider();
        await new Housekeeping(services.GetRequiredService<IServiceScopeFactory>(), new AuthenticationOptions(), _time,
            NullLogger<Housekeeping>.Instance).PruneGrantsAsync(default);
        using var db = Db();
        return db.Grants.Select(g => g.Id).ToList();
    }

    [Fact]
    public async Task Expired_grants_go_once_past_retention_and_the_longest_token_lifetime()
    {
        Client("1h");
        var cutoff = Now - Housekeeping.Retention - TimeSpan.FromHours(1);
        Grant("long-gone", GrantKind.Code, cutoff - TimeSpan.FromMinutes(1));
        Grant("recently-expired", GrantKind.Code, Now - TimeSpan.FromDays(1));
        Grant("live", GrantKind.Refresh, Now + TimeSpan.FromDays(1));

        (await PruneAndList()).Should().BeEquivalentTo("recently-expired", "live");
    }

    [Fact]
    public async Task A_long_lived_access_token_stretches_the_window()
    {
        // Tokens last 30 days, so a grant expired 10 days ago may still be the revocation record a valid token needs.
        Client("30d");
        Grant("expired-10-days-ago", GrantKind.Code, Now - TimeSpan.FromDays(10));

        (await PruneAndList()).Should().Contain("expired-10-days-ago");
    }

    [Fact]
    public async Task A_root_stays_while_its_chain_does()
    {
        Client("1h");
        var longAgo = Now - TimeSpan.FromDays(30);
        Grant("root", GrantKind.Code, longAgo);                                          // expired long ago...
        Grant("refresh", GrantKind.Refresh, Now + TimeSpan.FromDays(5), chainId: "root"); // ...but its chain lives on

        (await PruneAndList()).Should().BeEquivalentTo("root", "refresh");
    }

    [Fact]
    public async Task A_finished_chain_goes_whole()
    {
        Client("1h");
        var longAgo = Now - TimeSpan.FromDays(30);
        Grant("old-root", GrantKind.Code, longAgo);
        Grant("old-refresh", GrantKind.Refresh, longAgo, chainId: "old-root");

        (await PruneAndList()).Should().BeEmpty();
    }

    [Fact]
    public async Task Superseded_consents_go_after_retention_but_standing_ones_stay()
    {
        Client("1h");
        Grant("superseded-long-ago", GrantKind.Consent, DateTimeOffset.MaxValue, revoked: Now - TimeSpan.FromDays(30));
        Grant("superseded-recently", GrantKind.Consent, DateTimeOffset.MaxValue, revoked: Now - TimeSpan.FromDays(1));
        Grant("standing", GrantKind.Consent, DateTimeOffset.MaxValue);

        (await PruneAndList()).Should().BeEquivalentTo("superseded-recently", "standing");
    }
}

public class UserTokenPruningTests
{
    private readonly FakeTimeProvider _time = FakeTime.At();
    private readonly string _dbName = Guid.NewGuid().ToString("n");

    private AuthHocDbContext Db() => DbContextFactory.Create(_dbName);

    [Fact]
    public async Task Spent_or_expired_links_go_once_past_retention()
    {
        var now = _time.GetUtcNow();
        var old = now - Housekeeping.Retention - TimeSpan.FromMinutes(1);
        using (var db = Db())
        {
            UserToken Token(string id, DateTimeOffset expires, DateTimeOffset? consumed = null) => new()
            {
                Id = id, UserId = "u1", TokenHash = id, CreatedAt = old - TimeSpan.FromDays(1), ExpiresAt = expires, ConsumedAt = consumed,
            };
            db.UserTokens.AddRange(
                Token("expired-long-ago", old),
                Token("spent-long-ago", now + TimeSpan.FromDays(1), consumed: old),
                Token("expired-recently", now - TimeSpan.FromDays(1)),
                Token("spent-recently", now + TimeSpan.FromDays(1), consumed: now - TimeSpan.FromDays(1)),
                Token("live", now + TimeSpan.FromDays(1)));
            db.SaveChanges();
        }

        var services = new ServiceCollection().AddScoped(_ => Db()).BuildServiceProvider();
        var removed = await new Housekeeping(services.GetRequiredService<IServiceScopeFactory>(), new AuthenticationOptions(), _time,
            NullLogger<Housekeeping>.Instance).PruneUserTokensAsync(default);

        removed.Should().Be(2);
        using var after = Db();
        after.UserTokens.Select(t => t.Id).Should().BeEquivalentTo("expired-recently", "spent-recently", "live");
    }
}
