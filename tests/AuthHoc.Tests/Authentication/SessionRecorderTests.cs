using System.Security.Claims;
using AuthHoc.Authentication;
using AuthHoc.Data;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Time.Testing;

namespace AuthHoc.Tests.Authentication;

public class SessionRecorderTests
{
    private readonly FakeTimeProvider _time = FakeTime.At();
    private readonly string _dbName = Guid.NewGuid().ToString("n");

    private AuthHocDbContext Db() => DbContextFactory.Create(_dbName);

    private static ClaimsPrincipal Principal(string sid) => new(new ClaimsIdentity(
        [new Claim(Constants.ClaimTypes.SessionId, sid), new Claim(Constants.ClaimTypes.Subject, "u1")], "test"));

    private void AddSession(string sid, DateTimeOffset lastSeen, DateTimeOffset? ended = null)
    {
        using var db = Db();
        db.Sessions.Add(new Session { Id = sid, UserId = "u1", CreatedAt = lastSeen, LastSeenAt = lastSeen, EndedAt = ended });
        db.SaveChanges();
    }

    private DateTimeOffset LastSeen(string sid)
    {
        using var db = Db();
        return db.Sessions.AsNoTracking().Single(s => s.Id == sid).LastSeenAt;
    }

    [Fact]
    public async Task Last_seen_is_written_at_most_every_touch_interval()
    {
        var start = _time.GetUtcNow();
        AddSession("s1", start);

        _time.Advance(SessionRecorder.TouchInterval - TimeSpan.FromSeconds(1));
        using (var db = Db())
            (await new SessionRecorder(db, _time).SeenAsync(Principal("s1"), default)).Should().BeTrue();
        LastSeen("s1").Should().Be(start, "within the interval nothing is written");

        _time.Advance(TimeSpan.FromSeconds(1));
        using (var db = Db())
            await new SessionRecorder(db, _time).SeenAsync(Principal("s1"), default);
        LastSeen("s1").Should().Be(_time.GetUtcNow());
    }

    [Fact]
    public async Task An_ended_session_is_not_seen()
    {
        AddSession("s1", _time.GetUtcNow(), ended: _time.GetUtcNow());

        using var db = Db();
        (await new SessionRecorder(db, _time).SeenAsync(Principal("s1"), default)).Should().BeFalse();
    }

    [Fact]
    public async Task A_session_with_no_record_is_still_seen()
    {
        // Cookies from before sessions were recorded, or from a database since reset, keep working until they lapse.
        using var db = Db();
        (await new SessionRecorder(db, _time).SeenAsync(Principal("never-recorded"), default)).Should().BeTrue();
    }

    [Fact]
    public async Task Housekeeping_removes_only_what_no_longer_matters()
    {
        var options = new AuthenticationOptions { CookieLifetimeMinutes = 60 };
        var now = _time.GetUtcNow();
        var retention = SessionHousekeeping.Retention;
        AddSession("active", now);
        AddSession("recently-ended", now, ended: now - TimeSpan.FromDays(1));
        AddSession("long-ended", now, ended: now - retention - TimeSpan.FromMinutes(1));
        AddSession("idle-but-retained", now - TimeSpan.FromMinutes(60) - retention + TimeSpan.FromMinutes(5));
        AddSession("long-idle", now - TimeSpan.FromMinutes(60) - retention - TimeSpan.FromMinutes(5));

        var services = new ServiceCollection().AddScoped(_ => Db()).BuildServiceProvider();
        var removed = await new SessionHousekeeping(services.GetRequiredService<IServiceScopeFactory>(), options, _time,
            NullLogger<SessionHousekeeping>.Instance).PruneAsync(default);

        removed.Should().Be(2);
        using var db = Db();
        db.Sessions.Select(s => s.Id).Should().BeEquivalentTo("active", "recently-ended", "idle-but-retained");
    }
}
