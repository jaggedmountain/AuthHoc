using System.Net;
using Microsoft.EntityFrameworkCore;

namespace AuthHoc.Tests.Admin;

public class AdminAuthTests
{
    [Theory]
    [InlineData("/api/admin/users")]
    [InlineData("/api/admin/clients")]
    [InlineData("/api/admin/resources")]
    [InlineData("/api/admin/review")]
    public async Task Without_auth_returns_401(string url)
    {
        using var factory = AdminTestHost.CreateFactory();
        using var client = factory.CreateClient();

        var response = await client.GetAsync(url);

        response.StatusCode.Should().Be(HttpStatusCode.Unauthorized);
    }

    [Fact]
    public async Task With_admin_claims_returns_200()
    {
        using var factory = AdminTestHost.CreateFactory();
        using var client = factory.AdminClient();

        var response = await client.GetAsync("/api/admin/users");

        response.StatusCode.Should().Be(HttpStatusCode.OK);
    }

    [Fact]
    public async Task Factories_use_isolated_stores()
    {
        using var first = AdminTestHost.CreateFactory();
        using var second = AdminTestHost.CreateFactory();
        await first.SeedAsync(db => db.Users.Add(Builders.AUser().WithUsername("only-in-first").Build()));

        var seenBySecond = await second.QueryAsync(db => db.Users.AnyAsync(u => u.Username == "only-in-first"));

        seenBySecond.Should().BeFalse();
    }
}
