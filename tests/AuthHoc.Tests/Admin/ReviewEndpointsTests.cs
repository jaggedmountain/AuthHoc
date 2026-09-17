using System.Net;
using AuthHoc.Admin;
using Microsoft.EntityFrameworkCore;

namespace AuthHoc.Tests.Admin;

public class ReviewEndpointsTests
{
    private const string Review = "/api/admin/review";

    private static Task SeedPendingAsync(AppFactory factory) => factory.SeedAsync(db =>
    {
        db.Users.Add(Builders.AUser().WithId("later").WithUsername("later-cert")
            .WithStatus(UserStatus.PendingReview).WithCertificate("BBBB", "CN=later").Build());
        db.Users.Add(Builders.AUser().WithId("earlier").WithUsername("earlier-cert")
            .WithStatus(UserStatus.PendingReview).WithCertificate("AAAA", "CN=earlier").Build());
        db.Users.Add(Builders.AUser().WithId("active").WithUsername("active").WithStatus(UserStatus.Active).Build());
        db.Users.Add(Builders.AUser().WithId("disabled").WithUsername("disabled").WithStatus(UserStatus.Disabled).Build());
    });

    [Fact]
    public async Task List_returns_only_pending_users_with_certificate_details()
    {
        using var factory = AdminTestHost.CreateFactory();
        await SeedPendingAsync(factory);
        await factory.SeedAsync(db => db.Users.Single(u => u.Id == "earlier").CreatedAt = FakeTime.Epoch.AddDays(-1));
        using var client = factory.AdminClient();

        var list = await (await client.GetAsync(Review)).ReadAsync<List<ReviewUserDto>>();

        list.Should().BeEquivalentTo(
        [
            new ReviewUserDto("earlier", "earlier-cert", "CN=earlier", "AAAA", FakeTime.Epoch.AddDays(-1)),
            new ReviewUserDto("later", "later-cert", "CN=later", "BBBB", FakeTime.Epoch),
        ], o => o.WithStrictOrdering());
    }

    [Fact]
    public async Task Approve_makes_user_active()
    {
        using var factory = AdminTestHost.CreateFactory();
        await SeedPendingAsync(factory);
        using var client = factory.AdminClient();

        var response = await client.PostAsync($"{Review}/later/approve", null);

        response.StatusCode.Should().Be(HttpStatusCode.OK);
        (await response.ReadAsync<UserDto>()).Status.Should().Be(UserStatus.Active);
        (await factory.QueryAsync(db => db.Users.SingleAsync(u => u.Id == "later"))).Status.Should().Be(UserStatus.Active);
        (await (await client.GetAsync(Review)).ReadAsync<List<ReviewUserDto>>()).Select(u => u.Id).Should().Equal("earlier");
    }

    [Fact]
    public async Task Reject_by_username_disables_user()
    {
        using var factory = AdminTestHost.CreateFactory();
        await SeedPendingAsync(factory);
        using var client = factory.AdminClient();

        var response = await client.PostAsync($"{Review}/earlier-cert/reject", null);

        response.StatusCode.Should().Be(HttpStatusCode.OK);
        (await factory.QueryAsync(db => db.Users.SingleAsync(u => u.Id == "earlier"))).Status.Should().Be(UserStatus.Disabled);
    }

    [Theory]
    [InlineData("active", "approve")]
    [InlineData("active", "reject")]
    [InlineData("disabled", "approve")]
    [InlineData("disabled", "reject")]
    public async Task Transition_on_non_pending_user_returns_409_and_leaves_status(string id, string action)
    {
        using var factory = AdminTestHost.CreateFactory();
        await SeedPendingAsync(factory);
        var before = (await factory.QueryAsync(db => db.Users.SingleAsync(u => u.Id == id))).Status;
        using var client = factory.AdminClient();

        var response = await client.PostAsync($"{Review}/{id}/{action}", null);

        response.StatusCode.Should().Be(HttpStatusCode.Conflict);
        (await factory.QueryAsync(db => db.Users.SingleAsync(u => u.Id == id))).Status.Should().Be(before);
    }

    [Theory]
    [InlineData("approve")]
    [InlineData("reject")]
    public async Task Transition_on_unknown_user_returns_404(string action)
    {
        using var factory = AdminTestHost.CreateFactory();
        using var client = factory.AdminClient();

        (await client.PostAsync($"{Review}/nobody/{action}", null)).StatusCode.Should().Be(HttpStatusCode.NotFound);
    }
}
