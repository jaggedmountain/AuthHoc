using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using AuthHoc.Data;
using AuthHoc.Oidc.Extensions;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;

namespace AuthHoc.Tests.Admin;

public class InvitationsEndpointsTests : IDisposable
{
    private const string Route = "/api/admin/invitations";

    private readonly AppFactory _factory = AdminTestHost.CreateFactory();

    public void Dispose() => _factory.Dispose();

    private HttpClient Admin() => _factory.AdminClient();

    private static async Task<JsonElement> Json(HttpResponseMessage response) =>
        await response.Content.ReadFromJsonAsync<JsonElement>();

    /// <summary>Creates an invitation and returns (id, token).</summary>
    private async Task<(string Id, string Token)> CreateAsync(object? body = null)
    {
        var response = await Admin().PostAsJsonAsync(Route, body ?? new { });
        response.StatusCode.Should().Be(HttpStatusCode.Created, await response.Content.ReadAsStringAsync());
        var created = await Json(response);
        return (created.GetProperty("invitation").GetProperty("id").GetString()!,
                created.GetProperty("token").GetString()!);
    }

    [Fact]
    public async Task Creating_an_invitation_returns_the_token_once_and_stores_only_its_hash()
    {
        var (id, token) = await CreateAsync(new { uses = 1, label = "for Bob" });

        token.Should().NotBeNullOrEmpty();

        using var scope = _factory.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<AuthHocDbContext>();
        var stored = await db.Invitations.SingleAsync(i => i.Id == id);
        stored.TokenHash.Should().Be(token.Sha256Hex()).And.NotBe(token);
        stored.Label.Should().Be("for Bob");
        stored.CreatedByUserId.Should().Be("admin"); // the caller's sub

        // Reading it back never exposes the token again.
        var fetched = await Json(await Admin().GetAsync($"{Route}/{id}"));
        fetched.TryGetProperty("token", out _).Should().BeFalse();
        fetched.GetProperty("status").GetString().Should().Be("Active");
        fetched.GetProperty("usesRemaining").GetInt32().Should().Be(1);
        fetched.GetProperty("usesSpent").GetInt32().Should().Be(0);
    }

    [Fact]
    public async Task Uses_defaults_to_a_single_use_invitation()
    {
        var (id, _) = await CreateAsync();

        (await Json(await Admin().GetAsync($"{Route}/{id}"))).GetProperty("usesTotal").GetInt32().Should().Be(1);
    }

    [Fact]
    public async Task Each_invitation_gets_its_own_token()
    {
        var first = await CreateAsync();
        var second = await CreateAsync();

        first.Token.Should().NotBe(second.Token);
        first.Id.Should().NotBe(second.Id);
    }

    [Theory]
    [InlineData(0)]
    [InlineData(-1)]
    [InlineData(1001)]
    public async Task An_unusable_use_count_is_refused(int uses)
    {
        var response = await Admin().PostAsJsonAsync(Route, new { uses });

        response.StatusCode.Should().Be(HttpStatusCode.BadRequest);
    }

    [Fact]
    public async Task An_expiry_in_the_past_is_refused()
    {
        var response = await Admin().PostAsJsonAsync(Route, new { uses = 1, expiresAt = DateTimeOffset.UtcNow.AddMinutes(-5) });

        response.StatusCode.Should().Be(HttpStatusCode.BadRequest);
    }

    [Fact]
    public async Task Revoking_stops_an_invitation_and_says_so()
    {
        var (id, _) = await CreateAsync(new { uses = 5 });

        var revoked = await Admin().PostAsync($"{Route}/{id}/revoke", null);

        revoked.StatusCode.Should().Be(HttpStatusCode.OK);
        (await Json(revoked)).GetProperty("status").GetString().Should().Be("Revoked");

        // Revoking twice is a conflict, not a silent success.
        (await Admin().PostAsync($"{Route}/{id}/revoke", null)).StatusCode.Should().Be(HttpStatusCode.Conflict);
    }

    [Fact]
    public async Task Listing_can_be_filtered_by_status()
    {
        var (revokedId, _) = await CreateAsync(new { uses = 1, label = "revoked one" });
        await CreateAsync(new { uses = 1, label = "live one" });
        await Admin().PostAsync($"{Route}/{revokedId}/revoke", null);

        var active = await Json(await Admin().GetAsync($"{Route}?status=Active"));
        var revoked = await Json(await Admin().GetAsync($"{Route}?status=Revoked"));

        active.EnumerateArray().Select(i => i.GetProperty("label").GetString()).Should().Equal("live one");
        revoked.EnumerateArray().Select(i => i.GetProperty("label").GetString()).Should().Equal("revoked one");
        (await Json(await Admin().GetAsync(Route))).EnumerateArray().Should().HaveCount(2);
    }

    [Fact]
    public async Task An_exhausted_invitation_reports_as_exhausted()
    {
        var (id, _) = await CreateAsync(new { uses = 1 });

        using (var scope = _factory.Services.CreateScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<AuthHocDbContext>();
            var invitation = await db.Invitations.SingleAsync(i => i.Id == id);
            invitation.UsesRemaining = 0;
            await db.SaveChangesAsync();
        }

        var dto = await Json(await Admin().GetAsync($"{Route}/{id}"));
        dto.GetProperty("status").GetString().Should().Be("Exhausted");
        dto.GetProperty("usesSpent").GetInt32().Should().Be(1);
    }

    [Fact]
    public async Task Deleting_removes_it_outright()
    {
        var (id, _) = await CreateAsync();

        (await Admin().DeleteAsync($"{Route}/{id}")).StatusCode.Should().Be(HttpStatusCode.NoContent);
        (await Admin().GetAsync($"{Route}/{id}")).StatusCode.Should().Be(HttpStatusCode.NotFound);
    }

    [Fact]
    public async Task Unknown_ids_are_404()
    {
        (await Admin().GetAsync($"{Route}/nope")).StatusCode.Should().Be(HttpStatusCode.NotFound);
        (await Admin().PostAsync($"{Route}/nope/revoke", null)).StatusCode.Should().Be(HttpStatusCode.NotFound);
        (await Admin().DeleteAsync($"{Route}/nope")).StatusCode.Should().Be(HttpStatusCode.NotFound);
    }

    [Fact]
    public async Task Invitations_need_admin_rights()
    {
        using var anonymous = _factory.CreateClient();

        (await anonymous.GetAsync(Route)).StatusCode.Should().Be(HttpStatusCode.Unauthorized);
        (await anonymous.PostAsJsonAsync(Route, new { })).StatusCode.Should().Be(HttpStatusCode.Unauthorized);
    }
}
