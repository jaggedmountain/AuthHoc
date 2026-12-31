using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using AuthHoc.Domain;
using AuthHoc.Oidc.Extensions;
using Microsoft.EntityFrameworkCore;

namespace AuthHoc.Tests.Admin;

public class SetupLinkEndpointsTests : IDisposable
{
    private readonly AppFactory _factory = AdminTestHost.CreateFactory();

    public void Dispose() => _factory.Dispose();

    private HttpClient Admin() => _factory.AdminClient();

    private Task SeedUserAsync(string id, string username, UserStatus status = UserStatus.Active) =>
        _factory.SeedAsync(db => db.Users.Add(new User { Id = id, Username = username, Status = status }));

    private async Task<JsonElement> IssueAsync(string id, object? body = null)
    {
        var response = await Admin().PostAsJsonAsync($"/api/admin/users/{id}/setup-link", body ?? new { });
        response.StatusCode.Should().Be(HttpStatusCode.OK, await response.Content.ReadAsStringAsync());
        return await response.Content.ReadFromJsonAsync<JsonElement>();
    }

    [Fact]
    public async Task Issuing_returns_the_link_once_and_stores_only_its_hash()
    {
        await SeedUserAsync("u1", "hana");

        var issued = await IssueAsync("hana"); // by username, like every /users/{id} route
        var token = issued.GetProperty("token").GetString()!;

        issued.GetProperty("url").GetString().Should().Be($"http://localhost/Setup?token={Uri.EscapeDataString(token)}");
        var stored = await _factory.QueryAsync(db => db.UserTokens.SingleAsync());
        stored.UserId.Should().Be("u1");
        stored.Purpose.Should().Be(UserTokenPurpose.PasskeySetup);
        stored.TokenHash.Should().Be(token.Sha256Hex()).And.NotBe(token);
        stored.CreatedByUserId.Should().Be("admin");
        stored.ExpiresAt.Should().BeCloseTo(stored.CreatedAt + TimeSpan.FromHours(24), TimeSpan.FromSeconds(1));
        issued.GetProperty("expiresAt").GetDateTimeOffset().Should().Be(stored.ExpiresAt);
    }

    [Fact]
    public async Task A_new_link_withdraws_the_old_one()
    {
        await SeedUserAsync("u1", "hana");

        await IssueAsync("u1");
        var second = (await IssueAsync("u1")).GetProperty("token").GetString()!;

        var hashes = await _factory.QueryAsync(db => db.UserTokens.Select(t => t.TokenHash).ToListAsync());
        hashes.Should().Equal(second.Sha256Hex());
    }

    [Fact]
    public async Task Revoking_withdraws_the_link_and_then_there_is_nothing_to_revoke()
    {
        await SeedUserAsync("u1", "hana");
        await IssueAsync("u1");

        (await Admin().DeleteAsync("/api/admin/users/u1/setup-link")).StatusCode.Should().Be(HttpStatusCode.NoContent);
        (await _factory.QueryAsync(db => db.UserTokens.CountAsync())).Should().Be(0);
        (await Admin().DeleteAsync("/api/admin/users/u1/setup-link")).StatusCode.Should().Be(HttpStatusCode.NotFound);
    }

    [Fact]
    public async Task Expiry_must_be_in_the_future_and_within_thirty_days()
    {
        await SeedUserAsync("u1", "hana");

        var past = await Admin().PostAsJsonAsync("/api/admin/users/u1/setup-link", new { expiresAt = DateTimeOffset.UtcNow.AddMinutes(-1) });
        var far = await Admin().PostAsJsonAsync("/api/admin/users/u1/setup-link", new { expiresAt = DateTimeOffset.UtcNow.AddDays(31) });

        past.StatusCode.Should().Be(HttpStatusCode.BadRequest);
        far.StatusCode.Should().Be(HttpStatusCode.BadRequest);
        (await IssueAsync("u1", new { expiresAt = DateTimeOffset.UtcNow.AddDays(7) })).GetProperty("token").GetString()
            .Should().NotBeNullOrEmpty();
    }

    [Fact]
    public async Task An_unknown_or_disabled_account_gets_no_link()
    {
        await SeedUserAsync("u2", "ivan", UserStatus.Disabled);

        (await Admin().PostAsJsonAsync("/api/admin/users/nobody/setup-link", new { })).StatusCode.Should().Be(HttpStatusCode.NotFound);
        (await Admin().PostAsJsonAsync("/api/admin/users/u2/setup-link", new { })).StatusCode.Should().Be(HttpStatusCode.Conflict);
        (await _factory.QueryAsync(db => db.UserTokens.CountAsync())).Should().Be(0);
    }

    [Fact]
    public async Task With_passkeys_off_there_is_no_link_to_issue()
    {
        using var factory = AdminTestHost.CreateFactory();
        factory.Settings["Authentication:Passkey:Enabled"] = "false";
        await factory.SeedAsync(db => db.Users.Add(new User { Id = "u1", Username = "hana" }));

        var response = await factory.AdminClient().PostAsJsonAsync("/api/admin/users/u1/setup-link", new { });

        response.StatusCode.Should().Be(HttpStatusCode.Conflict);
    }

    [Fact]
    public async Task Deleting_the_account_deletes_its_links()
    {
        await SeedUserAsync("u1", "hana");
        await IssueAsync("u1");

        (await Admin().DeleteAsync("/api/admin/users/u1")).StatusCode.Should().Be(HttpStatusCode.NoContent);

        (await _factory.QueryAsync(db => db.UserTokens.CountAsync())).Should().Be(0);
    }

    [Fact]
    public async Task Passkeys_are_listed_without_keys_and_removed_one_at_a_time()
    {
        await SeedUserAsync("u1", "hana");
        await _factory.SeedAsync(db => db.PasskeyCredentials.AddRange(
            new PasskeyCredential { Id = "pk1", UserId = "u1", CredentialId = "c1", PublicKeyCose = [1], Label = "Laptop" },
            new PasskeyCredential { Id = "pk2", UserId = "u1", CredentialId = "c2", PublicKeyCose = [1], Label = "Phone" }));

        var listed = await Admin().GetFromJsonAsync<JsonElement>("/api/admin/users/hana/passkeys");
        listed.EnumerateArray().Select(p => p.GetProperty("label").GetString()).Should().BeEquivalentTo("Laptop", "Phone");
        listed[0].TryGetProperty("publicKeyCose", out _).Should().BeFalse();

        (await Admin().DeleteAsync("/api/admin/users/u1/passkeys/pk1")).StatusCode.Should().Be(HttpStatusCode.NoContent);
        (await Admin().DeleteAsync("/api/admin/users/u1/passkeys/pk1")).StatusCode.Should().Be(HttpStatusCode.NotFound);
        (await _factory.QueryAsync(db => db.PasskeyCredentials.Select(c => c.Id).ToListAsync())).Should().Equal("pk2");
    }

    [Fact]
    public async Task A_link_can_be_issued_with_no_body_at_all()
    {
        await SeedUserAsync("u1", "hana");

        var response = await Admin().PostAsync("/api/admin/users/u1/setup-link", null);

        response.StatusCode.Should().Be(HttpStatusCode.OK, await response.Content.ReadAsStringAsync());
    }
}
