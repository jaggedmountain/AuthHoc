using System.Net;
using System.Net.Http.Json;
using AuthHoc.Admin;
using Microsoft.AspNetCore.Identity;
using Microsoft.EntityFrameworkCore;

namespace AuthHoc.Tests.Admin;

public class UsersEndpointsTests
{
    private const string Users = "/api/admin/users";

    [Fact]
    public async Task Create_returns_201_with_location_and_no_hashes()
    {
        using var factory = AdminTestHost.CreateFactory();
        using var client = factory.AdminClient();

        var response = await client.PostAsJsonAsync(Users, new { username = "bob", password = "correct horse battery", roles = "admin admin user", status = "PendingReview" });

        response.StatusCode.Should().Be(HttpStatusCode.Created);
        var dto = await response.ReadAsync<UserDto>();
        response.Headers.Location!.ToString().Should().Be($"{Users}/{dto.Id}");
        dto.Username.Should().Be("bob");
        dto.Status.Should().Be(UserStatus.PendingReview);
        dto.Roles.Should().Be("admin user");
        dto.HasPassword.Should().BeTrue();

        var json = await response.Content.ReadAsStringAsync();
        json.Should().Contain("\"status\":\"PendingReview\"");
        json.Should().NotContainAny("passwordHash", "totpSecret", "PasswordHash");
    }

    [Fact]
    public async Task Create_stores_hash_that_verifies_with_PasswordHasher()
    {
        using var factory = AdminTestHost.CreateFactory();
        using var client = factory.AdminClient();

        var dto = await (await client.PostAsJsonAsync(Users, new { username = "carol", password = "s3cret-passw0rd" })).ReadAsync<UserDto>();

        var user = await factory.QueryAsync(db => db.Users.SingleAsync(u => u.Id == dto.Id));
        user.PasswordHash.Should().NotBeNullOrEmpty().And.NotBe("s3cret-passw0rd");
        new PasswordHasher<User>().VerifyHashedPassword(user, user.PasswordHash!, "s3cret-passw0rd")
            .Should().Be(PasswordVerificationResult.Success);
    }

    [Fact]
    public async Task Create_without_password_leaves_hash_null()
    {
        using var factory = AdminTestHost.CreateFactory();
        using var client = factory.AdminClient();

        var dto = await (await client.PostAsJsonAsync(Users, new { username = "nopass" })).ReadAsync<UserDto>();

        dto.HasPassword.Should().BeFalse();
        dto.Status.Should().Be(UserStatus.Active);
        var user = await factory.QueryAsync(db => db.Users.SingleAsync(u => u.Id == dto.Id));
        user.PasswordHash.Should().BeNull();
    }

    [Fact]
    public async Task Create_duplicate_username_returns_409()
    {
        using var factory = AdminTestHost.CreateFactory();
        await factory.SeedAsync(db => db.Users.Add(Builders.AUser().WithUsername("dupe").Build()));
        using var client = factory.AdminClient();

        var response = await client.PostAsJsonAsync(Users, new { username = "dupe" });

        response.StatusCode.Should().Be(HttpStatusCode.Conflict);
    }

    [Theory]
    [InlineData("")]
    [InlineData("   ")]
    [InlineData(null)]
    public async Task Create_without_username_returns_400(string? username)
    {
        using var factory = AdminTestHost.CreateFactory();
        using var client = factory.AdminClient();

        var response = await client.PostAsJsonAsync(Users, new { username });

        response.StatusCode.Should().Be(HttpStatusCode.BadRequest);
        (await response.Content.ReadAsStringAsync()).Should().Contain("username");
    }

    [Fact]
    public async Task Create_with_overlong_username_returns_400()
    {
        using var factory = AdminTestHost.CreateFactory();
        using var client = factory.AdminClient();

        var response = await client.PostAsJsonAsync(Users, new { username = new string('a', 257) });

        response.StatusCode.Should().Be(HttpStatusCode.BadRequest);
    }

    [Fact]
    public async Task Get_resolves_by_id_and_by_username()
    {
        using var factory = AdminTestHost.CreateFactory();
        await factory.SeedAsync(db => db.Users.Add(Builders.AUser().WithId("u-1").WithUsername("alice").Build()));
        using var client = factory.AdminClient();

        var byId = await (await client.GetAsync($"{Users}/u-1")).ReadAsync<UserDto>();
        var byName = await (await client.GetAsync($"{Users}/alice")).ReadAsync<UserDto>();

        byId.Should().BeEquivalentTo(byName);
        byId.Id.Should().Be("u-1");
    }

    [Fact]
    public async Task Get_prefers_id_match_over_username_match()
    {
        using var factory = AdminTestHost.CreateFactory();
        await factory.SeedAsync(db =>
        {
            db.Users.Add(Builders.AUser().WithId("shared").WithUsername("by-id").Build());
            db.Users.Add(Builders.AUser().WithId("other").WithUsername("shared").Build());
        });
        using var client = factory.AdminClient();

        var dto = await (await client.GetAsync($"{Users}/shared")).ReadAsync<UserDto>();

        dto.Id.Should().Be("shared");
    }

    [Fact]
    public async Task Get_unknown_returns_404()
    {
        using var factory = AdminTestHost.CreateFactory();
        using var client = factory.AdminClient();

        (await client.GetAsync($"{Users}/nobody")).StatusCode.Should().Be(HttpStatusCode.NotFound);
    }

    [Fact]
    public async Task List_pages_in_username_order()
    {
        using var factory = AdminTestHost.CreateFactory();
        await factory.SeedAsync(db =>
        {
            foreach (var name in new[] { "delta", "alpha", "charlie", "bravo", "echo" })
                db.Users.Add(Builders.AUser().WithId(name).WithUsername(name).Build());
        });
        using var client = factory.AdminClient();

        var page = await (await client.GetAsync($"{Users}?skip=1&take=2")).ReadAsync<PagedResult<UserDto>>();

        page.Total.Should().Be(5);
        page.Skip.Should().Be(1);
        page.Take.Should().Be(2);
        page.Items.Select(u => u.Username).Should().Equal("bravo", "charlie");
    }

    [Fact]
    public async Task List_clamps_take_and_defaults_to_50()
    {
        using var factory = AdminTestHost.CreateFactory();
        using var client = factory.AdminClient();

        var defaults = await (await client.GetAsync(Users)).ReadAsync<PagedResult<UserDto>>();
        var clamped = await (await client.GetAsync($"{Users}?take=9999&skip=-5")).ReadAsync<PagedResult<UserDto>>();

        defaults.Take.Should().Be(50);
        clamped.Take.Should().Be(500);
        clamped.Skip.Should().Be(0);
    }

    [Fact]
    public async Task List_filters_by_status_and_q()
    {
        using var factory = AdminTestHost.CreateFactory();
        await factory.SeedAsync(db =>
        {
            db.Users.Add(Builders.AUser().WithId("1").WithUsername("anna.active").WithStatus(UserStatus.Active).Build());
            db.Users.Add(Builders.AUser().WithId("2").WithUsername("anna.pending").WithStatus(UserStatus.PendingReview).Build());
            db.Users.Add(Builders.AUser().WithId("3").WithUsername("zed.pending").WithStatus(UserStatus.PendingReview).Build());
        });
        using var client = factory.AdminClient();

        var pending = await (await client.GetAsync($"{Users}?status=pendingreview")).ReadAsync<PagedResult<UserDto>>();
        var annas = await (await client.GetAsync($"{Users}?q=ANNA")).ReadAsync<PagedResult<UserDto>>();
        var both = await (await client.GetAsync($"{Users}?status=PendingReview&q=anna")).ReadAsync<PagedResult<UserDto>>();

        pending.Items.Select(u => u.Username).Should().Equal("anna.pending", "zed.pending");
        annas.Items.Select(u => u.Username).Should().Equal("anna.active", "anna.pending");
        both.Items.Select(u => u.Username).Should().Equal("anna.pending");
        both.Total.Should().Be(1);
    }

    [Fact]
    public async Task List_with_invalid_status_returns_400()
    {
        using var factory = AdminTestHost.CreateFactory();
        using var client = factory.AdminClient();

        (await client.GetAsync($"{Users}?status=bogus")).StatusCode.Should().Be(HttpStatusCode.BadRequest);
    }

    [Fact]
    public async Task Patch_only_touches_supplied_members()
    {
        using var factory = AdminTestHost.CreateFactory();
        await factory.SeedAsync(db => db.Users.Add(Builders.AUser().WithId("u-1").WithUsername("alice")
            .WithPasswordHash("existing-hash").WithTotp("protected").WithCertificate("THUMB", "CN=alice")
            .WithStatus(UserStatus.Disabled).WithRoles("user").Build()));
        using var client = factory.AdminClient();

        var response = await client.PatchJsonAsync($"{Users}/u-1", new { roles = "admin" });

        response.StatusCode.Should().Be(HttpStatusCode.OK);
        var user = await factory.QueryAsync(db => db.Users.SingleAsync(u => u.Id == "u-1"));
        user.Roles.Should().Be("admin");
        user.Status.Should().Be(UserStatus.Disabled);
        user.PasswordHash.Should().Be("existing-hash");
        user.TotpEnabled.Should().BeTrue();
        user.TotpSecretProtected.Should().Be("protected");
        user.CertificateThumbprint.Should().Be("THUMB");
        user.CertificateSubject.Should().Be("CN=alice");
    }

    [Fact]
    public async Task Patch_status_and_password_by_username()
    {
        using var factory = AdminTestHost.CreateFactory();
        await factory.SeedAsync(db => db.Users.Add(Builders.AUser().WithId("u-1").WithUsername("alice").WithPasswordHash("old").Build()));
        using var client = factory.AdminClient();

        var dto = await (await client.PatchJsonAsync($"{Users}/alice", new { status = "Disabled", password = "new-password-123" })).ReadAsync<UserDto>();

        dto.Status.Should().Be(UserStatus.Disabled);
        var user = await factory.QueryAsync(db => db.Users.SingleAsync(u => u.Id == "u-1"));
        user.Status.Should().Be(UserStatus.Disabled);
        new PasswordHasher<User>().VerifyHashedPassword(user, user.PasswordHash!, "new-password-123")
            .Should().Be(PasswordVerificationResult.Success);
    }

    [Fact]
    public async Task Patch_clearTotp_removes_secret_and_disables()
    {
        using var factory = AdminTestHost.CreateFactory();
        await factory.SeedAsync(db => db.Users.Add(Builders.AUser().WithId("u-1").WithTotp("protected").Build()));
        using var client = factory.AdminClient();

        var dto = await (await client.PatchJsonAsync($"{Users}/u-1", new { clearTotp = true })).ReadAsync<UserDto>();

        dto.TotpEnabled.Should().BeFalse();
        var user = await factory.QueryAsync(db => db.Users.SingleAsync(u => u.Id == "u-1"));
        user.TotpEnabled.Should().BeFalse();
        user.TotpSecretProtected.Should().BeNull();
    }

    [Fact]
    public async Task Patch_clearTotp_false_is_a_no_op()
    {
        using var factory = AdminTestHost.CreateFactory();
        await factory.SeedAsync(db => db.Users.Add(Builders.AUser().WithId("u-1").WithTotp("protected").Build()));
        using var client = factory.AdminClient();

        await client.PatchJsonAsync($"{Users}/u-1", new { clearTotp = false });

        var user = await factory.QueryAsync(db => db.Users.SingleAsync(u => u.Id == "u-1"));
        user.TotpEnabled.Should().BeTrue();
    }

    [Fact]
    public async Task Patch_sets_and_clears_certificate_fields()
    {
        using var factory = AdminTestHost.CreateFactory();
        await factory.SeedAsync(db => db.Users.Add(Builders.AUser().WithId("u-1").Build()));
        using var client = factory.AdminClient();

        var set = await (await client.PatchJsonAsync($"{Users}/u-1", new { certificateThumbprint = "ABC123", certificateSubject = "CN=alice" })).ReadAsync<UserDto>();
        set.CertificateThumbprint.Should().Be("ABC123");
        set.CertificateSubject.Should().Be("CN=alice");

        var cleared = await (await client.PatchJsonAsync($"{Users}/u-1", new { certificateThumbprint = "" })).ReadAsync<UserDto>();
        cleared.CertificateThumbprint.Should().BeNull();
        cleared.CertificateSubject.Should().Be("CN=alice");
    }

    [Fact]
    public async Task Patch_with_empty_password_returns_400()
    {
        using var factory = AdminTestHost.CreateFactory();
        await factory.SeedAsync(db => db.Users.Add(Builders.AUser().WithId("u-1").Build()));
        using var client = factory.AdminClient();

        (await client.PatchJsonAsync($"{Users}/u-1", new { password = "" })).StatusCode.Should().Be(HttpStatusCode.BadRequest);
    }

    [Fact]
    public async Task Patch_unknown_returns_404()
    {
        using var factory = AdminTestHost.CreateFactory();
        using var client = factory.AdminClient();

        (await client.PatchJsonAsync($"{Users}/nobody", new { roles = "x" })).StatusCode.Should().Be(HttpStatusCode.NotFound);
    }

    [Fact]
    public async Task Delete_removes_user_with_claims_and_grants()
    {
        using var factory = AdminTestHost.CreateFactory();
        await factory.SeedAsync(db =>
        {
            db.Users.Add(Builders.AUser().WithId("u-1").WithUsername("alice").Build());
            db.Users.Add(Builders.AUser().WithId("u-2").WithUsername("bob").Build());
            db.UserClaims.Add(new UserClaim { UserId = "u-1", ClientId = Constants.AuthHocClientId, Type = "role", Value = "x" });
            db.UserClaims.Add(new UserClaim { UserId = "u-1", ClientId = "spa", Type = "role", Value = "y" });
            db.UserClaims.Add(new UserClaim { UserId = "u-2", ClientId = "spa", Type = "role", Value = "z" });
            db.Grants.Add(new Grant { ClientId = "spa", UserId = "u-1", Kind = GrantKind.Refresh });
            db.Grants.Add(new Grant { ClientId = "spa", UserId = "u-2", Kind = GrantKind.Consent });
        });
        using var client = factory.AdminClient();

        var response = await client.DeleteAsync($"{Users}/alice");

        response.StatusCode.Should().Be(HttpStatusCode.NoContent);
        (await factory.QueryAsync(db => db.Users.AnyAsync(u => u.Id == "u-1"))).Should().BeFalse();
        (await factory.QueryAsync(db => db.UserClaims.CountAsync(c => c.UserId == "u-1"))).Should().Be(0);
        (await factory.QueryAsync(db => db.Grants.CountAsync(g => g.UserId == "u-1"))).Should().Be(0);
        (await factory.QueryAsync(db => db.UserClaims.CountAsync(c => c.UserId == "u-2"))).Should().Be(1);
        (await factory.QueryAsync(db => db.Grants.CountAsync(g => g.UserId == "u-2"))).Should().Be(1);
        (await client.GetAsync($"{Users}/u-1")).StatusCode.Should().Be(HttpStatusCode.NotFound);
    }

    [Fact]
    public async Task Delete_unknown_returns_404()
    {
        using var factory = AdminTestHost.CreateFactory();
        using var client = factory.AdminClient();

        (await client.DeleteAsync($"{Users}/nobody")).StatusCode.Should().Be(HttpStatusCode.NotFound);
    }
}
