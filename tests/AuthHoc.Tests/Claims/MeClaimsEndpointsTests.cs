using System.Net;
using System.Net.Http.Json;
using AuthHoc.Claims.Api;

namespace AuthHoc.Tests.Claims;

public class MeClaimsEndpointsTests : IClassFixture<ClaimsApiFixture>
{
    private const string Route = "/api/me/claims";
    private const string Spa = "spa";
    private readonly ClaimsApiFixture _fx;

    public MeClaimsEndpointsTests(ClaimsApiFixture fx) => _fx = fx;

    // --- authorization ---------------------------------------------------------------------------

    [Fact]
    public async Task Anonymous_is_401()
    {
        var response = await _fx.Client().GetAsync(Route);
        response.StatusCode.Should().Be(HttpStatusCode.Unauthorized);
    }

    [Fact]
    public async Task Authenticated_without_sub_is_401()
    {
        var response = await _fx.Client(("client_id", Spa)).GetAsync(Route);
        response.StatusCode.Should().Be(HttpStatusCode.Unauthorized);
    }

    [Fact]
    public async Task Sub_for_deleted_user_is_404()
    {
        var response = await _fx.AsUser("ghost").GetAsync(Route);
        response.StatusCode.Should().Be(HttpStatusCode.NotFound);
    }

    // --- isolation -------------------------------------------------------------------------------

    [Fact]
    public async Task Get_shows_only_own_claims_never_client_claims()
    {
        var user = await _fx.SeedUserAsync(claims:
        [
            (Constants.AuthHocClientId, "role", "reader"),
            (Constants.AuthHocClientId, "email", "a@example.test"),
            (Spa, "role", "admin"),
            ("other", "secret", "s"),
        ]);

        var claims = await ClaimsApiFixture.ReadClaimsAsync(await _fx.AsUser(user.Id).GetAsync(Route));

        claims.Should().Equal(new ClaimDto("email", "a@example.test"), new ClaimDto("role", "reader"));
    }

    [Fact]
    public async Task Users_cannot_see_each_other()
    {
        await _fx.SeedUserAsync(claims: [(Constants.AuthHocClientId, "role", "alice-role")]);
        var bob = await _fx.SeedUserAsync(claims: [(Constants.AuthHocClientId, "role", "bob-role")]);

        var claims = await ClaimsApiFixture.ReadClaimsAsync(await _fx.AsUser(bob.Id).GetAsync(Route));

        claims.Should().Equal(new ClaimDto("role", "bob-role"));
    }

    [Fact]
    public async Task Composed_view_layers_client_claims_over_own()
    {
        var user = await _fx.SeedUserAsync(claims:
        [
            (Constants.AuthHocClientId, "role", "reader"),
            (Constants.AuthHocClientId, "email", "a@example.test"),
            (Spa, "role", "admin"),
            (Spa, "tenant", "acme"),
            ("other", "secret", "s"),
        ]);

        var response = await _fx.AsUser(user.Id).GetAsync($"{Route}/composed?client_id={Spa}");

        response.StatusCode.Should().Be(HttpStatusCode.OK);
        (await ClaimsApiFixture.ReadClaimsAsync(response)).Should().Equal(
            new ClaimDto("email", "a@example.test"),
            new ClaimDto("role", "admin"),
            new ClaimDto("tenant", "acme"));
    }

    [Fact]
    public async Task Composed_view_requires_client_id()
    {
        var user = await _fx.SeedUserAsync();
        var response = await _fx.AsUser(user.Id).GetAsync($"{Route}/composed");
        response.StatusCode.Should().Be(HttpStatusCode.BadRequest);
    }

    // --- mutations always target __authhoc__ ------------------------------------------------------

    [Fact]
    public async Task Put_replaces_own_set_and_leaves_client_claims_untouched()
    {
        var user = await _fx.SeedUserAsync(claims:
        [
            (Constants.AuthHocClientId, "role", "old"),
            (Spa, "role", "admin"),
        ]);

        var response = await _fx.AsUser(user.Id).PutAsJsonAsync(Route, new[] { new ClaimDto("nickname", "al") });

        response.StatusCode.Should().Be(HttpStatusCode.OK);
        (await ClaimsApiFixture.ReadClaimsAsync(response)).Should().Equal(new ClaimDto("nickname", "al"));
        (await _fx.StoredClaimsAsync(user.Id)).Should().BeEquivalentTo(
        [
            (Constants.AuthHocClientId, "nickname", "al"),
            (Spa, "role", "admin"),
        ]);
    }

    [Fact]
    public async Task Patch_adds_to_own_set_ignoring_an_identical_claim()
    {
        var user = await _fx.SeedUserAsync(claims: [(Constants.AuthHocClientId, "nickname", "al")]);

        var response = await _fx.AsUser(user.Id)
            .PatchAsJsonAsync(Route, new[] { new ClaimDto("nickname", "al"), new ClaimDto("locale", "en-GB") });

        response.StatusCode.Should().Be(HttpStatusCode.OK);
        (await _fx.StoredClaimsAsync(user.Id)).Should().BeEquivalentTo(
        [
            (Constants.AuthHocClientId, "nickname", "al"),
            (Constants.AuthHocClientId, "locale", "en-GB"),
        ]);
    }

    [Fact]
    public async Task Delete_removes_own_claims_only()
    {
        var user = await _fx.SeedUserAsync(claims:
        [
            (Constants.AuthHocClientId, "role", "a"),
            (Constants.AuthHocClientId, "role", "b"),
            (Spa, "role", "admin"),
        ]);
        var client = _fx.AsUser(user.Id);

        (await client.DeleteAsync($"{Route}/role?value=a")).StatusCode.Should().Be(HttpStatusCode.NoContent);
        (await _fx.StoredClaimsAsync(user.Id)).Should().BeEquivalentTo(
        [
            (Constants.AuthHocClientId, "role", "b"),
            (Spa, "role", "admin"),
        ]);

        (await client.DeleteAsync($"{Route}/role")).StatusCode.Should().Be(HttpStatusCode.NoContent);
        (await _fx.StoredClaimsAsync(user.Id)).Should().Equal((Spa, "role", "admin"));
    }

    // --- validation ------------------------------------------------------------------------------

    [Fact]
    public async Task Put_with_empty_type_is_400()
    {
        var user = await _fx.SeedUserAsync();

        var response = await _fx.AsUser(user.Id).PutAsJsonAsync(Route, new[] { new ClaimDto("", "v") });

        response.StatusCode.Should().Be(HttpStatusCode.BadRequest);
        response.Content.Headers.ContentType!.MediaType.Should().Be("application/problem+json");
    }

    [Theory]
    [InlineData("role")]
    [InlineData("scope")]
    [InlineData("sub")]
    [InlineData("Role")]
    [InlineData(" role ")]
    public async Task Self_asserting_a_reserved_claim_type_is_400(string type)
    {
        // These claims are released to relying clients, so the server stays authoritative for identity,
        // session, token-envelope and authorization types no matter which door the write comes through.
        var user = await _fx.SeedUserAsync();

        var put = await _fx.AsUser(user.Id).PutAsJsonAsync(Route, new[] { new ClaimDto(type, "admin") });
        var patch = await _fx.AsUser(user.Id).PatchAsJsonAsync(Route, new[] { new ClaimDto(type, "admin") });

        put.StatusCode.Should().Be(HttpStatusCode.BadRequest);
        patch.StatusCode.Should().Be(HttpStatusCode.BadRequest);
        (await _fx.AsUser(user.Id).GetFromJsonAsync<List<ClaimDto>>(Route))!.Should().BeEmpty();
    }

    [Fact]
    public async Task A_client_may_still_set_claim_types_the_user_may_not_assert()
    {
        // The restriction is on self-assertion; a client asserting a role about a user is the point of the Claims API.
        var user = await _fx.SeedUserAsync();

        var response = await _fx.AsClient("spa").PutAsJsonAsync(
            $"/api/clients/spa/users/{user.Id}/claims", new[] { new ClaimDto("role", "editor") });

        response.StatusCode.Should().Be(HttpStatusCode.OK);
    }

    [Fact]
    public async Task Patch_with_over_long_value_is_400()
    {
        var user = await _fx.SeedUserAsync();

        var response = await _fx.AsUser(user.Id).PatchAsJsonAsync(Route,
            new[] { new ClaimDto("t", new string('v', ClaimDto.MaxValueLength + 1)) });

        response.StatusCode.Should().Be(HttpStatusCode.BadRequest);
    }

    [Theory]
    [InlineData("role")]
    [InlineData("department")]
    [InlineData("sub")]
    [InlineData("preferred_username")]
    [InlineData("email_verified")]
    public async Task A_user_cannot_set_a_claim_outside_the_profile_set(string type)
    {
        var user = await _fx.SeedUserAsync();

        var put = await _fx.AsUser(user.Id).PutAsJsonAsync(Route, new[] { new ClaimDto(type, "x") });
        var patch = await _fx.AsUser(user.Id).PatchAsJsonAsync(Route, new[] { new ClaimDto(type, "x") });

        put.StatusCode.Should().Be(HttpStatusCode.BadRequest);
        patch.StatusCode.Should().Be(HttpStatusCode.BadRequest);
        (await put.Content.ReadAsStringAsync()).Should().Contain("only set these claims about yourself");
        (await _fx.StoredClaimsAsync(user.Id)).Should().BeEmpty();
    }

    [Fact]
    public async Task A_client_may_still_set_any_claim_for_a_user()
    {
        // The restriction is on self-assertion only: a client is a separate authority over its own claims.
        var user = await _fx.SeedUserAsync();

        var response = await _fx.AsClient(Spa).PutAsJsonAsync(
            $"/api/clients/{Spa}/users/{user.Id}/claims",
            new[] { new ClaimDto("role", "admin"), new ClaimDto("department", "research"), new ClaimDto("email_verified", "true") });

        response.StatusCode.Should().Be(HttpStatusCode.OK);
        (await _fx.StoredClaimsAsync(user.Id)).Should().BeEquivalentTo(
        [
            (Spa, "role", "admin"),
            (Spa, "department", "research"),
            (Spa, "email_verified", "true"),
        ]);
    }

    [Fact]
    public async Task Put_refuses_the_same_single_valued_claim_twice()
    {
        var user = await _fx.SeedUserAsync();

        var response = await _fx.AsUser(user.Id)
            .PutAsJsonAsync(Route, new[] { new ClaimDto("email", "a@example.test"), new ClaimDto("email", "b@example.test") });

        response.StatusCode.Should().Be(HttpStatusCode.BadRequest);
        (await response.Content.ReadAsStringAsync()).Should().Contain("single value");
        (await _fx.StoredClaimsAsync(user.Id)).Should().BeEmpty();
    }

    [Fact]
    public async Task Patch_refuses_a_second_value_for_a_claim_already_held()
    {
        var user = await _fx.SeedUserAsync(claims: [(Constants.AuthHocClientId, "email", "a@example.test")]);

        var response = await _fx.AsUser(user.Id).PatchAsJsonAsync(Route, new[] { new ClaimDto("email", "b@example.test") });

        response.StatusCode.Should().Be(HttpStatusCode.BadRequest);
        (await response.Content.ReadAsStringAsync()).Should().Contain("already have a value");
        (await _fx.StoredClaimsAsync(user.Id)).Should().BeEquivalentTo([(Constants.AuthHocClientId, "email", "a@example.test")]);
    }
}
