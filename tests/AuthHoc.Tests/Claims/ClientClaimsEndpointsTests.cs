using System.Net;
using System.Net.Http.Json;
using AuthHoc.Claims.Api;

namespace AuthHoc.Tests.Claims;

public class ClientClaimsEndpointsTests : IClassFixture<ClaimsApiFixture>
{
    private const string Spa = "spa";
    private readonly ClaimsApiFixture _fx;

    public ClientClaimsEndpointsTests(ClaimsApiFixture fx) => _fx = fx;

    private static string Route(string userRef, string clientId = Spa) => ClaimsApiFixture.ClientRoute(clientId, userRef);

    // --- authorization ---------------------------------------------------------------------------

    [Fact]
    public async Task Anonymous_is_401()
    {
        var user = await _fx.SeedUserAsync();
        var response = await _fx.Client().GetAsync(Route(user.Id));
        response.StatusCode.Should().Be(HttpStatusCode.Unauthorized);
    }

    [Fact]
    public async Task Other_client_is_403()
    {
        var user = await _fx.SeedUserAsync();
        var response = await _fx.AsClient("other").GetAsync(Route(user.Id));
        response.StatusCode.Should().Be(HttpStatusCode.Forbidden);
    }

    [Fact]
    public async Task Token_without_client_id_is_403()
    {
        var user = await _fx.SeedUserAsync();
        var response = await _fx.Client(("sub", user.Id)).GetAsync(Route(user.Id));
        response.StatusCode.Should().Be(HttpStatusCode.Forbidden);
    }

    [Fact]
    public async Task Admin_scope_may_act_on_any_client()
    {
        var user = await _fx.SeedUserAsync(claims: [(Spa, "role", "x")]);

        var response = await _fx.AsAdmin().GetAsync(Route(user.Id));

        response.StatusCode.Should().Be(HttpStatusCode.OK);
        (await ClaimsApiFixture.ReadClaimsAsync(response)).Should().Equal(new ClaimDto("role", "x"));
    }

    [Fact]
    public async Task Scope_check_is_whole_token_not_prefix()
    {
        var user = await _fx.SeedUserAsync();
        var response = await _fx.AsClient("other", scope: $"{ClaimsApiFixture.AdminScope}.extra").GetAsync(Route(user.Id));
        response.StatusCode.Should().Be(HttpStatusCode.Forbidden);
    }

    // --- user resolution -------------------------------------------------------------------------

    [Fact]
    public async Task Unknown_user_is_404()
    {
        var response = await _fx.AsClient(Spa).GetAsync(Route("no-such-user"));
        response.StatusCode.Should().Be(HttpStatusCode.NotFound);
    }

    [Fact]
    public async Task User_resolves_by_username_as_well_as_id()
    {
        var user = await _fx.SeedUserAsync(claims: [(Spa, "role", "x")]);
        var client = _fx.AsClient(Spa);

        var byId = await ClaimsApiFixture.ReadClaimsAsync(await client.GetAsync(Route(user.Id)));
        var byName = await ClaimsApiFixture.ReadClaimsAsync(await client.GetAsync(Route(user.Username)));

        byId.Should().Equal(byName).And.Equal(new ClaimDto("role", "x"));
    }

    // --- GET -------------------------------------------------------------------------------------

    [Fact]
    public async Task Get_lists_only_this_clients_claims_ordered()
    {
        var user = await _fx.SeedUserAsync(claims:
        [
            (Spa, "role", "b"),
            (Spa, "role", "a"),
            (Spa, "dept", "eng"),
            (Constants.AuthHocClientId, "email", "a@example.test"),
            ("other", "role", "z"),
        ]);

        var claims = await ClaimsApiFixture.ReadClaimsAsync(await _fx.AsClient(Spa).GetAsync(Route(user.Id)));

        claims.Should().Equal(new ClaimDto("dept", "eng"), new ClaimDto("role", "a"), new ClaimDto("role", "b"));
    }

    // --- PUT -------------------------------------------------------------------------------------

    [Fact]
    public async Task Put_replaces_the_whole_set_and_leaves_other_clients_alone()
    {
        var user = await _fx.SeedUserAsync(claims:
        [
            (Spa, "role", "old"),
            (Spa, "dept", "eng"),
            (Constants.AuthHocClientId, "email", "a@example.test"),
        ]);

        var response = await _fx.AsClient(Spa).PutAsJsonAsync(Route(user.Id), new[] { new ClaimDto("role", "new"), new ClaimDto("role", "also") });

        response.StatusCode.Should().Be(HttpStatusCode.OK);
        (await ClaimsApiFixture.ReadClaimsAsync(response)).Should().Equal(new ClaimDto("role", "also"), new ClaimDto("role", "new"));
        (await _fx.StoredClaimsAsync(user.Id)).Should().BeEquivalentTo(
        [
            (Constants.AuthHocClientId, "email", "a@example.test"),
            (Spa, "role", "also"),
            (Spa, "role", "new"),
        ]);
    }

    [Fact]
    public async Task Put_empty_array_clears_the_set()
    {
        var user = await _fx.SeedUserAsync(claims: [(Spa, "role", "old")]);

        var response = await _fx.AsClient(Spa).PutAsJsonAsync(Route(user.Id), Array.Empty<ClaimDto>());

        response.StatusCode.Should().Be(HttpStatusCode.OK);
        (await ClaimsApiFixture.ReadClaimsAsync(response)).Should().BeEmpty();
        (await _fx.StoredClaimsAsync(user.Id)).Should().BeEmpty();
    }

    // --- PATCH -----------------------------------------------------------------------------------

    [Fact]
    public async Task Patch_adds_and_ignores_duplicates()
    {
        var user = await _fx.SeedUserAsync(claims: [(Spa, "role", "a")]);

        var response = await _fx.AsClient(Spa).PatchAsJsonAsync(Route(user.Id),
            new[] { new ClaimDto("role", "a"), new ClaimDto("role", "b"), new ClaimDto("role", "b") });

        response.StatusCode.Should().Be(HttpStatusCode.OK);
        (await ClaimsApiFixture.ReadClaimsAsync(response)).Should().Equal(new ClaimDto("role", "a"), new ClaimDto("role", "b"));
        (await _fx.StoredClaimsAsync(user.Id)).Should().HaveCount(2);
    }

    // --- DELETE ----------------------------------------------------------------------------------

    [Fact]
    public async Task Delete_type_removes_all_values_of_that_type()
    {
        var user = await _fx.SeedUserAsync(claims: [(Spa, "role", "a"), (Spa, "role", "b"), (Spa, "dept", "eng")]);

        var response = await _fx.AsClient(Spa).DeleteAsync($"{Route(user.Id)}/role");

        response.StatusCode.Should().Be(HttpStatusCode.NoContent);
        (await _fx.StoredClaimsAsync(user.Id)).Should().Equal((Spa, "dept", "eng"));
    }

    [Fact]
    public async Task Delete_type_with_value_removes_only_that_value()
    {
        var user = await _fx.SeedUserAsync(claims: [(Spa, "role", "a"), (Spa, "role", "b")]);

        var response = await _fx.AsClient(Spa).DeleteAsync($"{Route(user.Id)}/role?value=a");

        response.StatusCode.Should().Be(HttpStatusCode.NoContent);
        (await _fx.StoredClaimsAsync(user.Id)).Should().Equal((Spa, "role", "b"));
    }

    [Fact]
    public async Task Delete_is_idempotent_for_unknown_type()
    {
        var user = await _fx.SeedUserAsync();
        var response = await _fx.AsClient(Spa).DeleteAsync($"{Route(user.Id)}/nothing");
        response.StatusCode.Should().Be(HttpStatusCode.NoContent);
    }

    [Fact]
    public async Task Delete_for_unknown_user_is_404()
    {
        var response = await _fx.AsClient(Spa).DeleteAsync($"{Route("ghost")}/role");
        response.StatusCode.Should().Be(HttpStatusCode.NotFound);
    }

    // --- validation ------------------------------------------------------------------------------

    [Fact]
    public async Task Put_with_missing_value_is_400_problem_details()
    {
        var user = await _fx.SeedUserAsync();

        var response = await _fx.AsClient(Spa).PutAsJsonAsync(Route(user.Id), new[] { new { type = "role", value = "" } });

        response.StatusCode.Should().Be(HttpStatusCode.BadRequest);
        response.Content.Headers.ContentType!.MediaType.Should().Be("application/problem+json");
        (await response.Content.ReadAsStringAsync()).Should().Contain("[0].value");
    }

    [Fact]
    public async Task Patch_with_over_long_type_is_400()
    {
        var user = await _fx.SeedUserAsync();

        var response = await _fx.AsClient(Spa).PatchAsJsonAsync(Route(user.Id),
            new[] { new ClaimDto(new string('t', ClaimDto.MaxTypeLength + 1), "v") });

        response.StatusCode.Should().Be(HttpStatusCode.BadRequest);
        (await response.Content.ReadAsStringAsync()).Should().Contain("[0].type");
    }

    [Fact]
    public async Task Put_with_null_body_is_400()
    {
        var user = await _fx.SeedUserAsync();

        var response = await _fx.AsClient(Spa).PutAsync(Route(user.Id), JsonContent.Create<object?>(null));

        response.StatusCode.Should().Be(HttpStatusCode.BadRequest);
    }

    [Fact]
    public async Task Validation_runs_before_user_lookup_so_bad_body_for_unknown_user_is_400()
    {
        var response = await _fx.AsClient(Spa).PutAsJsonAsync(Route("ghost"), new[] { new ClaimDto("", "") });
        response.StatusCode.Should().Be(HttpStatusCode.BadRequest);
    }
}
