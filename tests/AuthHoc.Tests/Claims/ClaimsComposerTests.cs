using AuthHoc.Claims;

namespace AuthHoc.Tests.Claims;

public class ClaimsComposerTests
{
    private const string UserId = "u1";
    private const string Spa = "spa";

    private static UserClaim Row(string clientId, string type, string value) =>
        new() { UserId = UserId, ClientId = clientId, Type = type, Value = value, CreatedAt = FakeTime.Epoch };

    private static async Task<ClaimsComposer> ComposerWith(params UserClaim[] rows)
    {
        var db = DbContextFactory.Create();
        db.Users.Add(Builders.AUser().WithId(UserId).Build());
        db.UserClaims.AddRange(rows);
        await db.SaveChangesAsync();
        return new ClaimsComposer(db);
    }

    private static IEnumerable<(string Type, string Value)> Pairs(IEnumerable<System.Security.Claims.Claim> claims) =>
        claims.Select(c => (c.Type, c.Value));

    [Fact]
    public async Task Client_claim_of_same_type_replaces_all_user_values_of_that_type()
    {
        var composer = await ComposerWith(
            Row(Constants.AuthHocClientId, "role", "reader"),
            Row(Constants.AuthHocClientId, "role", "writer"),
            Row(Spa, "role", "admin"));

        var result = await composer.ComposeAsync(UserId, Spa, [], CancellationToken.None);

        Pairs(result).Should().Equal(("role", "admin"));
    }

    [Fact]
    public async Task Client_claim_of_new_type_is_added_alongside_user_claims()
    {
        var composer = await ComposerWith(
            Row(Constants.AuthHocClientId, "email", "a@example.test"),
            Row(Spa, "tenant", "acme"));

        var result = await composer.ComposeAsync(UserId, Spa, [], CancellationToken.None);

        Pairs(result).Should().Equal(("email", "a@example.test"), ("tenant", "acme"));
    }

    [Fact]
    public async Task Other_clients_claims_are_not_visible()
    {
        var composer = await ComposerWith(
            Row(Constants.AuthHocClientId, "email", "a@example.test"),
            Row("other", "role", "root"));

        var result = await composer.ComposeAsync(UserId, Spa, [], CancellationToken.None);

        Pairs(result).Should().Equal(("email", "a@example.test"));
    }

    [Fact]
    public async Task Filters_to_requested_claim_types()
    {
        var composer = await ComposerWith(
            Row(Constants.AuthHocClientId, "email", "a@example.test"),
            Row(Constants.AuthHocClientId, "name", "Alice"),
            Row(Spa, "role", "admin"));

        var result = await composer.ComposeAsync(UserId, Spa, ["role", "name"], CancellationToken.None);

        Pairs(result).Should().Equal(("name", "Alice"), ("role", "admin"));
    }

    [Fact]
    public async Task Result_is_ordered_by_type_then_value_ordinal()
    {
        var composer = await ComposerWith(
            Row(Constants.AuthHocClientId, "z", "1"),
            Row(Spa, "b", "y"),
            Row(Spa, "b", "x"),
            Row(Spa, "B", "q"),
            Row(Constants.AuthHocClientId, "a", "2"));

        var result = await composer.ComposeAsync(UserId, Spa, [], CancellationToken.None);

        Pairs(result).Should().Equal(("B", "q"), ("a", "2"), ("b", "x"), ("b", "y"), ("z", "1"));
    }

    [Fact]
    public async Task Authhoc_client_returns_only_the_users_own_claims()
    {
        var composer = await ComposerWith(
            Row(Constants.AuthHocClientId, "role", "reader"),
            Row(Spa, "role", "admin"),
            Row(Spa, "tenant", "acme"));

        var result = await composer.ComposeAsync(UserId, Constants.AuthHocClientId, [], CancellationToken.None);

        Pairs(result).Should().Equal(("role", "reader"));
    }

    [Fact]
    public async Task No_claims_yields_empty_list()
    {
        var composer = await ComposerWith();

        var result = await composer.ComposeAsync(UserId, Spa, [], CancellationToken.None);

        result.Should().BeEmpty();
    }

    [Fact]
    public async Task Another_users_claims_are_ignored()
    {
        var composer = await ComposerWith(Row(Constants.AuthHocClientId, "role", "reader"));

        var result = await composer.ComposeAsync("someone-else", Spa, [], CancellationToken.None);

        result.Should().BeEmpty();
    }

    [Fact]
    public void Static_compose_is_pure_over_rows()
    {
        var result = ClaimsComposer.Compose(
            [Row(Constants.AuthHocClientId, "role", "reader"), Row(Spa, "role", "admin"), Row(Spa, "tenant", "acme")],
            Spa);

        Pairs(result).Should().Equal(("role", "admin"), ("tenant", "acme"));
    }
}
