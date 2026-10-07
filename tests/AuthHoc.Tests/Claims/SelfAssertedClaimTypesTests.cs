using AuthHoc.Claims;
using AuthHoc.Oidc.Grants;

namespace AuthHoc.Tests.Claims;

public class SelfAssertedClaimTypesTests
{
    [Fact]
    public void The_allowed_set_is_exactly_the_profile_and_email_claims_the_server_does_not_own() =>
        SelfAssertedClaimTypes.Allowed.Should().BeEquivalentTo(
        [
            "birthdate", "email", "family_name", "gender", "given_name", "locale",
            "middle_name", "name", "nickname", "picture", "profile", "website", "zoneinfo",
        ]);

    [Theory]
    [InlineData("preferred_username")]   // an identifier clients key on
    [InlineData("email_verified")]       // means "the provider checked this"
    [InlineData("updated_at")]
    public void Standard_claims_the_server_is_authoritative_for_are_excluded(string type)
    {
        ScopeResolver.StandardClaimTypes.Values.SelectMany(t => t).Should().Contain(type, "it is a standard claim");
        SelfAssertedClaimTypes.IsAllowed(type).Should().BeFalse();
    }

    [Theory]
    [InlineData("role")]
    [InlineData("department")]
    [InlineData("sub")]
    [InlineData("")]
    [InlineData(null)]
    public void Everything_else_is_refused(string? type) => SelfAssertedClaimTypes.IsAllowed(type).Should().BeFalse();

    [Fact]
    public void Matching_ignores_case_and_surrounding_space() =>
        SelfAssertedClaimTypes.IsAllowed("  Email ").Should().BeTrue();

    [Fact]
    public void Every_allowed_claim_is_one_a_scope_can_release()
    {
        var releasable = ScopeResolver.StandardClaimTypes.Values.SelectMany(t => t).ToHashSet(StringComparer.Ordinal);

        SelfAssertedClaimTypes.Allowed.Should().OnlyContain(t => releasable.Contains(t),
            "a claim a user can set but no scope can release would never reach a client");
    }
}
