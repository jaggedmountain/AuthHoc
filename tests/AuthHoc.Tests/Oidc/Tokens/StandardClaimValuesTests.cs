using AuthHoc.Oidc.Tokens;

namespace AuthHoc.Tests.Oidc.Tokens;

public class StandardClaimValuesTests
{
    [Theory]
    [InlineData("email_verified", "true", true)]
    [InlineData("email_verified", "False", false)]
    [InlineData("phone_number_verified", "true", true)]
    public void Verified_flags_become_booleans(string type, string stored, bool expected) =>
        StandardClaimValues.Shape(type, [stored]).Should().Be(expected);

    [Fact]
    public void Updated_at_in_seconds_becomes_a_number() =>
        StandardClaimValues.Shape("updated_at", ["1700000000"]).Should().Be(1700000000L);

    [Fact]
    public void Updated_at_as_a_date_becomes_epoch_seconds() =>
        StandardClaimValues.Shape("updated_at", ["2023-11-14T22:13:20Z"]).Should().Be(1700000000L);

    [Fact]
    public void Unparseable_value_is_kept_as_a_string_rather_than_dropped() =>
        StandardClaimValues.Shape("email_verified", ["yes"]).Should().Be("yes");

    [Fact]
    public void Standard_claim_stored_twice_stays_a_scalar() =>
        StandardClaimValues.Shape("name", ["Alice", "Alicia"]).Should().Be("Alice");

    [Fact]
    public void Repeated_custom_claim_is_an_array() =>
        StandardClaimValues.Shape("role", ["admin", "editor"]).Should().BeEquivalentTo(new[] { "admin", "editor" });

    [Fact]
    public void Single_custom_claim_is_a_plain_string() =>
        StandardClaimValues.Shape("role", ["admin"]).Should().Be("admin");
}
