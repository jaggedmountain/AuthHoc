using AuthHoc.Claims.Api;

namespace AuthHoc.Tests.Claims;

public class ClaimDtoValidationTests
{
    [Fact]
    public void Null_body_is_invalid() =>
        ClaimDto.Validate(null).Should().NotBeNull();

    [Fact]
    public void Empty_array_is_valid() =>
        ClaimDto.Validate([]).Should().BeNull();

    [Fact]
    public void Well_formed_claims_are_valid() =>
        ClaimDto.Validate([new("role", "admin"), new("t", new string('v', ClaimDto.MaxValueLength))]).Should().BeNull();

    [Theory]
    [InlineData("", "v", "[0].type")]
    [InlineData("  ", "v", "[0].type")]
    [InlineData("t", "", "[0].value")]
    [InlineData(null, "v", "[0].type")]
    [InlineData("t", null, "[0].value")]
    public void Missing_type_or_value_is_reported_by_index(string? type, string? value, string key) =>
        ClaimDto.Validate([new(type!, value!)])!.Should().ContainKey(key);

    [Fact]
    public void Over_long_type_and_value_are_rejected()
    {
        var errors = ClaimDto.Validate([
            new("ok", "ok"),
            new(new string('t', ClaimDto.MaxTypeLength + 1), new string('v', ClaimDto.MaxValueLength + 1)),
        ])!;

        errors.Keys.Should().BeEquivalentTo("[1].type", "[1].value");
    }
}
