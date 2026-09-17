using AuthHoc.Oidc.Extensions;

namespace AuthHoc.Tests.Oidc.Extensions;

public class DurationStringTests
{
    [Theory]
    [InlineData("30s", 30)]
    [InlineData("5m", 300)]
    [InlineData("1h", 3600)]
    [InlineData("7d", 604800)]
    [InlineData("2w", 1209600)]
    [InlineData("1y", 31536000)]
    [InlineData("90", 90)]
    [InlineData(" 5m ", 300)]
    public void Parses_units_and_bare_seconds(string input, int expected) =>
        input.ParseSeconds().Should().Be(expected);

    [Theory]
    [InlineData("")]
    [InlineData(null)]
    [InlineData("abc")]
    [InlineData("5x")]
    [InlineData("-5m")]
    [InlineData("m")]
    public void Invalid_input_yields_zero(string? input) =>
        input.ParseSeconds().Should().Be(0);

    [Fact]
    public void ParseTimeSpan_matches_seconds() =>
        "5m".ParseTimeSpan().Should().Be(TimeSpan.FromMinutes(5));
}
