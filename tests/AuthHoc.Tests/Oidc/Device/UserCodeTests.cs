using AuthHoc.Oidc.Device;

namespace AuthHoc.Tests.Oidc.Device;

public class UserCodeTests
{
    [Fact]
    public void Generated_codes_are_grouped_and_use_only_the_unambiguous_alphabet()
    {
        var code = UserCode.Generate();

        code.Should().MatchRegex("^[BCDFGHJKLMNPQRSTVWXZ]{4}-[BCDFGHJKLMNPQRSTVWXZ]{4}$");
        // No vowels (so no accidental words) and none of the look-alike pairs.
        code.Should().NotContainAny("A", "E", "I", "O", "U", "0", "1");
    }

    [Fact]
    public void Generated_codes_differ()
    {
        var codes = Enumerable.Range(0, 50).Select(_ => UserCode.Generate()).ToHashSet(StringComparer.Ordinal);

        codes.Count.Should().Be(50);
    }

    [Fact]
    public void A_generated_code_normalizes_back_to_its_own_characters()
    {
        var code = UserCode.Generate();

        UserCode.Normalize(code).Should().Be(code.Replace("-", ""));
    }

    [Theory]
    [InlineData("BCDF-GHJK", "BCDFGHJK")]
    [InlineData("bcdf-ghjk", "BCDFGHJK")]
    [InlineData("BCDFGHJK", "BCDFGHJK")]
    [InlineData("  bcdf ghjk  ", "BCDFGHJK")]
    [InlineData("BC-DF-GH-JK", "BCDFGHJK")]
    public void Normalize_accepts_however_the_user_typed_it(string input, string expected) =>
        UserCode.Normalize(input).Should().Be(expected);

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("   ")]
    [InlineData("BCDF-GHJ")]      // too short
    [InlineData("BCDF-GHJKL")]    // too long
    [InlineData("BCDF-GHJA")]     // vowel is not in the alphabet
    [InlineData("BCDF-GHJ0")]     // digit zero is not in the alphabet
    [InlineData("BCDF_GHJK")]     // underscore is not a separator
    public void Normalize_rejects_anything_malformed(string? input) =>
        UserCode.Normalize(input).Should().BeNull();

    [Fact]
    public void Format_groups_in_fours() =>
        UserCode.Format("BCDFGHJK").Should().Be("BCDF-GHJK");
}
