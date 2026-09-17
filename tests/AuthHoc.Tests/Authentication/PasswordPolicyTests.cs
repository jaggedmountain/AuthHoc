using AuthHoc.Authentication;

namespace AuthHoc.Tests.Authentication;

public class PasswordPolicyTests
{
    private static readonly PasswordPolicy Policy = new(new PasswordOptions { MinLength = 12 });

    [Theory]
    [InlineData("twelve-chars", true)]
    [InlineData("eleven-char", false)]
    [InlineData("", false)]
    [InlineData(null, false)]
    public void Enforces_minimum_length(string? password, bool acceptable)
    {
        Policy.IsAcceptable(password).Should().Be(acceptable);
        (Policy.Validate(password) is null).Should().Be(acceptable);
    }

    [Fact]
    public void EnsureAcceptable_throws_with_the_reason()
    {
        var act = () => Policy.EnsureAcceptable("short");

        act.Should().Throw<ArgumentException>().WithMessage("*at least 12 characters*");
    }
}
