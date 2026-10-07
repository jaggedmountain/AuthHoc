using AuthHoc.Authentication;

namespace AuthHoc.Tests.Authentication;

public class SecondFactorTests
{
    [Theory]
    [InlineData(true, "pwd", "otp")]
    [InlineData(true, "swk", "user", "mfa")]   // a passkey that verified the user
    [InlineData(true, "x509")]                 // governed by the certificate configuration
    [InlineData(false, "pwd")]
    [InlineData(false, "swk", "user")]         // a presence-only passkey is one factor
    [InlineData(false)]
    public void Two_factor_sessions_are_recognised(bool satisfied, params string[] amr) =>
        SecondFactor.Satisfied(amr).Should().Be(satisfied);
}
