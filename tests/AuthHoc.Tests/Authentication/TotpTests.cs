using System.Text;
using AuthHoc.Authentication;

namespace AuthHoc.Tests.Authentication;

public class TotpTests
{
    /// <summary>RFC 6238 Appendix B secret for HMAC-SHA1.</summary>
    private static readonly byte[] RfcSecret = Encoding.ASCII.GetBytes("12345678901234567890");

    private static readonly byte[] Key = Encoding.ASCII.GetBytes("a different 20-byte k");

    [Theory]
    [InlineData(59L, "94287082")]
    [InlineData(1111111109L, "07081804")]
    [InlineData(1111111111L, "14050471")]
    [InlineData(1234567890L, "89005924")]
    [InlineData(2000000000L, "69279037")]
    [InlineData(20000000000L, "65353130")]
    public void Matches_rfc6238_appendix_b_sha1_vectors(long unixSeconds, string expected)
    {
        var time = DateTimeOffset.FromUnixTimeSeconds(unixSeconds);

        Totp.Compute(RfcSecret, time, digits: 8).Should().Be(expected);
    }

    [Fact]
    public void Rfc4226_hotp_vector_counter_zero()
    {
        // RFC 4226 Appendix D, count 0 → 755224
        Totp.Hotp(RfcSecret, 0).Should().Be("755224");
    }

    [Fact]
    public void Production_defaults_are_six_digits_thirty_seconds()
    {
        var time = DateTimeOffset.FromUnixTimeSeconds(59);

        Totp.Compute(RfcSecret, time).Should().Be("287082");
        Totp.Counter(time).Should().Be(1);
    }

    [Fact]
    public void Zero_padded_codes_keep_leading_zeros()
    {
        Totp.Compute(RfcSecret, DateTimeOffset.FromUnixTimeSeconds(1111111109), digits: 8).Should().StartWith("0");
    }

    [Theory]
    [InlineData(-1, true)]
    [InlineData(0, true)]
    [InlineData(1, true)]
    [InlineData(-2, false)]
    [InlineData(2, false)]
    public void Verify_accepts_only_within_one_step(int stepDelta, bool accepted)
    {
        var now = FakeTime.Epoch;
        var code = Totp.Compute(Key, now.AddSeconds(stepDelta * Totp.StepSeconds));

        Totp.Verify(Key, code, now).Should().Be(accepted);
    }

    [Fact]
    public void Verify_ignores_spaces_in_the_code()
    {
        var now = FakeTime.Epoch;
        var code = Totp.Compute(Key, now);

        Totp.Verify(Key, code.Insert(3, " "), now).Should().BeTrue();
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("12345")]
    [InlineData("1234567")]
    [InlineData("abcdef")]
    public void Verify_rejects_malformed_codes(string? code)
    {
        Totp.Verify(Key, code, FakeTime.Epoch).Should().BeFalse();
    }

    [Fact]
    public void Verify_rejects_a_code_for_another_key()
    {
        var now = FakeTime.Epoch;
        var code = Totp.Compute(RfcSecret, now);

        Totp.Verify(Key, code, now).Should().BeFalse();
    }
}
