using AuthHoc.Oidc.Grants;

namespace AuthHoc.Tests.Oidc.Grants;

public class RefreshTokenExpiryTests
{
    private static readonly DateTimeOffset Start = FakeTime.Epoch;

    private static ClientDurations Durations(string sliding, string absolute) =>
        new() { RefreshSliding = sliding, RefreshAbsolute = absolute };

    [Fact]
    public void Sliding_wins_while_inside_the_absolute_window() =>
        RefreshTokenExpiry.Compute(Start + TimeSpan.FromDays(1), Start, Durations("15d", "30d"))
            .Should().Be(Start + TimeSpan.FromDays(16));

    [Fact]
    public void Absolute_caps_the_sliding_window() =>
        RefreshTokenExpiry.Compute(Start + TimeSpan.FromDays(20), Start, Durations("15d", "30d"))
            .Should().Be(Start + TimeSpan.FromDays(30));

    [Fact]
    public void Zero_sliding_means_only_the_absolute_bound() =>
        RefreshTokenExpiry.Compute(Start + TimeSpan.FromDays(1), Start, Durations("0", "30d"))
            .Should().Be(Start + TimeSpan.FromDays(30));

    [Fact]
    public void Zero_absolute_means_only_the_sliding_bound() =>
        RefreshTokenExpiry.Compute(Start + TimeSpan.FromDays(100), Start, Durations("15d", "0"))
            .Should().Be(Start + TimeSpan.FromDays(115));

    [Fact]
    public void Both_zero_never_expires() =>
        RefreshTokenExpiry.Compute(Start, Start, Durations("0", "0")).Should().Be(DateTimeOffset.MaxValue);
}
