using AuthHoc.Domain;
using AuthHoc.Oidc.Extensions;

namespace AuthHoc.Oidc.Grants;

/// <summary>
/// Refresh-token lifetime: <c>min(now + RefreshSliding, chainStartedAt + RefreshAbsolute)</c>.
/// A duration of 0 disables that bound; with both disabled the token never expires.
/// </summary>
public static class RefreshTokenExpiry
{
    public static DateTimeOffset Compute(DateTimeOffset now, DateTimeOffset chainStartedAt, ClientDurations durations)
    {
        var sliding = durations.RefreshSliding.ParseTimeSpan();
        var absolute = durations.RefreshAbsolute.ParseTimeSpan();

        var bySliding = sliding > TimeSpan.Zero ? now + sliding : DateTimeOffset.MaxValue;
        var byAbsolute = absolute > TimeSpan.Zero ? chainStartedAt + absolute : DateTimeOffset.MaxValue;

        return bySliding < byAbsolute ? bySliding : byAbsolute;
    }
}
