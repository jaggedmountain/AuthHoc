using Microsoft.Extensions.Time.Testing;

namespace AuthHoc.Tests.TestSupport;

public static class FakeTime
{
    public static readonly DateTimeOffset Epoch = new(2026, 1, 1, 12, 0, 0, TimeSpan.Zero);

    public static FakeTimeProvider At(DateTimeOffset? start = null) => new(start ?? Epoch);
}
