using AuthHoc.Oidc.Keys;
using Microsoft.Extensions.Logging.Abstractions;
using NSubstitute;
using NSubstitute.ExceptionExtensions;

namespace AuthHoc.Tests.Oidc.Keys;

public class KeyRotationServiceTests
{
    [Fact]
    public async Task Rotates_at_startup_and_then_every_hour()
    {
        var ring = Substitute.For<ISigningKeyRing>();
        var time = FakeTime.At();
        using var service = new KeyRotationService(ring, time, NullLogger<KeyRotationService>.Instance);

        await service.StartAsync(CancellationToken.None);
        await WaitForCallsAsync(ring, 1);

        await Task.Delay(100);
        ring.ReceivedCalls().Should().HaveCount(1, "nothing fires while time stands still");

        time.Advance(KeyRotationService.Interval);
        await WaitForCallsAsync(ring, 2);

        await Task.Delay(100);
        time.Advance(KeyRotationService.Interval);
        await WaitForCallsAsync(ring, 3);

        await service.StopAsync(CancellationToken.None);
    }

    [Fact]
    public async Task Failures_are_swallowed_and_the_loop_keeps_running()
    {
        var ring = Substitute.For<ISigningKeyRing>();
        ring.RotateIfDueAsync(Arg.Any<CancellationToken>()).ThrowsAsync(new InvalidOperationException("db down"));
        var time = FakeTime.At();
        using var service = new KeyRotationService(ring, time, NullLogger<KeyRotationService>.Instance);

        await service.StartAsync(CancellationToken.None);
        await WaitForCallsAsync(ring, 1);
        await Task.Delay(100);
        service.ExecuteTask!.IsCompleted.Should().BeFalse("the failure must not end the loop");

        time.Advance(KeyRotationService.Interval);
        await WaitForCallsAsync(ring, 2);
        service.ExecuteTask.IsCompleted.Should().BeFalse();

        await service.StopAsync(CancellationToken.None);
    }

    [Fact]
    public async Task Stops_cleanly_on_cancellation()
    {
        var ring = Substitute.For<ISigningKeyRing>();
        var time = FakeTime.At();
        using var service = new KeyRotationService(ring, time, NullLogger<KeyRotationService>.Instance);

        await service.StartAsync(CancellationToken.None);
        await WaitForCallsAsync(ring, 1);
        await Task.Delay(100);
        await service.StopAsync(CancellationToken.None);

        for (var i = 0; i < 100 && !service.ExecuteTask!.IsCompleted; i++)
            await Task.Delay(10);
        service.ExecuteTask!.IsCompletedSuccessfully.Should().BeTrue(service.ExecuteTask.Exception?.ToString());
    }

    private static async Task WaitForCallsAsync(ISigningKeyRing ring, int expected)
    {
        for (var i = 0; i < 200 && ring.ReceivedCalls().Count() < expected; i++)
            await Task.Delay(10);

        await ring.Received(expected).RotateIfDueAsync(Arg.Any<CancellationToken>());
    }
}
