using AuthHoc.Oidc.Token;

namespace AuthHoc.Tests.Oidc.Grants;

public class DeviceCodeGrantHandlerTests : IDisposable
{
    private readonly GrantsHarness _h = new();
    private readonly Client _client;

    public DeviceCodeGrantHandlerTests()
    {
        _client = _h.AddClient(Builders.AClient()
            .WithGrants($"{Constants.GrantTypes.DeviceCode} {Constants.GrantTypes.RefreshToken}")
            .Build());
        _h.AddResource(Builders.AResource().Build()); // api: api.read → role
    }

    public void Dispose() => _h.Dispose();

    private static TokenRequest Request(string? deviceCode) =>
        new() { GrantType = Constants.GrantTypes.DeviceCode, DeviceCode = deviceCode };

    private Task<TokenResponse> Poll(string? deviceCode, Client? client = null) =>
        _h.DeviceHandler.HandleAsync(client ?? _client, Request(deviceCode), GrantsHarness.IssuerUrl, default);

    private async Task<TokenError> FailsWith(string? deviceCode, string error, Client? client = null)
    {
        var act = () => Poll(deviceCode, client);
        var thrown = await act.Should().ThrowAsync<TokenError>();
        thrown.Which.Error.Should().Be(error);
        return thrown.Which;
    }

    /// <summary>Waits out the poll interval so the next poll is not throttled.</summary>
    private void WaitOutInterval() => _h.Time.Advance(TimeSpan.FromSeconds(_h.Options.DevicePollIntervalSeconds));

    [Fact]
    public async Task Polling_before_the_user_answers_is_authorization_pending()
    {
        var (_, deviceCode, _) = _h.AddDevice(_client);

        await FailsWith(deviceCode, "authorization_pending");
    }

    [Fact]
    public async Task Polling_faster_than_the_interval_is_slow_down()
    {
        var (_, deviceCode, _) = _h.AddDevice(_client);

        await FailsWith(deviceCode, "authorization_pending");
        await FailsWith(deviceCode, "slow_down");

        // Waiting the advertised interval puts it back to the ordinary pending answer.
        WaitOutInterval();
        await FailsWith(deviceCode, "authorization_pending");
    }

    [Fact]
    public async Task An_approved_device_receives_tokens_and_the_code_is_consumed()
    {
        var (grant, deviceCode, _) = _h.AddDevice(_client);
        _h.ApproveDevice(grant);

        var response = await Poll(deviceCode);

        response.AccessToken.Should().Be("access-for-" + GrantsHarness.UserId);
        response.IdToken.Should().NotBeNull();          // openid was granted
        response.RefreshToken.Should().NotBeNull();     // offline_access, and the client allows refresh
        response.Scope.Should().Be("openid offline_access api.read");
        _h.DeviceGrantFor(deviceCode).ConsumedAt.Should().NotBeNull();

        var access = _h.LastAccessDescriptor();
        access.Subject.Should().Be(GrantsHarness.UserId);
        access.Audiences.Should().Contain("api");
    }

    [Fact]
    public async Task A_consumed_device_code_cannot_be_replayed()
    {
        var (grant, deviceCode, _) = _h.AddDevice(_client);
        _h.ApproveDevice(grant);
        await Poll(deviceCode);

        WaitOutInterval();
        await FailsWith(deviceCode, "invalid_grant");
    }

    [Fact]
    public async Task A_denied_request_is_access_denied()
    {
        var (grant, deviceCode, _) = _h.AddDevice(_client);
        grant.RevokedAt = _h.Now;
        _h.Db.SaveChanges();

        await FailsWith(deviceCode, "access_denied");
    }

    [Fact]
    public async Task An_expired_code_is_expired_token_even_once_approved()
    {
        var (grant, deviceCode, _) = _h.AddDevice(_client);
        _h.ApproveDevice(grant);
        _h.Time.Advance(TimeSpan.FromMinutes(_h.Options.DeviceCodeLifetimeMinutes + 1));

        await FailsWith(deviceCode, "expired_token");
    }

    [Fact]
    public async Task Expiry_is_reported_before_the_pending_state()
    {
        var (_, deviceCode, _) = _h.AddDevice(_client);
        _h.Time.Advance(TimeSpan.FromMinutes(_h.Options.DeviceCodeLifetimeMinutes + 1));

        await FailsWith(deviceCode, "expired_token");
    }

    [Fact]
    public async Task Another_client_cannot_poll_or_probe_someone_elses_code()
    {
        var (grant, deviceCode, _) = _h.AddDevice(_client);
        _h.ApproveDevice(grant);
        var other = _h.AddClient(Builders.AClient().WithId("other").WithGrants(Constants.GrantTypes.DeviceCode).Build());

        // invalid_grant, not access_denied/pending: the answer must not reveal the code's state.
        await FailsWith(deviceCode, "invalid_grant", other);
        _h.DeviceGrantFor(deviceCode).ConsumedAt.Should().BeNull();
    }

    [Fact]
    public async Task An_unknown_device_code_is_invalid_grant() =>
        await FailsWith("no-such-device-code", "invalid_grant");

    [Fact]
    public async Task A_missing_device_code_is_invalid_request() =>
        await FailsWith(null, "invalid_request");

    [Fact]
    public async Task A_refusal_does_not_consume_the_code()
    {
        // The account is suspended between approval and the device's next poll.
        var (grant, deviceCode, _) = _h.AddDevice(_client);
        _h.ApproveDevice(grant);
        _h.SetUserStatus(UserStatus.Disabled);

        await FailsWith(deviceCode, "invalid_grant");
        _h.DeviceGrantFor(deviceCode).ConsumedAt.Should().BeNull();

        _h.SetUserStatus(UserStatus.Active);
        WaitOutInterval();

        (await Poll(deviceCode)).AccessToken.Should().NotBeNullOrEmpty();
    }
}
