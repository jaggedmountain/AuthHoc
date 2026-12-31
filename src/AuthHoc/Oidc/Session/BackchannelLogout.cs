using AuthHoc.Domain;
using System.Threading.Channels;
using AuthHoc.Abstractions;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;

namespace AuthHoc.Oidc.Session;

/// <summary>One logout token to deliver: who ended which session, for which client, signed as which issuer.</summary>
public sealed record BackchannelLogoutNotice(string ClientId, string Uri, string Issuer, string Subject, string SessionId);

/// <summary>
/// Hands notices from the request that ended a session to <see cref="BackchannelLogoutSender"/>, so a slow or dead
/// client never holds up anyone's sign-out. Bounded: if clients are so unreachable that a backlog builds, the oldest
/// notices are dropped rather than growing memory without limit.
/// </summary>
public sealed class BackchannelLogoutQueue(ILogger<BackchannelLogoutQueue> logger)
{
    public const int Capacity = 1000;

    private readonly Channel<BackchannelLogoutNotice> _channel = Channel.CreateBounded<BackchannelLogoutNotice>(
        new BoundedChannelOptions(Capacity) { FullMode = BoundedChannelFullMode.DropOldest, SingleReader = true },
        dropped => logger.LogWarning("Back-channel logout queue full; dropped the notice for {ClientId}", dropped.ClientId));

    public void Enqueue(BackchannelLogoutNotice notice) => _channel.Writer.TryWrite(notice);

    public ChannelReader<BackchannelLogoutNotice> Reader => _channel.Reader;
}

/// <summary>Logout Token (Back-Channel Logout 1.0 §2.4), signed with the same key as ID tokens.</summary>
public sealed class LogoutTokenFactory(ISigningKeyRing ring, TimeProvider time)
{
    public const string BackchannelLogoutEvent = "http://schemas.openid.net/event/backchannel-logout";

    /// <summary>§2.4 recommends a short lifetime: the token is delivered straight away or not at all.</summary>
    public static readonly TimeSpan Lifetime = TimeSpan.FromMinutes(2);

    private readonly JsonWebTokenHandler _handler = new() { SetDefaultTimesOnTokenCreation = false };

    public async Task<string> CreateAsync(BackchannelLogoutNotice notice, CancellationToken ct)
    {
        var now = time.GetUtcNow();
        return _handler.CreateToken(new SecurityTokenDescriptor
        {
            // §2.4: explicit typing, so a logout token can never be mistaken for an ID token, nor one for it.
            TokenType = "logout+jwt",
            IssuedAt = now.UtcDateTime,
            Expires = (now + Lifetime).UtcDateTime,
            SigningCredentials = await ring.GetCurrentAsync(ct),
            Claims = new Dictionary<string, object>(StringComparer.Ordinal)
            {
                [JwtRegisteredClaimNames.Iss] = notice.Issuer,
                [JwtRegisteredClaimNames.Aud] = notice.ClientId,
                [JwtRegisteredClaimNames.Jti] = Guid.NewGuid().ToString("n"),
                [JwtRegisteredClaimNames.Sub] = notice.Subject,
                [Constants.ClaimTypes.SessionId] = notice.SessionId,
                // §2.4: never a nonce — that is what keeps a logout token from passing as an ID token.
                ["events"] = new Dictionary<string, object> { [BackchannelLogoutEvent] = new Dictionary<string, object>() },
            },
        });
    }
}

/// <summary>
/// Delivers queued logout tokens: an HTTP POST of <c>logout_token</c> to the client's back-channel URI (§2.5). A client
/// that does not answer 200 or 204 is tried once more, then logged; the session is ended here either way.
/// </summary>
public sealed class BackchannelLogoutSender(
    BackchannelLogoutQueue queue,
    LogoutTokenFactory tokens,
    IHttpClientFactory http,
    ILogger<BackchannelLogoutSender> logger) : BackgroundService
{
    public const string HttpClientName = "AuthHoc.BackchannelLogout";
    public const int Attempts = 2;
    public static readonly TimeSpan RetryDelay = TimeSpan.FromSeconds(2);

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        try
        {
            await foreach (var notice in queue.Reader.ReadAllAsync(stoppingToken))
                await DeliverAsync(notice, stoppingToken);
        }
        catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
        {
        }
    }

    public async Task<bool> DeliverAsync(BackchannelLogoutNotice notice, CancellationToken ct)
    {
        for (var attempt = 1; attempt <= Attempts; attempt++)
        {
            try
            {
                var token = await tokens.CreateAsync(notice, ct);
                using var content = new FormUrlEncodedContent([new("logout_token", token)]);
                using var response = await http.CreateClient(HttpClientName).PostAsync(notice.Uri, content, ct);
                if (response.IsSuccessStatusCode)
                {
                    logger.LogInformation("Back-channel logout of session {SessionId} delivered to {ClientId}", notice.SessionId, notice.ClientId);
                    return true;
                }

                logger.LogWarning("Back-channel logout to {ClientId} answered {Status} (attempt {Attempt} of {Attempts})",
                    notice.ClientId, (int)response.StatusCode, attempt, Attempts);
            }
            catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException && !ct.IsCancellationRequested)
            {
                logger.LogWarning("Back-channel logout to {ClientId} failed: {Error} (attempt {Attempt} of {Attempts})",
                    notice.ClientId, ex.Message, attempt, Attempts);
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                logger.LogError(ex, "Back-channel logout to {ClientId} could not be sent", notice.ClientId);
                return false;
            }

            if (attempt < Attempts)
                await Task.Delay(RetryDelay, ct);
        }

        return false;
    }
}
