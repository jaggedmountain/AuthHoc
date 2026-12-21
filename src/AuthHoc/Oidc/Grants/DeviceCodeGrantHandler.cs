using AuthHoc.Domain;
using AuthHoc.Oidc.Token;
using Microsoft.EntityFrameworkCore;

namespace AuthHoc.Oidc.Grants;

/// <summary>
/// RFC 8628 §3.4–3.5: the device polls here with its <c>device_code</c> until the user approves at the verification
/// page. Answers <c>authorization_pending</c> while it waits, <c>slow_down</c> if it polls faster than the advertised
/// interval, <c>access_denied</c> if the user refused, and <c>expired_token</c> once the code lapses.
/// </summary>
public sealed class DeviceCodeGrantHandler(GrantStore grants, TokenResponseFactory tokens, OidcOptions options, TimeProvider time)
    : IGrantHandler
{
    public string GrantType => Constants.GrantTypes.DeviceCode;

    public async Task<TokenResponse> HandleAsync(Client client, TokenRequest request, string issuer, CancellationToken ct)
    {
        if (string.IsNullOrEmpty(request.DeviceCode))
            throw TokenError.InvalidRequest("device_code is required");

        var now = time.GetUtcNow();
        var grant = await grants.FindByHandleAsync(GrantKind.Device, request.DeviceCode, ct)
            ?? throw TokenError.InvalidGrant("Unknown device code");

        // Bind before reporting anything else: another client must not learn a code's state by polling it.
        if (grant.ClientId != client.Id)
            throw TokenError.InvalidGrant("Device code was issued to a different client");

        if (grant.ConsumedAt is not null)
            throw TokenError.InvalidGrant("Device code has already been used");

        var polledTooSoon = grant.LastPolledAt is { } last &&
                            now - last < TimeSpan.FromSeconds(options.DevicePollIntervalSeconds);

        grant.LastPolledAt = now;
        try
        {
            await grants.SaveAsync(ct);
        }
        catch (DbUpdateConcurrencyException)
        {
            // ConsumedAt is a concurrency token: a concurrent poll redeemed the code after we read it.
            grants.DiscardChanges();
            throw TokenError.InvalidGrant("Device code has already been used");
        }

        if (grant.ExpiresAt <= now)
            throw TokenError.ExpiredToken("Device code has expired; start the flow again");

        if (grant.RevokedAt is not null)
            throw TokenError.AccessDenied("The user denied the request");

        if (polledTooSoon)
            throw TokenError.SlowDown("Polling faster than the advertised interval");

        if (grant.UserId is null)
            throw TokenError.AuthorizationPending("The user has not approved this device yet");

        return await tokens.CreateAsync(
            new TokenIssuance(client, issuer, grant.Scope, grant.UserId, Nonce: null, grant.AuthTime, grant.SessionId,
                ChainId: grant.Id, ChainStartedAt: now, Consuming: grant, Amr: grant.Amr),
            ct);
    }
}
