using AuthHoc.Domain;
using AuthHoc.Oidc.Extensions;
using AuthHoc.Oidc.Token;

namespace AuthHoc.Oidc.Grants;

/// <summary>
/// <c>refresh_token</c> with rotation: the presented token is consumed and a successor is issued that keeps the
/// chain's start time, so <c>RefreshAbsolute</c> is measured from the first token. Reusing a consumed token is
/// treated as theft and revokes the whole chain.
/// </summary>
public sealed class RefreshTokenGrantHandler(GrantStore grants, TokenResponseFactory tokens, TimeProvider time) : IGrantHandler
{
    public string GrantType => Constants.GrantTypes.RefreshToken;

    public async Task<TokenResponse> HandleAsync(Client client, TokenRequest request, string issuer, CancellationToken ct)
    {
        if (string.IsNullOrEmpty(request.RefreshToken))
            throw TokenError.InvalidRequest("refresh_token is required");

        var now = time.GetUtcNow();
        var grant = await grants.FindByHandleAsync(GrantKind.Refresh, request.RefreshToken, ct)
            ?? throw TokenError.InvalidGrant("Unknown refresh token");

        var chainId = grant.ChainId ?? grant.Id;

        if (grant.ConsumedAt is not null)
        {
            await grants.RevokeChainAsync(chainId, now, ct);
            throw TokenError.InvalidGrant("Refresh token has already been used");
        }

        if (grant.ClientId != client.Id)
            throw TokenError.InvalidGrant("Refresh token was issued to a different client");

        if (grant.RevokedAt is not null)
            throw TokenError.InvalidGrant("Refresh token has been revoked");

        if (grant.ExpiresAt <= now)
            throw TokenError.InvalidGrant("Refresh token has expired");

        var scope = grant.Scope;
        if (!string.IsNullOrWhiteSpace(request.Scope))
        {
            if (!request.Scope.IsSubsetOf(grant.Scope))
                throw TokenError.InvalidScope("Requested scope exceeds the original grant");
            scope = ScopeTokens.Join(request.Scope.Tokens());
        }

        return await tokens.CreateAsync(
            new TokenIssuance(client, issuer, scope, grant.UserId, Nonce: null, grant.AuthTime, grant.SessionId,
                ChainId: chainId, ChainStartedAt: grant.ChainStartedAt ?? grant.CreatedAt, Consuming: grant,
                Amr: grant.Amr, ClaimsRequest: grant.ClaimsRequest),
            ct);
    }
}
