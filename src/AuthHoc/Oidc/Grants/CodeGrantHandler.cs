using AuthHoc.Domain;
using AuthHoc.Oidc.Authorize;
using AuthHoc.Oidc.Token;

namespace AuthHoc.Oidc.Grants;

/// <summary>
/// <c>authorization_code</c>: single-use code bound to client, redirect_uri and PKCE challenge. Presenting a
/// consumed code revokes every refresh token descended from it (RFC 6749 §4.1.2).
/// </summary>
public sealed class CodeGrantHandler(GrantStore grants, TokenResponseFactory tokens, TimeProvider time) : IGrantHandler
{
    public string GrantType => Constants.GrantTypes.AuthorizationCode;

    public async Task<TokenResponse> HandleAsync(Client client, TokenRequest request, string issuer, CancellationToken ct)
    {
        if (string.IsNullOrEmpty(request.Code))
            throw TokenError.InvalidRequest("code is required");

        var now = time.GetUtcNow();
        var grant = await grants.FindByHandleAsync(GrantKind.Code, request.Code, ct)
            ?? throw TokenError.InvalidGrant("Unknown authorization code");

        if (grant.ConsumedAt is not null)
        {
            await grants.RevokeChainAsync(grant.Id, now, ct);
            throw TokenError.InvalidGrant("Authorization code has already been used");
        }

        if (grant.ClientId != client.Id)
            throw TokenError.InvalidGrant("Authorization code was issued to a different client");

        if (grant.RevokedAt is not null || grant.ExpiresAt <= now)
            throw TokenError.InvalidGrant("Authorization code has expired");

        if (grant.RedirectUri is not null && !string.Equals(grant.RedirectUri, request.RedirectUri, StringComparison.Ordinal))
            throw TokenError.InvalidGrant("redirect_uri does not match the authorization request");

        if (grant.CodeChallenge is not null)
        {
            if (!Pkce.Verify(grant.CodeChallenge, grant.CodeChallengeMethod, request.CodeVerifier))
                throw TokenError.InvalidGrant("PKCE verification failed");
        }
        else if (client.IsPublic || client.RequirePkce)
        {
            throw TokenError.InvalidGrant("PKCE is required for this client");
        }

        return await tokens.CreateAsync(
            new TokenIssuance(client, issuer, grant.Scope, grant.UserId, grant.Nonce, grant.AuthTime, grant.SessionId,
                ChainId: grant.Id, ChainStartedAt: now, Consuming: grant, Amr: grant.Amr, ClaimsRequest: grant.ClaimsRequest),
            ct);
    }
}
