using System.Security.Claims;
using AuthHoc.Abstractions;
using AuthHoc.Data;
using AuthHoc.Domain;
using AuthHoc.Oidc.Extensions;
using AuthHoc.Oidc.Token;

namespace AuthHoc.Oidc.Grants;

/// <summary>
/// Builds the token response shared by every grant: access token (aud from resources, claims composed for the
/// granted claim types), id_token when <c>openid</c> was granted to a user, refresh token when <c>offline_access</c>
/// was granted and the client may use <c>refresh_token</c>.
/// </summary>
public sealed class TokenResponseFactory(
    ITokenIssuer issuer,
    IClaimsComposer composer,
    ScopeResolver scopes,
    GrantStore grants,
    AuthHocDbContext db,
    TimeProvider time)
{
    public async Task<TokenResponse> CreateAsync(TokenIssuance issuance, CancellationToken ct)
    {
        var now = time.GetUtcNow();
        var client = issuance.Client;

        // The grant outlives the account it was issued for: a code or refresh token stays redeemable after an admin
        // disables or deletes the user, so the account is re-checked every time tokens are minted.
        if (issuance.UserId is not null && await db.FindStatusAsync(issuance.UserId, ct) != UserStatus.Active)
            throw TokenError.InvalidGrant("The user account is not active");

        var resolution = await scopes.ResolveAsync(issuance.Scope, ct);
        var subject = issuance.UserId ?? client.Id;

        // An empty filter means "all claims" to the composer, so only ask when something was actually granted.
        IReadOnlyList<Claim> claims = issuance.UserId is not null && resolution.ClaimTypes.Count > 0
            ? await composer.ComposeAsync(issuance.UserId, client.Id, resolution.ClaimTypes, ct)
            : [];

        var accessLifetime = client.Durations.AccessToken.ParseTimeSpan();
        var accessToken = await issuer.IssueAccessTokenAsync(
            new TokenDescriptor(issuance.Issuer, subject, client.Id, resolution.Audiences, issuance.Scope, claims,
                accessLifetime, null, issuance.AuthTime, issuance.SessionId),
            ct);

        string? idToken = null;
        if (issuance.UserId is not null && issuance.Scope.HasToken(Constants.Scopes.OpenId))
        {
            var standard = ScopeResolver.StandardClaimTypesFor(issuance.Scope).ToHashSet(StringComparer.Ordinal);
            var idClaims = claims.Where(c => standard.Contains(c.Type)).ToArray();
            idToken = await issuer.IssueIdTokenAsync(
                new TokenDescriptor(issuance.Issuer, subject, client.Id, [client.Id], issuance.Scope, idClaims,
                    client.Durations.IdToken.ParseTimeSpan(), issuance.Nonce, issuance.AuthTime, issuance.SessionId),
                accessToken,
                ct);
        }

        var refreshToken = issuance.UserId is not null &&
                           issuance.Scope.HasToken(Constants.Scopes.OfflineAccess) &&
                           client.AllowedGrants.HasToken(Constants.GrantTypes.RefreshToken)
            ? IssueRefreshToken(issuance, now)
            : null;

        // Everything above is validation and in-memory construction, so the single-use grant is burned only now,
        // in the same save as the successor. A refusal anywhere earlier leaves the presented code or token redeemable.
        if (issuance.Consuming is { } consumed)
            consumed.ConsumedAt = now;

        await grants.SaveAsync(ct);

        return new TokenResponse(accessToken, "Bearer", (int)accessLifetime.TotalSeconds, issuance.Scope, idToken, refreshToken);
    }

    private string? IssueRefreshToken(TokenIssuance issuance, DateTimeOffset now)
    {
        var chainStartedAt = issuance.ChainStartedAt ?? now;
        var expiresAt = RefreshTokenExpiry.Compute(now, chainStartedAt, issuance.Client.Durations);
        if (expiresAt <= now)
            return null;

        var handle = StringHashing.RandomHandle();
        var grant = new Grant
        {
            Kind = GrantKind.Refresh,
            ClientId = issuance.Client.Id,
            UserId = issuance.UserId,
            HandleHash = handle.Sha256Hex(),
            Scope = issuance.Scope,
            SessionId = issuance.SessionId,
            AuthTime = issuance.AuthTime,
            CreatedAt = now,
            ExpiresAt = expiresAt,
            ChainStartedAt = chainStartedAt,
        };
        grant.ChainId = issuance.ChainId ?? grant.Id;

        grants.Add(grant);
        return handle;
    }
}
