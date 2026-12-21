using System.Security.Claims;
using AuthHoc.Abstractions;
using AuthHoc.Data;
using AuthHoc.Domain;
using AuthHoc.Oidc.Authorize;
using AuthHoc.Oidc.Extensions;
using AuthHoc.Oidc.Token;
using Microsoft.EntityFrameworkCore;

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
        var userId = issuance.UserId;

        // The ID token carries identity and session claims only, unless the client opted scopes in (IdTokenScopes) or
        // asked for claims by name. OIDC Core §5.4: when an access token is issued — always, here — scope claims come
        // from userinfo.
        var idTypes = userId is null ? [] : await IdTokenClaimTypesAsync(issuance, ct);

        // One composer call covers both tokens. An empty filter means "all claims" to the composer, so only ask when
        // something was actually granted or requested.
        var wanted = resolution.ClaimTypes.Union(idTypes, StringComparer.Ordinal).ToArray();
        IReadOnlyList<Claim> composed = userId is not null && wanted.Length > 0
            ? await composer.ComposeAsync(userId, client.Id, wanted, ct)
            : [];
        var accessTypes = resolution.ClaimTypes.ToHashSet(StringComparer.Ordinal);
        var accessClaims = composed.Where(c => accessTypes.Contains(c.Type)).ToArray();
        var idClaims = composed.Where(c => idTypes.Contains(c.Type)).ToArray();

        var amr = issuance.Amr.Tokens();
        var accessLifetime = client.Durations.AccessToken.ParseTimeSpan();
        var accessToken = await issuer.IssueAccessTokenAsync(
            new TokenDescriptor(issuance.Issuer, subject, client.Id, resolution.Audiences, issuance.Scope, accessClaims,
                accessLifetime, null, issuance.AuthTime, issuance.SessionId,
                // Names the chain so bearer validation can refuse the token once the chain is revoked.
                GrantChain: userId is not null ? issuance.ChainId : null),
            ct);

        string? idToken = null;
        if (userId is not null && issuance.Scope.HasToken(Constants.Scopes.OpenId))
        {
            idToken = await issuer.IssueIdTokenAsync(
                new TokenDescriptor(issuance.Issuer, subject, client.Id, [client.Id], issuance.Scope, idClaims,
                    client.Durations.IdToken.ParseTimeSpan(), issuance.Nonce, issuance.AuthTime, issuance.SessionId, amr),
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

        try
        {
            await grants.SaveAsync(ct);
        }
        catch (DbUpdateConcurrencyException) when (issuance.Consuming is { } lost)
        {
            // Another request redeemed the same code or token between our read and this save. Exactly one of the two
            // may win; this one lost, and nothing it built (including the successor refresh token) was persisted.
            // A double redemption is treated like any replay: the chain is revoked, the winner's tokens included.
            grants.DiscardChanges();
            await grants.RevokeChainAsync(issuance.ChainId ?? lost.Id, now, ct);
            throw TokenError.InvalidGrant("The grant was redeemed by a concurrent request");
        }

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
            Amr = issuance.Amr,
            ClaimsRequest = issuance.ClaimsRequest,
        };
        grant.ChainId = issuance.ChainId ?? grant.Id;

        grants.Add(grant);
        return handle;
    }

    /// <summary>
    /// Claim types for the ID token: those released by granted scopes the client opted in via
    /// <see cref="Client.IdTokenScopes"/>, plus <c>id_token</c> claims requested by name — the latter only within what
    /// the client's allowed scopes could release.
    /// </summary>
    private async Task<HashSet<string>> IdTokenClaimTypesAsync(TokenIssuance issuance, CancellationToken ct)
    {
        var client = issuance.Client;
        var types = new HashSet<string>(StringComparer.Ordinal);

        var optedIn = issuance.Scope.Tokens().Where(s => client.IdTokenScopes.HasToken(s)).ToArray();
        if (optedIn.Length > 0)
            types.UnionWith((await scopes.ResolveAsync(ScopeTokens.Join(optedIn), ct)).ClaimTypes);

        var requested = ClaimsRequest.Deserialize(issuance.ClaimsRequest).IdToken;
        if (requested.Count > 0)
        {
            var permitted = await scopes.PermittedClaimTypesAsync(client, ct);
            types.UnionWith(requested.Where(permitted.Contains));
        }

        return types;
    }
}
