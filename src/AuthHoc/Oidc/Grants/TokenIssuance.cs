using AuthHoc.Domain;

namespace AuthHoc.Oidc.Grants;

/// <summary>
/// What a grant handler asks <see cref="TokenResponseFactory"/> to mint. <paramref name="UserId"/> null means a
/// client-only token (<c>sub</c> = client id, no user claims, no id_token, no refresh token).
/// </summary>
/// <param name="ChainId">Refresh chain to continue; null starts a new chain when a refresh token is issued.</param>
/// <param name="ChainStartedAt">When the chain began; null means now.</param>
/// <param name="Consuming">
/// The single-use grant being redeemed. The factory marks it consumed only once issuance has succeeded, so a refusal
/// leaves it redeemable — handlers must not mark it themselves.
/// </param>
/// <param name="Amr">Space-delimited sign-in methods, from the grant; drives the ID token's <c>amr</c> and <c>acr</c>.</param>
/// <param name="ClaimsRequest">Stored <c>claims</c> parameter, from the grant; see <see cref="Authorize.ClaimsRequest"/>.</param>
public sealed record TokenIssuance(
    Client Client,
    string Issuer,
    string Scope,
    string? UserId,
    string? Nonce = null,
    DateTimeOffset? AuthTime = null,
    string? SessionId = null,
    string? ChainId = null,
    DateTimeOffset? ChainStartedAt = null,
    Grant? Consuming = null,
    string? Amr = null,
    string? ClaimsRequest = null);
