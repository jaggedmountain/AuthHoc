using AuthHoc.Abstractions;
using AuthHoc.Oidc.Tokens;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;

namespace AuthHoc.Oidc.Session;

/// <summary>
/// Validates an <c>id_token_hint</c> and reads its <c>aud</c>. RP-Initiated Logout §2 requires the OP to confirm it
/// issued the hint: an unverified one would let anyone pick which client's post-logout URI the browser is sent to.
/// Signature and issuer are checked against the key ring; expiry is not, because a hint is routinely an ID token
/// that has long since lapsed (§2: "The OP need not be listed as an audience ... and the ID Token MAY be expired").
/// </summary>
public sealed class IdTokenHint(ISigningKeyRing ring)
{
    private readonly JsonWebTokenHandler _handler = new();

    /// <summary>The hint's first audience, or null when it is absent, malformed, or not an ID token we issued.</summary>
    public async Task<string?> AudienceAsync(string? idTokenHint, string issuer, CancellationToken ct)
    {
        if (string.IsNullOrWhiteSpace(idTokenHint) || !_handler.CanReadToken(idTokenHint))
            return null;

        var result = await _handler.ValidateTokenAsync(idTokenHint, new TokenValidationParameters
        {
            ValidIssuer = issuer,
            IssuerSigningKeys = await ring.GetPublicKeysAsync(ct),
            ValidAlgorithms = [SecurityAlgorithms.RsaSha256],
            ValidateAudience = false,
            ValidateLifetime = false,
            RequireExpirationTime = false,
        });

        // Access tokens are signed by the same keys; only an ID token identifies the client a user signed in to.
        if (!result.IsValid || result.SecurityToken is not JsonWebToken token || token.Typ == AccessTokenBuilder.TokenType)
            return null;

        return token.Audiences.FirstOrDefault();
    }
}
