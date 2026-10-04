using AuthHoc.Abstractions;
using AuthHoc.Domain;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;

namespace AuthHoc.Oidc.Tokens;

/// <summary>
/// OIDC Core §2 ID token payload: <c>iss, sub, aud=client_id, iat, exp, nonce?, auth_time?, at_hash?, sid?, amr?, acr?</c>
/// plus whatever user claims the caller passes. Which claims those are is the caller's decision (see
/// <c>TokenResponseFactory</c>) — by default none, since userinfo serves them.
/// </summary>
public static class IdTokenBuilder
{
    public static SecurityTokenDescriptor Build(TokenDescriptor d, string? accessToken, DateTimeOffset now, SigningCredentials credentials)
    {
        var payload = new Dictionary<string, object>(StringComparer.Ordinal)
        {
            [JwtRegisteredClaimNames.Iss] = d.Issuer,
            [JwtRegisteredClaimNames.Sub] = d.Subject,
            [JwtRegisteredClaimNames.Aud] = d.ClientId,
        };

        if (!string.IsNullOrEmpty(d.Nonce))
            payload[JwtRegisteredClaimNames.Nonce] = d.Nonce;
        if (d.AuthTime is { } authTime)
            payload[Constants.ClaimTypes.AuthTime] = authTime.ToUnixTimeSeconds();
        if (!string.IsNullOrEmpty(accessToken))
            payload[JwtRegisteredClaimNames.AtHash] = AtHash.Compute(accessToken);
        if (!string.IsNullOrEmpty(d.SessionId))
            payload[Constants.ClaimTypes.SessionId] = d.SessionId;
        if (d.Amr is { Count: > 0 } amr)
        {
            payload[Constants.ClaimTypes.Amr] = amr.ToArray();
            payload[Constants.ClaimTypes.Acr] = Acr.From(amr)!;
        }

        ClaimSetBuilder.AddClaims(payload, d.Claims);

        return new SecurityTokenDescriptor
        {
            IssuedAt = now.UtcDateTime,
            Expires = (now + d.Lifetime).UtcDateTime,
            SigningCredentials = credentials,
            Claims = payload,
        };
    }
}
