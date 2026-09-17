using AuthHoc.Abstractions;
using AuthHoc.Domain;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;

namespace AuthHoc.Oidc.Tokens;

/// <summary>OIDC Core §2 ID token payload: <c>iss, sub, aud=client_id, iat, exp, nonce?, auth_time?, at_hash?, sid?</c> plus profile/email claims only.</summary>
public static class IdTokenBuilder
{
    /// <summary>OIDC Core §5.1 standard claims released by the <c>profile</c> and <c>email</c> scopes.</summary>
    public static readonly HashSet<string> ProfileAndEmailClaims = new(StringComparer.Ordinal)
    {
        "name", "family_name", "given_name", "middle_name", "nickname", "preferred_username", "profile", "picture",
        "website", "gender", "birthdate", "zoneinfo", "locale", "updated_at",
        "email", "email_verified",
    };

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

        ClaimSetBuilder.AddClaims(payload, d.Claims, ProfileAndEmailClaims.Contains);

        return new SecurityTokenDescriptor
        {
            IssuedAt = now.UtcDateTime,
            Expires = (now + d.Lifetime).UtcDateTime,
            SigningCredentials = credentials,
            Claims = payload,
        };
    }
}
