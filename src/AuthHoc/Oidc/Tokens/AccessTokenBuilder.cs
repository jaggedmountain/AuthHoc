using AuthHoc.Abstractions;
using AuthHoc.Domain;
using AuthHoc.Oidc.Extensions;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;

namespace AuthHoc.Oidc.Tokens;

/// <summary>RFC 9068 access token payload: <c>iss, sub, aud, client_id, scope, iat, exp, jti, sid?, authhoc_grant?</c> plus the composed claims.</summary>
public static class AccessTokenBuilder
{
    public const string TokenType = "at+jwt";

    public static SecurityTokenDescriptor Build(TokenDescriptor d, DateTimeOffset now, SigningCredentials credentials)
    {
        var payload = new Dictionary<string, object>(StringComparer.Ordinal)
        {
            [JwtRegisteredClaimNames.Iss] = d.Issuer,
            [JwtRegisteredClaimNames.Sub] = d.Subject,
            [JwtRegisteredClaimNames.Aud] = d.Audiences.Count == 1 ? d.Audiences[0] : d.Audiences.ToArray(),
            [Constants.ClaimTypes.ClientId] = d.ClientId,
            [Constants.ClaimTypes.Scope] = d.Scope,
            [JwtRegisteredClaimNames.Jti] = StringHashing.RandomHandle(16),
        };

        if (!string.IsNullOrEmpty(d.SessionId))
            payload[Constants.ClaimTypes.SessionId] = d.SessionId;
        if (!string.IsNullOrEmpty(d.GrantChain))
            payload[Constants.ClaimTypes.GrantChain] = d.GrantChain;

        ClaimSetBuilder.AddClaims(payload, d.Claims);

        return new SecurityTokenDescriptor
        {
            TokenType = TokenType,
            IssuedAt = now.UtcDateTime,
            Expires = (now + d.Lifetime).UtcDateTime,
            SigningCredentials = credentials,
            Claims = payload,
        };
    }
}
