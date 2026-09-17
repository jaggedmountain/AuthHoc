using AuthHoc.Oidc.Extensions;

namespace AuthHoc.Oidc.Tokens;

/// <summary>Opaque refresh tokens: 32 random bytes as base64url; the store keeps only the sha256 hex.</summary>
public static class RefreshTokenFactory
{
    public const int EntropyBytes = 32;

    public static RefreshTokenHandle Create()
    {
        var token = StringHashing.RandomHandle(EntropyBytes);
        return new RefreshTokenHandle(token, HashOf(token));
    }

    /// <summary>Hash of a presented refresh token, for lookup against <c>Grant.HandleHash</c>.</summary>
    public static string HashOf(string token) => token.Sha256Hex();
}
