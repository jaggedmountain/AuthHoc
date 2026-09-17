using AuthHoc.Oidc.Extensions;

namespace AuthHoc.Oidc.Authorize;

/// <summary>RFC 7636. Only <c>S256</c> is supported; <c>plain</c> is rejected everywhere.</summary>
public static class Pkce
{
    public const string S256 = "S256";

    /// <summary>43–128 characters from the unreserved set <c>[A-Za-z0-9-._~]</c> (applies to verifier and challenge alike).</summary>
    public static bool IsWellFormed(string? value) =>
        value is { Length: >= 43 and <= 128 } && value.All(c => char.IsAsciiLetterOrDigit(c) || c is '-' or '.' or '_' or '~');

    public static bool Verify(string? codeChallenge, string? codeChallengeMethod, string? codeVerifier)
    {
        if (codeChallengeMethod != S256 || string.IsNullOrEmpty(codeChallenge) || !IsWellFormed(codeVerifier))
            return false;

        return StringHashing.FixedTimeEquals(codeVerifier!.Sha256Base64Url(), codeChallenge);
    }
}
