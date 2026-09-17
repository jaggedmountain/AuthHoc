using Microsoft.IdentityModel.JsonWebTokens;

namespace AuthHoc.Oidc.Session;

/// <summary>
/// Reads the <c>aud</c> of an <c>id_token_hint</c>. The signature is deliberately not verified: the value only
/// selects which client's registered post-logout URIs to consult, and an attacker gains nothing from forging it.
/// </summary>
public static class IdTokenHint
{
    public static string? Audience(string? idTokenHint)
    {
        if (string.IsNullOrWhiteSpace(idTokenHint))
            return null;

        try
        {
            return new JsonWebToken(idTokenHint).Audiences.FirstOrDefault();
        }
        catch (ArgumentException)
        {
            return null;
        }
    }
}
