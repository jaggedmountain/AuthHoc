using System.Text;

namespace AuthHoc.Oidc.Token;

/// <summary>RFC 6749 §2.3.1 <c>client_secret_basic</c>: <c>Basic base64(urlencode(id):urlencode(secret))</c>.</summary>
public sealed record BasicCredentials(string ClientId, string Secret)
{
    public static BasicCredentials? TryParse(string? authorizationHeader)
    {
        if (authorizationHeader is null || !authorizationHeader.StartsWith("Basic ", StringComparison.OrdinalIgnoreCase))
            return null;

        string decoded;
        try
        {
            decoded = Encoding.UTF8.GetString(Convert.FromBase64String(authorizationHeader[6..].Trim()));
        }
        catch (FormatException)
        {
            return null;
        }

        var separator = decoded.IndexOf(':', StringComparison.Ordinal);
        if (separator <= 0)
            return null;

        return new BasicCredentials(
            Uri.UnescapeDataString(decoded[..separator]),
            Uri.UnescapeDataString(decoded[(separator + 1)..]));
    }
}
