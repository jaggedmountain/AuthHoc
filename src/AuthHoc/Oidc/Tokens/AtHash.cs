using System.Security.Cryptography;
using System.Text;
using AuthHoc.Oidc.Extensions;

namespace AuthHoc.Oidc.Tokens;

/// <summary>OIDC Core §3.1.3.6 <c>at_hash</c> for RS256: base64url of the left-most 128 bits of SHA-256 over the access token's ASCII octets.</summary>
public static class AtHash
{
    public static string Compute(string accessToken)
    {
        Span<byte> digest = stackalloc byte[SHA256.HashSizeInBytes];
        SHA256.HashData(Encoding.ASCII.GetBytes(accessToken), digest);
        return StringHashing.Base64Url(digest[..(SHA256.HashSizeInBytes / 2)]);
    }
}
