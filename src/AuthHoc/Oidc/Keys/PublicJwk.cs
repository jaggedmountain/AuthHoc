using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using AuthHoc.Oidc.Extensions;
using Microsoft.IdentityModel.Tokens;

namespace AuthHoc.Oidc.Keys;

/// <summary>Public half of an RSA signing key in JWK form. Persisted as <see cref="Domain.SigningKey.PublicJwkJson"/> and published in the JWKS.</summary>
public sealed record PublicJwk(
    [property: JsonPropertyName("kty")] string Kty,
    [property: JsonPropertyName("use")] string Use,
    [property: JsonPropertyName("kid")] string Kid,
    [property: JsonPropertyName("alg")] string Alg,
    [property: JsonPropertyName("n")] string N,
    [property: JsonPropertyName("e")] string E)
{
    public const string RsaKeyType = "RSA";
    public const string SignatureUse = "sig";

    public static PublicJwk FromRsa(RSA rsa, string kid, string algorithm = SecurityAlgorithms.RsaSha256)
    {
        var p = rsa.ExportParameters(false);
        return new PublicJwk(RsaKeyType, SignatureUse, kid, algorithm, StringHashing.Base64Url(p.Modulus!), StringHashing.Base64Url(p.Exponent!));
    }

    public static PublicJwk FromJsonWebKey(JsonWebKey key) =>
        new(key.Kty, key.Use ?? SignatureUse, key.Kid, key.Alg, key.N, key.E);

    /// <summary>RFC 7638 thumbprint (base64url of SHA-256 over the canonical <c>{"e","kty","n"}</c> members). Used as <c>kid</c>.</summary>
    public static string Thumbprint(RSA rsa)
    {
        var p = rsa.ExportParameters(false);
        var canonical = $"{{\"e\":\"{StringHashing.Base64Url(p.Exponent!)}\",\"kty\":\"RSA\",\"n\":\"{StringHashing.Base64Url(p.Modulus!)}\"}}";
        return StringHashing.Base64Url(SHA256.HashData(Encoding.UTF8.GetBytes(canonical)));
    }

    public JsonWebKey ToJsonWebKey() => new() { Kty = Kty, Use = Use, Kid = Kid, Alg = Alg, N = N, E = E };

    public string ToJson() => JsonSerializer.Serialize(this);

    public static PublicJwk Parse(string json) =>
        JsonSerializer.Deserialize<PublicJwk>(json) ?? throw new FormatException("Invalid public JWK JSON.");
}
