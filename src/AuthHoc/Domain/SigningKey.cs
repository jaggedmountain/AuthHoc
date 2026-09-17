namespace AuthHoc.Domain;

/// <summary>Token signing key. Id doubles as the JWK <c>kid</c>. Private material is DataProtection-wrapped PKCS#8.</summary>
public class SigningKey
{
    public required string Id { get; set; }
    public string Algorithm { get; set; } = "RS256";
    public required string PrivateKeyProtected { get; set; }
    public required string PublicJwkJson { get; set; }
    public DateTimeOffset CreatedAt { get; set; }
    public DateTimeOffset ExpiresAt { get; set; }
    public DateTimeOffset? RetiredAt { get; set; }
}
