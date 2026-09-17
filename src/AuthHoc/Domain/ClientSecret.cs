namespace AuthHoc.Domain;

public class ClientSecret
{
    public SecretKind Kind { get; set; } = SecretKind.Sha256;

    /// <summary>Hash of the secret (hex sha256 for <see cref="SecretKind.Sha256"/>). Never the plaintext.</summary>
    public required string Value { get; set; }

    public string? Description { get; set; }
    public DateTimeOffset? ExpiresAt { get; set; }
}
