namespace AuthHoc.Domain;

/// <summary>Authorization code, refresh token, or remembered consent. Handles are never stored — only their sha256.</summary>
public class Grant
{
    public string Id { get; set; } = Guid.NewGuid().ToString("n");
    public GrantKind Kind { get; set; }
    public required string ClientId { get; set; }
    public string? UserId { get; set; }
    public string? HandleHash { get; set; }
    public string Scope { get; set; } = string.Empty;
    public string? Nonce { get; set; }
    public string? RedirectUri { get; set; }
    public string? CodeChallenge { get; set; }
    public string? CodeChallengeMethod { get; set; }
    public string? SessionId { get; set; }
    public DateTimeOffset? AuthTime { get; set; }
    public DateTimeOffset CreatedAt { get; set; }
    public DateTimeOffset ExpiresAt { get; set; }
    public DateTimeOffset? ConsumedAt { get; set; }
    public DateTimeOffset? RevokedAt { get; set; }
}
