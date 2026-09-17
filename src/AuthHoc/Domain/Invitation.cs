namespace AuthHoc.Domain;

/// <summary>
/// An admin-issued token that pre-approves a self-registration. Only the hash is stored; the token itself is
/// shown once, when it is created. A token is spendable until it expires, its uses run out, or it is revoked.
/// </summary>
public class Invitation
{
    public string Id { get; set; } = Guid.NewGuid().ToString("n");

    /// <summary>Lower-case hex sha256 of the token.</summary>
    public required string TokenHash { get; set; }

    /// <summary>What the invitation is for, so a list of them means something later.</summary>
    public string? Label { get; set; }

    public string? CreatedByUserId { get; set; }
    public DateTimeOffset CreatedAt { get; set; }

    /// <summary>Null never expires.</summary>
    public DateTimeOffset? ExpiresAt { get; set; }

    /// <summary>How many registrations it was issued for; 1 is a single-use invitation.</summary>
    public int UsesTotal { get; set; }

    /// <summary>Decremented on each redemption. Zero means spent.</summary>
    public int UsesRemaining { get; set; }

    public DateTimeOffset? RevokedAt { get; set; }

    public bool IsRevoked => RevokedAt is not null;
    public bool IsExhausted => UsesRemaining <= 0;
    public bool IsExpiredAt(DateTimeOffset now) => ExpiresAt is { } expires && expires <= now;

    public InvitationStatus StatusAt(DateTimeOffset now) =>
        IsRevoked ? InvitationStatus.Revoked
        : IsExpiredAt(now) ? InvitationStatus.Expired
        : IsExhausted ? InvitationStatus.Exhausted
        : InvitationStatus.Active;
}

public enum InvitationStatus
{
    Active,
    Expired,
    Exhausted,
    Revoked,
}
