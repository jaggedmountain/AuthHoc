namespace AuthHoc.Domain;

/// <summary>
/// A single-use, expiring token an administrator issues for one existing account — today only a passkey setup
/// link. Only the hash is stored; the token itself is shown once, when it is issued. Unlike an
/// <see cref="Invitation"/>, which admits a new account, this one acts on an account that already exists.
/// </summary>
public class UserToken
{
    public string Id { get; set; } = Guid.NewGuid().ToString("n");

    public required string UserId { get; set; }

    public UserTokenPurpose Purpose { get; set; }

    /// <summary>Lower-case hex sha256 of the token.</summary>
    public required string TokenHash { get; set; }

    public string? CreatedByUserId { get; set; }
    public DateTimeOffset CreatedAt { get; set; }

    /// <summary>Always set: a link that grants a way into an account must not stay good forever.</summary>
    public DateTimeOffset ExpiresAt { get; set; }

    /// <summary>When it was spent. Null until then; a spent token never works again.</summary>
    public DateTimeOffset? ConsumedAt { get; set; }

    public bool IsUsableAt(DateTimeOffset now) => ConsumedAt is null && ExpiresAt > now;
}

public enum UserTokenPurpose
{
    /// <summary>Lets whoever holds it register a passkey for the account, without signing in first.</summary>
    PasskeySetup,
}
