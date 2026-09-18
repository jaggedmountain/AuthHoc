namespace AuthHoc.Domain;

public class User
{
    private string _username = string.Empty;

    public string Id { get; set; } = Guid.NewGuid().ToString("n");

    /// <summary>As the user typed it. Setting it keeps <see cref="NormalizedUsername"/> in step.</summary>
    public required string Username
    {
        get => _username;
        set
        {
            _username = value;
            NormalizedUsername = Normalize(value);
        }
    }

    /// <summary>
    /// The form every lookup and the unique index use, so "alice" and "Alice" are one account and either
    /// spelling signs in. Derived from <see cref="Username"/> — never set it directly.
    /// </summary>
    public string NormalizedUsername { get; private set; } = string.Empty;

    public string? PasswordHash { get; set; }
    public string? TotpSecretProtected { get; set; }
    public bool TotpEnabled { get; set; }
    public string? CertificateThumbprint { get; set; }
    public string? CertificateSubject { get; set; }
    public UserStatus Status { get; set; } = UserStatus.Active;
    public DateTimeOffset CreatedAt { get; set; }

    /// <summary>Space-delimited roles. <see cref="Constants.AdminRole"/> gates the Admin API.</summary>
    public string Roles { get; set; } = string.Empty;

    /// <summary>The invitation this account registered with, when it used one. Provenance for the admin list.</summary>
    public string? InvitationId { get; set; }

    /// <summary>
    /// Invariant upper case: the fold must not depend on the server's locale, or a Turkish host would read
    /// "IAIN" and "iain" as different accounts.
    /// </summary>
    public static string Normalize(string? username) => (username ?? string.Empty).Trim().ToUpperInvariant();
}
