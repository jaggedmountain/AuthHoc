namespace AuthHoc.Domain;

public class User
{
    public string Id { get; set; } = Guid.NewGuid().ToString("n");
    public required string Username { get; set; }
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
}
