using AuthHoc.Data;
using AuthHoc.Domain;

namespace AuthHoc.Authentication;

/// <summary>Creates the account for a validated but unknown certificate; subclasses fix the initial <see cref="UserStatus"/>.</summary>
public abstract class CertificateRegistration(AuthHocDbContext db, CertificateUsernames usernames, TimeProvider time, UserStatus status)
{
    public async Task<User> CreateAsync(CertificateIdentity identity, CancellationToken ct)
    {
        var user = new User
        {
            Username = await usernames.NextAvailableAsync(identity.PreferredUsername, ct),
            CertificateThumbprint = identity.ThumbprintSha256,
            CertificateSubject = identity.Subject,
            Status = status,
            CreatedAt = time.GetUtcNow(),
        };
        db.Users.Add(user);
        await db.SaveChangesAsync(ct);
        return user;
    }
}
