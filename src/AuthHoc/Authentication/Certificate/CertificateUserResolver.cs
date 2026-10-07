using AuthHoc.Data;
using AuthHoc.Domain;
using Microsoft.EntityFrameworkCore;

namespace AuthHoc.Authentication;

/// <param name="Pending">The account is still <see cref="UserStatus.PendingReview"/>; the session carries the <c>pending</c> amr.</param>
/// <param name="Created">The account was created by this request.</param>
public sealed record CertificateUserResolution(User User, bool Pending, bool Created);

/// <summary>
/// Maps a certificate identity to a user: thumbprint first, then subject; unknown certificates create an account
/// whose status depends on <see cref="CertificateOptions.AutoRegister"/> and
/// <see cref="CertificateOptions.AutoRegisterEmailDomains"/>. A subject match with a new thumbprint
/// (renewed certificate) updates the stored thumbprint.
/// </summary>
public sealed class CertificateUserResolver(
    AuthHocDbContext db,
    CertificateOptions options,
    ActiveUserRegistration activeRegistration,
    PendingReviewRegistration pendingRegistration)
{
    public async Task<CertificateUserResolution> ResolveAsync(CertificateIdentity identity, CancellationToken ct)
    {
        var user = await FindByThumbprintAsync(identity, ct) ?? await FindBySubjectAsync(identity, ct);
        if (user is not null)
            return new CertificateUserResolution(user, user.Status == UserStatus.PendingReview, Created: false);

        user = options.AutoRegister || EmailDomainListed(identity.Email)
            ? await activeRegistration.CreateAsync(identity, ct)
            : await pendingRegistration.CreateAsync(identity, ct);
        return new CertificateUserResolution(user, user.Status == UserStatus.PendingReview, Created: true);
    }

    private Task<User?> FindByThumbprintAsync(CertificateIdentity identity, CancellationToken ct)
    {
        if (!identity.HasCertificate)
            return Task.FromResult<User?>(null);

        var sha1 = identity.ThumbprintSha1!.ToUpperInvariant();
        var sha256 = identity.ThumbprintSha256!.ToUpperInvariant();
        return db.Users.FirstOrDefaultAsync(
            u => u.CertificateThumbprint != null
                 && (u.CertificateThumbprint.ToUpper() == sha256 || u.CertificateThumbprint.ToUpper() == sha1),
            ct);
    }

    private async Task<User?> FindBySubjectAsync(CertificateIdentity identity, CancellationToken ct)
    {
        var user = await db.Users.FirstOrDefaultAsync(u => u.CertificateSubject == identity.Subject, ct);
        if (user is not null && identity.HasCertificate && user.CertificateThumbprint != identity.ThumbprintSha256)
        {
            user.CertificateThumbprint = identity.ThumbprintSha256;
            await db.SaveChangesAsync(ct);
        }
        return user;
    }

    private bool EmailDomainListed(string? email)
    {
        var at = email?.LastIndexOf('@') ?? -1;
        if (at < 1 || at == email!.Length - 1)
            return false;

        var domain = email[(at + 1)..].Trim();
        return options.AutoRegisterEmailDomains.Any(listed =>
            string.Equals(listed.Trim().TrimStart('@'), domain, StringComparison.OrdinalIgnoreCase));
    }
}
