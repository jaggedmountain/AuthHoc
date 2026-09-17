using AuthHoc.Data;
using AuthHoc.Domain;

namespace AuthHoc.Authentication;

/// <summary><see cref="CertificateOptions.AutoRegister"/> off: a valid unknown certificate gets a PendingReview account for an admin to approve.</summary>
public sealed class PendingReviewRegistration(AuthHocDbContext db, CertificateUsernames usernames, TimeProvider time)
    : CertificateRegistration(db, usernames, time, UserStatus.PendingReview);
