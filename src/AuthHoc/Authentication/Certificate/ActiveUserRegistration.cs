using AuthHoc.Data;
using AuthHoc.Domain;

namespace AuthHoc.Authentication;

/// <summary><see cref="CertificateOptions.AutoRegister"/> on: a valid unknown certificate gets an Active account immediately.</summary>
public sealed class ActiveUserRegistration(AuthHocDbContext db, CertificateUsernames usernames, TimeProvider time)
    : CertificateRegistration(db, usernames, time, UserStatus.Active);
