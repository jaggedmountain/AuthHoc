using AuthHoc.Data;
using AuthHoc.Domain;
using Microsoft.EntityFrameworkCore;

namespace AuthHoc.Admin;

/// <summary>Resolves the <c>{id}</c> route value of user routes: the user's Id first, then the username.</summary>
internal static class AdminUserLookup
{
    public static async Task<User?> FindAsync(AuthHocDbContext db, string idOrUsername, CancellationToken ct)
    {
        var normalized = User.Normalize(idOrUsername);
        var matches = await db.Users
            .Where(u => u.Id == idOrUsername || u.NormalizedUsername == normalized)
            .ToListAsync(ct);

        return matches.FirstOrDefault(u => u.Id == idOrUsername) ?? matches.FirstOrDefault();
    }

    public static UserDto ToDto(User u) => new(
        u.Id,
        u.Username,
        u.Status,
        u.Roles,
        HasPassword: u.PasswordHash is not null,
        u.TotpEnabled,
        u.CertificateThumbprint,
        u.CertificateSubject,
        u.CreatedAt);
}
