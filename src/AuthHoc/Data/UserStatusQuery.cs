using AuthHoc.Domain;
using Microsoft.EntityFrameworkCore;

namespace AuthHoc.Data;

/// <summary>
/// Reads just the account status. A session cookie or a stored grant proves who the subject is, not that the
/// account is still usable — status is re-read at every privilege boundary so disabling a user takes effect at once.
/// </summary>
public static class UserStatusQuery
{
    /// <summary>Null when the user no longer exists.</summary>
    public static Task<UserStatus?> FindStatusAsync(this AuthHocDbContext db, string userId, CancellationToken ct) =>
        db.Users.Where(u => u.Id == userId).Select(u => (UserStatus?)u.Status).SingleOrDefaultAsync(ct);
}
