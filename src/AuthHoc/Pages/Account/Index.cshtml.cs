using AuthHoc.Data;
using AuthHoc.Pages.Shared;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc.RazorPages;
using Microsoft.EntityFrameworkCore;

namespace AuthHoc.Pages.Account;

/// <summary>Profile summary read from the session cookie, plus TOTP status from the store.</summary>
[Authorize]
public class AccountModel(AuthHocDbContext db, TimeProvider time) : PageModel
{
    public string Username { get; private set; } = string.Empty;
    public IReadOnlyList<string> Roles { get; private set; } = [];
    public IReadOnlyList<string> Amr { get; private set; } = [];
    public DateTimeOffset? AuthTime { get; private set; }
    public bool TotpEnabled { get; private set; }
    public int PasskeyCount { get; private set; }

    /// <summary>Applications holding remembered consent or a live refresh token; see <see cref="AccountAppsModel"/>.</summary>
    public int AppCount { get; private set; }

    public async Task OnGetAsync(CancellationToken ct)
    {
        Username = User.Username() ?? string.Empty;
        Roles = User.Roles();
        Amr = User.Amr();
        AuthTime = User.AuthTime();

        var userId = User.UserId();
        if (userId is not null)
        {
            TotpEnabled = await db.Users.AsNoTracking()
                .Where(u => u.Id == userId)
                .Select(u => u.TotpEnabled)
                .SingleOrDefaultAsync(ct);

            PasskeyCount = await db.PasskeyCredentials.AsNoTracking().CountAsync(c => c.UserId == userId, ct);

            var now = time.GetUtcNow();
            AppCount = await db.Grants.AsNoTracking()
                .Where(g => g.UserId == userId && (g.Kind == Domain.GrantKind.Consent || g.Kind == Domain.GrantKind.Refresh)
                            && g.RevokedAt == null && g.ConsumedAt == null && g.ExpiresAt > now)
                .Select(g => g.ClientId)
                .Distinct()
                .CountAsync(ct);
        }
    }

    /// <summary>Readable label for an <c>amr</c> value.</summary>
    public static string DescribeAmr(string amr) => amr switch
    {
        Domain.Constants.Amr.Password => "Password",
        Domain.Constants.Amr.Otp => "Authenticator code",
        Domain.Constants.Amr.SoftwareKey => "Passkey",
        Domain.Constants.Amr.UserPresence => "User presence",
        Domain.Constants.Amr.MultiFactor => "Two factors",
        Domain.Constants.Amr.X509 => "Certificate",
        Domain.Constants.Amr.Pending => "Pending review",
        _ => amr,
    };
}
