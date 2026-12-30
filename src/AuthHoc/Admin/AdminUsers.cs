using AuthHoc.Authentication;
using AuthHoc.Authentication.UserTokens;
using AuthHoc.Data;
using AuthHoc.Domain;
using AuthHoc.Oidc;
using AuthHoc.Oidc.Extensions;
using Microsoft.AspNetCore.Identity;
using Microsoft.EntityFrameworkCore;

namespace AuthHoc.Admin;

/// <summary>
/// The outcome of an admin action on a user: the value, or field errors (keyed by request member, camelCase), or a
/// conflict with the current state. The Admin API turns these into 400 and 409; the admin pages into form errors.
/// </summary>
public sealed record AdminResult<T>(T? Value, IReadOnlyDictionary<string, string[]>? Errors = null, string? Conflict = null)
{
    public bool Succeeded => Errors is null && Conflict is null;

    public static AdminResult<T> Ok(T value) => new(value);
    public static AdminResult<T> Refused(string conflict) => new(default, null, conflict);
    internal static AdminResult<T> Invalid(AdminValidation v) => new(default, v.Errors);
}

/// <summary>
/// Everything an administrator does to user accounts, shared by <c>/api/admin/users</c> and the admin pages so
/// both enforce the same rules. Every method saves.
/// </summary>
public sealed class AdminUsers(
    AuthHocDbContext db,
    IPasswordHasher<User> hasher,
    AuthenticationOptions auth,
    UserTokenService tokens,
    PasskeyOptions passkeys,
    OidcOptions oidc,
    TimeProvider time)
{
    public const int MaxUsernameLength = 256;

    public static readonly TimeSpan DefaultSetupLinkLifetime = TimeSpan.FromHours(24);
    public static readonly TimeSpan MaxSetupLinkLifetime = TimeSpan.FromDays(30);

    public bool PasskeysEnabled => passkeys.Enabled;

    /// <summary>Untracked, unordered. <paramref name="q"/> matches anywhere in the username, ignoring case.</summary>
    public IQueryable<User> Search(UserStatus? status, string? q)
    {
        var query = db.Users.AsNoTracking();
        if (status is { } s)
            query = query.Where(u => u.Status == s);
        if (!string.IsNullOrWhiteSpace(q))
        {
            var needle = User.Normalize(q);
            query = query.Where(u => u.NormalizedUsername.Contains(needle));
        }
        return query;
    }

    public async Task<AdminResult<User>> CreateAsync(CreateUserRequest request, CancellationToken ct)
    {
        var v = new AdminValidation();
        var username = request.Username?.Trim();
        if (string.IsNullOrEmpty(username))
            v.Add("username", "username is required.");
        else
            v.RequireMaxLength("username", username, MaxUsernameLength);
        RequirePasswordPolicy(v, request.Password);
        if (v.HasErrors)
            return AdminResult<User>.Invalid(v);

        if (await db.Users.AnyAsync(u => u.NormalizedUsername == User.Normalize(username), ct))
            return AdminResult<User>.Refused($"A user named '{username}' already exists.");

        var user = new User
        {
            Username = username!,
            Status = request.Status ?? UserStatus.Active,
            Roles = NormalizeTokens(request.Roles),
            CertificateThumbprint = NullIfBlank(request.CertificateThumbprint),
            CertificateSubject = NullIfBlank(request.CertificateSubject),
            CreatedAt = time.GetUtcNow(),
        };
        if (request.Password is not null)
            user.PasswordHash = hasher.HashPassword(user, request.Password);

        db.Users.Add(user);
        try
        {
            await db.SaveChangesAsync(ct);
        }
        catch (DbUpdateException)
        {
            db.ChangeTracker.Clear();
            return AdminResult<User>.Refused($"A user named '{username}' already exists.");
        }

        return AdminResult<User>.Ok(user);
    }

    /// <summary>Partial update: every null member of <paramref name="request"/> is left alone. <paramref name="user"/> must be tracked.</summary>
    public async Task<AdminResult<User>> UpdateAsync(User user, PatchUserRequest request, CancellationToken ct)
    {
        var v = new AdminValidation();
        RequirePasswordPolicy(v, request.Password);
        if (v.HasErrors)
            return AdminResult<User>.Invalid(v);

        if (request.Status is { } status)
            user.Status = status;
        if (request.Roles is not null)
            user.Roles = NormalizeTokens(request.Roles);
        if (request.Password is not null)
            user.PasswordHash = hasher.HashPassword(user, request.Password);
        if (request.ClearTotp == true)
        {
            user.TotpSecretProtected = null;
            user.TotpEnabled = false;
        }
        if (request.CertificateThumbprint is not null)
            user.CertificateThumbprint = NullIfBlank(request.CertificateThumbprint);
        if (request.CertificateSubject is not null)
            user.CertificateSubject = NullIfBlank(request.CertificateSubject);

        await db.SaveChangesAsync(ct);
        return AdminResult<User>.Ok(user);
    }

    public async Task DeleteAsync(User user, CancellationToken ct)
    {
        // Explicit cascade: the JSON/InMemory providers do not reliably cascade, and there are no navigations.
        db.UserClaims.RemoveRange(await db.UserClaims.Where(c => c.UserId == user.Id).ToListAsync(ct));
        db.Grants.RemoveRange(await db.Grants.Where(g => g.UserId == user.Id).ToListAsync(ct));
        db.PasskeyCredentials.RemoveRange(await db.PasskeyCredentials.Where(c => c.UserId == user.Id).ToListAsync(ct));
        db.UserTokens.RemoveRange(await db.UserTokens.Where(t => t.UserId == user.Id).ToListAsync(ct));
        db.Users.Remove(user);
        await db.SaveChangesAsync(ct);
    }

    public Task<List<PasskeyCredential>> PasskeysAsync(string userId, CancellationToken ct) =>
        db.PasskeyCredentials.AsNoTracking()
            .Where(c => c.UserId == userId)
            .OrderByDescending(c => c.CreatedAt)
            .ToListAsync(ct);

    /// <summary>Removes one of the account's passkeys — a lost or compromised device. False when it has no such passkey.</summary>
    public async Task<bool> RemovePasskeyAsync(string userId, string passkeyId, CancellationToken ct)
    {
        var credential = await db.PasskeyCredentials.FirstOrDefaultAsync(c => c.Id == passkeyId && c.UserId == userId, ct);
        if (credential is null)
            return false;

        db.PasskeyCredentials.Remove(credential);
        await db.SaveChangesAsync(ct);
        return true;
    }

    /// <summary>
    /// Issues a link that lets whoever opens it register a passkey for this account without signing in: the way
    /// into an account created with no password, or back into one whose passkeys are lost. The token is in the
    /// result and nowhere else; issuing another withdraws this one. The URL is built for the host of
    /// <paramref name="request"/> unless <c>Oidc:Issuer</c> is set.
    /// </summary>
    public async Task<AdminResult<SetupLinkDto>> IssueSetupLinkAsync(
        User user, DateTimeOffset? expiresAt, string? createdByUserId, HttpRequest request, CancellationToken ct)
    {
        if (!passkeys.Enabled)
            return AdminResult<SetupLinkDto>.Refused("Passkeys are turned off (Authentication:Passkey:Enabled), so a setup link would lead nowhere.");
        if (user.Status == UserStatus.Disabled)
            return AdminResult<SetupLinkDto>.Refused($"'{user.Username}' is disabled; enable the account before sending it a setup link.");

        var now = time.GetUtcNow();
        var expires = expiresAt ?? now + DefaultSetupLinkLifetime;
        var v = new AdminValidation();
        if (expires <= now)
            v.Add("expiresAt", "expiresAt must be in the future.");
        else if (expires > now + MaxSetupLinkLifetime)
            v.Add("expiresAt", $"expiresAt can be at most {MaxSetupLinkLifetime.TotalDays:0} days away.");
        if (v.HasErrors)
            return AdminResult<SetupLinkDto>.Invalid(v);

        var issued = await tokens.IssueAsync(user.Id, UserTokenPurpose.PasskeySetup, expires, createdByUserId, ct);
        await db.SaveChangesAsync(ct);

        var url = $"{RequestIssuer.From(request, oidc)}/Setup?token={Uri.EscapeDataString(issued.Token)}";
        return AdminResult<SetupLinkDto>.Ok(new SetupLinkDto(url, issued.Token, issued.Entity.ExpiresAt));
    }

    /// <summary>Withdraws the account's unspent setup link. False when it had none.</summary>
    public async Task<bool> RevokeSetupLinkAsync(string userId, CancellationToken ct)
    {
        if (await tokens.RevokeAsync(userId, UserTokenPurpose.PasskeySetup, ct) == 0)
            return false;

        await db.SaveChangesAsync(ct);
        return true;
    }

    /// <summary>The account's setup link that can still be used, if any — its metadata, never the token.</summary>
    public Task<UserToken?> PendingSetupLinkAsync(string userId, CancellationToken ct)
    {
        var now = time.GetUtcNow();
        return db.UserTokens.AsNoTracking()
            .Where(t => t.UserId == userId && t.Purpose == UserTokenPurpose.PasskeySetup && t.ConsumedAt == null && t.ExpiresAt > now)
            .OrderByDescending(t => t.CreatedAt)
            .FirstOrDefaultAsync(ct);
    }

    /// <summary>Null means "leave the password alone"; anything else must satisfy <c>Authentication:Password:MinLength</c>.</summary>
    private void RequirePasswordPolicy(AdminValidation v, string? password)
    {
        if (password is null)
            return;
        if (password.Length == 0)
            v.Add("password", "password must not be empty.");
        else if (password.Length < auth.Password.MinLength)
            v.Add("password", $"password must be at least {auth.Password.MinLength} characters.");
    }

    private static string NormalizeTokens(string? tokens) => ScopeTokens.Join(tokens.Tokens());

    private static string? NullIfBlank(string? value) => string.IsNullOrWhiteSpace(value) ? null : value.Trim();
}
