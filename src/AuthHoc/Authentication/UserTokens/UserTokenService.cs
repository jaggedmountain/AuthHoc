using AuthHoc.Data;
using AuthHoc.Domain;
using AuthHoc.Oidc.Extensions;
using Microsoft.EntityFrameworkCore;

namespace AuthHoc.Authentication.UserTokens;

/// <param name="Token">The plaintext, which exists only in this response — only its hash is stored.</param>
public sealed record IssuedUserToken(UserToken Entity, string Token);

/// <summary>A token that can be spent right now, and the account it acts on. Both tracked.</summary>
public sealed record UsableUserToken(UserToken Entity, User User);

/// <summary>
/// Mints and spends <see cref="UserToken"/>s. An account holds at most one live token per purpose: issuing a new
/// one withdraws the old, so the newest link an administrator sent is the only one that works. Every method
/// stages its changes; the caller saves, so spending a token lands in the same save as whatever it unlocked.
/// </summary>
public sealed class UserTokenService(AuthHocDbContext db, TimeProvider time)
{
    public const int TokenBytes = 32;

    public async Task<IssuedUserToken> IssueAsync(
        string userId, UserTokenPurpose purpose, DateTimeOffset expiresAt, string? createdByUserId, CancellationToken ct)
    {
        await RevokeAsync(userId, purpose, ct);

        var token = StringHashing.RandomHandle(TokenBytes);
        var entity = new UserToken
        {
            UserId = userId,
            Purpose = purpose,
            TokenHash = token.Sha256Hex(),
            CreatedByUserId = createdByUserId,
            CreatedAt = time.GetUtcNow(),
            ExpiresAt = expiresAt,
        };

        db.UserTokens.Add(entity);
        return new IssuedUserToken(entity, token);
    }

    /// <summary>Withdraws every unspent token of this purpose for the account. Returns how many there were.</summary>
    public async Task<int> RevokeAsync(string userId, UserTokenPurpose purpose, CancellationToken ct)
    {
        var outstanding = await db.UserTokens
            .Where(t => t.UserId == userId && t.Purpose == purpose && t.ConsumedAt == null)
            .ToListAsync(ct);

        db.UserTokens.RemoveRange(outstanding);
        return outstanding.Count;
    }

    /// <summary>
    /// The unspent, unexpired token of this purpose and its account, or null — for a token that does not exist,
    /// is malformed, spent, expired, or whose account is gone. One answer for all of them: the holder of a dead link
    /// learns nothing about which way it died.
    /// </summary>
    public async Task<UsableUserToken?> FindUsableAsync(string? token, UserTokenPurpose purpose, CancellationToken ct)
    {
        var trimmed = token?.Trim();
        if (string.IsNullOrEmpty(trimmed))
            return null;

        var hash = trimmed.Sha256Hex();
        var entity = await db.UserTokens.FirstOrDefaultAsync(t => t.TokenHash == hash && t.Purpose == purpose, ct);
        if (entity is null || !entity.IsUsableAt(time.GetUtcNow()))
            return null;

        var user = await db.Users.FirstOrDefaultAsync(u => u.Id == entity.UserId, ct);
        return user is null ? null : new UsableUserToken(entity, user);
    }

    /// <summary>Spends it. Staged, not saved.</summary>
    public void Consume(UserToken token) => token.ConsumedAt = time.GetUtcNow();
}
