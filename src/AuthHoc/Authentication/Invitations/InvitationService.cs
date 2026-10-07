using AuthHoc.Data;
using AuthHoc.Domain;
using AuthHoc.Oidc.Extensions;
using Microsoft.EntityFrameworkCore;

namespace AuthHoc.Authentication.Invitations;

/// <param name="Token">The plaintext, which exists only in this response — only its hash is stored.</param>
public sealed record IssuedInvitation(Invitation Invitation, string Token);

/// <summary>Why a token could not be spent. <see cref="Unknown"/> covers both "no such token" and a malformed one.</summary>
public enum InvitationRejection
{
    Unknown,
    Expired,
    Exhausted,
    Revoked,
}

/// <summary>
/// Mints and spends invitations. <see cref="FindSpendableAsync"/> only looks; the use is taken by
/// <see cref="Spend"/> at the moment the account is created, so a registration that fails costs nothing.
/// </summary>
public sealed class InvitationService(AuthHocDbContext db, TimeProvider time)
{
    public const int TokenBytes = 32;
    public const int MaxLabelLength = 256;
    public const int MaxUses = 1000;

    /// <summary>Creates an invitation and returns the token once. Caller saves.</summary>
    public IssuedInvitation Issue(int uses, DateTimeOffset? expiresAt, string? label, string? createdByUserId)
    {
        if (uses < 1)
            throw new ArgumentOutOfRangeException(nameof(uses), uses, "An invitation needs at least one use.");

        var token = StringHashing.RandomHandle(TokenBytes);
        var invitation = new Invitation
        {
            TokenHash = token.Sha256Hex(),
            Label = string.IsNullOrWhiteSpace(label) ? null : label.Trim(),
            CreatedByUserId = createdByUserId,
            CreatedAt = time.GetUtcNow(),
            ExpiresAt = expiresAt,
            UsesTotal = uses,
            UsesRemaining = uses,
        };

        db.Invitations.Add(invitation);
        return new IssuedInvitation(invitation, token);
    }

    /// <summary>
    /// The invitation a token can currently be spent on, or why it cannot be. Tracked, so the caller can
    /// <see cref="Spend"/> it in the same transaction that creates the account.
    /// </summary>
    public async Task<(Invitation? Invitation, InvitationRejection Rejection)> FindSpendableAsync(string? token, CancellationToken ct)
    {
        var trimmed = token?.Trim();
        if (string.IsNullOrEmpty(trimmed))
            return (null, InvitationRejection.Unknown);

        var hash = trimmed.Sha256Hex();
        var invitation = await db.Invitations.FirstOrDefaultAsync(i => i.TokenHash == hash, ct);
        if (invitation is null)
            return (null, InvitationRejection.Unknown);

        return invitation.StatusAt(time.GetUtcNow()) switch
        {
            InvitationStatus.Active => (invitation, InvitationRejection.Unknown),
            InvitationStatus.Expired => (null, InvitationRejection.Expired),
            InvitationStatus.Exhausted => (null, InvitationRejection.Exhausted),
            _ => (null, InvitationRejection.Revoked),
        };
    }

    /// <summary>Takes one use. Staged, not saved — it lands with whatever the caller is saving alongside it.</summary>
    public static void Spend(Invitation invitation) => invitation.UsesRemaining--;
}
