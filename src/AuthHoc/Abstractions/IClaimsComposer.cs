using System.Security.Claims;

namespace AuthHoc.Abstractions;

/// <summary>
/// Composes the claims a client sees for a user: the user's own (<c>__authhoc__</c>) claims with the
/// client's claims layered on top. Implemented by the Claims slice; consumed by Oidc and the UI.
/// </summary>
public interface IClaimsComposer
{
    /// <param name="claimTypes">Filter; empty means all types.</param>
    Task<IReadOnlyList<Claim>> ComposeAsync(string userId, string clientId, IEnumerable<string> claimTypes, CancellationToken ct);
}
