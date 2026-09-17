using Microsoft.IdentityModel.Tokens;

namespace AuthHoc.Abstractions;

/// <summary>Manages signing keys: auto-creates, rotates at half-life, publishes JWKS. Implemented by Oidc/Keys.</summary>
public interface ISigningKeyRing
{
    /// <summary>Newest non-retired key; creates the first key when none exists.</summary>
    Task<SigningCredentials> GetCurrentAsync(CancellationToken ct);

    /// <summary>All keys still valid for verification — current, older, and retired keys within the grace period — newest first.</summary>
    Task<IReadOnlyList<JsonWebKey>> GetPublicKeysAsync(CancellationToken ct);

    Task RotateIfDueAsync(CancellationToken ct);
}
