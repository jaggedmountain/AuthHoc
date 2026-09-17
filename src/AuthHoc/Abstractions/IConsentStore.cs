namespace AuthHoc.Abstractions;

/// <summary>Remembered consent per (user, client). Implemented by Oidc/Grants; consumed by Authorize and the Consent page.</summary>
public interface IConsentStore
{
    /// <summary>True when a non-expired consent covers every token in <paramref name="scope"/>.</summary>
    Task<bool> HasValidConsentAsync(string userId, string clientId, string scope, CancellationToken ct);

    Task GrantConsentAsync(string userId, string clientId, string scope, CancellationToken ct);
}
