using AuthHoc.Domain;
using AuthHoc.Oidc.Token;

namespace AuthHoc.Oidc.Grants;

/// <summary>One implementation per <c>grant_type</c>. Failures are thrown as <see cref="TokenError"/>.</summary>
public interface IGrantHandler
{
    string GrantType { get; }

    /// <param name="client">Already authenticated (or a public client) and allowed to use <see cref="GrantType"/>.</param>
    Task<TokenResponse> HandleAsync(Client client, TokenRequest request, string issuer, CancellationToken ct);
}
