using AuthHoc.Domain;
using AuthHoc.Oidc.Extensions;
using AuthHoc.Oidc.Token;

namespace AuthHoc.Oidc.Grants;

/// <summary>
/// <c>client_credentials</c>: confidential clients only; no user, no claims, <c>sub</c> = client id.
/// Scope defaults to everything the client may request, minus the user-only OIDC scopes.
/// </summary>
public sealed class ClientCredentialsGrantHandler(TokenResponseFactory tokens) : IGrantHandler
{
    private static readonly string[] UserOnlyScopes =
        [Constants.Scopes.OpenId, Constants.Scopes.Profile, Constants.Scopes.Email, Constants.Scopes.OfflineAccess];

    public string GrantType => Constants.GrantTypes.ClientCredentials;

    public Task<TokenResponse> HandleAsync(Client client, TokenRequest request, string issuer, CancellationToken ct)
    {
        if (client.IsPublic)
            throw TokenError.UnauthorizedClient("Public clients cannot use client_credentials");

        var requested = string.IsNullOrWhiteSpace(request.Scope) ? client.AllowedScopes : request.Scope;
        if (!requested.IsSubsetOf(client.AllowedScopes))
            throw TokenError.InvalidScope("Requested scope exceeds what the client is allowed");

        var scope = ScopeTokens.Join(requested.Tokens().Where(t => !UserOnlyScopes.Contains(t, StringComparer.Ordinal)));

        return tokens.CreateAsync(new TokenIssuance(client, issuer, scope, UserId: null), ct);
    }
}
