using AuthHoc.Domain;
using AuthHoc.Oidc.Extensions;
using Microsoft.IdentityModel.Tokens;

namespace AuthHoc.Oidc.Discovery;

/// <summary>Pure construction of a <see cref="DiscoveryDocument"/> for one issuer from options and the registered resources.</summary>
public static class DiscoveryDocumentBuilder
{
    public static readonly string[] StandardScopes =
        [Constants.Scopes.OpenId, Constants.Scopes.Profile, Constants.Scopes.Email, Constants.Scopes.OfflineAccess];

    /// <summary>Claims the provider itself can populate regardless of resources (ID token / userinfo).</summary>
    public static readonly string[] StandardClaims =
    [
        Constants.ClaimTypes.Subject,
        .. Grants.ScopeResolver.StandardClaimTypes.Values.SelectMany(types => types),
        Constants.ClaimTypes.AuthTime, Constants.ClaimTypes.Amr, Constants.ClaimTypes.Acr, Constants.ClaimTypes.SessionId,
    ];

    public static DiscoveryDocument Build(string issuer, OidcOptions options, IEnumerable<Resource> resources)
    {
        issuer = issuer.TrimEnd('/');
        var basePath = EndpointBasePath(options);
        var scopes = resources.SelectMany(r => r.Scopes).ToList();

        return new DiscoveryDocument(
            Issuer: issuer,
            AuthorizationEndpoint: $"{issuer}{basePath}/authorize",
            TokenEndpoint: $"{issuer}{basePath}/token",
            UserInfoEndpoint: $"{issuer}{basePath}/userinfo",
            EndSessionEndpoint: $"{issuer}{basePath}/endsession",
            DeviceAuthorizationEndpoint: $"{issuer}{basePath}{Device.DeviceAuthorizationEndpoint.Path}",
            JwksUri: $"{issuer}{JwksEndpoint.Path}",
            ResponseTypesSupported: ["code"],
            ResponseModesSupported: ["query", "form_post"],
            GrantTypesSupported:
            [
                Constants.GrantTypes.AuthorizationCode,
                Constants.GrantTypes.ClientCredentials,
                Constants.GrantTypes.RefreshToken,
                Constants.GrantTypes.DeviceCode,
            ],
            CodeChallengeMethodsSupported: ["S256"],
            TokenEndpointAuthMethodsSupported: ["client_secret_basic", "client_secret_post"],
            SubjectTypesSupported: ["public"],
            IdTokenSigningAlgValuesSupported: [SecurityAlgorithms.RsaSha256],
            ScopesSupported: StandardScopes.Concat(scopes.Select(s => s.Name)).Distinct(StringComparer.Ordinal).ToList(),
            ClaimsSupported: StandardClaims.Concat(scopes.SelectMany(s => s.ClaimTypes.Tokens())).Distinct(StringComparer.Ordinal).ToList());
    }

    /// <summary><c>Oidc:Path</c> normalized to a leading slash and no trailing slash; empty when the path is root.</summary>
    public static string EndpointBasePath(OidcOptions options)
    {
        var trimmed = (options.Path ?? string.Empty).Trim().Trim('/');
        return trimmed.Length == 0 ? string.Empty : "/" + trimmed;
    }
}
