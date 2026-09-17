using Microsoft.AspNetCore.Http;

namespace AuthHoc.Oidc.Extensions;

/// <summary>Issuer for the current request: <c>Oidc:Issuer</c> when configured, else <c>scheme://host{pathbase}</c>.</summary>
public static class RequestIssuer
{
    public static string From(HttpRequest request, OidcOptions options)
    {
        if (!string.IsNullOrWhiteSpace(options.Issuer))
            return options.Issuer.TrimEnd('/');

        return $"{request.Scheme}://{request.Host}{request.PathBase}".TrimEnd('/');
    }
}
