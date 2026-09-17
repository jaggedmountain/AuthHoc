using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Primitives;

namespace AuthHoc.Oidc.Token;

/// <summary>
/// Token request bound from the form body plus the <c>Authorization: Basic</c> header. Body and header credentials
/// are kept separate so <see cref="ClientAuthenticator"/> can reject conflicting or doubled-up authentication.
/// </summary>
public sealed record TokenRequest
{
    public string? GrantType { get; init; }
    public string? ClientId { get; init; }
    public string? ClientSecret { get; init; }
    public string? Code { get; init; }
    public string? CodeVerifier { get; init; }
    public string? RedirectUri { get; init; }
    public string? RefreshToken { get; init; }
    public string? Scope { get; init; }

    /// <summary>RFC 8628: the handle the device polls with.</summary>
    public string? DeviceCode { get; init; }

    /// <summary>Credentials from the Authorization header, when present and well-formed.</summary>
    public BasicCredentials? Basic { get; init; }

    /// <summary>Minimal-API binder.</summary>
    public static async ValueTask<TokenRequest?> BindAsync(HttpContext context)
    {
        IReadOnlyDictionary<string, StringValues> form = context.Request.HasFormContentType
            ? (await context.Request.ReadFormAsync(context.RequestAborted)).ToDictionary(kv => kv.Key, kv => kv.Value, StringComparer.Ordinal)
            : new Dictionary<string, StringValues>(StringComparer.Ordinal);

        return From(form, context.Request.Headers.Authorization);
    }

    public static TokenRequest From(IReadOnlyDictionary<string, StringValues> form, string? authorizationHeader)
    {
        string? Get(string name) =>
            form.TryGetValue(name, out var values) ? values.FirstOrDefault(v => !string.IsNullOrEmpty(v)) : null;

        return new TokenRequest
        {
            GrantType = Get("grant_type"),
            ClientId = Get("client_id"),
            ClientSecret = Get("client_secret"),
            Code = Get("code"),
            CodeVerifier = Get("code_verifier"),
            RedirectUri = Get("redirect_uri"),
            RefreshToken = Get("refresh_token"),
            Scope = Get("scope"),
            DeviceCode = Get("device_code"),
            Basic = BasicCredentials.TryParse(authorizationHeader),
        };
    }
}
