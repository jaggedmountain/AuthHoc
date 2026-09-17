using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Primitives;

namespace AuthHoc.Oidc.Session;

/// <summary>OIDC RP-Initiated Logout parameters, merged from form body and query string (query wins).</summary>
public sealed record EndSessionRequest
{
    public string? IdTokenHint { get; init; }
    public string? PostLogoutRedirectUri { get; init; }
    public string? ClientId { get; init; }
    public string? State { get; init; }

    /// <summary>Minimal-API binder.</summary>
    public static async ValueTask<EndSessionRequest?> BindAsync(HttpContext context)
    {
        var fields = new Dictionary<string, StringValues>(StringComparer.Ordinal);

        if (context.Request.HasFormContentType)
        {
            var form = await context.Request.ReadFormAsync(context.RequestAborted);
            foreach (var (key, value) in form)
                fields[key] = value;
        }

        foreach (var (key, value) in context.Request.Query)
            fields[key] = value;

        string? Get(string name) =>
            fields.TryGetValue(name, out var values) ? values.FirstOrDefault(v => !string.IsNullOrEmpty(v)) : null;

        return new EndSessionRequest
        {
            IdTokenHint = Get("id_token_hint"),
            PostLogoutRedirectUri = Get("post_logout_redirect_uri"),
            ClientId = Get("client_id"),
            State = Get("state"),
        };
    }
}
