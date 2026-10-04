using System.Text.Json;
using System.Text.Json.Nodes;
using AuthHoc.Oidc.Extensions;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.WebUtilities;
using Microsoft.Extensions.Primitives;

namespace AuthHoc.Oidc.Authorize;

/// <summary>
/// Authorization request parameters merged from the form body (POST) and the query string; query wins on conflict.
/// <see cref="ToQueryString"/> re-encodes the request canonically so it can be carried through Login/Consent as a
/// local <c>returnUrl</c>; it never echoes <see cref="ConsentDeniedParameter"/>.
/// </summary>
public sealed record AuthorizeRequest
{
    /// <summary>Appended by the Consent page when the user denies; turns into <c>access_denied</c> for the client.</summary>
    public const string ConsentDeniedParameter = "authhoc_consent";
    public const string ConsentDeniedValue = "denied";

    public string? ClientId { get; init; }
    public string? RedirectUri { get; init; }
    public string? ResponseType { get; init; }
    public string? ResponseMode { get; init; }
    public string? Scope { get; init; }
    public string? State { get; init; }
    public string? Nonce { get; init; }
    public string? Prompt { get; init; }
    public string? MaxAge { get; init; }
    public string? LoginHint { get; init; }

    /// <summary>The <c>claims</c> parameter, raw JSON; parsed by <see cref="ClaimsRequest"/>.</summary>
    public string? Claims { get; init; }
    public string? CodeChallenge { get; init; }
    public string? CodeChallengeMethod { get; init; }
    public bool ConsentDenied { get; init; }

    /// <summary>
    /// Request objects (OIDC Core §6) are not supported. They are bound only so the validator can refuse them:
    /// ignoring one would act on whatever parameters happen to sit outside it.
    /// </summary>
    public string? RequestObject { get; init; }
    public string? RequestUri { get; init; }

    /// <summary>Minimal-API binder.</summary>
    public static async ValueTask<AuthorizeRequest?> BindAsync(HttpContext context)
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

        return From(fields);
    }

    public static AuthorizeRequest From(IReadOnlyDictionary<string, StringValues> fields)
    {
        string? Get(string name) =>
            fields.TryGetValue(name, out var values) ? values.FirstOrDefault(v => !string.IsNullOrEmpty(v)) : null;

        return new AuthorizeRequest
        {
            ClientId = Get("client_id"),
            RedirectUri = Get("redirect_uri"),
            ResponseType = Get("response_type"),
            ResponseMode = Get("response_mode"),
            Scope = Get("scope"),
            State = Get("state"),
            Nonce = Get("nonce"),
            Prompt = Get("prompt"),
            MaxAge = Get("max_age"),
            LoginHint = Get("login_hint"),
            Claims = Get("claims"),
            CodeChallenge = Get("code_challenge"),
            CodeChallengeMethod = Get("code_challenge_method"),
            ConsentDenied = Get(ConsentDeniedParameter) == ConsentDeniedValue,
            RequestObject = Get("request"),
            RequestUri = Get("request_uri"),
        };
    }

    /// <summary>Canonical <c>?a=b&amp;c=d</c> form of the request (empty string when nothing is set).</summary>
    public string ToQueryString()
    {
        var parameters = new (string Name, string? Value)[]
        {
            ("client_id", ClientId),
            ("response_type", ResponseType),
            ("redirect_uri", RedirectUri),
            ("scope", Scope),
            ("state", State),
            ("nonce", Nonce),
            ("response_mode", ResponseMode),
            ("prompt", Prompt),
            ("max_age", MaxAge),
            ("login_hint", LoginHint),
            ("claims", Claims),
            ("code_challenge", CodeChallenge),
            ("code_challenge_method", CodeChallengeMethod),
        };

        return QueryHelpers.AddQueryString(
            string.Empty,
            parameters.Where(p => p.Value is not null).Select(p => new KeyValuePair<string, string?>(p.Name, p.Value)));
    }

    /// <summary>
    /// Copy whose <c>response_mode</c> and <c>state</c> are filled from the request object when absent outside it —
    /// used only to deliver the <c>request_not_supported</c> refusal the way the client asked. The object is read
    /// without verification, which is safe for this purpose alone: the refusal goes to an already-validated
    /// redirect URI, and state is the client's own value echoed back to it. Nothing else is taken from the object.
    /// </summary>
    public AuthorizeRequest WithRequestObjectDeliveryHints()
    {
        if (RequestObject is null || RequestObjectPayload(RequestObject) is not { } payload)
            return this;

        string? Read(string name) =>
            payload.TryGetPropertyValue(name, out var node) && node is JsonValue v &&
            v.TryGetValue<string>(out var text) && !string.IsNullOrEmpty(text) ? text : null;

        return this with { ResponseMode = ResponseMode ?? Read("response_mode"), State = State ?? Read("state") };
    }

    /// <summary>The JWT's middle segment as JSON, or null if it isn't a parseable JWT.</summary>
    private static JsonObject? RequestObjectPayload(string jwt)
    {
        var parts = jwt.Split('.');
        if (parts.Length < 2)
            return null;
        try
        {
            return JsonNode.Parse(WebEncoders.Base64UrlDecode(parts[1])) as JsonObject;
        }
        catch (Exception e) when (e is FormatException or JsonException)
        {
            return null;
        }
    }

    /// <summary>Copy without one <c>prompt</c> token, so a Login/Consent round trip does not loop.</summary>
    public AuthorizeRequest WithoutPrompt(string token)
    {
        var remaining = Prompt.Tokens().Where(t => t != token).ToArray();
        return this with { Prompt = remaining.Length == 0 ? null : ScopeTokens.Join(remaining) };
    }
}
