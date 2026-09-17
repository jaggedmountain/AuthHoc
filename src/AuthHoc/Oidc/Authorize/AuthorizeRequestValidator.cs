using AuthHoc.Data;
using AuthHoc.Domain;
using AuthHoc.Oidc.Extensions;
using Microsoft.EntityFrameworkCore;

namespace AuthHoc.Oidc.Authorize;

/// <summary>
/// Validates an authorization request. Client and redirect_uri are checked first; every later failure is
/// returned with them attached so the endpoint can redirect the error to the client (RFC 6749 §4.1.2.1).
/// </summary>
public sealed class AuthorizeRequestValidator(AuthHocDbContext db)
{
    private static readonly string[] ResponseModes = ["query", "form_post"];
    private static readonly string[] PromptValues = ["none", "login", "consent", "select_account"];

    public async Task<AuthorizeValidationResult> ValidateAsync(AuthorizeRequest request, CancellationToken ct)
    {
        if (string.IsNullOrWhiteSpace(request.ClientId))
            return AuthorizeValidationResult.Fail("invalid_request", "client_id is required");

        var client = await db.Clients.AsNoTracking().FirstOrDefaultAsync(c => c.Id == request.ClientId, ct);
        if (client is null || !client.Enabled)
            return AuthorizeValidationResult.Fail("unauthorized_client", "Unknown or disabled client");

        var redirectUri = ResolveRedirectUri(client, request.RedirectUri);
        if (redirectUri is null)
        {
            return AuthorizeValidationResult.Fail(
                "invalid_request",
                request.RedirectUri is null ? "redirect_uri is required" : "redirect_uri is not registered for this client");
        }

        AuthorizeValidationResult Reject(string error, string description) =>
            AuthorizeValidationResult.Fail(error, description, client, redirectUri);

        if (request.ResponseType != "code")
            return Reject("unsupported_response_type", "Only response_type=code is supported");

        if (!client.AllowedGrants.HasToken(Constants.GrantTypes.AuthorizationCode))
            return Reject("unauthorized_client", "Client is not allowed to use the authorization code flow");

        if (request.Scope.Tokens().Length == 0)
            return Reject("invalid_scope", "scope is required");

        if (!request.Scope.IsSubsetOf(client.AllowedScopes))
            return Reject("invalid_scope", "Requested scope exceeds what the client is allowed");

        var pkceRequired = client.RequirePkce || client.IsPublic;
        if (request.CodeChallenge is null && request.CodeChallengeMethod is null)
        {
            if (pkceRequired)
                return Reject("invalid_request", "code_challenge is required for this client");
        }
        else
        {
            if (request.CodeChallengeMethod != Pkce.S256)
                return Reject("invalid_request", "code_challenge_method must be S256");

            if (!Pkce.IsWellFormed(request.CodeChallenge))
                return Reject("invalid_request", "code_challenge is malformed");
        }

        if (request.ResponseMode is not null && !ResponseModes.Contains(request.ResponseMode, StringComparer.Ordinal))
            return Reject("invalid_request", "Unsupported response_mode");

        var prompt = request.Prompt.Tokens();
        if (prompt.Any(p => !PromptValues.Contains(p, StringComparer.Ordinal)))
            return Reject("invalid_request", "Unsupported prompt value");

        if (prompt.Contains("none") && prompt.Length > 1)
            return Reject("invalid_request", "prompt=none cannot be combined with other values");

        if (request.MaxAge is not null && (!int.TryParse(request.MaxAge, out var maxAge) || maxAge < 0))
            return Reject("invalid_request", "max_age must be a non-negative integer");

        return AuthorizeValidationResult.Ok(client, redirectUri);
    }

    /// <summary>Exact-match against the registered list; an omitted redirect_uri is accepted only when exactly one is registered.</summary>
    private static string? ResolveRedirectUri(Client client, string? requested)
    {
        if (requested is null)
            return client.RedirectUris.Count == 1 ? client.RedirectUris[0] : null;

        return client.RedirectUris.Contains(requested, StringComparer.Ordinal) ? requested : null;
    }
}
