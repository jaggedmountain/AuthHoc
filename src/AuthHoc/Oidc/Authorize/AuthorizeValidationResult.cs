using AuthHoc.Domain;

namespace AuthHoc.Oidc.Authorize;

/// <summary>
/// Outcome of <see cref="AuthorizeRequestValidator"/>. When <see cref="CanRedirect"/> is false the client and
/// redirect_uri could not be trusted, so the error must be shown locally instead of sent to the client.
/// </summary>
public sealed record AuthorizeValidationResult(Client? Client, string? RedirectUri, string? Error, string? ErrorDescription)
{
    public bool IsValid => Error is null;

    public bool CanRedirect => Client is not null && RedirectUri is not null;

    public static AuthorizeValidationResult Ok(Client client, string redirectUri) => new(client, redirectUri, null, null);

    public static AuthorizeValidationResult Fail(string error, string description, Client? client = null, string? redirectUri = null) =>
        new(client, redirectUri, error, description);
}
