using Microsoft.AspNetCore.Http;

namespace AuthHoc.Oidc.Token;

/// <summary>
/// RFC 6749 §5.2 error. Thrown from client authentication and grant handlers; the token endpoint turns it into
/// <c>400 {"error":..,"error_description":..}</c>, or <c>401</c> + <c>WWW-Authenticate: Basic</c> for <c>invalid_client</c>.
/// </summary>
public sealed class TokenError : Exception
{
    public const string InvalidClientCode = "invalid_client";

    private TokenError(string error, string description) : base($"{error}: {description}")
    {
        Error = error;
        Description = description;
    }

    public string Error { get; }
    public string Description { get; }

    public static TokenError InvalidRequest(string description) => new("invalid_request", description);
    public static TokenError InvalidClient(string description) => new(InvalidClientCode, description);
    public static TokenError InvalidGrant(string description) => new("invalid_grant", description);
    public static TokenError UnauthorizedClient(string description) => new("unauthorized_client", description);
    public static TokenError UnsupportedGrantType(string description) => new("unsupported_grant_type", description);
    public static TokenError InvalidScope(string description) => new("invalid_scope", description);

    // RFC 8628 §3.5 — the device grant's polling answers. All are 400s the device is expected to act on.
    public static TokenError AuthorizationPending(string description) => new("authorization_pending", description);
    public static TokenError SlowDown(string description) => new("slow_down", description);
    public static TokenError AccessDenied(string description) => new("access_denied", description);
    public static TokenError ExpiredToken(string description) => new("expired_token", description);

    public IResult ToResult() => new TokenErrorResult(this);

    private sealed class TokenErrorResult(TokenError error) : IResult
    {
        public Task ExecuteAsync(HttpContext httpContext)
        {
            var response = httpContext.Response;
            response.StatusCode = error.Error == InvalidClientCode ? StatusCodes.Status401Unauthorized : StatusCodes.Status400BadRequest;
            if (error.Error == InvalidClientCode)
                response.Headers.WWWAuthenticate = "Basic realm=\"AuthHoc\"";

            return response.WriteAsJsonAsync(
                new Dictionary<string, string> { ["error"] = error.Error, ["error_description"] = error.Description },
                httpContext.RequestAborted);
        }
    }
}
