using System.Diagnostics;
using Microsoft.AspNetCore.Diagnostics;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;

namespace AuthHoc.Pages;

/// <summary>
/// Friendly error page. Serves two callers: the OIDC authorize endpoint (pre-redirect errors arrive as
/// <c>?error=&amp;error_description=</c>) and the exception handler middleware (<c>UseExceptionHandler("/Error")</c>).
/// </summary>
[ResponseCache(Duration = 0, Location = ResponseCacheLocation.None, NoStore = true)]
[IgnoreAntiforgeryToken]
public class ErrorModel : PageModel
{
    [BindProperty(SupportsGet = true, Name = "error")]
    public string? Error { get; set; }

    [BindProperty(SupportsGet = true, Name = "error_description")]
    public string? ErrorDescription { get; set; }

    public string Title { get; private set; } = "Something went wrong";
    public string Message { get; private set; } = "The request could not be completed.";
    public string? RequestId { get; private set; }
    public bool FromExceptionHandler { get; private set; }

    public void OnGet() => Populate();

    /// <summary>The exception handler re-executes the original method, which may be a POST.</summary>
    public void OnPost() => Populate();

    private void Populate()
    {
        if (HttpContext.Features.Get<IExceptionHandlerPathFeature>() is not null)
        {
            FromExceptionHandler = true;
            Error ??= "server_error";
            ErrorDescription = null; // never echo exception details
        }

        RequestId = Activity.Current?.Id ?? HttpContext.TraceIdentifier;
        (Title, Message) = Describe(Error);
    }

    /// <summary>Copy for the standard OAuth 2.0 / OIDC error codes; anything else gets the generic text.</summary>
    public static (string Title, string Message) Describe(string? error) => error switch
    {
        "invalid_request" => ("Invalid request", "The sign-in request was malformed or missing a required parameter."),
        "unauthorized_client" => ("Client not allowed", "This application is not permitted to make that request."),
        "access_denied" => ("Access denied", "The request was refused."),
        "unsupported_response_type" => ("Unsupported response type", "This server does not support the requested response type."),
        "invalid_scope" => ("Invalid scope", "The application requested access it is not allowed to have."),
        "invalid_client" => ("Unknown client", "The application could not be identified. Check the client_id and redirect URI."),
        "invalid_redirect_uri" => ("Invalid redirect URI", "The application's redirect URI is not registered."),
        "server_error" => ("Server error", "An unexpected error occurred. Please try again."),
        "temporarily_unavailable" => ("Temporarily unavailable", "The service is busy. Please try again shortly."),
        "login_required" => ("Sign-in required", "You need to sign in to continue."),
        "consent_required" => ("Consent required", "Your permission is needed to continue."),
        "interaction_required" => ("Interaction required", "Your input is needed to continue."),
        null or "" => ("Something went wrong", "The request could not be completed."),
        _ => ("Something went wrong", "The request could not be completed."),
    };
}
