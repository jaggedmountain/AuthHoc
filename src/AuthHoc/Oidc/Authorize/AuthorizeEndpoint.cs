using AuthHoc.Abstractions;
using AuthHoc.Data;
using AuthHoc.Domain;
using Microsoft.AspNetCore.Authentication;
using AuthHoc.Oidc.Extensions;
using AuthHoc.Oidc.Grants;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.WebUtilities;

namespace AuthHoc.Oidc.Authorize;

/// <summary>
/// <c>{Oidc:Path}/authorize</c>. Validates, then walks: login needed → <c>/Login</c>; consent needed → <c>/Consent</c>;
/// else issues an authorization code. Local redirects carry the canonical authorize URL as <c>returnUrl</c>.
/// </summary>
public sealed class AuthorizeEndpoint(
    AuthorizeRequestValidator validator,
    IConsentStore consent,
    GrantStore grants,
    AuthHocDbContext db,
    OidcOptions options,
    TimeProvider time)
{
    public async Task<IResult> HandleAsync(AuthorizeRequest request, HttpContext ctx, CancellationToken ct)
    {
        ctx.Response.Headers.CacheControl = "no-store";
        ctx.Response.Headers.Pragma = "no-cache";

        var issuer = RequestIssuer.From(ctx.Request, options);
        var validation = await validator.ValidateAsync(request, ct);

        if (!validation.IsValid)
        {
            // A refused request object may hold the client's response_mode and state; deliver the refusal accordingly.
            request = request.WithRequestObjectDeliveryHints();
            return validation.CanRedirect
                ? AuthorizeResponseWriter.Error(validation.RedirectUri!, request.ResponseMode, validation.Error!, validation.ErrorDescription, request.State, issuer)
                : ErrorPage(validation.Error!, validation.ErrorDescription);
        }

        var client = validation.Client!;
        var redirectUri = validation.RedirectUri!;
        var scope = request.Scope!;

        IResult ClientError(string error, string description) =>
            AuthorizeResponseWriter.Error(redirectUri, request.ResponseMode, error, description, request.State, issuer);

        if (request.ConsentDenied)
            return ClientError("access_denied", "The user denied the request");

        var prompt = request.Prompt.Tokens();
        var promptNone = prompt.Contains("none");
        var now = time.GetUtcNow();
        var session = AuthenticatedSession.From(ctx.User);

        if (session is null || prompt.Contains("login") || MaxAgeExceeded(request.MaxAge, session.AuthTime, now))
        {
            if (promptNone)
                return ClientError("login_required", "Authentication is required");

            // Strip the things that forced this login so the round trip cannot loop; max_age=0 behaves like prompt=login.
            var resume = request.WithoutPrompt("login");
            if (resume.MaxAge == "0")
                resume = resume with { MaxAge = null };

            return LocalPage("~/Login", [("returnUrl", SelfUrl(ctx, resume))]);
        }

        // A session cookie proves who the user is, not that they may still obtain tokens: certificate sign-in
        // creates PendingReview accounts (so the UI can show the waiting page) and admins can disable users mid-session.
        var status = await db.FindStatusAsync(session.Subject, ct);
        if (status != UserStatus.Active)
        {
            if (promptNone)
                return ClientError("access_denied", "The user account is not active");

            if (status == UserStatus.PendingReview)
                return LocalPage("~/Login/Pending", []);

            // Disabled or deleted: drop the session rather than bouncing a still-valid cookie back to the login page.
            await ctx.SignOutAsync(AuthHocSchemes.Cookie);
            return LocalPage("~/Login", [("returnUrl", SelfUrl(ctx, request))]);
        }

        var consentNeeded = !client.SkipConsent &&
            (prompt.Contains("consent") || !await consent.HasValidConsentAsync(session.Subject, client.Id, scope, ct));

        if (consentNeeded)
        {
            if (promptNone)
                return ClientError("consent_required", "User consent is required");

            var resume = request.WithoutPrompt("consent");
            return LocalPage("~/Consent", [("returnUrl", SelfUrl(ctx, resume)), ("client_id", client.Id), ("scope", scope)]);
        }

        var code = StringHashing.RandomHandle();
        await grants.AddAsync(new Grant
        {
            Kind = GrantKind.Code,
            ClientId = client.Id,
            UserId = session.Subject,
            HandleHash = code.Sha256Hex(),
            Scope = scope,
            Nonce = request.Nonce,
            RedirectUri = redirectUri,
            CodeChallenge = request.CodeChallenge,
            CodeChallengeMethod = request.CodeChallengeMethod,
            SessionId = session.SessionId,
            AuthTime = session.AuthTime,
            Amr = session.Amr.Count > 0 ? ScopeTokens.Join(session.Amr) : null,
            // Validated above; stored normalized, so the grant never holds what the client sent verbatim.
            ClaimsRequest = ClaimsRequest.TryParse(request.Claims, out var claims) ? claims.Serialize() : null,
            CreatedAt = now,
            ExpiresAt = now + client.Durations.Code.ParseTimeSpan(),
        }, ct);

        return AuthorizeResponseWriter.Code(redirectUri, request.ResponseMode, code, request.State, issuer);
    }

    private static bool MaxAgeExceeded(string? maxAge, DateTimeOffset? authTime, DateTimeOffset now)
    {
        if (maxAge is null || !int.TryParse(maxAge, out var seconds))
            return false;

        if (authTime is null)
            return true;

        return now - authTime.Value > TimeSpan.FromSeconds(seconds);
    }

    /// <summary>Path-base-qualified local URL of this request with the canonical query.</summary>
    private static string SelfUrl(HttpContext ctx, AuthorizeRequest request) =>
        $"{ctx.Request.PathBase}{ctx.Request.Path}{request.ToQueryString()}";

    private static IResult ErrorPage(string error, string? description) =>
        LocalPage("~/Error", [("error", error), ("error_description", description)]);

    private static IResult LocalPage(string page, IEnumerable<(string Name, string? Value)> parameters) =>
        Results.LocalRedirect(QueryHelpers.AddQueryString(
            page,
            parameters.Where(p => p.Value is not null).Select(p => new KeyValuePair<string, string?>(p.Name, p.Value))));
}
