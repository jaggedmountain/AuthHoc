namespace AuthHoc.Security;

/// <summary>
/// Response headers every page gets: no MIME sniffing, no Referer leaving the site, and — outside the OIDC protocol
/// endpoints — no framing, so the login, consent, account and admin pages cannot be clickjacked.
/// </summary>
/// <remarks>
/// The protocol endpoints under <c>Oidc:Path</c> are left frameable: a silent renewal (<c>prompt=none</c>) may run in
/// a hidden iframe, and with <c>response_mode=form_post</c> the auto-submitting page it lands on is ours. Those
/// endpoints render no page a user acts on, so framing them gives a clickjacker nothing.
/// </remarks>
public static class SecurityHeaders
{
    public static IApplicationBuilder UseSecurityHeaders(this IApplicationBuilder app, string oidcPath)
    {
        var protocolPrefix = new PathString("/" + oidcPath.Trim('/'));

        return app.Use((context, next) =>
        {
            var frameable = context.Request.Path.StartsWithSegments(protocolPrefix);
            context.Response.OnStarting(() =>
            {
                // OnStarting, not up front: the exception handler clears headers before it re-executes.
                var headers = context.Response.Headers;
                headers.XContentTypeOptions = "nosniff";
                headers["Referrer-Policy"] = "no-referrer";
                if (!frameable)
                {
                    headers.XFrameOptions = "DENY";
                    if (!headers.ContainsKey("Content-Security-Policy"))
                        headers.ContentSecurityPolicy = "frame-ancestors 'none'";
                }
                return Task.CompletedTask;
            });
            return next(context);
        });
    }
}
