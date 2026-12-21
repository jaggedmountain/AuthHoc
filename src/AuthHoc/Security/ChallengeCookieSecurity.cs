using AuthHoc.Oidc;

namespace AuthHoc.Security;

/// <summary>
/// The <c>Secure</c> flag for the short-lived challenge cookies (TOTP step, passkey ceremony), held to the same rule
/// as the session cookie: always Secure under <c>Oidc:RequireHttps</c>, so a proxy that forgets to forward the scheme
/// cannot get them sent in clear.
/// </summary>
public static class ChallengeCookieSecurity
{
    public static bool Secure(HttpContext context) =>
        context.Request.IsHttps || context.RequestServices?.GetService<OidcOptions>()?.RequireHttps == true;
}
