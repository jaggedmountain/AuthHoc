using AuthHoc.Abstractions;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;

namespace AuthHoc.Authentication;

/// <summary>
/// Default *authenticate* scheme in a certificate mode: a request with a session cookie authenticates by cookie;
/// one without a cookie but with certificate material goes to the certificate scheme (which then signs the cookie in).
/// Challenge, forbid, sign-in and sign-out always forward to the cookie scheme.
/// </summary>
public static class SessionSchemeSelector
{
    public const string SchemeName = "AuthHoc.SessionOrCertificate";

    public static void Configure(PolicySchemeOptions options)
    {
        options.ForwardDefaultSelector = Select;
        options.ForwardChallenge = AuthHocSchemes.Cookie;
        options.ForwardForbid = AuthHocSchemes.Cookie;
        options.ForwardSignIn = AuthHocSchemes.Cookie;
        options.ForwardSignOut = AuthHocSchemes.Cookie;
    }

    public static string Select(HttpContext context)
    {
        var services = context.RequestServices;
        var cookieName = services.GetRequiredService<IOptionsMonitor<CookieAuthenticationOptions>>()
            .Get(AuthHocSchemes.Cookie).Cookie.Name;
        if (!string.IsNullOrEmpty(cookieName) && context.Request.Cookies.ContainsKey(cookieName))
            return AuthHocSchemes.Cookie;

        var certificate = services.GetRequiredService<CertificateOptions>();
        return certificate.Mode switch
        {
            CertificateMode.Kestrel when context.Connection.ClientCertificate is not null => AuthHocSchemes.Certificate,
            CertificateMode.Header when HasCertificateHeaders(context.Request, certificate) => AuthHocSchemes.CertificateHeader,
            _ => AuthHocSchemes.Cookie,
        };
    }

    private static bool HasCertificateHeaders(HttpRequest request, CertificateOptions certificate) =>
        Present(request, certificate.Headers.Certificate)
        || (certificate.TrustSubjectAssertion && Present(request, certificate.Headers.Subject));

    private static bool Present(HttpRequest request, string header) =>
        !string.IsNullOrEmpty(header) && !string.IsNullOrWhiteSpace(request.Headers[header].ToString());
}
