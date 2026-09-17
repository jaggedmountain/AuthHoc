using AuthHoc.Authentication;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;

namespace AuthHoc.Tests.Authentication;

public class SessionSchemeSelectorTests
{
    private static HttpContext Context(CertificateOptions certificate, Action<HttpRequest>? configure = null)
    {
        var services = new ServiceCollection();
        services.AddOptions();
        services.Configure<CookieAuthenticationOptions>(AuthHocSchemes.Cookie, o => o.Cookie.Name = "AuthHoc.Session");
        services.AddSingleton(certificate);
        var context = new DefaultHttpContext { RequestServices = services.BuildServiceProvider() };
        configure?.Invoke(context.Request);
        return context;
    }

    private static readonly CertificateOptions HeaderMode = new() { Mode = CertificateMode.Header };

    [Fact]
    public void Session_cookie_wins_over_certificate_headers()
    {
        var context = Context(HeaderMode, r =>
        {
            r.Headers.Cookie = "AuthHoc.Session=abc";
            r.Headers["X-SSL-Client-Cert"] = "MIIB...";
        });

        SessionSchemeSelector.Select(context).Should().Be(AuthHocSchemes.Cookie);
    }

    [Fact]
    public void Certificate_header_without_cookie_selects_the_header_scheme()
    {
        var context = Context(HeaderMode, r => r.Headers["X-SSL-Client-Cert"] = "MIIB...");

        SessionSchemeSelector.Select(context).Should().Be(AuthHocSchemes.CertificateHeader);
    }

    [Fact]
    public void Subject_header_only_counts_when_subject_assertion_is_trusted()
    {
        var off = Context(HeaderMode, r => r.Headers["X-SSL-Client-S-DN"] = "CN=alice");
        var on = Context(new CertificateOptions { Mode = CertificateMode.Header, TrustSubjectAssertion = true },
            r => r.Headers["X-SSL-Client-S-DN"] = "CN=alice");

        SessionSchemeSelector.Select(off).Should().Be(AuthHocSchemes.Cookie);
        SessionSchemeSelector.Select(on).Should().Be(AuthHocSchemes.CertificateHeader);
    }

    [Fact]
    public void Nothing_present_falls_back_to_cookie()
    {
        SessionSchemeSelector.Select(Context(HeaderMode)).Should().Be(AuthHocSchemes.Cookie);
    }

    [Fact]
    public void Kestrel_mode_selects_certificate_scheme_when_the_connection_has_one()
    {
        var context = Context(new CertificateOptions { Mode = CertificateMode.Kestrel });
        context.Connection.ClientCertificate = TestCertificates.Leaf;

        SessionSchemeSelector.Select(context).Should().Be(AuthHocSchemes.Certificate);
        SessionSchemeSelector.Select(Context(new CertificateOptions { Mode = CertificateMode.Kestrel })).Should().Be(AuthHocSchemes.Cookie);
    }
}
