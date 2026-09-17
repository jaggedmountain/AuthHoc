using AuthHoc.Oidc;
using AuthHoc.Oidc.Extensions;
using Microsoft.AspNetCore.Http;

namespace AuthHoc.Tests.Oidc.Extensions;

public class RequestIssuerTests
{
    private static HttpRequest Request(string scheme, string host, string pathBase = "")
    {
        var ctx = new DefaultHttpContext();
        ctx.Request.Scheme = scheme;
        ctx.Request.Host = new HostString(host);
        ctx.Request.PathBase = pathBase;
        return ctx.Request;
    }

    [Fact]
    public void Derives_from_scheme_host_and_pathbase() =>
        RequestIssuer.From(Request("https", "auth.example.test", "/auth"), new OidcOptions())
            .Should().Be("https://auth.example.test/auth");

    [Fact]
    public void Includes_non_default_port() =>
        RequestIssuer.From(Request("http", "localhost:5000"), new OidcOptions())
            .Should().Be("http://localhost:5000");

    [Fact]
    public void Configured_issuer_wins_and_is_trimmed() =>
        RequestIssuer.From(Request("http", "ignored"), new OidcOptions { Issuer = "https://fixed.example/" })
            .Should().Be("https://fixed.example");
}
