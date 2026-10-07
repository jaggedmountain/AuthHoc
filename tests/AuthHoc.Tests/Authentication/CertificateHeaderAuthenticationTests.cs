using System.Net;
using AuthHoc.Authentication;
using AuthHoc.Data;
using Microsoft.AspNetCore.Mvc.RazorPages;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;

namespace AuthHoc.Tests.Authentication;

/// <summary>
/// Boots the app in <c>Certificate:Mode=Header</c> with a temp trust store and makes <c>/</c> require
/// authentication, so a request is either signed in from its headers (200 + session cookie) or sent to /Login.
/// </summary>
/// <remarks>
/// Program.cs binds <see cref="AppSettings"/> before WebApplicationFactory applies <see cref="AppFactory.Settings"/>,
/// so the mode is also enabled through <c>AddAuthHocCertificateAuthentication</c> (idempotent) in ConfigureServices.
/// </remarks>
public class CertificateHeaderAuthenticationTests : IDisposable
{
    private const string SessionCookie = "AuthHoc.Session=";
    private readonly string _trustStore = TestCertificates.WriteTrustStoreFile(TestCertificates.Ca);
    private readonly List<AppFactory> _factories = [];

    private HttpClient Client(bool autoRegister = true, bool trustSubjectAssertion = false, string[]? emailDomains = null)
    {
        var certificate = new CertificateOptions
        {
            Mode = CertificateMode.Header,
            TrustStore = _trustStore,
            AutoRegister = autoRegister,
            TrustSubjectAssertion = trustSubjectAssertion,
            AutoRegisterEmailDomains = [.. emailDomains ?? []],
        };
        var factory = new AppFactory
        {
            Settings =
            {
                ["Authentication:Certificate:Mode"] = "Header",
                ["Authentication:Certificate:TrustStore"] = _trustStore,
                ["Authentication:Certificate:AutoRegister"] = autoRegister.ToString(),
                ["Authentication:Certificate:TrustSubjectAssertion"] = trustSubjectAssertion.ToString(),
                ["Authentication:Certificate:AutoRegisterEmailDomains:0"] = emailDomains?.FirstOrDefault(),
            },
            ConfigureServices = services =>
            {
                services.AddAuthHocCertificateAuthentication(certificate);
            },
        };
        _factories.Add(factory);
        return factory.CreateClient(new WebApplicationFactoryClientOptions { AllowAutoRedirect = false });
    }

    private static Task<HttpResponseMessage> Get(HttpClient client, params (string Name, string Value)[] headers)
    {
        // /Account is [Authorize]: 200 when the certificate (or the cookie it minted) signs the request in, 302 → /Login otherwise.
        var request = new HttpRequestMessage(HttpMethod.Get, "/Account");
        foreach (var (name, value) in headers)
            request.Headers.TryAddWithoutValidation(name, value);
        return client.SendAsync(request);
    }

    private static string? SessionCookieOf(HttpResponseMessage response) =>
        response.Headers.TryGetValues("Set-Cookie", out var values)
            ? values.FirstOrDefault(v => v.StartsWith(SessionCookie, StringComparison.Ordinal))
            : null;

    private async Task<User?> StoredUser(string username)
    {
        using var scope = _factories[^1].Services.CreateScope();
        return await scope.ServiceProvider.GetRequiredService<AuthHocDbContext>().Users.SingleOrDefaultAsync(u => u.Username == username);
    }

    [Fact]
    public async Task Valid_leaf_in_header_signs_in_registers_and_sets_the_session_cookie()
    {
        var client = Client(autoRegister: true);
        using var leaf = TestCertificates.NewLeaf("header-active");

        var response = await Get(client, ("X-SSL-Client-Cert", TestCertificates.UrlEncodedPem(leaf)));

        response.StatusCode.Should().Be(HttpStatusCode.OK);
        var cookie = SessionCookieOf(response);
        cookie.Should().NotBeNull().And.Contain("samesite=lax").And.Contain("httponly");
        var user = await StoredUser("header-active");
        user.Should().NotBeNull();
        user!.Status.Should().Be(UserStatus.Active);

        // The cookie alone now authenticates; no certificate needed.
        var followUp = await Get(client, ("Cookie", cookie!.Split(';')[0]));
        followUp.StatusCode.Should().Be(HttpStatusCode.OK);
        SessionCookieOf(followUp).Should().BeNull();
    }

    [Fact]
    public async Task A_listed_email_domain_is_admitted_while_others_still_queue()
    {
        var client = Client(autoRegister: false, emailDomains: ["example.com"]);
        using var listed = TestCertificates.NewLeaf("header-listed", sanEmail: "listed@example.com");
        using var other = TestCertificates.NewLeaf("header-other", sanEmail: "other@elsewhere.test");

        (await Get(client, ("X-SSL-Client-Cert", TestCertificates.Pem(listed)))).StatusCode.Should().Be(HttpStatusCode.OK);
        // A different client: sharing the first one's session cookie would skip certificate handling entirely.
        using var otherClient = _factories[^1].CreateClient(new WebApplicationFactoryClientOptions { AllowAutoRedirect = false });
        (await Get(otherClient, ("X-SSL-Client-Cert", TestCertificates.Pem(other)))).StatusCode.Should().Be(HttpStatusCode.OK);

        (await StoredUser("header-listed"))!.Status.Should().Be(UserStatus.Active);
        (await StoredUser("header-other"))!.Status.Should().Be(UserStatus.PendingReview);
    }

    [Fact]
    public async Task Without_auto_register_the_user_is_pending_but_signed_in()
    {
        var client = Client(autoRegister: false);
        using var leaf = TestCertificates.NewLeaf("header-pending");

        var response = await Get(client, ("X-SSL-Client-Cert", TestCertificates.Pem(leaf)));

        response.StatusCode.Should().Be(HttpStatusCode.OK);
        SessionCookieOf(response).Should().NotBeNull();
        (await StoredUser("header-pending"))!.Status.Should().Be(UserStatus.PendingReview);
    }

    [Fact]
    public async Task No_headers_redirects_to_login()
    {
        var response = await Get(Client());

        response.StatusCode.Should().Be(HttpStatusCode.Redirect);
        response.Headers.Location!.PathAndQuery.Should().StartWith("/Login");
        SessionCookieOf(response).Should().BeNull();
    }

    [Fact]
    public async Task Leaf_from_an_untrusted_ca_is_not_authenticated()
    {
        using var leaf = TestCertificates.NewLeaf("header-mallory", TestCertificates.OtherCa);

        var response = await Get(Client(), ("X-SSL-Client-Cert", TestCertificates.Base64Der(leaf)));

        response.StatusCode.Should().Be(HttpStatusCode.Redirect);
        SessionCookieOf(response).Should().BeNull();
        (await StoredUser("header-mallory")).Should().BeNull();
    }

    [Fact]
    public async Task Garbage_certificate_header_is_not_authenticated()
    {
        var response = await Get(Client(), ("X-SSL-Client-Cert", "not-a-certificate"));

        response.StatusCode.Should().Be(HttpStatusCode.Redirect);
        SessionCookieOf(response).Should().BeNull();
    }

    [Fact]
    public async Task Subject_assertion_is_ignored_unless_trusted()
    {
        var response = await Get(Client(trustSubjectAssertion: false),
            ("X-SSL-Client-S-DN", "CN=header-asserted,O=Example"), ("X-SSL-Client-Verify", "SUCCESS"));

        response.StatusCode.Should().Be(HttpStatusCode.Redirect);
        (await StoredUser("header-asserted")).Should().BeNull();
    }

    [Fact]
    public async Task Trusted_subject_assertion_signs_in_when_verify_succeeded()
    {
        var client = Client(trustSubjectAssertion: true);

        var response = await Get(client, ("X-SSL-Client-S-DN", "CN=header-trusted,O=Example"), ("X-SSL-Client-Verify", "SUCCESS"));

        response.StatusCode.Should().Be(HttpStatusCode.OK);
        SessionCookieOf(response).Should().NotBeNull();
        var user = await StoredUser("header-trusted");
        user.Should().NotBeNull();
        user!.CertificateSubject.Should().Be("CN=header-trusted, O=Example");
        user.CertificateThumbprint.Should().BeNull();
    }

    [Fact]
    public async Task Trusted_subject_assertion_requires_the_verify_success_value()
    {
        var client = Client(trustSubjectAssertion: true);

        var response = await Get(client, ("X-SSL-Client-S-DN", "CN=header-unverified,O=Example"), ("X-SSL-Client-Verify", "FAILED:unable to verify"));

        response.StatusCode.Should().Be(HttpStatusCode.Redirect);
        (await StoredUser("header-unverified")).Should().BeNull();
    }

    public void Dispose()
    {
        foreach (var factory in _factories)
            factory.Dispose();
        File.Delete(_trustStore);
    }
}
