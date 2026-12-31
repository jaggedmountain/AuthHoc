using System.Net;
using System.Net.Http.Json;
using System.Text.RegularExpressions;
using AuthHoc.Authentication;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.Extensions.DependencyInjection;

namespace AuthHoc.Tests.Pages;

/// <summary>
/// Hosted under a sub-path (<c>PathBase=/auth</c>), every URL the app hands a browser has to carry the prefix:
/// anything else lands on whatever the proxy serves at the root.
/// </summary>
public class PathBaseTests
{
    private const string Base = "/auth";
    private const string Password = "correct horse battery staple";
    private const string TotpSecret = "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP";
    private static readonly Regex Token = new("name=\"__RequestVerificationToken\" type=\"hidden\" value=\"([^\"]+)\"");

    // Root-absolute URLs in markup, and in quoted strings inside inline scripts.
    private static readonly Regex RootUrl = new("""(?:(?:href|src|srcset|action)=|[(\s,])"(/[^"]*)["]""");

    private static AppFactory Factory() => new()
    {
        Settings =
        {
            ["PathBase"] = Base,
            ["Seed:Inline:Users:0:Username"] = "ann",
            ["Seed:Inline:Users:0:Password"] = Password,
            ["Seed:Inline:Users:0:Roles"] = "admin",
            ["Seed:Inline:Users:1:Username"] = "tom",
            ["Seed:Inline:Users:1:Password"] = Password,
            ["Seed:Inline:Users:1:Totp"] = TotpSecret,
        },
    };

    private static HttpClient Browser(AppFactory factory) =>
        factory.CreateClient(new WebApplicationFactoryClientOptions { AllowAutoRedirect = false, HandleCookies = true });

    private static async Task<HttpResponseMessage> PostForm(HttpClient browser, string path, Dictionary<string, string> fields)
    {
        fields["__RequestVerificationToken"] = Token.Match(await browser.GetStringAsync(path)).Groups[1].Value;
        return await browser.PostAsync(path, new FormUrlEncodedContent(fields));
    }

    private static Task<HttpResponseMessage> SignIn(HttpClient browser, string username) =>
        PostForm(browser, $"{Base}/Login", new() { ["Username"] = username, ["Password"] = Password });

    private static async Task AssertPrefixed(HttpClient browser, string path)
    {
        var response = await browser.GetAsync(Base + path);
        response.StatusCode.Should().Be(path == "/AccessDenied" ? HttpStatusCode.Forbidden : HttpStatusCode.OK, path);

        var urls = RootUrl.Matches(await response.Content.ReadAsStringAsync()).Select(m => m.Groups[1].Value).ToList();
        urls.Should().NotBeEmpty(path);
        urls.Where(u => u != Base && !u.StartsWith(Base + "/")).Should().BeEmpty($"{path} must not link outside {Base}");
    }

    [Theory]
    [InlineData("/")]
    [InlineData("/Login")]
    [InlineData("/Login/Pending")]
    [InlineData("/Register")]
    [InlineData("/Register?invite=abc")]
    [InlineData("/Register/Passkey?invite=abc")]
    [InlineData("/Setup?token=abc")]
    [InlineData("/Logout")]
    [InlineData("/Error?error=invalid_scope")]
    [InlineData("/AccessDenied")]
    public async Task Public_pages_link_under_the_path_base(string path)
    {
        using var factory = Factory();
        using var browser = Browser(factory);

        await AssertPrefixed(browser, path);
    }

    [Fact]
    public async Task Signed_in_pages_link_under_the_path_base()
    {
        using var factory = Factory();
        using var browser = Browser(factory);
        await SignIn(browser, "ann");

        foreach (var path in (string[])["/Device/Done", "/Logout", "/Account", "/Account/Totp", "/Account/Passkeys", "/Account/Claims",
                     "/Admin", "/Admin/Users", "/Admin/Clients", "/Admin/Resources", "/Admin/Grants", "/Admin/Sessions", "/Admin/Invitations"])
            await AssertPrefixed(browser, path);
    }

    [Fact]
    public async Task Sign_in_without_a_return_url_lands_on_the_account_page()
    {
        using var factory = Factory();
        using var browser = Browser(factory);

        var response = await SignIn(browser, "ann");

        response.Headers.Location!.OriginalString.Should().Be($"{Base}/Account");
    }

    [Fact]
    public async Task Totp_sign_in_completes()
    {
        using var factory = Factory();
        using var browser = Browser(factory);

        var password = await SignIn(browser, "tom");
        password.Headers.Location!.OriginalString.Should().Be($"{Base}/Login/Totp");

        // The challenge cookie only reaches this page when its path includes the prefix.
        var code = Totp.Compute(Base32.Decode(TotpSecret), DateTimeOffset.UtcNow);
        var response = await PostForm(browser, $"{Base}/Login/Totp", new() { ["Code"] = code });

        response.Headers.Location!.OriginalString.Should().Be($"{Base}/Account");
        (await browser.GetAsync($"{Base}/Account")).StatusCode.Should().Be(HttpStatusCode.OK);
    }

    [Fact]
    public async Task The_admin_api_locates_what_it_created_under_the_path_base()
    {
        using var factory = Factory();
        using var browser = Browser(factory);
        await SignIn(browser, "ann");

        var response = await browser.PostAsJsonAsync($"{Base}/api/admin/invitations", new { label = "x" });

        response.StatusCode.Should().Be(HttpStatusCode.Created);
        response.Headers.Location!.OriginalString.Should().StartWith($"{Base}/api/admin/invitations/");
    }

    [Fact]
    public async Task Ending_your_own_session_goes_to_the_login_page()
    {
        using var factory = Factory();
        using var browser = Browser(factory);
        await SignIn(browser, "ann");
        var sessions = await browser.GetStringAsync($"{Base}/Admin/Sessions");
        var id = Regex.Match(sessions, "name=\"id\" value=\"([^\"]+)\"").Groups[1].Value;
        id.Should().NotBeEmpty();

        var response = await PostForm(browser, $"{Base}/Admin/Sessions?handler=End", new() { ["id"] = id });

        response.Headers.Location!.OriginalString.Should().Be($"{Base}/Login");
    }
}
