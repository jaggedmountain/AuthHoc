using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using System.Text.RegularExpressions;
using AuthHoc.Authentication.UserTokens;
using AuthHoc.Data;
using AuthHoc.Pages.Setup;
using AuthHoc.Tests.Authentication;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.Extensions.DependencyInjection;
using NSubstitute;

namespace AuthHoc.Tests.Pages;

/// <summary>
/// An admin-issued setup link registering a passkey for an existing account, over the real pipeline, with a
/// <see cref="VirtualAuthenticator"/> standing in for the browser's authenticator.
/// </summary>
public class PasskeySetupFlowTests : IDisposable
{
    private static readonly Regex TokenPattern = new("name=\"__RequestVerificationToken\" type=\"hidden\" value=\"([^\"]+)\"", RegexOptions.Compiled);

    private const string RpId = "localhost";
    private const string Origin = "http://localhost";

    private readonly ISessionPrincipalFactory _principals = Substitute.For<ISessionPrincipalFactory>();
    private readonly AppFactory _factory;

    public PasskeySetupFlowTests()
    {
        _principals.Create(Arg.Any<User>(), Arg.Any<IEnumerable<string>>(), Arg.Any<DateTimeOffset>(), Arg.Any<string>())
            .Returns(call => AuthenticatedRenderTests.Principal(
                call.Arg<User>(), call.Arg<IEnumerable<string>>(), call.Arg<DateTimeOffset>(), call.Arg<string>()));
        _factory = new AppFactory { ConfigureServices = s => s.AddSingleton(_principals) };
    }

    public void Dispose() => _factory.Dispose();

    private HttpClient NewClient() =>
        _factory.CreateClient(new WebApplicationFactoryClientOptions { AllowAutoRedirect = false });

    private static Task<HttpResponseMessage> PostJsonAsync(HttpClient client, string url, string antiforgery, object body)
    {
        var request = new HttpRequestMessage(HttpMethod.Post, url) { Content = JsonContent.Create(body) };
        request.Headers.Add("RequestVerificationToken", antiforgery);
        return client.SendAsync(request);
    }

    private T Query<T>(Func<AuthHocDbContext, T> query)
    {
        using var scope = _factory.Services.CreateScope();
        return query(scope.ServiceProvider.GetRequiredService<AuthHocDbContext>());
    }

    private async Task<string> AccountWithLinkAsync(string id, string username, UserStatus status = UserStatus.Active, TimeSpan? lifetime = null)
    {
        using var scope = _factory.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<AuthHocDbContext>();
        db.Users.Add(new User { Id = id, Username = username, Status = status });
        var issued = await scope.ServiceProvider.GetRequiredService<UserTokenService>()
            .IssueAsync(id, UserTokenPurpose.PasskeySetup, DateTimeOffset.UtcNow + (lifetime ?? TimeSpan.FromHours(1)), null, default);
        await db.SaveChangesAsync();
        return issued.Token;
    }

    private static async Task<(string Page, string Antiforgery)> OpenAsync(HttpClient client, string token)
    {
        var page = await client.GetStringAsync($"/Setup?token={Uri.EscapeDataString(token)}");
        return (page, TokenPattern.Match(page).Groups[1].Value);
    }

    /// <summary>Opens the link and runs both handlers. Returns the verify response, or the options response if refused.</summary>
    private static async Task<HttpResponseMessage> SetUpAsync(
        HttpClient client, VirtualAuthenticator authenticator, string token, string? verifyToken = null, string origin = Origin)
    {
        var (_, antiforgery) = await OpenAsync(client, token);
        var options = await PostJsonAsync(client, "/Setup?handler=Options", antiforgery, new { token });
        if (!options.IsSuccessStatusCode)
            return options;

        var challenge = (await options.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("challenge").GetString()!;
        return await PostJsonAsync(client, "/Setup?handler=Verify", antiforgery, new
        {
            token = verifyToken ?? token,
            label = "Phone",
            response = JsonDocument.Parse(authenticator.RegistrationJson(challenge, RpId, origin)).RootElement,
        });
    }

    private static async Task<JsonElement> BodyAsync(HttpResponseMessage response) =>
        await response.Content.ReadFromJsonAsync<JsonElement>();

    [Fact]
    public async Task A_passwordless_account_gets_its_passkey_is_signed_in_and_the_link_dies()
    {
        var token = await AccountWithLinkAsync("u1", "jo");
        using var authenticator = VirtualAuthenticator.Es256();
        using var browser = NewClient();

        (await OpenAsync(browser, token)).Page.Should().Contain("jo");
        var response = await SetUpAsync(browser, authenticator, token);

        response.StatusCode.Should().Be(HttpStatusCode.OK, await response.Content.ReadAsStringAsync());
        (await BodyAsync(response)).GetProperty("redirectTo").GetString().Should().Be("/Account");
        response.Headers.GetValues("Set-Cookie").Should().Contain(c => c.StartsWith("AuthHoc.Session"));
        _principals.Received(1).Create(
            Arg.Is<User>(u => u.Id == "u1"),
            Arg.Is<IEnumerable<string>>(a => a.Contains("swk") && a.Contains("mfa")),
            Arg.Any<DateTimeOffset>(), Arg.Any<string>());

        Query(db => db.PasskeyCredentials.Where(c => c.UserId == "u1").Select(c => c.Label).ToList()).Should().Equal("Phone");
        Query(db => db.UserTokens.Single().ConsumedAt).Should().NotBeNull();

        // Spent: the page says so, and the handlers refuse it.
        using var again = NewClient();
        (await OpenAsync(again, token)).Page
            .Should().Contain(WebUtility.HtmlEncode(SetupModel.LinkInvalid)).And.NotContain("jo</strong>");
        // A dead link's page has no form to take an antiforgery token from; any page's will do.
        var antiforgery = TokenPattern.Match(await again.GetStringAsync("/Login")).Groups[1].Value;
        var options = await PostJsonAsync(again, "/Setup?handler=Options", antiforgery, new { token });
        options.StatusCode.Should().Be(HttpStatusCode.BadRequest);
        (await BodyAsync(options)).GetProperty("error").GetString().Should().Be(SetupModel.LinkInvalid);
    }

    [Fact]
    public async Task A_passkey_that_does_not_verify_leaves_the_link_usable()
    {
        var token = await AccountWithLinkAsync("u1", "jo");
        using var authenticator = VirtualAuthenticator.Es256();
        using var browser = NewClient();

        var failed = await SetUpAsync(browser, authenticator, token, origin: "https://evil.example");

        failed.StatusCode.Should().Be(HttpStatusCode.BadRequest);
        (await BodyAsync(failed)).GetProperty("error").GetString().Should().Be(SetupModel.RegistrationFailed);
        Query(db => db.PasskeyCredentials.Count()).Should().Be(0);
        Query(db => db.UserTokens.Single().ConsumedAt).Should().BeNull();

        (await SetUpAsync(browser, authenticator, token)).StatusCode.Should().Be(HttpStatusCode.OK);
    }

    [Fact]
    public async Task An_expired_link_does_nothing()
    {
        var token = await AccountWithLinkAsync("u1", "jo", lifetime: TimeSpan.FromSeconds(-1));
        using var authenticator = VirtualAuthenticator.Es256();
        using var browser = NewClient();

        (await OpenAsync(browser, token)).Page.Should().Contain(WebUtility.HtmlEncode(SetupModel.LinkInvalid));
        (await SetUpAsync(browser, authenticator, token)).StatusCode.Should().Be(HttpStatusCode.BadRequest);
        Query(db => db.PasskeyCredentials.Count()).Should().Be(0);
    }

    [Fact]
    public async Task A_ceremony_begun_with_one_link_cannot_be_finished_with_another()
    {
        var mine = await AccountWithLinkAsync("u1", "jo");
        var theirs = await AccountWithLinkAsync("u2", "kim");
        using var authenticator = VirtualAuthenticator.Es256();
        using var browser = NewClient();

        var response = await SetUpAsync(browser, authenticator, mine, verifyToken: theirs);

        response.StatusCode.Should().Be(HttpStatusCode.BadRequest);
        Query(db => db.PasskeyCredentials.Count()).Should().Be(0);
        Query(db => db.UserTokens.Count(t => t.ConsumedAt != null)).Should().Be(0);
    }

    [Fact]
    public async Task An_account_awaiting_review_gets_its_passkey_but_no_session()
    {
        var token = await AccountWithLinkAsync("u1", "jo", UserStatus.PendingReview);
        using var authenticator = VirtualAuthenticator.Es256();
        using var browser = NewClient();

        var response = await SetUpAsync(browser, authenticator, token);

        response.StatusCode.Should().Be(HttpStatusCode.OK, await response.Content.ReadAsStringAsync());
        (await BodyAsync(response)).GetProperty("redirectTo").GetString().Should().Be("/Login/Pending");
        response.Headers.TryGetValues("Set-Cookie", out var cookies);
        (cookies ?? []).Should().NotContain(c => c.StartsWith("AuthHoc.Session"));
        Query(db => db.PasskeyCredentials.Count(c => c.UserId == "u1")).Should().Be(1);
    }

    [Fact]
    public async Task With_passkeys_off_the_page_is_not_there()
    {
        using var off = new AppFactory { Settings = { ["Authentication:Passkey:Enabled"] = "false" } };
        var client = off.CreateClient(new WebApplicationFactoryClientOptions { AllowAutoRedirect = false });

        (await client.GetAsync("/Setup?token=anything")).StatusCode.Should().Be(HttpStatusCode.NotFound);
    }
}
