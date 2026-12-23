using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using System.Text.RegularExpressions;
using AuthHoc.Authentication.Invitations;
using AuthHoc.Data;
using AuthHoc.Pages.Register;
using AuthHoc.Tests.Authentication;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.Extensions.DependencyInjection;
using NSubstitute;

namespace AuthHoc.Tests.Pages;

/// <summary>
/// Registering with a passkey and no password, over the real pipeline: real handlers, antiforgery, sealed challenge
/// cookie and database, with a <see cref="VirtualAuthenticator"/> standing in for the browser's authenticator.
/// </summary>
public class PasskeyRegistrationFlowTests : IDisposable
{
    private static readonly Regex TokenPattern = new("name=\"__RequestVerificationToken\" type=\"hidden\" value=\"([^\"]+)\"", RegexOptions.Compiled);

    // The WebAuthn origin has to match what the test server reports, which is http://localhost.
    private const string RpId = "localhost";
    private const string Origin = "http://localhost";

    private readonly ISessionPrincipalFactory _principals = Substitute.For<ISessionPrincipalFactory>();
    private readonly AppFactory _factory;

    public PasskeyRegistrationFlowTests()
    {
        _principals.Create(Arg.Any<User>(), Arg.Any<IEnumerable<string>>(), Arg.Any<DateTimeOffset>(), Arg.Any<string>())
            .Returns(call => AuthenticatedRenderTests.Principal(
                call.Arg<User>(), call.Arg<IEnumerable<string>>(), call.Arg<DateTimeOffset>(), call.Arg<string>()));
        _factory = new AppFactory { ConfigureServices = s => s.AddSingleton(_principals) };
    }

    public void Dispose() => _factory.Dispose();

    private HttpClient NewClient() =>
        _factory.CreateClient(new WebApplicationFactoryClientOptions { AllowAutoRedirect = false });

    private static async Task<string> TokenAsync(HttpClient client, string path) =>
        TokenPattern.Match(await client.GetStringAsync(path)).Groups[1].Value;

    /// <summary>Posts JSON the way passkey.js does: body plus the antiforgery header.</summary>
    private static Task<HttpResponseMessage> PostJsonAsync(HttpClient client, string url, string token, object body)
    {
        var request = new HttpRequestMessage(HttpMethod.Post, url) { Content = JsonContent.Create(body) };
        request.Headers.Add("RequestVerificationToken", token);
        return client.SendAsync(request);
    }

    private async Task<string> InviteAsync()
    {
        using var scope = _factory.Services.CreateScope();
        var issued = scope.ServiceProvider.GetRequiredService<InvitationService>().Issue(1, null, null, null);
        await scope.ServiceProvider.GetRequiredService<AuthHocDbContext>().SaveChangesAsync();
        return issued.Token;
    }

    private T Query<T>(Func<AuthHocDbContext, T> query)
    {
        using var scope = _factory.Services.CreateScope();
        return query(scope.ServiceProvider.GetRequiredService<AuthHocDbContext>());
    }

    /// <summary>Runs both handlers. Returns the verify response, or the options response if that was refused.</summary>
    private static async Task<HttpResponseMessage> RegisterAsync(
        HttpClient client, VirtualAuthenticator authenticator, string username, string? invite = null, string origin = Origin)
    {
        var token = await TokenAsync(client, "/Register/Passkey");
        var options = await PostJsonAsync(client, "/Register/Passkey?handler=Options", token, new { username, invite });
        if (!options.IsSuccessStatusCode)
            return options;

        var challenge = (await options.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("challenge").GetString()!;
        return await PostJsonAsync(client, "/Register/Passkey?handler=Verify", token, new
        {
            invite,
            response = JsonDocument.Parse(authenticator.RegistrationJson(challenge, RpId, origin)).RootElement,
        });
    }

    private static async Task<string?> RedirectToAsync(HttpResponseMessage response) =>
        (await response.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("redirectTo").GetString();

    [Fact]
    public async Task Without_an_invitation_the_passwordless_account_joins_the_review_queue()
    {
        using var authenticator = VirtualAuthenticator.Es256();
        using var browser = NewClient();

        var response = await RegisterAsync(browser, authenticator, "dana");

        response.StatusCode.Should().Be(HttpStatusCode.OK, await response.Content.ReadAsStringAsync());
        (await RedirectToAsync(response)).Should().Be("/Login/Pending");
        response.Headers.TryGetValues("Set-Cookie", out var cookies);
        (cookies ?? []).Should().NotContain(c => c.StartsWith("AuthHoc.Session"), "a queued account gets no session");

        var user = Query(db => db.Users.Single(u => u.Username == "dana"));
        user.Status.Should().Be(UserStatus.PendingReview);
        user.PasswordHash.Should().BeNull();
        Query(db => db.PasskeyCredentials.Where(c => c.UserId == user.Id).Select(c => c.CredentialId).ToList())
            .Should().Equal(authenticator.CredentialIdBase64Url);
    }

    [Fact]
    public async Task With_an_invitation_the_account_is_signed_in_and_its_passkey_signs_in_again_later()
    {
        var invite = await InviteAsync();
        using var authenticator = VirtualAuthenticator.Es256();
        using (var browser = NewClient())
        {
            var response = await RegisterAsync(browser, authenticator, "erin", invite);

            response.StatusCode.Should().Be(HttpStatusCode.OK, await response.Content.ReadAsStringAsync());
            (await RedirectToAsync(response)).Should().Be("/Account");
            response.Headers.GetValues("Set-Cookie").Should().Contain(c => c.StartsWith("AuthHoc.Session"));
        }

        var user = Query(db => db.Users.Single(u => u.Username == "erin"));
        user.Status.Should().Be(UserStatus.Active);
        user.PasswordHash.Should().BeNull();
        Query(db => db.Invitations.Single().UsesRemaining).Should().Be(0);
        // The virtual authenticator verifies the user, so the session is multi-factor.
        _principals.Received(1).Create(
            Arg.Is<User>(u => u.Id == user.Id),
            Arg.Is<IEnumerable<string>>(a => a.Contains("swk") && a.Contains("mfa")),
            Arg.Any<DateTimeOffset>(), Arg.Any<string>());

        // The passkey's user handle is the account id chosen before the account existed.
        using var fresh = NewClient();
        var token = await TokenAsync(fresh, "/Login");
        var challenge = JsonDocument.Parse(await fresh.GetStringAsync("/Login/Passkey?handler=Options"))
            .RootElement.GetProperty("challenge").GetString()!;
        authenticator.SignCount = 1;
        var signIn = await PostJsonAsync(fresh, "/Login/Passkey?handler=Verify", token, new
        {
            returnUrl = "/Account",
            response = JsonDocument.Parse(authenticator.AssertionJson(challenge, RpId, Origin, user.Id)).RootElement,
        });
        signIn.StatusCode.Should().Be(HttpStatusCode.OK, await signIn.Content.ReadAsStringAsync());
    }

    [Fact]
    public async Task A_taken_username_is_refused_before_any_passkey_is_created()
    {
        using var authenticator = VirtualAuthenticator.Es256();
        using (var first = NewClient())
            (await RegisterAsync(first, authenticator, "frank")).StatusCode.Should().Be(HttpStatusCode.OK);

        using var second = NewClient();
        var token = await TokenAsync(second, "/Register/Passkey");
        var options = await PostJsonAsync(second, "/Register/Passkey?handler=Options", token, new { username = "FRANK" });

        options.StatusCode.Should().Be(HttpStatusCode.BadRequest);
        var body = await options.Content.ReadFromJsonAsync<JsonElement>();
        body.GetProperty("field").GetString().Should().Be("Username");
        body.GetProperty("error").GetString().Should().Be(RegisterModel.UsernameTaken);
        options.Headers.Contains("Set-Cookie").Should().BeFalse("no ceremony was started");
    }

    [Fact]
    public async Task A_passkey_that_does_not_verify_creates_nothing_and_spends_nothing()
    {
        var invite = await InviteAsync();
        using var authenticator = VirtualAuthenticator.Es256();
        using var browser = NewClient();

        var response = await RegisterAsync(browser, authenticator, "gail", invite, origin: "https://evil.example");

        response.StatusCode.Should().Be(HttpStatusCode.BadRequest);
        (await response.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("error").GetString()
            .Should().Be(RegisterPasskeyModel.RegistrationFailed);
        Query(db => db.Users.Any(u => u.Username == "gail")).Should().BeFalse();
        Query(db => db.Invitations.Single().UsesRemaining).Should().Be(1);
    }

    [Fact]
    public async Task A_sign_in_challenge_cannot_create_an_account()
    {
        using var authenticator = VirtualAuthenticator.Es256();
        using var browser = NewClient();
        var token = await TokenAsync(browser, "/Register/Passkey");
        var challenge = JsonDocument.Parse(await browser.GetStringAsync("/Login/Passkey?handler=Options"))
            .RootElement.GetProperty("challenge").GetString()!;

        var response = await PostJsonAsync(browser, "/Register/Passkey?handler=Verify", token, new
        {
            response = JsonDocument.Parse(authenticator.RegistrationJson(challenge, RpId, Origin)).RootElement,
        });

        response.StatusCode.Should().Be(HttpStatusCode.BadRequest);
        Query(db => db.Users.Count()).Should().Be(0);
    }

    [Fact]
    public async Task Registration_offers_the_passkey_route_and_hides_it_when_passkeys_are_off()
    {
        using (var browser = NewClient())
            (await browser.GetStringAsync("/Register")).Should().Contain("/Register/Passkey");

        using var off = new AppFactory { Settings = { ["Authentication:Passkey:Enabled"] = "false" } };
        var client = off.CreateClient(new WebApplicationFactoryClientOptions { AllowAutoRedirect = false });
        (await client.GetAsync("/Register/Passkey")).StatusCode.Should().Be(HttpStatusCode.NotFound);
        (await client.GetStringAsync("/Register")).Should().NotContain("/Register/Passkey");
    }
}
