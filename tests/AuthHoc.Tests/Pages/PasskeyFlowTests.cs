using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using System.Text.RegularExpressions;
using AuthHoc.Authentication.Passkey;
using AuthHoc.Data;
using AuthHoc.Tests.Authentication;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.Extensions.DependencyInjection;
using NSubstitute;
using SignInResult = AuthHoc.Abstractions.SignInResult;

namespace AuthHoc.Tests.Pages;

/// <summary>
/// Registration and sign-in over the real pipeline: real handlers, real antiforgery, real sealed challenge cookie,
/// real session cookie — with a <see cref="VirtualAuthenticator"/> standing in for the browser's authenticator.
/// </summary>
public class PasskeyFlowTests : IAsyncLifetime
{
    private static readonly Regex TokenPattern = new("name=\"__RequestVerificationToken\" type=\"hidden\" value=\"([^\"]+)\"", RegexOptions.Compiled);

    private readonly string _userId = Guid.NewGuid().ToString("n");
    private readonly IPasswordSignIn _signIn = Substitute.For<IPasswordSignIn>();
    private readonly ISessionPrincipalFactory _principals = Substitute.For<ISessionPrincipalFactory>();
    private User _alice = null!;
    private AppFactory _factory = null!;

    // The WebAuthn origin has to match what the test server reports, which is http://localhost.
    private const string RpId = "localhost";
    private const string Origin = "http://localhost";

    public async Task InitializeAsync()
    {
        _alice = Builders.AUser().WithId(_userId).WithUsername("alice").Build();
        _signIn.VerifyAsync("alice", "correct horse", Arg.Any<CancellationToken>())
            .Returns(new SignInResult(_alice, SignInStatus.Ok));
        _principals.Create(Arg.Any<User>(), Arg.Any<IEnumerable<string>>(), Arg.Any<DateTimeOffset>(), Arg.Any<string>())
            .Returns(call => AuthenticatedRenderTests.Principal(
                call.Arg<User>(), call.Arg<IEnumerable<string>>(), call.Arg<DateTimeOffset>(), call.Arg<string>()));

        _factory = new AppFactory
        {
            ConfigureServices = s =>
            {
                s.AddSingleton(_signIn);
                s.AddSingleton(_principals);
            },
        };

        using var scope = _factory.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<AuthHocDbContext>();
        db.Users.Add(_alice);
        await db.SaveChangesAsync();
    }

    public Task DisposeAsync()
    {
        _factory.Dispose();
        return Task.CompletedTask;
    }

    private HttpClient NewClient() =>
        _factory.CreateClient(new WebApplicationFactoryClientOptions { AllowAutoRedirect = false });

    private static async Task<string> TokenAsync(HttpClient client, string path) =>
        TokenPattern.Match(await client.GetStringAsync(path)).Groups[1].Value;

    private static async Task SignInWithPasswordAsync(HttpClient client)
    {
        var token = await TokenAsync(client, "/Login");
        var response = await client.PostAsync("/Login", new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["__RequestVerificationToken"] = token,
            ["Username"] = "alice",
            ["Password"] = "correct horse",
            ["ReturnUrl"] = "/Account",
        }));
        response.StatusCode.Should().Be(HttpStatusCode.Redirect);
    }

    /// <summary>Posts a ceremony result the way passkey.js does: JSON body plus the antiforgery header.</summary>
    private static Task<HttpResponseMessage> PostCeremonyAsync(HttpClient client, string url, string token, object body)
    {
        var request = new HttpRequestMessage(HttpMethod.Post, url) { Content = JsonContent.Create(body) };
        request.Headers.Add("RequestVerificationToken", token);
        return client.SendAsync(request);
    }

    private static async Task RegisterAsync(HttpClient client, VirtualAuthenticator authenticator, string? label = null)
    {
        var token = await TokenAsync(client, "/Account/Passkeys");
        var options = JsonDocument.Parse(await client.GetStringAsync("/Account/Passkeys?handler=Options")).RootElement;
        var challenge = options.GetProperty("challenge").GetString()!;

        var response = await PostCeremonyAsync(client, "/Account/Passkeys?handler=Verify", token, new
        {
            label,
            response = JsonDocument.Parse(authenticator.RegistrationJson(challenge, RpId, Origin)).RootElement,
        });

        response.StatusCode.Should().Be(HttpStatusCode.OK, await response.Content.ReadAsStringAsync());
    }

    [Fact]
    public async Task A_user_registers_a_passkey_then_signs_in_with_it_in_a_fresh_browser()
    {
        using var authenticator = VirtualAuthenticator.Es256();

        // Enrol while signed in with a password.
        using (var browser = NewClient())
        {
            await SignInWithPasswordAsync(browser);
            await RegisterAsync(browser, authenticator, "Work laptop");
            (await browser.GetStringAsync("/Account/Passkeys")).Should().Contain("Work laptop");
        }

        // A brand-new client: no session, no password, just the passkey.
        using var fresh = NewClient();
        var token = await TokenAsync(fresh, "/Login");
        var options = JsonDocument.Parse(await fresh.GetStringAsync("/Login/Passkey?handler=Options")).RootElement;
        var challenge = options.GetProperty("challenge").GetString()!;
        authenticator.SignCount = 1;

        var verify = await PostCeremonyAsync(fresh, "/Login/Passkey?handler=Verify", token, new
        {
            returnUrl = "/Account",
            response = JsonDocument.Parse(authenticator.AssertionJson(challenge, RpId, Origin, _userId)).RootElement,
        });

        verify.StatusCode.Should().Be(HttpStatusCode.OK, await verify.Content.ReadAsStringAsync());
        (await verify.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("redirectTo").GetString().Should().Be("/Account");
        verify.Headers.GetValues("Set-Cookie").Should().Contain(c => c.StartsWith("AuthHoc.Session"));

        // The session it minted really works.
        (await fresh.GetAsync("/Account")).StatusCode.Should().Be(HttpStatusCode.OK);
    }

    [Fact]
    public async Task Sign_in_records_that_the_authenticator_verified_the_user()
    {
        using var authenticator = VirtualAuthenticator.Es256();
        using (var browser = NewClient())
        {
            await SignInWithPasswordAsync(browser);
            await RegisterAsync(browser, authenticator);
        }

        using var fresh = NewClient();
        var token = await TokenAsync(fresh, "/Login");
        var challenge = JsonDocument.Parse(await fresh.GetStringAsync("/Login/Passkey?handler=Options"))
            .RootElement.GetProperty("challenge").GetString()!;

        await PostCeremonyAsync(fresh, "/Login/Passkey?handler=Verify", token, new
        {
            returnUrl = "/Account",
            response = JsonDocument.Parse(authenticator.AssertionJson(challenge, RpId, Origin, _userId)).RootElement,
        });

        // The virtual authenticator sets UV, so the principal should carry the RFC 8176 trio.
        _principals.Received(1).Create(
            Arg.Is<User>(u => u.Id == _userId),
            Arg.Is<IEnumerable<string>>(a => a.Contains("swk") && a.Contains("user") && a.Contains("mfa")),
            Arg.Any<DateTimeOffset>(),
            Arg.Any<string>());
    }

    [Fact]
    public async Task A_challenge_is_good_for_exactly_one_attempt()
    {
        using var authenticator = VirtualAuthenticator.Es256();
        using (var browser = NewClient())
        {
            await SignInWithPasswordAsync(browser);
            await RegisterAsync(browser, authenticator);
        }

        using var fresh = NewClient();
        var token = await TokenAsync(fresh, "/Login");
        var challenge = JsonDocument.Parse(await fresh.GetStringAsync("/Login/Passkey?handler=Options"))
            .RootElement.GetProperty("challenge").GetString()!;
        var body = new
        {
            returnUrl = "/Account",
            response = JsonDocument.Parse(authenticator.AssertionJson(challenge, RpId, Origin, _userId)).RootElement,
        };

        (await PostCeremonyAsync(fresh, "/Login/Passkey?handler=Verify", token, body)).StatusCode
            .Should().Be(HttpStatusCode.OK);

        // Replaying the very same response is refused: consuming the challenge cleared the cookie.
        using var replay = NewClient();
        var replayToken = await TokenAsync(replay, "/Login");
        _ = await replay.GetStringAsync("/Login/Passkey?handler=Options");
        (await PostCeremonyAsync(replay, "/Login/Passkey?handler=Verify", replayToken, body)).StatusCode
            .Should().Be(HttpStatusCode.BadRequest);
    }

    [Fact]
    public async Task Signing_in_without_a_challenge_is_refused()
    {
        using var authenticator = VirtualAuthenticator.Es256();
        using var client = NewClient();
        var token = await TokenAsync(client, "/Login");

        // No ?handler=Options call, so there is no sealed cookie to consume.
        var response = await PostCeremonyAsync(client, "/Login/Passkey?handler=Verify", token, new
        {
            returnUrl = "/Account",
            response = JsonDocument.Parse(authenticator.AssertionJson("made-up-challenge", RpId, Origin, _userId)).RootElement,
        });

        response.StatusCode.Should().Be(HttpStatusCode.BadRequest);
    }

    [Fact]
    public async Task Ceremony_posts_without_an_antiforgery_token_are_refused()
    {
        using var client = NewClient();
        var response = await client.PostAsync("/Login/Passkey?handler=Verify", JsonContent.Create(new { }));

        response.StatusCode.Should().Be(HttpStatusCode.BadRequest);
    }

    [Fact]
    public async Task Registration_needs_a_session()
    {
        using var anonymous = NewClient();

        var response = await anonymous.GetAsync("/Account/Passkeys?handler=Options");

        response.StatusCode.Should().Be(HttpStatusCode.Redirect);
        response.Headers.Location!.AbsolutePath.Should().Be("/Login");
    }

    [Fact]
    public async Task A_registration_challenge_issued_to_one_account_cannot_be_spent_by_another()
    {
        using var authenticator = VirtualAuthenticator.Es256();
        using var browser = NewClient();
        await SignInWithPasswordAsync(browser);

        var token = await TokenAsync(browser, "/Account/Passkeys");
        var challenge = JsonDocument.Parse(await browser.GetStringAsync("/Account/Passkeys?handler=Options"))
            .RootElement.GetProperty("challenge").GetString()!;

        // Sign in as somebody else, carrying the first account's challenge cookie over.
        var bob = Builders.AUser().WithId(Guid.NewGuid().ToString("n")).WithUsername("bob").Build();
        using (var scope = _factory.Services.CreateScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<AuthHocDbContext>();
            db.Users.Add(bob);
            await db.SaveChangesAsync();
        }
        _signIn.VerifyAsync("bob", "correct horse", Arg.Any<CancellationToken>()).Returns(new SignInResult(bob, SignInStatus.Ok));

        var bobToken = await TokenAsync(browser, "/Login");
        await browser.PostAsync("/Login", new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["__RequestVerificationToken"] = bobToken,
            ["Username"] = "bob",
            ["Password"] = "correct horse",
            ["ReturnUrl"] = "/Account",
        }));

        var response = await PostCeremonyAsync(browser, "/Account/Passkeys?handler=Verify", token, new
        {
            label = "stolen",
            response = JsonDocument.Parse(authenticator.RegistrationJson(challenge, RpId, Origin)).RootElement,
        });

        response.StatusCode.Should().Be(HttpStatusCode.BadRequest);
        using var check = _factory.Services.CreateScope();
        check.ServiceProvider.GetRequiredService<AuthHocDbContext>().PasskeyCredentials.Should().BeEmpty();
    }

    [Fact]
    public async Task A_removed_passkey_no_longer_signs_anyone_in()
    {
        using var authenticator = VirtualAuthenticator.Es256();
        using var browser = NewClient();
        await SignInWithPasswordAsync(browser);
        await RegisterAsync(browser, authenticator);

        var page = await browser.GetStringAsync("/Account/Passkeys");
        var id = Regex.Match(page, @"name=""id"" value=""([^""]+)""").Groups[1].Value;
        var token = TokenPattern.Match(page).Groups[1].Value;

        var removed = await browser.PostAsync("/Account/Passkeys?handler=Remove", new FormUrlEncodedContent(
            new Dictionary<string, string> { ["__RequestVerificationToken"] = token, ["id"] = id }));
        removed.StatusCode.Should().Be(HttpStatusCode.Redirect);

        using var fresh = NewClient();
        var loginToken = await TokenAsync(fresh, "/Login");
        var challenge = JsonDocument.Parse(await fresh.GetStringAsync("/Login/Passkey?handler=Options"))
            .RootElement.GetProperty("challenge").GetString()!;

        var verify = await PostCeremonyAsync(fresh, "/Login/Passkey?handler=Verify", loginToken, new
        {
            returnUrl = "/Account",
            response = JsonDocument.Parse(authenticator.AssertionJson(challenge, RpId, Origin, _userId)).RootElement,
        });

        verify.StatusCode.Should().Be(HttpStatusCode.BadRequest);
    }

    [Fact]
    public async Task The_login_page_offers_the_passkey_button()
    {
        using var client = NewClient();

        var page = await client.GetStringAsync("/Login");

        page.Should().Contain("Sign in with a passkey").And.Contain("/js/passkey.js");
    }
}
