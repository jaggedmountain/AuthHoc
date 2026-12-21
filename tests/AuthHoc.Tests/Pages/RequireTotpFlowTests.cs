using System.Net;
using System.Text.RegularExpressions;
using AuthHoc.Authentication;
using AuthHoc.Data;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.Extensions.DependencyInjection;
using NSubstitute;
using SignInResult = AuthHoc.Abstractions.SignInResult;

namespace AuthHoc.Tests.Pages;

/// <summary><c>Authentication:RequireTotp</c> through the real pipeline: forms, cookies, the session validator.</summary>
public class RequireTotpFlowTests
{
    private static readonly Regex Token = new("name=\"__RequestVerificationToken\" type=\"hidden\" value=\"([^\"]+)\"");
    private static readonly Regex Secret = new("name=\"Secret\" value=\"([A-Z2-7]+)\"");
    private const string Password = "correct horse battery staple";

    private static AppFactory Factory(Action<IServiceCollection>? services = null) => new()
    {
        Settings = { ["Authentication:RequireTotp"] = "true" },
        ConfigureServices = services,
    };

    private static HttpClient Browser(AppFactory factory) =>
        factory.CreateClient(new WebApplicationFactoryClientOptions { AllowAutoRedirect = false, HandleCookies = true });

    private static async Task<HttpResponseMessage> PostForm(HttpClient browser, string path, Dictionary<string, string> fields)
    {
        var page = await browser.GetStringAsync(path);
        fields["__RequestVerificationToken"] = Token.Match(page).Groups[1].Value;
        return await browser.PostAsync(path, new FormUrlEncodedContent(fields));
    }

    private static async Task AddUserAsync(AppFactory factory, string username, string id)
    {
        using var scope = factory.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<AuthHocDbContext>();
        var user = Builders.AUser().WithId(id).WithUsername(username).Build();
        user.PasswordHash = scope.ServiceProvider.GetRequiredService<IPasswordHasher<User>>().HashPassword(user, Password);
        db.Users.Add(user);
        await db.SaveChangesAsync();
    }

    [Fact]
    public void Passkeys_must_verify_the_user()
    {
        using var factory = Factory();

        factory.Services.GetRequiredService<PasskeyOptions>().RequireUserVerification.Should().BeTrue();
    }

    [Fact]
    public async Task A_user_without_totp_enrols_during_sign_in_then_has_a_two_factor_session()
    {
        using var factory = Factory();
        await AddUserAsync(factory, "bob", "u-bob");
        using var browser = Browser(factory);

        var signIn = await PostForm(browser, "/Login", new() { ["Username"] = "bob", ["Password"] = Password, ["ReturnUrl"] = "/Account" });

        signIn.Headers.Location!.OriginalString.Should().Be("/Login/TotpSetup");
        (await browser.GetAsync("/Account")).StatusCode.Should().Be(HttpStatusCode.Redirect, "no session until enrollment is done");

        var setup = await browser.GetStringAsync("/Login/TotpSetup");
        var secret = Secret.Match(setup).Groups[1].Value;
        var code = Totp.Compute(Base32.Decode(secret), DateTimeOffset.UtcNow);
        var confirmed = await browser.PostAsync("/Login/TotpSetup?handler=Confirm", new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["__RequestVerificationToken"] = Token.Match(setup).Groups[1].Value,
            ["Secret"] = secret,
            ["Code"] = code,
        }));

        confirmed.Headers.Location!.OriginalString.Should().Be("/Account");
        (await browser.GetAsync("/Account")).StatusCode.Should().Be(HttpStatusCode.OK);
        using var scope = factory.Services.CreateScope();
        scope.ServiceProvider.GetRequiredService<AuthHocDbContext>().Users.Single(u => u.Id == "u-bob").TotpEnabled.Should().BeTrue();
    }

    [Fact]
    public async Task A_single_factor_session_is_rejected_once_totp_is_required()
    {
        // Stands in for a session signed in before RequireTotp was switched on: password only.
        var alice = Builders.AUser().WithId("u-alice").WithUsername("alice").Build();
        var signIn = Substitute.For<IPasswordSignIn>();
        signIn.VerifyAsync("alice", Password, Arg.Any<CancellationToken>()).Returns(new SignInResult(alice, SignInStatus.Ok));
        using var factory = Factory(s => s.AddSingleton(signIn));
        using (var scope = factory.Services.CreateScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<AuthHocDbContext>();
            db.Users.Add(alice);
            await db.SaveChangesAsync();
        }
        using var browser = Browser(factory);

        var response = await PostForm(browser, "/Login", new() { ["Username"] = "alice", ["Password"] = Password, ["ReturnUrl"] = "/Account" });
        response.Headers.Location!.OriginalString.Should().Be("/Account", "the session was minted");

        var account = await browser.GetAsync("/Account");

        account.StatusCode.Should().Be(HttpStatusCode.Redirect);
        account.Headers.Location!.AbsolutePath.Should().Be("/Login");
    }
}
