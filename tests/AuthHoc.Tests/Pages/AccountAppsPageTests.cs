using System.Net;
using System.Text.RegularExpressions;
using AuthHoc.Data;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using NSubstitute;
using SignInResult = AuthHoc.Abstractions.SignInResult;

namespace AuthHoc.Tests.Pages;

/// <summary>/Account/Apps and the shared account header, through the real pipeline.</summary>
public class AccountAppsPageTests : IDisposable
{
    private static readonly Regex Token = new("name=\"__RequestVerificationToken\" type=\"hidden\" value=\"([^\"]+)\"");
    private const string Password = "pw";

    private readonly User _me = Builders.AUser().WithId("u-me").WithUsername("me").Build();
    private readonly AppFactory _factory;

    public AccountAppsPageTests()
    {
        var signIn = Substitute.For<IPasswordSignIn>();
        signIn.VerifyAsync("me", Password, Arg.Any<CancellationToken>()).Returns(new SignInResult(_me, SignInStatus.Ok));
        _factory = new AppFactory { ConfigureServices = s => s.AddSingleton(signIn) };

        var now = DateTimeOffset.UtcNow;
        using var scope = _factory.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<AuthHocDbContext>();
        db.Users.Add(_me);
        var notes = Builders.AClient().WithId("notes").Build();
        notes.Name = "Notes app";
        var photos = Builders.AClient().WithId("photos").Build();
        photos.Name = "Photos";
        db.Clients.AddRange(notes, photos);
        db.Grants.AddRange(
            new Grant { Id = "consent-notes", Kind = GrantKind.Consent, ClientId = "notes", UserId = "u-me", Scope = "openid offline_access", CreatedAt = now.AddDays(-2), ExpiresAt = now.AddDays(28) },
            new Grant { Id = "code-notes", Kind = GrantKind.Code, ClientId = "notes", UserId = "u-me", ConsumedAt = now.AddDays(-2), CreatedAt = now.AddDays(-2), ExpiresAt = now.AddDays(1) },
            new Grant { Id = "refresh-notes", Kind = GrantKind.Refresh, ClientId = "notes", UserId = "u-me", ChainId = "code-notes", Scope = "openid offline_access", CreatedAt = now.AddHours(-1), ExpiresAt = now.AddDays(10) },
            new Grant { Id = "consent-photos", Kind = GrantKind.Consent, ClientId = "photos", UserId = "u-me", Scope = "openid", CreatedAt = now.AddDays(-5), ExpiresAt = now.AddDays(25) },
            new Grant { Id = "expired", Kind = GrantKind.Consent, ClientId = "photos", UserId = "u-me", Scope = "openid", CreatedAt = now.AddDays(-60), ExpiresAt = now.AddDays(-30) },
            new Grant { Id = "someone-else", Kind = GrantKind.Consent, ClientId = "notes", UserId = "u-other", Scope = "openid", CreatedAt = now, ExpiresAt = now.AddDays(30) });
        db.SaveChanges();
    }

    public void Dispose() => _factory.Dispose();

    private async Task<HttpClient> SignedIn()
    {
        var browser = _factory.CreateClient(new WebApplicationFactoryClientOptions { AllowAutoRedirect = false, HandleCookies = true });
        (await Post(browser, "/Login", null, new() { ["Username"] = "me", ["Password"] = Password, ["ReturnUrl"] = "/Account" }))
            .StatusCode.Should().Be(HttpStatusCode.Redirect);
        return browser;
    }

    private static async Task<HttpResponseMessage> Post(HttpClient browser, string page, string? handler, Dictionary<string, string> fields)
    {
        fields["__RequestVerificationToken"] = Token.Match(await browser.GetStringAsync(page)).Groups[1].Value;
        return await browser.PostAsync(handler is null ? page : $"{page}?handler={handler}", new FormUrlEncodedContent(fields));
    }

    private Grant Grant(string id)
    {
        using var scope = _factory.Services.CreateScope();
        return scope.ServiceProvider.GetRequiredService<AuthHocDbContext>().Grants.AsNoTracking().Single(g => g.Id == id);
    }

    [Fact]
    public async Task Lists_the_apps_with_access_and_what_they_were_allowed()
    {
        using var me = await SignedIn();

        var html = await me.GetStringAsync("/Account/Apps");

        html.Should().Contain("Notes app").And.Contain("Photos").And.Contain("stays signed in");
        html.Should().Contain("Stay connected and refresh access without asking you again");
        (await me.GetStringAsync("/Account")).Should().Contain("href=\"/Account/Apps\"");
    }

    [Fact]
    public async Task Revoking_ends_the_consent_and_the_refresh_chain_and_nothing_else()
    {
        using var me = await SignedIn();

        var response = await Post(me, "/Account/Apps", "Revoke", new() { ["clientId"] = "notes" });

        response.StatusCode.Should().Be(HttpStatusCode.Redirect);
        Grant("consent-notes").RevokedAt.Should().NotBeNull();
        Grant("refresh-notes").RevokedAt.Should().NotBeNull();
        Grant("code-notes").RevokedAt.Should().NotBeNull("the chain's root goes too, so its access tokens are refused");
        Grant("consent-photos").RevokedAt.Should().BeNull();
        Grant("someone-else").RevokedAt.Should().BeNull();

        var after = await me.GetStringAsync("/Account/Apps");
        after.Should().Contain("Access for Notes app revoked").And.NotContain("stays signed in");
    }

    [Theory]
    [InlineData("/Account/Passkeys", "Passkeys")]
    [InlineData("/Account/Totp", "Two-factor authentication")]
    [InlineData("/Account/Claims", "Claims")]
    [InlineData("/Account/Apps", "Connected apps")]
    public async Task Every_account_page_has_the_logo_and_a_breadcrumb_home(string page, string crumb)
    {
        using var me = await SignedIn();

        var html = await me.GetStringAsync(page);

        html.Should().Contain("authhoc-lockup-stacked-light.svg");
        html.Should().Contain("aria-label=\"Breadcrumb\"").And.Contain($"aria-current=\"page\" class=\"text-neutral-700 dark:text-neutral-300\">{crumb}<");
        html.Should().Contain("max-w-xl");
    }
}
