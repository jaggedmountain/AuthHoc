using System.Net;
using System.Text.RegularExpressions;
using AuthHoc.Data;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using NSubstitute;
using SignInResult = AuthHoc.Abstractions.SignInResult;

namespace AuthHoc.Tests.Pages;

/// <summary>The /Admin pages and the session records behind them, through the real pipeline.</summary>
public class AdminPagesTests : IDisposable
{
    private static readonly Regex Token = new("name=\"__RequestVerificationToken\" type=\"hidden\" value=\"([^\"]+)\"");
    private const string Password = "pw";

    private readonly User _admin = Builders.AUser().WithId("u-admin").WithUsername("root").WithRoles("admin").Build();
    private readonly User _member = Builders.AUser().WithId("u-member").WithUsername("member").Build();
    private readonly AppFactory _factory;

    public AdminPagesTests()
    {
        var signIn = Substitute.For<IPasswordSignIn>();
        signIn.VerifyAsync("root", Password, Arg.Any<CancellationToken>()).Returns(new SignInResult(_admin, SignInStatus.Ok));
        signIn.VerifyAsync("member", Password, Arg.Any<CancellationToken>()).Returns(new SignInResult(_member, SignInStatus.Ok));
        _factory = new AppFactory { ConfigureServices = s => s.AddSingleton(signIn) };

        using var scope = _factory.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<AuthHocDbContext>();
        db.Users.AddRange(_admin, _member);
        db.Clients.Add(Builders.AClient().WithId("admin-view-client").Build());
        db.Resources.Add(Builders.AResource().WithId("admin-view-api").WithoutScopes().WithScope("admin-view.read", "role").Build());
        db.SaveChanges();
    }

    public void Dispose() => _factory.Dispose();

    private HttpClient Browser() =>
        _factory.CreateClient(new WebApplicationFactoryClientOptions { AllowAutoRedirect = false, HandleCookies = true });

    private static async Task<HttpResponseMessage> PostForm(HttpClient browser, string page, string? handler, Dictionary<string, string> fields)
    {
        var html = await browser.GetStringAsync(page);
        fields["__RequestVerificationToken"] = Token.Match(html).Groups[1].Value;
        return await browser.PostAsync(handler is null ? page : $"{page}?handler={handler}", new FormUrlEncodedContent(fields));
    }

    private async Task<HttpClient> SignedIn(string username)
    {
        var browser = Browser();
        browser.DefaultRequestHeaders.UserAgent.ParseAdd("AdminPagesTests/1.0");
        var response = await PostForm(browser, "/Login", null, new() { ["Username"] = username, ["Password"] = Password, ["ReturnUrl"] = "/Account" });
        response.StatusCode.Should().Be(HttpStatusCode.Redirect);
        return browser;
    }

    private T InDb<T>(Func<AuthHocDbContext, T> read)
    {
        using var scope = _factory.Services.CreateScope();
        return read(scope.ServiceProvider.GetRequiredService<AuthHocDbContext>());
    }

    // ---- sessions are recorded ----

    [Fact]
    public async Task Signing_in_records_a_session()
    {
        using var browser = await SignedIn("member");

        var session = InDb(db => db.Sessions.AsNoTracking().Single(s => s.UserId == "u-member"));
        session.Amr.Should().Be("pwd");
        session.EndedAt.Should().BeNull();
        session.UserAgent.Should().Contain("AdminPagesTests");
    }

    [Fact]
    public async Task Signing_out_ends_the_session_and_its_cookie_is_refused_afterwards()
    {
        using var browser = await SignedIn("member");
        var account = await browser.GetAsync("/Account");
        account.StatusCode.Should().Be(HttpStatusCode.OK);
        var replay = account.RequestMessage!.Headers.GetValues("Cookie").Single();

        // A separate client sending exactly that cookie — shown to work first, so the refusal below means something.
        using var stale = _factory.CreateClient(new WebApplicationFactoryClientOptions { AllowAutoRedirect = false, HandleCookies = false });
        async Task<HttpStatusCode> Replay()
        {
            using var request = new HttpRequestMessage(HttpMethod.Get, "/Account");
            request.Headers.Add("Cookie", replay);
            return (await stale.SendAsync(request)).StatusCode;
        }
        (await Replay()).Should().Be(HttpStatusCode.OK, "the replayed cookie is a working session before sign-out");

        (await PostForm(browser, "/Logout", null, [])).StatusCode.Should().Be(HttpStatusCode.Redirect);

        InDb(db => db.Sessions.AsNoTracking().Single(s => s.UserId == "u-member")).EndedAt.Should().NotBeNull();
        (await Replay()).Should().Be(HttpStatusCode.Redirect, "an ended session's cookie must not work");
    }

    // ---- who may see the pages ----

    [Fact]
    public async Task Anonymous_visitors_are_sent_to_sign_in()
    {
        using var browser = Browser();

        var response = await browser.GetAsync("/Admin");

        response.StatusCode.Should().Be(HttpStatusCode.Redirect);
        response.Headers.Location!.AbsolutePath.Should().Be("/Login");
    }

    [Fact]
    public async Task Signed_in_non_admins_are_denied()
    {
        using var browser = await SignedIn("member");

        var response = await browser.GetAsync("/Admin");

        response.Headers.Location!.AbsolutePath.Should().Be("/AccessDenied");
        (await browser.GetAsync(response.Headers.Location)).StatusCode.Should().Be(HttpStatusCode.Forbidden);
    }

    [Fact]
    public async Task Only_admins_get_the_header_link()
    {
        using var admin = await SignedIn("root");
        using var member = await SignedIn("member");

        (await admin.GetStringAsync("/Account")).Should().Contain("href=\"/Admin\"");
        (await member.GetStringAsync("/Account")).Should().NotContain("href=\"/Admin\"");
    }

    // ---- what admins see ----

    [Theory]
    [InlineData("/Admin", "Active sessions")]
    [InlineData("/Admin/Clients", "admin-view-client")]
    [InlineData("/Admin/Resources", "admin-view.read")]
    [InlineData("/Admin/Grants", "live")]
    [InlineData("/Admin/Sessions", ">you<")]
    [InlineData("/Admin/Invitations", "Generate invitation")]
    public async Task Admins_see_every_page(string page, string expected)
    {
        using var browser = await SignedIn("root");

        var response = await browser.GetAsync(page);

        response.StatusCode.Should().Be(HttpStatusCode.OK);
        (await response.Content.ReadAsStringAsync()).Should().Contain(expected);
    }

    [Fact]
    public async Task Generating_an_invitation_shows_the_token_once_and_stores_only_its_hash()
    {
        using var browser = await SignedIn("root");

        var response = await PostForm(browser, "/Admin/Invitations", "Generate",
            new() { ["Uses"] = "3", ["ExpiresInDays"] = "2", ["Label"] = "contractors" });

        var html = await response.Content.ReadAsStringAsync();
        var link = Regex.Match(html, @"/Register\?invite=([^<""\s]+)");
        link.Success.Should().BeTrue("the registration link is shown");
        var token = Uri.UnescapeDataString(link.Groups[1].Value);

        var stored = InDb(db => db.Invitations.AsNoTracking().Single(i => i.Label == "contractors"));
        stored.UsesTotal.Should().Be(3);
        stored.CreatedByUserId.Should().Be("u-admin");
        stored.TokenHash.Should().NotBe(token).And.Be(AuthHoc.Oidc.Extensions.StringHashing.Sha256Hex(token));
        (await browser.GetStringAsync("/Admin/Invitations")).Should().NotContain(token, "the token is shown once");
    }

    // ---- what admins can do ----

    private void AddGrant(string id, GrantKind kind, string? sessionId = null, string? chainId = null) =>
        InDb(db =>
        {
            db.Grants.Add(new Grant
            {
                Id = id, Kind = kind, ClientId = "admin-view-client", UserId = "u-member", SessionId = sessionId,
                ChainId = chainId, CreatedAt = DateTimeOffset.UtcNow, ExpiresAt = DateTimeOffset.UtcNow.AddDays(1),
            });
            return db.SaveChanges();
        });

    private DateTimeOffset? RevokedAt(string grantId) => InDb(db => db.Grants.AsNoTracking().Single(g => g.Id == grantId).RevokedAt);

    [Fact]
    public async Task Ending_a_session_refuses_its_cookie_and_revokes_its_grants()
    {
        using var member = await SignedIn("member");
        var sid = InDb(db => db.Sessions.AsNoTracking().Single(s => s.UserId == "u-member").Id);
        AddGrant("code-root", GrantKind.Code, sid);
        AddGrant("refresh-1", GrantKind.Refresh, sid, chainId: "code-root");
        AddGrant("other-session", GrantKind.Refresh, "some-other-session");
        using var admin = await SignedIn("root");

        var response = await PostForm(admin, "/Admin/Sessions", "End", new() { ["id"] = sid });

        response.Headers.Location!.OriginalString.Should().Be("/Admin/Sessions");
        (await admin.GetStringAsync("/Admin/Sessions")).Should().Contain("Session ended");
        (await member.GetAsync("/Account")).StatusCode.Should().Be(HttpStatusCode.Redirect, "the member's cookie is refused");
        RevokedAt("code-root").Should().NotBeNull();
        RevokedAt("refresh-1").Should().NotBeNull();
        RevokedAt("other-session").Should().BeNull("only that session's grants go");
    }

    [Fact]
    public async Task Revoking_a_refresh_token_takes_its_whole_chain()
    {
        AddGrant("chain-root", GrantKind.Code);
        AddGrant("chain-refresh", GrantKind.Refresh, chainId: "chain-root");
        AddGrant("unrelated", GrantKind.Refresh, chainId: "elsewhere");
        using var admin = await SignedIn("root");

        var response = await PostForm(admin, "/Admin/Grants", "Revoke", new() { ["id"] = "chain-refresh" });

        response.Headers.Location!.OriginalString.Should().Be("/Admin/Grants");
        RevokedAt("chain-refresh").Should().NotBeNull();
        RevokedAt("chain-root").Should().NotBeNull("access tokens name the root, so revoking it kills them");
        RevokedAt("unrelated").Should().BeNull();
    }

    [Fact]
    public async Task Members_cannot_use_the_actions()
    {
        AddGrant("guarded", GrantKind.Refresh);
        using var member = await SignedIn("member");
        var token = Token.Match(await member.GetStringAsync("/Account")).Groups[1].Value;

        var response = await member.PostAsync("/Admin/Grants?handler=Revoke",
            new FormUrlEncodedContent(new Dictionary<string, string> { ["id"] = "guarded", ["__RequestVerificationToken"] = token }));

        response.Headers.Location!.AbsolutePath.Should().Be("/AccessDenied");
        RevokedAt("guarded").Should().BeNull();
    }
}
