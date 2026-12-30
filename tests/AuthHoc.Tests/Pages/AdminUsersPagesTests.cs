using System.Net;
using System.Text.RegularExpressions;
using AuthHoc.Data;
using AuthHoc.Oidc.Extensions;
using AuthHoc.Pages.Admin;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using NSubstitute;
using SignInResult = AuthHoc.Abstractions.SignInResult;

namespace AuthHoc.Tests.Pages;

/// <summary>/Admin/Users and /Admin/User/{id}, through the real pipeline and signed in as an administrator.</summary>
public class AdminUsersPagesTests : IDisposable
{
    private static readonly Regex Token = new("name=\"__RequestVerificationToken\" type=\"hidden\" value=\"([^\"]+)\"");
    private static readonly Regex SetupUrl = new(@"http://localhost/Setup\?token=([A-Za-z0-9_\-%]+)");
    private const string Password = "pw";

    private readonly User _admin = Builders.AUser().WithId("u-admin").WithUsername("root").WithRoles("admin").Build();
    private readonly User _member = Builders.AUser().WithId("u-member").WithUsername("member").Build();
    private readonly AppFactory _factory;

    public AdminUsersPagesTests()
    {
        var signIn = Substitute.For<IPasswordSignIn>();
        signIn.VerifyAsync("root", Password, Arg.Any<CancellationToken>()).Returns(new SignInResult(_admin, SignInStatus.Ok));
        signIn.VerifyAsync("member", Password, Arg.Any<CancellationToken>()).Returns(new SignInResult(_member, SignInStatus.Ok));
        _factory = new AppFactory { ConfigureServices = s => s.AddSingleton(signIn) };

        using var scope = _factory.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<AuthHocDbContext>();
        db.Users.AddRange(_admin, _member);
        db.SaveChanges();
    }

    public void Dispose() => _factory.Dispose();

    private async Task<HttpClient> SignedIn(string username = "root")
    {
        var browser = _factory.CreateClient(new WebApplicationFactoryClientOptions { AllowAutoRedirect = false, HandleCookies = true });
        var response = await PostForm(browser, "/Login", null, new() { ["Username"] = username, ["Password"] = Password, ["ReturnUrl"] = "/Account" });
        response.StatusCode.Should().Be(HttpStatusCode.Redirect);
        return browser;
    }

    private static async Task<HttpResponseMessage> PostForm(HttpClient browser, string page, string? handler, Dictionary<string, string> fields)
    {
        var html = await browser.GetStringAsync(page);
        fields["__RequestVerificationToken"] = Token.Match(html).Groups[1].Value;
        return await browser.PostAsync(handler is null ? page : $"{page}?handler={handler}", new FormUrlEncodedContent(fields));
    }

    private T InDb<T>(Func<AuthHocDbContext, T> read)
    {
        using var scope = _factory.Services.CreateScope();
        return read(scope.ServiceProvider.GetRequiredService<AuthHocDbContext>());
    }

    private void Seed(Action<AuthHocDbContext> seed)
    {
        using var scope = _factory.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<AuthHocDbContext>();
        seed(db);
        db.SaveChanges();
    }

    // ---- browsing ----

    [Fact]
    public async Task The_list_shows_accounts_and_filters_by_name_and_status()
    {
        Seed(db => db.Users.Add(Builders.AUser().WithId("u-queued").WithUsername("queued-one").Build()));
        Seed(db => db.Users.Single(u => u.Id == "u-queued").Status = UserStatus.PendingReview);
        using var admin = await SignedIn();

        var all = await admin.GetStringAsync("/Admin/Users");
        all.Should().Contain("href=\"/Admin/User/u-member\"").And.Contain("queued-one").And.Contain("3 user(s)");

        (await admin.GetStringAsync("/Admin/Users?q=MEM")).Should().Contain(">member<").And.NotContain("queued-one");
        (await admin.GetStringAsync("/Admin/Users?status=PendingReview")).Should().Contain("queued-one").And.NotContain(">member<");
    }

    [Fact]
    public async Task Non_admins_cannot_reach_either_page()
    {
        using var member = await SignedIn("member");

        (await member.GetAsync("/Admin/Users")).Headers.Location!.AbsolutePath.Should().Be("/AccessDenied");
        (await member.GetAsync("/Admin/User/u-member")).Headers.Location!.AbsolutePath.Should().Be("/AccessDenied");
    }

    // ---- creating ----

    [Fact]
    public async Task Creating_a_passwordless_user_shows_its_setup_link_once()
    {
        using var admin = await SignedIn();

        var response = await PostForm(admin, "/Admin/Users", "Create", new()
        {
            ["Create.Username"] = "newbie", ["Create.Roles"] = "editor", ["Create.Status"] = "Active", ["Create.SendSetupLink"] = "true",
        });

        response.StatusCode.Should().Be(HttpStatusCode.OK);
        var html = await response.Content.ReadAsStringAsync();
        var token = Uri.UnescapeDataString(SetupUrl.Match(html).Groups[1].Value);
        token.Should().NotBeEmpty();

        var user = InDb(db => db.Users.AsNoTracking().Single(u => u.Username == "newbie"));
        user.PasswordHash.Should().BeNull();
        user.Roles.Should().Be("editor");
        InDb(db => db.UserTokens.Single(t => t.UserId == user.Id).TokenHash).Should().Be(token.Sha256Hex());

        // The account's page knows a link is outstanding but cannot show it again.
        var detail = await admin.GetStringAsync($"/Admin/User/{user.Id}");
        detail.Should().Contain("Unused link outstanding").And.NotContain(token);
    }

    [Fact]
    public async Task A_taken_username_is_refused_on_the_form()
    {
        using var admin = await SignedIn();

        var response = await PostForm(admin, "/Admin/Users", "Create", new() { ["Create.Username"] = "MEMBER", ["Create.Status"] = "Active" });

        (await response.Content.ReadAsStringAsync()).Should().Contain("already exists");
        InDb(db => db.Users.Count()).Should().Be(2);
    }

    [Fact]
    public async Task A_too_short_password_is_refused_beside_its_field()
    {
        using var admin = await SignedIn();

        var response = await PostForm(admin, "/Admin/Users", "Create", new()
        {
            ["Create.Username"] = "shorty", ["Create.Password"] = "x", ["Create.Status"] = "Active",
        });

        (await response.Content.ReadAsStringAsync()).Should().Contain("password must be at least");
        InDb(db => db.Users.Any(u => u.Username == "shorty")).Should().BeFalse();
    }

    // ---- managing ----

    [Fact]
    public async Task Status_roles_password_and_totp_are_managed_from_the_account_page()
    {
        Seed(db =>
        {
            var m = db.Users.Single(u => u.Id == "u-member");
            m.TotpEnabled = true;
            m.TotpSecretProtected = "sealed";
        });
        using var admin = await SignedIn();
        const string page = "/Admin/User/u-member";

        (await PostForm(admin, page, "Save", new() { ["Status"] = "Disabled", ["Roles"] = "auditor  editor" }))
            .StatusCode.Should().Be(HttpStatusCode.Redirect);
        (await PostForm(admin, page, "Password", new() { ["Password"] = "a-long-enough-password" }))
            .StatusCode.Should().Be(HttpStatusCode.Redirect);
        (await PostForm(admin, page, "ClearTotp", []))
            .StatusCode.Should().Be(HttpStatusCode.Redirect);

        var user = InDb(db => db.Users.AsNoTracking().Single(u => u.Id == "u-member"));
        user.Status.Should().Be(UserStatus.Disabled);
        user.Roles.Should().Be("auditor editor");
        user.PasswordHash.Should().NotBeNull();
        user.TotpEnabled.Should().BeFalse();
        user.TotpSecretProtected.Should().BeNull();
        (await admin.GetStringAsync(page)).Should().Contain("TOTP removed");
    }

    [Fact]
    public async Task A_setup_link_is_issued_shown_once_and_withdrawn()
    {
        using var admin = await SignedIn();
        const string page = "/Admin/User/u-member";

        var issued = await PostForm(admin, page, "SetupLink", new() { ["ExpiresInHours"] = "2" });
        var html = await issued.Content.ReadAsStringAsync();
        SetupUrl.IsMatch(html).Should().BeTrue(html);
        var stored = InDb(db => db.UserTokens.AsNoTracking().Single());
        stored.ExpiresAt.Should().BeCloseTo(stored.CreatedAt.AddHours(2), TimeSpan.FromSeconds(5));

        (await PostForm(admin, page, "RevokeSetupLink", [])).StatusCode.Should().Be(HttpStatusCode.Redirect);
        InDb(db => db.UserTokens.Count()).Should().Be(0);
    }

    [Fact]
    public async Task A_lost_passkey_is_removed()
    {
        Seed(db => db.PasskeyCredentials.Add(new PasskeyCredential
        {
            Id = "pk1", UserId = "u-member", CredentialId = "cred", PublicKeyCose = [1], Label = "Old phone",
        }));
        using var admin = await SignedIn();

        (await admin.GetStringAsync("/Admin/User/u-member")).Should().Contain("Old phone");
        (await PostForm(admin, "/Admin/User/u-member", "RemovePasskey", new() { ["passkeyId"] = "pk1" }))
            .StatusCode.Should().Be(HttpStatusCode.Redirect);

        InDb(db => db.PasskeyCredentials.Count()).Should().Be(0);
    }

    [Fact]
    public async Task Deleting_takes_the_account_away_and_returns_to_the_list()
    {
        using var admin = await SignedIn();

        var response = await PostForm(admin, "/Admin/User/u-member", "Delete", []);

        response.Headers.Location!.OriginalString.Should().Be("/Admin/Users");
        InDb(db => db.Users.Any(u => u.Id == "u-member")).Should().BeFalse();
        (await admin.GetStringAsync("/Admin/Users")).Should().Contain("Deleted member.");
    }

    [Fact]
    public async Task An_admin_cannot_disable_demote_or_delete_themselves()
    {
        using var admin = await SignedIn();
        const string page = "/Admin/User/u-admin";

        (await admin.GetStringAsync(page)).Should().NotContain("?handler=Delete");
        var disable = await PostForm(admin, page, "Save", new() { ["Status"] = "Disabled", ["Roles"] = "admin" });
        var demote = await PostForm(admin, page, "Save", new() { ["Status"] = "Active", ["Roles"] = "" });
        var delete = await PostForm(admin, page, "Delete", []);

        foreach (var response in new[] { disable, demote, delete })
            (await response.Content.ReadAsStringAsync()).Should().Contain(WebUtility.HtmlEncode(AdminUserModel.NotYourself));
        var self = InDb(db => db.Users.AsNoTracking().Single(u => u.Id == "u-admin"));
        self.Status.Should().Be(UserStatus.Active);
        self.Roles.Should().Be("admin");
    }

    [Fact]
    public async Task A_hostile_username_never_reaches_script()
    {
        Seed(db => db.Users.Add(Builders.AUser().WithId("u-evil").WithUsername("x');alert(1);//<b>").Build()));
        using var admin = await SignedIn();

        var html = await admin.GetStringAsync("/Admin/User/u-evil");

        html.Should().Contain("onsubmit=\"return confirm(this.dataset.confirm)\"");
        html.Should().NotContain("x');alert(1)").And.NotContain("<b>");
    }

    [Fact]
    public async Task An_unknown_account_is_not_found()
    {
        using var admin = await SignedIn();

        (await admin.GetAsync("/Admin/User/nobody")).StatusCode.Should().Be(HttpStatusCode.NotFound);
    }
}
