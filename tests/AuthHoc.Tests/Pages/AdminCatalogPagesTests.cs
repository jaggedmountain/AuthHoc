using System.Net;
using System.Text.RegularExpressions;
using AuthHoc.Data;
using AuthHoc.Oidc.Extensions;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using NSubstitute;
using SignInResult = AuthHoc.Abstractions.SignInResult;

namespace AuthHoc.Tests.Pages;

/// <summary>/Admin/Client/{id?} and /Admin/Resource/{id?} — creating and editing through the real pipeline.</summary>
public class AdminCatalogPagesTests : IDisposable
{
    private static readonly Regex Token = new("name=\"__RequestVerificationToken\" type=\"hidden\" value=\"([^\"]+)\"");
    private const string Password = "pw";

    private readonly User _admin = Builders.AUser().WithId("u-admin").WithUsername("root").WithRoles("admin").Build();
    private readonly AppFactory _factory;

    public AdminCatalogPagesTests()
    {
        var signIn = Substitute.For<IPasswordSignIn>();
        signIn.VerifyAsync("root", Password, Arg.Any<CancellationToken>()).Returns(new SignInResult(_admin, SignInStatus.Ok));
        _factory = new AppFactory { ConfigureServices = s => s.AddSingleton(signIn) };

        Seed(db =>
        {
            db.Users.Add(_admin);
            var seeded = Builders.AClient().WithId("seeded").Build();
            seeded.SeedManaged = true;
            db.Clients.Add(seeded);
            db.Clients.Add(Builders.AClient().WithId("editable").Build());
        });
    }

    public void Dispose() => _factory.Dispose();

    private void Seed(Action<AuthHocDbContext> seed)
    {
        using var scope = _factory.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<AuthHocDbContext>();
        seed(db);
        db.SaveChanges();
    }

    private T InDb<T>(Func<AuthHocDbContext, T> read)
    {
        using var scope = _factory.Services.CreateScope();
        return read(scope.ServiceProvider.GetRequiredService<AuthHocDbContext>());
    }

    private async Task<HttpClient> SignedIn()
    {
        var browser = _factory.CreateClient(new WebApplicationFactoryClientOptions { AllowAutoRedirect = false, HandleCookies = true });
        (await Post(browser, "/Login", null, [("Username", "root"), ("Password", Password), ("ReturnUrl", "/Account")]))
            .StatusCode.Should().Be(HttpStatusCode.Redirect);
        return browser;
    }

    /// <summary>Form fields as pairs, since a checkbox group repeats its name.</summary>
    private static async Task<HttpResponseMessage> Post(HttpClient browser, string page, string? handler, List<(string, string)> fields)
    {
        var html = await browser.GetStringAsync(page);
        fields.Add(("__RequestVerificationToken", Token.Match(html).Groups[1].Value));
        var content = new FormUrlEncodedContent(fields.Select(f => new KeyValuePair<string, string>(f.Item1, f.Item2)));
        return await browser.PostAsync(handler is null ? page : $"{page}?handler={handler}", content);
    }

    // ---- clients ----

    [Fact]
    public async Task A_client_is_created_from_the_form_with_defaults_for_what_was_left_empty()
    {
        using var admin = await SignedIn();

        var response = await Post(admin, "/Admin/Client", "Save",
        [
            ("Form.Id", "web-app"), ("Form.Name", "Web app"), ("Form.Enabled", "true"), ("Form.RequirePkce", "true"),
            ("Form.AllowedGrants", "authorization_code"), ("Form.AllowedGrants", "refresh_token"),
            ("Form.AllowedScopes", "openid  profile"),
            ("Form.RedirectUris", "https://app.example/cb\r\n\r\nhttps://app.example/cb2 "),
            ("Form.FrontchannelLogoutUri", "https://app.example/fc"), ("Form.BackchannelLogoutUri", ""),
            ("Form.Durations.AccessToken", "15m"),
        ]);

        response.Headers.Location!.OriginalString.Should().Be("/Admin/Client/web-app");
        var client = InDb(db => db.Clients.AsNoTracking().Single(c => c.Id == "web-app"));
        client.Name.Should().Be("Web app");
        client.AllowedGrants.Should().Be("authorization_code refresh_token");
        client.AllowedScopes.Should().Be("openid profile");
        client.RedirectUris.Should().Equal("https://app.example/cb", "https://app.example/cb2");
        client.FrontchannelLogoutUri.Should().Be("https://app.example/fc");
        client.BackchannelLogoutUri.Should().BeNull();
        client.Durations.AccessToken.Should().Be("15m");
        client.Durations.Code.Should().Be(new ClientDurations().Code);
        client.SkipConsent.Should().BeFalse("an unchecked box posts nothing");
        (await admin.GetStringAsync("/Admin/Client/web-app")).Should().Contain("Client created.");
    }

    [Fact]
    public async Task Invalid_settings_are_refused_beside_their_fields()
    {
        using var admin = await SignedIn();

        var response = await Post(admin, "/Admin/Client", "Save",
        [
            ("Form.Id", "bad"), ("Form.RedirectUris", "/relative"), ("Form.BackchannelLogoutUri", "ftp://x.example/bc"),
            ("Form.Durations.Code", "soon"),
        ]);

        var html = await response.Content.ReadAsStringAsync();
        html.Should().Contain("is not an absolute URI").And.Contain("is not an absolute http or https URI").And.Contain("is not a positive duration");
        InDb(db => db.Clients.Any(c => c.Id == "bad")).Should().BeFalse();
    }

    [Fact]
    public async Task Editing_replaces_the_settings_and_secrets_are_shown_once_then_deletable()
    {
        using var admin = await SignedIn();
        const string page = "/Admin/Client/editable";

        (await Post(admin, page, "Save", [("Form.Name", "Renamed"), ("Form.Enabled", "false"), ("Form.AllowedGrants", "client_credentials")]))
            .StatusCode.Should().Be(HttpStatusCode.Redirect);
        var edited = InDb(db => db.Clients.AsNoTracking().Single(c => c.Id == "editable"));
        edited.Name.Should().Be("Renamed");
        edited.Enabled.Should().BeFalse();
        edited.AllowedGrants.Should().Be("client_credentials");

        var issued = await Post(admin, page, "CreateSecret", [("SecretDescription", "prod"), ("SecretExpiresInDays", "30")]);
        var html = await issued.Content.ReadAsStringAsync();
        var plaintext = Regex.Match(html, "select-all\">([^<]+)<").Groups[1].Value;
        plaintext.Should().NotBeEmpty();
        var stored = InDb(db => db.Clients.AsNoTracking().Single(c => c.Id == "editable").Secrets.Single());
        stored.Value.Should().Be(plaintext.Sha256Hex());
        stored.Description.Should().Be("prod");
        (await admin.GetStringAsync(page)).Should().NotContain(plaintext);

        (await Post(admin, page, "DeleteSecret", [("index", "0")])).StatusCode.Should().Be(HttpStatusCode.Redirect);
        InDb(db => db.Clients.AsNoTracking().Single(c => c.Id == "editable").Secrets).Should().BeEmpty();
    }

    [Fact]
    public async Task A_seed_managed_client_is_read_only()
    {
        using var admin = await SignedIn();

        var page = await admin.GetStringAsync("/Admin/Client/seeded");
        page.Should().Contain("declared in the seed configuration").And.Contain("<fieldset disabled=\"disabled\"").And.NotContain("?handler=Delete");

        var forced = await Post(admin, "/Admin/Client/seeded", "Save", [("Form.Name", "Hijacked")]);
        (await forced.Content.ReadAsStringAsync()).Should().Contain("which owns it");
        InDb(db => db.Clients.AsNoTracking().Single(c => c.Id == "seeded").Name).Should().NotBe("Hijacked");
    }

    [Fact]
    public async Task Deleting_a_client_returns_to_the_list()
    {
        using var admin = await SignedIn();

        var response = await Post(admin, "/Admin/Client/editable", "Delete", []);

        response.Headers.Location!.OriginalString.Should().Be("/Admin/Clients");
        InDb(db => db.Clients.Any(c => c.Id == "editable")).Should().BeFalse();
        var list = await admin.GetStringAsync("/Admin/Clients");
        list.Should().Contain("Deleted client editable.").And.Contain("href=\"/Admin/Client/seeded\"");
    }

    // ---- resources ----

    [Fact]
    public async Task A_resource_is_created_ignoring_empty_rows_and_edited_by_clearing_one()
    {
        using var admin = await SignedIn();

        var created = await Post(admin, "/Admin/Resource", "Save",
        [
            ("Form.Id", "orders-api"), ("Form.Name", "Orders"),
            ("Form.Scopes[0].Name", "orders.read"), ("Form.Scopes[0].ClaimTypes", "role  tenant"), ("Form.Scopes[0].Description", "Read orders"),
            ("Form.Scopes[1].Name", ""), ("Form.Scopes[1].ClaimTypes", ""), ("Form.Scopes[1].Description", ""),
            ("Form.Scopes[2].Name", "orders.write"),
        ]);

        created.Headers.Location!.OriginalString.Should().Be("/Admin/Resource/orders-api");
        var resource = InDb(db => db.Resources.AsNoTracking().Single(r => r.Id == "orders-api"));
        resource.Scopes.Select(s => s.Name).Should().Equal("orders.read", "orders.write");
        resource.Scopes[0].ClaimTypes.Should().Be("role tenant");

        (await Post(admin, "/Admin/Resource/orders-api", "Save",
            [("Form.Name", "Orders"), ("Form.Scopes[0].Name", ""), ("Form.Scopes[1].Name", "orders.write")]))
            .StatusCode.Should().Be(HttpStatusCode.Redirect);
        InDb(db => db.Resources.AsNoTracking().Single(r => r.Id == "orders-api").Scopes.Select(s => s.Name).ToList())
            .Should().Equal("orders.write");
    }

    [Fact]
    public async Task A_duplicate_scope_is_refused_and_a_resource_can_be_deleted()
    {
        Seed(db => db.Resources.Add(Builders.AResource().WithId("dup-api").Build()));
        using var admin = await SignedIn();

        var refused = await Post(admin, "/Admin/Resource/dup-api", "Save", [("Form.Scopes[0].Name", "x"), ("Form.Scopes[1].Name", "x")]);
        (await refused.Content.ReadAsStringAsync()).Should().Contain("Scope 2: scope &#x27;x&#x27; is listed more than once.");

        (await Post(admin, "/Admin/Resource/dup-api", "Delete", [])).Headers.Location!.OriginalString.Should().Be("/Admin/Resources");
        InDb(db => db.Resources.Any(r => r.Id == "dup-api")).Should().BeFalse();
    }

    [Fact]
    public async Task Unknown_ids_are_not_found()
    {
        using var admin = await SignedIn();

        (await admin.GetAsync("/Admin/Client/nope")).StatusCode.Should().Be(HttpStatusCode.NotFound);
        (await admin.GetAsync("/Admin/Resource/nope")).StatusCode.Should().Be(HttpStatusCode.NotFound);
    }
}
