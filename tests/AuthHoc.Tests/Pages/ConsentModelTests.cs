using AuthHoc.Data;
using AuthHoc.Pages.Consent;
using AuthHoc.Pages.Shared;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using NSubstitute;

namespace AuthHoc.Tests.Pages;

public class ConsentModelTests
{
    private readonly IConsentStore _consent = Substitute.For<IConsentStore>();
    private readonly AuthHocDbContext _db = DbContextFactory.Create();

    private ConsentModel Model(string? returnUrl, string clientId = "spa", string scope = "openid profile")
    {
        var model = new ConsentModel(_db, _consent) { ReturnUrl = returnUrl, ClientId = clientId, Scope = scope };
        PageTest.Host(model, PageTest.SignedIn(sub: "u1"));
        return model;
    }

    [Fact]
    public async Task Allow_grants_consent_with_exact_arguments_and_returns_to_return_url()
    {
        var model = Model("/oidc/authorize?client_id=spa&scope=openid%20profile&state=s");

        var result = await model.OnPostAllowAsync(CancellationToken.None);

        await _consent.Received(1).GrantConsentAsync("u1", "spa", "openid profile", Arg.Any<CancellationToken>());
        result.Should().BeOfType<LocalRedirectResult>().Which.Url.Should().Be("/oidc/authorize?client_id=spa&scope=openid%20profile&state=s");
    }

    [Fact]
    public async Task Allow_normalizes_scope_whitespace()
    {
        var model = Model("/oidc/authorize", scope: "  openid   profile openid ");

        await model.OnPostAllowAsync(CancellationToken.None);

        await _consent.Received(1).GrantConsentAsync("u1", "spa", "openid profile", Arg.Any<CancellationToken>());
    }

    [Fact]
    public async Task Allow_with_non_local_return_url_falls_back_to_account()
    {
        var model = Model("https://evil.example/cb");

        var result = await model.OnPostAllowAsync(CancellationToken.None);

        result.Should().BeOfType<LocalRedirectResult>().Which.Url.Should().Be(LocalReturnUrl.DefaultAfterSignIn);
    }

    [Fact]
    public async Task Allow_without_client_id_is_a_bad_request_and_grants_nothing()
    {
        var model = Model("/oidc/authorize", clientId: "");

        var result = await model.OnPostAllowAsync(CancellationToken.None);

        result.Should().BeOfType<BadRequestResult>();
        await _consent.DidNotReceiveWithAnyArgs().GrantConsentAsync(default!, default!, default!, default);
    }

    [Fact]
    public async Task Deny_does_not_grant_and_appends_the_denied_marker()
    {
        var model = Model("/oidc/authorize?client_id=spa&state=s");

        var result = model.OnPostDeny();

        await _consent.DidNotReceiveWithAnyArgs().GrantConsentAsync(default!, default!, default!, default);
        result.Should().BeOfType<LocalRedirectResult>().Which.Url.Should().Be("/oidc/authorize?client_id=spa&state=s&authhoc_consent=denied");
    }

    [Fact]
    public void Deny_on_a_return_url_without_query_adds_one()
    {
        var model = Model("/oidc/authorize");

        model.OnPostDeny().Should().BeOfType<LocalRedirectResult>().Which.Url.Should().Be("/oidc/authorize?authhoc_consent=denied");
    }

    [Fact]
    public void Deny_with_non_local_return_url_goes_to_account_without_the_marker()
    {
        var model = Model("https://evil.example/cb");

        model.OnPostDeny().Should().BeOfType<LocalRedirectResult>().Which.Url.Should().Be(LocalReturnUrl.DefaultAfterSignIn);
    }

    [Fact]
    public async Task Get_shows_client_name_and_scope_descriptions_from_resources()
    {
        _db.Clients.Add(Builders.AClient().WithId("spa").Build());
        _db.Resources.Add(Builders.AResource().WithId("api").WithoutScopes().WithScope("api.read", "role", "Read your things").WithScope("api.write").Build());
        await _db.SaveChangesAsync();
        var model = Model("/oidc/authorize", scope: "openid api.read api.write custom");

        var result = await model.OnGetAsync(CancellationToken.None);

        result.Should().BeOfType<PageResult>();
        model.ClientName.Should().Be("Client One");
        model.Scopes.Select(s => (s.Name, s.Description)).Should().Equal(
            ("openid", "Sign you in and know your unique user ID"),
            ("api.read", "Read your things"),
            ("api.write", "Access API (api.write)"),
            ("custom", "custom"));
    }

    [Fact]
    public async Task Get_for_unknown_or_disabled_client_redirects_to_error()
    {
        _db.Clients.Add(Builders.AClient().WithId("off").Disabled().Build());
        await _db.SaveChangesAsync();

        var unknown = Model("/oidc/authorize", clientId: "nope");
        (await unknown.OnGetAsync(CancellationToken.None)).Should().BeOfType<RedirectToPageResult>().Which.PageName.Should().Be("/Error");

        var disabled = Model("/oidc/authorize", clientId: "off");
        (await disabled.OnGetAsync(CancellationToken.None)).Should().BeOfType<RedirectToPageResult>().Which.PageName.Should().Be("/Error");
    }

    [Fact]
    public async Task Get_drops_a_non_local_return_url()
    {
        _db.Clients.Add(Builders.AClient().WithId("spa").Build());
        await _db.SaveChangesAsync();
        var model = Model("https://evil.example");

        await model.OnGetAsync(CancellationToken.None);

        model.ReturnUrl.Should().BeNull();
    }
}
