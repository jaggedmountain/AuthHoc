using System.Net;
using AuthHoc.Data;
using AuthHoc.Oidc.Extensions;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.AspNetCore.WebUtilities;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Time.Testing;

namespace AuthHoc.Tests.Oidc.Authorize;

public class AuthorizeEndpointTests : IDisposable
{
    private const string Challenge = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
    private const string RedirectUri = "https://client.example/cb";

    private readonly FakeTimeProvider _time = FakeTime.At();
    private readonly AppFactory _factory;
    private readonly HttpClient _http;
    private readonly string _clientId = "spa-" + Guid.NewGuid().ToString("n")[..8];

    public AuthorizeEndpointTests()
    {
        _factory = new AppFactory
        {
            ConfigureServices = s =>
            {
                s.AddTestScheme(AuthHocSchemes.Cookie);
                s.AddSingleton<TimeProvider>(_time);
            },
        };
        _http = _factory.CreateClient(new WebApplicationFactoryClientOptions { AllowAutoRedirect = false });
    }

    public void Dispose()
    {
        _http.Dispose();
        _factory.Dispose();
    }

    /// <summary>Seeds the client and the session user "alice" — Authorize re-checks the user's status on every request.</summary>
    private async Task SeedClientAsync(bool skipConsent, UserStatus userStatus = UserStatus.Active)
    {
        using var scope = _factory.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<AuthHocDbContext>();
        var client = Builders.AClient().WithId(_clientId).WithRedirect(RedirectUri).Build();
        client.SkipConsent = skipConsent;
        db.Clients.Add(client);
        db.Users.Add(Builders.AUser().WithId("alice").WithStatus(userStatus).Build());
        await db.SaveChangesAsync();
    }

    private string AuthorizeUrl(Dictionary<string, string?>? overrides = null)
    {
        var p = new Dictionary<string, string?>
        {
            ["client_id"] = _clientId,
            ["response_type"] = "code",
            ["redirect_uri"] = RedirectUri,
            ["scope"] = "openid profile",
            ["state"] = "xyz",
            ["code_challenge"] = Challenge,
            ["code_challenge_method"] = "S256",
        };
        foreach (var (k, v) in overrides ?? [])
            p[k] = v;
        return QueryHelpers.AddQueryString("/oidc/authorize", p.Where(kv => kv.Value is not null));
    }

    private static string SessionHeader(DateTimeOffset authTime) =>
        TestAuth.ClaimsHeader(("sub", "alice"), ("auth_time", authTime.ToUnixTimeSeconds().ToString()), ("sid", "sid-1"));

    private HttpRequestMessage Get(string url, DateTimeOffset? authTime = null)
    {
        var request = new HttpRequestMessage(HttpMethod.Get, url);
        if (authTime is not null)
            request.Headers.Add(TestAuth.HeaderName, SessionHeader(authTime.Value));
        return request;
    }

    private static Dictionary<string, string?> Query(HttpResponseMessage response)
    {
        response.StatusCode.Should().Be(HttpStatusCode.Redirect);
        return QueryHelpers.ParseQuery(response.Headers.Location!.OriginalString.Split('?', 2)[1])
            .ToDictionary(kv => kv.Key, kv => (string?)kv.Value.ToString());
    }

    [Fact]
    public async Task Unauthenticated_user_is_sent_to_login_with_the_authorize_url_as_return_url()
    {
        await SeedClientAsync(skipConsent: true);

        var response = await _http.SendAsync(Get(AuthorizeUrl()));

        response.Headers.Location!.OriginalString.Should().StartWith("/Login?returnUrl=");
        var returnUrl = Query(response)["returnUrl"]!;
        returnUrl.Should().StartWith("/oidc/authorize?client_id=" + _clientId);
        returnUrl.Should().Contain("state=xyz").And.Contain("code_challenge=" + Challenge);
    }

    [Fact]
    public async Task Pending_review_session_is_sent_to_the_pending_page_not_consent()
    {
        await SeedClientAsync(skipConsent: true, userStatus: UserStatus.PendingReview);

        var response = await _http.SendAsync(Get(AuthorizeUrl(), _time.GetUtcNow()));

        response.StatusCode.Should().Be(HttpStatusCode.Redirect);
        response.Headers.Location!.OriginalString.Should().StartWith("/Login/Pending");
    }

    [Fact]
    public async Task Disabled_user_session_is_sent_back_to_login_with_the_request_preserved()
    {
        await SeedClientAsync(skipConsent: true, userStatus: UserStatus.Disabled);

        var response = await _http.SendAsync(Get(AuthorizeUrl(), _time.GetUtcNow()));

        response.StatusCode.Should().Be(HttpStatusCode.Redirect);
        response.Headers.Location!.OriginalString.Should().StartWith("/Login?returnUrl=");
        Query(response)["returnUrl"].Should().StartWith("/oidc/authorize?client_id=" + _clientId);
    }

    [Fact]
    public async Task Inactive_user_with_prompt_none_is_access_denied_at_the_client()
    {
        await SeedClientAsync(skipConsent: true, userStatus: UserStatus.PendingReview);

        var response = await _http.SendAsync(Get(AuthorizeUrl(new() { ["prompt"] = "none" }), _time.GetUtcNow()));

        var q = Query(response);
        response.Headers.Location!.OriginalString.Should().StartWith(RedirectUri);
        q["error"].Should().Be("access_denied");
        q["state"].Should().Be("xyz");
    }

    [Fact]
    public async Task Authenticated_user_without_consent_is_sent_to_consent_page()
    {
        await SeedClientAsync(skipConsent: false);

        var response = await _http.SendAsync(Get(AuthorizeUrl(), _time.GetUtcNow()));

        response.Headers.Location!.OriginalString.Should().StartWith("/Consent?");
        var q = Query(response);
        q["client_id"].Should().Be(_clientId);
        q["scope"].Should().Be("openid profile");
        q["returnUrl"].Should().StartWith("/oidc/authorize?client_id=");
    }

    [Fact]
    public async Task Consent_skipping_client_receives_a_code_bound_to_the_session()
    {
        await SeedClientAsync(skipConsent: true);
        var authTime = _time.GetUtcNow() - TimeSpan.FromMinutes(5);

        var response = await _http.SendAsync(Get(AuthorizeUrl(), authTime));

        response.Headers.Location!.OriginalString.Should().StartWith(RedirectUri + "?");
        var q = Query(response);
        q["state"].Should().Be("xyz");
        q["iss"].Should().Be("http://localhost");
        var code = q["code"]!;

        using var scope = _factory.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<AuthHocDbContext>();
        var grant = db.Grants.Single(g => g.HandleHash == code.Sha256Hex());
        grant.Kind.Should().Be(GrantKind.Code);
        grant.ClientId.Should().Be(_clientId);
        grant.UserId.Should().Be("alice");
        grant.SessionId.Should().Be("sid-1");
        grant.AuthTime.Should().Be(authTime);
        grant.Scope.Should().Be("openid profile");
        grant.RedirectUri.Should().Be(RedirectUri);
        grant.CodeChallenge.Should().Be(Challenge);
        grant.CodeChallengeMethod.Should().Be("S256");
        grant.ExpiresAt.Should().Be(_time.GetUtcNow() + TimeSpan.FromMinutes(5));
    }

    [Fact]
    public async Task Remembered_consent_skips_the_consent_page()
    {
        await SeedClientAsync(skipConsent: false);
        using (var scope = _factory.Services.CreateScope())
            await scope.ServiceProvider.GetRequiredService<IConsentStore>().GrantConsentAsync("alice", _clientId, "openid profile email", default);

        var response = await _http.SendAsync(Get(AuthorizeUrl(), _time.GetUtcNow()));

        response.Headers.Location!.OriginalString.Should().StartWith(RedirectUri + "?code=");
    }

    [Fact]
    public async Task Consent_denied_marker_becomes_access_denied_at_the_client()
    {
        await SeedClientAsync(skipConsent: false);

        var response = await _http.SendAsync(Get(AuthorizeUrl(new() { ["authhoc_consent"] = "denied" }), _time.GetUtcNow()));

        response.Headers.Location!.OriginalString.Should().StartWith(RedirectUri + "?");
        var q = Query(response);
        q["error"].Should().Be("access_denied");
        q["state"].Should().Be("xyz");
    }

    [Fact]
    public async Task Unknown_client_goes_to_the_local_error_page()
    {
        var response = await _http.SendAsync(Get(AuthorizeUrl(new() { ["client_id"] = "nobody" })));

        response.Headers.Location!.OriginalString.Should().StartWith("/Error?");
        Query(response)["error"].Should().Be("unauthorized_client");
    }

    [Fact]
    public async Task Invalid_scope_is_reported_to_the_client_with_state()
    {
        await SeedClientAsync(skipConsent: true);

        var response = await _http.SendAsync(Get(AuthorizeUrl(new() { ["scope"] = "openid everything" })));

        response.Headers.Location!.OriginalString.Should().StartWith(RedirectUri + "?");
        var q = Query(response);
        q["error"].Should().Be("invalid_scope");
        q["state"].Should().Be("xyz");
    }

    [Fact]
    public async Task Prompt_none_without_a_session_is_login_required()
    {
        await SeedClientAsync(skipConsent: true);

        var response = await _http.SendAsync(Get(AuthorizeUrl(new() { ["prompt"] = "none" })));

        Query(response)["error"].Should().Be("login_required");
    }

    [Fact]
    public async Task Prompt_none_without_consent_is_consent_required()
    {
        await SeedClientAsync(skipConsent: false);

        var response = await _http.SendAsync(Get(AuthorizeUrl(new() { ["prompt"] = "none" }), _time.GetUtcNow()));

        Query(response)["error"].Should().Be("consent_required");
    }

    [Fact]
    public async Task Prompt_login_forces_login_and_is_dropped_from_the_return_url()
    {
        await SeedClientAsync(skipConsent: true);

        var response = await _http.SendAsync(Get(AuthorizeUrl(new() { ["prompt"] = "login" }), _time.GetUtcNow()));

        response.Headers.Location!.OriginalString.Should().StartWith("/Login?");
        Query(response)["returnUrl"].Should().NotContain("prompt=");
    }

    [Fact]
    public async Task Stale_session_beyond_max_age_forces_login()
    {
        await SeedClientAsync(skipConsent: true);

        var response = await _http.SendAsync(Get(AuthorizeUrl(new() { ["max_age"] = "600" }), _time.GetUtcNow() - TimeSpan.FromMinutes(11)));

        response.Headers.Location!.OriginalString.Should().StartWith("/Login?");
        Query(response)["returnUrl"].Should().Contain("max_age=600");
    }

    [Fact]
    public async Task Fresh_session_within_max_age_proceeds()
    {
        await SeedClientAsync(skipConsent: true);

        var response = await _http.SendAsync(Get(AuthorizeUrl(new() { ["max_age"] = "600" }), _time.GetUtcNow() - TimeSpan.FromMinutes(9)));

        response.Headers.Location!.OriginalString.Should().StartWith(RedirectUri + "?code=");
    }

    [Fact]
    public async Task Form_post_response_mode_renders_an_auto_submitting_form()
    {
        await SeedClientAsync(skipConsent: true);

        var response = await _http.SendAsync(Get(AuthorizeUrl(new() { ["response_mode"] = "form_post" }), _time.GetUtcNow()));

        response.StatusCode.Should().Be(HttpStatusCode.OK);
        response.Content.Headers.ContentType!.MediaType.Should().Be("text/html");
        response.Headers.CacheControl!.NoStore.Should().BeTrue();
        var html = await response.Content.ReadAsStringAsync();
        html.Should().Contain($"action=\"{RedirectUri}\"");
        html.Should().Contain("name=\"code\"").And.Contain("name=\"state\" value=\"xyz\"");
    }

    [Fact]
    public async Task Post_with_form_body_is_accepted()
    {
        await SeedClientAsync(skipConsent: true);

        var request = new HttpRequestMessage(HttpMethod.Post, "/oidc/authorize")
        {
            Content = new FormUrlEncodedContent(new Dictionary<string, string>
            {
                ["client_id"] = _clientId,
                ["response_type"] = "code",
                ["redirect_uri"] = RedirectUri,
                ["scope"] = "openid",
                ["state"] = "posted",
                ["code_challenge"] = Challenge,
                ["code_challenge_method"] = "S256",
            }),
        };
        request.Headers.Add(TestAuth.HeaderName, SessionHeader(_time.GetUtcNow()));

        var response = await _http.SendAsync(request);

        Query(response)["state"].Should().Be("posted");
    }
}
