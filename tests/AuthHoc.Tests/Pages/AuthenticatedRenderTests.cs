using System.Net;
using System.Security.Claims;
using System.Text.RegularExpressions;
using AuthHoc.Data;
using AuthHoc.Domain;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.Extensions.DependencyInjection;
using NSubstitute;
using SignInResult = AuthHoc.Abstractions.SignInResult;

namespace AuthHoc.Tests.Pages;

/// <summary>
/// Signs in through the real pipeline (GET /Login for the antiforgery token, POST credentials, receive the session cookie)
/// with the password verifier substituted, then renders every [Authorize] page. Exercises cookie auth, antiforgery,
/// and the Razor views end to end - still no browser.
/// </summary>
public class AuthenticatedRenderTests : IAsyncLifetime
{
    private static readonly Regex TokenPattern = new("name=\"__RequestVerificationToken\" type=\"hidden\" value=\"([^\"]+)\"", RegexOptions.Compiled);

    // Unique ids per test instance: the Phase-0 data stub shares one InMemory store across factories.
    private readonly string _userId = Guid.NewGuid().ToString("n");
    private readonly string _clientId = "spa-" + Guid.NewGuid().ToString("n")[..8];
    private readonly User _alice;
    private readonly IPasswordSignIn _signIn = Substitute.For<IPasswordSignIn>();
    private readonly ISessionPrincipalFactory _principals = Substitute.For<ISessionPrincipalFactory>();
    private readonly ITotpService _totp = Substitute.For<ITotpService>();
    private readonly IConsentStore _consent = Substitute.For<IConsentStore>();
    private readonly IClaimsComposer _composer = Substitute.For<IClaimsComposer>();
    private AppFactory _factory = null!;
    private HttpClient _client = null!;

    public AuthenticatedRenderTests()
    {
        _alice = Builders.AUser().WithId(_userId).WithUsername("alice").WithRoles("admin").Build();
    }

    public async Task InitializeAsync()
    {
        _signIn.VerifyAsync("alice", "correct horse", Arg.Any<CancellationToken>()).Returns(new SignInResult(_alice, SignInStatus.Ok));
        _principals.Create(Arg.Any<User>(), Arg.Any<IEnumerable<string>>(), Arg.Any<DateTimeOffset>(), Arg.Any<string>())
            .Returns(call => Principal(call.Arg<User>(), call.Arg<IEnumerable<string>>(), call.Arg<DateTimeOffset>(), call.Arg<string>()));
        _totp.BeginEnrollment(Arg.Any<User>(), "AuthHoc").Returns(new TotpEnrollment("JBSWY3DPEHPK3PXP", "otpauth://totp/x", "<svg data-qr=\"1\"></svg>"));
        _composer.ComposeAsync(_userId, _clientId, Arg.Any<IEnumerable<string>>(), Arg.Any<CancellationToken>()).Returns([new Claim("role", "editor")]);

        _factory = new AppFactory
        {
            ConfigureServices = s =>
            {
                s.AddSingleton(_signIn);
                s.AddSingleton(_principals);
                s.AddSingleton(_totp);
                s.AddSingleton(_consent);
                s.AddSingleton(_composer);
            },
        };
        _client = _factory.CreateClient(new WebApplicationFactoryClientOptions { AllowAutoRedirect = false });

        using (var scope = _factory.Services.CreateScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<AuthHocDbContext>();
            db.Users.Add(_alice);
            db.Clients.Add(Builders.AClient().WithId(_clientId).Build());
            db.Resources.Add(Builders.AResource().WithId("api-" + _clientId).WithoutScopes().WithScope("api.read", "role", "Read your things").Build());
            db.UserClaims.Add(new UserClaim { UserId = _userId, ClientId = Constants.AuthHocClientId, Type = "email", Value = "alice@example.test" });
            await db.SaveChangesAsync();
        }

        await SignInAsync();
    }

    public Task DisposeAsync()
    {
        _client.Dispose();
        _factory.Dispose();
        return Task.CompletedTask;
    }

    internal static ClaimsPrincipal Principal(User user, IEnumerable<string> amr, DateTimeOffset authTime, string sid)
    {
        var claims = new List<Claim>
        {
            new(Constants.ClaimTypes.Subject, user.Id),
            new(Constants.ClaimTypes.Name, user.Username),
            new(Constants.ClaimTypes.AuthTime, authTime.ToUnixTimeSeconds().ToString()),
            new(Constants.ClaimTypes.SessionId, sid),
        };
        claims.AddRange(amr.Select(a => new Claim(Constants.ClaimTypes.Amr, a)));
        claims.AddRange(user.Roles.Split(' ', StringSplitOptions.RemoveEmptyEntries).Select(r => new Claim(Constants.ClaimTypes.Role, r)));
        return new ClaimsPrincipal(new ClaimsIdentity(claims, AuthHocSchemes.Cookie, Constants.ClaimTypes.Name, Constants.ClaimTypes.Role));
    }

    private static readonly Regex CodeInputPattern = new("<input[^>]*id=\"Code\"[^>]*>", RegexOptions.Compiled);

    /// <summary>
    /// Through the rendered form, as a browser submits it: the field name and value are read from the page, not
    /// assumed. The page model tests set the property directly and so could not see that the form posted the code
    /// under a name the model never read — every code was refused.
    /// </summary>
    [Theory]
    [InlineData(false)]   // pre-filled from verification_uri_complete
    [InlineData(true)]    // typed by hand, lower case and without the dash
    public async Task Device_code_entered_on_the_page_moves_on_to_confirmation(bool typed)
    {
        var deviceClient = "tv-" + Guid.NewGuid().ToString("n")[..8];
        using (var scope = _factory.Services.CreateScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<AuthHocDbContext>();
            db.Clients.Add(Builders.AClient().WithId(deviceClient).WithGrants(Constants.GrantTypes.DeviceCode).WithScopes("openid").Build());
            await db.SaveChangesAsync();
        }
        var started = await _client.PostAsync("/oidc/device_authorization",
            new FormUrlEncodedContent(new Dictionary<string, string> { ["client_id"] = deviceClient, ["scope"] = "openid" }));
        using var json = System.Text.Json.JsonDocument.Parse(await started.Content.ReadAsStringAsync());
        var userCode = json.RootElement.GetProperty("user_code").GetString()!;
        var link = new Uri(json.RootElement.GetProperty("verification_uri_complete").GetString()!);

        var page = await _client.GetStringAsync(link.PathAndQuery);
        var input = CodeInputPattern.Match(page).Value;
        var name = Regex.Match(input, "name=\"([^\"]+)\"").Groups[1].Value;
        var value = typed ? userCode.Replace("-", "").ToLowerInvariant() : Regex.Match(input, "value=\"([^\"]*)\"").Groups[1].Value;
        value.Should().NotBeEmpty();

        var response = await _client.PostAsync("/Device", new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["__RequestVerificationToken"] = TokenPattern.Match(page).Groups[1].Value,
            [name] = value,
        }));

        response.StatusCode.Should().Be(HttpStatusCode.Redirect, await response.Content.ReadAsStringAsync());
        response.Headers.Location!.OriginalString.Should().Be("/Device/Confirm?user_code=" + userCode);
    }

    private async Task<string> AntiforgeryTokenAsync(string path)
    {
        var html = await _client.GetStringAsync(path);
        return TokenPattern.Match(html).Groups[1].Value;
    }

    private async Task SignInAsync()
    {
        var token = await AntiforgeryTokenAsync("/Login");
        var response = await _client.PostAsync("/Login", new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["__RequestVerificationToken"] = token,
            ["Username"] = "alice",
            ["Password"] = "correct horse",
            ["ReturnUrl"] = "/Account",
        }));

        response.StatusCode.Should().Be(HttpStatusCode.Redirect);
        response.Headers.Location!.ToString().Should().Be("/Account");
    }

    [Fact]
    public async Task Landing_redirects_signed_in_users_to_account()
    {
        var response = await _client.GetAsync("/");

        response.StatusCode.Should().Be(HttpStatusCode.Redirect);
        response.Headers.Location!.ToString().Should().Be("/Account");
    }

    [Fact]
    public async Task Account_shows_profile_amr_and_the_admin_button()
    {
        var response = await _client.GetAsync("/Account");
        var html = await response.Content.ReadAsStringAsync();

        response.StatusCode.Should().Be(HttpStatusCode.OK);
        html.Should().Contain("alice").And.Contain("href=\"/Admin\"").And.Contain("Password").And.Contain("/Account/Totp").And.Contain("/Account/Claims");
    }

    [Fact]
    public async Task Totp_page_shows_qr_and_manual_key()
    {
        var response = await _client.GetAsync("/Account/Totp");
        var html = await response.Content.ReadAsStringAsync();

        response.StatusCode.Should().Be(HttpStatusCode.OK);
        html.Should().Contain("<svg data-qr=\"1\"></svg>").And.Contain("JBSWY3DPEHPK3PXP").And.Contain("handler=Confirm");
    }

    [Fact]
    public async Task Claims_page_lists_own_claims_clients_and_composed_view()
    {
        var response = await _client.GetAsync($"/Account/Claims?client_id={_clientId}");
        var html = await response.Content.ReadAsStringAsync();

        response.StatusCode.Should().Be(HttpStatusCode.OK);
        html.Should().Contain("alice@example.test").And.Contain($"<option value=\"{_clientId}\" selected").And.Contain("editor").And.Contain("handler=Add");
    }

    [Fact]
    public async Task Claims_add_and_remove_round_trip_through_the_forms()
    {
        var token = await AntiforgeryTokenAsync("/Account/Claims");
        var add = await _client.PostAsync("/Account/Claims?handler=Add", new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["__RequestVerificationToken"] = token,
            ["NewType"] = "nickname",
            ["NewValue"] = "al",
        }));
        add.StatusCode.Should().Be(HttpStatusCode.Redirect);

        var html = await _client.GetStringAsync("/Account/Claims");
        html.Should().Contain("nickname").And.Contain(">al<");
        // The Remove form for the nickname row is the first one after that row's type label (rows are sorted by type).
        var nicknameRow = html[html.IndexOf("title=\"nickname\"", StringComparison.Ordinal)..];
        var removeAction = Regex.Match(nicknameRow, "action=\"[^\"]*handler=Remove[^\"]*\"").Value;
        removeAction.Should().NotBeEmpty();
        var id = Regex.Match(removeAction, "id=([0-9a-f]{32})").Groups[1].Value;
        id.Should().NotBeEmpty();

        var remove = await _client.PostAsync($"/Account/Claims?handler=Remove&id={id}", new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["__RequestVerificationToken"] = token,
        }));
        remove.StatusCode.Should().Be(HttpStatusCode.Redirect);
        // The claim row is gone. Not a bare "nickname" check: the Type list offers every claim the user may
        // set, so the word reappears there as soon as the claim is removed.
        (await _client.GetStringAsync("/Account/Claims")).Should().NotContain("title=\"nickname\"");
    }

    [Fact]
    public async Task Consent_renders_client_and_scopes_and_allow_grants()
    {
        var path = $"/Consent?client_id={_clientId}&scope=openid%20api.read&returnUrl=%2Foidc%2Fauthorize%3Fclient_id%3Dspa";
        var response = await _client.GetAsync(path);
        var html = await response.Content.ReadAsStringAsync();

        response.StatusCode.Should().Be(HttpStatusCode.OK);
        html.Should().Contain("Client One").And.Contain("Read your things").And.Contain("handler=Allow").And.Contain("handler=Deny");

        var token = TokenPattern.Match(html).Groups[1].Value;
        var allow = await _client.PostAsync("/Consent?handler=Allow", new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["__RequestVerificationToken"] = token,
            ["ReturnUrl"] = "/oidc/authorize?client_id=spa",
            ["client_id"] = _clientId,
            ["Scope"] = "openid api.read",
        }));

        allow.StatusCode.Should().Be(HttpStatusCode.Redirect);
        allow.Headers.Location!.ToString().Should().Be("/oidc/authorize?client_id=spa");
        await _consent.Received(1).GrantConsentAsync(_userId, _clientId, "openid api.read", Arg.Any<CancellationToken>());
    }

    [Fact]
    public async Task Post_without_antiforgery_token_is_rejected()
    {
        var response = await _client.PostAsync("/Logout", new FormUrlEncodedContent([]));

        response.StatusCode.Should().Be(HttpStatusCode.BadRequest);
    }

    /// <summary>Changes the signed-in user's row out from under the live session.</summary>
    private async Task UpdateUserAsync(Action<AuthHocDbContext, User> change)
    {
        using var scope = _factory.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<AuthHocDbContext>();
        change(db, db.Users.Single(u => u.Id == _userId));
        await db.SaveChangesAsync();
    }

    [Fact]
    public async Task Disabling_a_user_ends_their_live_session_on_the_next_request()
    {
        (await _client.GetAsync("/Account")).StatusCode.Should().Be(HttpStatusCode.OK);

        await UpdateUserAsync((_, user) => user.Status = UserStatus.Disabled);

        var response = await _client.GetAsync("/Account");
        response.StatusCode.Should().Be(HttpStatusCode.Redirect);
        response.Headers.Location!.AbsolutePath.Should().Be("/Login");
    }

    [Fact]
    public async Task Deleting_a_user_ends_their_live_session_on_the_next_request()
    {
        await UpdateUserAsync((db, user) => db.Users.Remove(user));

        (await _client.GetAsync("/Account")).StatusCode.Should().Be(HttpStatusCode.Redirect);
    }

    [Fact]
    public async Task Pending_review_keeps_its_session_so_the_waiting_page_can_be_shown()
    {
        // Certificate sign-in mints a session for unreviewed accounts on purpose; the capability checks live
        // at authorize and token issuance, not at the cookie.
        await UpdateUserAsync((_, user) => user.Status = UserStatus.PendingReview);

        (await _client.GetAsync("/Account")).StatusCode.Should().Be(HttpStatusCode.OK);
    }

    [Fact]
    public async Task Logout_confirms_then_ends_the_session()
    {
        var token = await AntiforgeryTokenAsync("/Logout");
        var response = await _client.PostAsync("/Logout", new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["__RequestVerificationToken"] = token,
        }));

        response.StatusCode.Should().Be(HttpStatusCode.Redirect);
        response.Headers.Location!.ToString().Should().Be("/");
        (await _client.GetAsync("/Account")).StatusCode.Should().Be(HttpStatusCode.Redirect);
    }
}
