using System.Net;
using System.Text.Json;
using System.Text.RegularExpressions;
using System.Threading.Channels;
using AuthHoc.Abstractions;
using AuthHoc.Admin;
using AuthHoc.Data;
using AuthHoc.Oidc.Session;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.AspNetCore.WebUtilities;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;
using NSubstitute;
using SignInResult = AuthHoc.Abstractions.SignInResult;

namespace AuthHoc.Tests.Oidc.Session;

/// <summary>
/// Front-channel and back-channel logout over the real pipeline: a user signs in, a client is issued something during
/// the session, and each way of ending it tells that client.
/// </summary>
public class ClientLogoutTests : IDisposable
{
    private static readonly Regex Antiforgery = new("name=\"__RequestVerificationToken\" type=\"hidden\" value=\"([^\"]+)\"");
    private const string Password = "pw";
    private const string FrontUri = "https://rp.example/signed-out?x=1";
    private const string BackUri = "https://rp.example/backchannel";

    private readonly User _user = Builders.AUser().WithId("u-logout").WithUsername("lou").Build();
    private readonly CapturingHandler _backchannel = new();
    private readonly AppFactory _factory;

    public ClientLogoutTests()
    {
        var signIn = Substitute.For<IPasswordSignIn>();
        signIn.VerifyAsync("lou", Password, Arg.Any<CancellationToken>()).Returns(new SignInResult(_user, SignInStatus.Ok));
        _factory = new AppFactory
        {
            ConfigureServices = s =>
            {
                s.AddSingleton(signIn);
                s.AddHttpClient(BackchannelLogoutSender.HttpClientName).ConfigurePrimaryHttpMessageHandler(() => _backchannel);
            },
        };

        using var scope = _factory.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<AuthHocDbContext>();
        db.Users.Add(_user);
        db.Clients.Add(Client("rp", FrontUri, BackUri));
        db.Clients.Add(Client("quiet", null, null));
        db.Clients.Add(Client("bystander", "https://other.example/fc", "https://other.example/bc"));
        db.SaveChanges();
    }

    public void Dispose() => _factory.Dispose();

    private static Client Client(string id, string? front, string? back)
    {
        var client = Builders.AClient().WithId(id).Build();
        client.FrontchannelLogoutUri = front;
        client.BackchannelLogoutUri = back;
        client.PostLogoutRedirectUris = ["https://rp.example/bye"];
        return client;
    }

    private async Task<(HttpClient Browser, string SessionId)> SignedInAsync(params string[] participants)
    {
        var browser = _factory.CreateClient(new WebApplicationFactoryClientOptions { AllowAutoRedirect = false, HandleCookies = true });
        var login = await PostForm(browser, "/Login", new() { ["Username"] = "lou", ["Password"] = Password, ["ReturnUrl"] = "/Account" });
        login.StatusCode.Should().Be(HttpStatusCode.Redirect);

        using var scope = _factory.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<AuthHocDbContext>();
        var sid = db.Sessions.AsNoTracking().Single(s => s.UserId == _user.Id && s.EndedAt == null).Id;
        // What an authorization during the session leaves behind: a grant naming it.
        foreach (var clientId in participants)
            db.Grants.Add(new Grant { ClientId = clientId, UserId = _user.Id, SessionId = sid, Kind = GrantKind.Code, ExpiresAt = DateTimeOffset.UtcNow.AddMinutes(5) });
        db.SaveChanges();
        return (browser, sid);
    }

    private static async Task<HttpResponseMessage> PostForm(HttpClient browser, string page, Dictionary<string, string> fields)
    {
        fields["__RequestVerificationToken"] = Antiforgery.Match(await browser.GetStringAsync(page)).Groups[1].Value;
        return await browser.PostAsync(page, new FormUrlEncodedContent(fields));
    }

    private static List<string> IframeSources(string html) =>
        Regex.Matches(html, "<iframe src=\"([^\"]+)\"").Select(m => WebUtility.HtmlDecode(m.Groups[1].Value)).ToList();

    [Fact]
    public async Task Signing_out_loads_front_channel_iframes_and_posts_a_logout_token()
    {
        var (browser, sid) = await SignedInAsync("rp", "quiet");

        var response = await PostForm(browser, "/Logout", []);

        response.StatusCode.Should().Be(HttpStatusCode.OK);
        var html = await response.Content.ReadAsStringAsync();
        var frame = IframeSources(html).Should().ContainSingle().Subject;
        frame.Should().StartWith(FrontUri + "&");
        var query = QueryHelpers.ParseQuery(new Uri(frame).Query);
        query["iss"].ToString().Should().Be("http://localhost");
        query["sid"].ToString().Should().Be(sid);
        html.Should().Contain("data-continue=\"/\"");

        var delivered = await _backchannel.NextAsync();
        delivered.Uri.Should().Be(BackUri);
        var token = await ValidateAsync(delivered.LogoutToken, audience: "rp");
        token.GetClaim("sub").Value.Should().Be(_user.Id);
        token.GetClaim("sid").Value.Should().Be(sid);
        token.TryGetPayloadValue<object>("nonce", out _).Should().BeFalse();
        JsonDocument.Parse(token.GetClaim("events").Value).RootElement
            .TryGetProperty(LogoutTokenFactory.BackchannelLogoutEvent, out _).Should().BeTrue();

        _backchannel.Received.Should().ContainSingle("only rp took part and has a back-channel URI; bystander was never in the session");
    }

    [Fact]
    public async Task Without_front_channel_clients_sign_out_redirects_as_before()
    {
        var (browser, _) = await SignedInAsync("quiet");

        var response = await PostForm(browser, "/Logout", []);

        response.StatusCode.Should().Be(HttpStatusCode.Redirect);
        response.Headers.Location!.OriginalString.Should().Be("/");
    }

    [Fact]
    public async Task Rp_initiated_logout_passes_through_the_iframes_to_the_post_logout_uri()
    {
        var (browser, _) = await SignedInAsync("rp");

        var response = await browser.GetAsync("/oidc/endsession?client_id=rp&post_logout_redirect_uri=https%3A%2F%2Frp.example%2Fbye&state=s1");

        response.StatusCode.Should().Be(HttpStatusCode.OK);
        var html = await response.Content.ReadAsStringAsync();
        IframeSources(html).Should().ContainSingle().Which.Should().StartWith(FrontUri);
        html.Should().Contain("data-continue=\"https://rp.example/bye?state=s1\"");
        html.Should().Contain("url=https://rp.example/bye?state=s1", "the meta refresh carries on without script");
        (await _backchannel.NextAsync()).Uri.Should().Be(BackUri);
    }

    [Fact]
    public async Task An_administrator_ending_the_session_tells_the_client_over_the_back_channel()
    {
        var (_, sid) = await SignedInAsync("rp");

        using (var scope = _factory.Services.CreateScope())
            (await scope.ServiceProvider.GetRequiredService<AdminRevocation>().EndSessionAsync(sid, default)).Should().NotBeNull();

        var token = await ValidateAsync((await _backchannel.NextAsync()).LogoutToken, audience: "rp");
        token.GetClaim("sid").Value.Should().Be(sid);
    }

    [Fact]
    public async Task A_logout_token_is_explicitly_typed_and_short_lived()
    {
        var factory = _factory.Services.GetRequiredService<LogoutTokenFactory>();

        var jwt = new JsonWebToken(await factory.CreateAsync(new BackchannelLogoutNotice("rp", BackUri, "http://localhost", "u1", "s1"), default));

        jwt.Typ.Should().Be("logout+jwt");
        (jwt.ValidTo - jwt.IssuedAt).Should().Be(LogoutTokenFactory.Lifetime);
        jwt.Id.Should().NotBeNullOrEmpty();
    }

    [Fact]
    public async Task The_discovery_document_advertises_both_channels()
    {
        using var http = _factory.CreateClient();
        var doc = JsonDocument.Parse(await http.GetStringAsync("/.well-known/openid-configuration")).RootElement;

        foreach (var name in new[] { "frontchannel_logout_supported", "frontchannel_logout_session_supported", "backchannel_logout_supported", "backchannel_logout_session_supported" })
            doc.GetProperty(name).GetBoolean().Should().BeTrue(name);
    }

    [Fact]
    public void The_front_channel_page_never_puts_a_uri_into_script()
    {
        var hostile = "https://rp.example/x?a=\"><script>alert(1)</script>";

        var html = Render(FrontchannelLogoutPage.Result([hostile], "https://rp.example/\"bye"));

        html.Should().NotContain("<script>alert(1)").And.NotContain("\"bye");
        IframeSources(html).Should().Equal(hostile);
    }

    private static string Render(IResult result)
    {
        var http = new DefaultHttpContext { RequestServices = new ServiceCollection().AddLogging().BuildServiceProvider() };
        using var body = new MemoryStream();
        http.Response.Body = body;
        result.ExecuteAsync(http).GetAwaiter().GetResult();
        return System.Text.Encoding.UTF8.GetString(body.ToArray());
    }

    private async Task<JsonWebToken> ValidateAsync(string token, string audience)
    {
        var keys = await _factory.Services.GetRequiredService<ISigningKeyRing>().GetPublicKeysAsync(default);
        var result = await new JsonWebTokenHandler().ValidateTokenAsync(token, new TokenValidationParameters
        {
            ValidIssuer = "http://localhost",
            ValidAudience = audience,
            IssuerSigningKeys = keys,
            ValidTypes = ["logout+jwt"],
        });
        result.IsValid.Should().BeTrue(result.Exception?.Message);
        return (JsonWebToken)result.SecurityToken;
    }

    /// <summary>Stands in for the clients' back-channel endpoints; answers 200 and records each delivery.</summary>
    private sealed class CapturingHandler : HttpMessageHandler
    {
        private readonly Channel<(string Uri, string LogoutToken)> _deliveries = Channel.CreateUnbounded<(string, string)>();
        public List<string> Received { get; } = [];

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
        {
            var form = QueryHelpers.ParseQuery(await request.Content!.ReadAsStringAsync(ct));
            var uri = request.RequestUri!.ToString();
            lock (Received) Received.Add(uri);
            await _deliveries.Writer.WriteAsync((uri, form["logout_token"].ToString()), ct);
            return new HttpResponseMessage(HttpStatusCode.OK);
        }

        public async Task<(string Uri, string LogoutToken)> NextAsync()
        {
            using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(10));
            return await _deliveries.Reader.ReadAsync(timeout.Token);
        }
    }
}
