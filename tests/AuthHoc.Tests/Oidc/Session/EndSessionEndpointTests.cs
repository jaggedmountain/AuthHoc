using System.Net;
using System.Text;
using System.Text.Json;
using AuthHoc.Abstractions;
using AuthHoc.Data;
using AuthHoc.Oidc.Extensions;
using AuthHoc.Oidc.Session;
using AuthHoc.Oidc.Tokens;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.AspNetCore.WebUtilities;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;

namespace AuthHoc.Tests.Oidc.Session;

public class EndSessionEndpointTests : IDisposable
{
    private const string Bye = "https://client.example/bye";

    private readonly AppFactory _factory = new();
    private readonly HttpClient _http;
    private readonly string _clientId = "rp-" + Guid.NewGuid().ToString("n")[..8];

    public EndSessionEndpointTests()
    {
        _http = _factory.CreateClient(new WebApplicationFactoryClientOptions { AllowAutoRedirect = false });

        using var scope = _factory.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<AuthHocDbContext>();
        var client = Builders.AClient().WithId(_clientId).Build();
        client.PostLogoutRedirectUris = [Bye];
        db.Clients.Add(client);
        db.SaveChanges();
    }

    public void Dispose()
    {
        _http.Dispose();
        _factory.Dispose();
    }

    private static string Url(Dictionary<string, string?> p) =>
        QueryHelpers.AddQueryString("/oidc/endsession", p.Where(kv => kv.Value is not null));

    private async Task<string> IssuerAsync()
    {
        using var doc = JsonDocument.Parse(await _http.GetStringAsync("/.well-known/openid-configuration"));
        return doc.RootElement.GetProperty("issuer").GetString()!;
    }

    /// <summary>A hint signed by the app's own current key, as a real ID token would be.</summary>
    private async Task<string> SignedHint(string aud, DateTime? expires = null, string? typ = null, string? issuer = null)
    {
        var credentials = await _factory.Services.GetRequiredService<ISigningKeyRing>().GetCurrentAsync(default);
        var now = DateTime.UtcNow;
        return new JsonWebTokenHandler { SetDefaultTimesOnTokenCreation = false }.CreateToken(new SecurityTokenDescriptor
        {
            Issuer = issuer ?? await IssuerAsync(),
            Audience = aud,
            Claims = new Dictionary<string, object> { ["sub"] = "alice" },
            IssuedAt = now.AddHours(-2),
            Expires = expires ?? now.AddMinutes(5),
            TokenType = typ,
            SigningCredentials = credentials,
        });
    }

    private async Task<string?> LogoutLocation(string hint, string? clientId = null)
    {
        var response = await _http.GetAsync(Url(new() { ["id_token_hint"] = hint, ["client_id"] = clientId, ["post_logout_redirect_uri"] = Bye }));
        response.StatusCode.Should().Be(HttpStatusCode.Redirect);
        return response.Headers.Location!.OriginalString;
    }

    /// <summary>Unsigned JWT (alg=none) carrying the given claims — the forgery a hint must not be trusted on.</summary>
    private static string UnsignedJwt(object payload)
    {
        var header = StringHashing.Base64Url(Encoding.UTF8.GetBytes("{\"alg\":\"none\",\"typ\":\"JWT\"}"));
        var body = StringHashing.Base64Url(Encoding.UTF8.GetBytes(JsonSerializer.Serialize(payload)));
        return $"{header}.{body}.";
    }

    [Fact]
    public async Task Registered_uri_with_client_id_redirects_there_with_state()
    {
        var response = await _http.GetAsync(Url(new() { ["client_id"] = _clientId, ["post_logout_redirect_uri"] = Bye, ["state"] = "s1" }));

        response.StatusCode.Should().Be(HttpStatusCode.Redirect);
        response.Headers.Location!.OriginalString.Should().Be(Bye + "?state=s1");
        response.Headers.Contains("Set-Cookie").Should().BeTrue("signing out deletes the session cookie");
    }

    [Fact]
    public async Task Client_identified_by_a_signed_id_token_hint()
    {
        (await LogoutLocation(await SignedHint(_clientId))).Should().Be(Bye);
    }

    [Fact]
    public async Task Expired_hint_is_still_honoured()
    {
        (await LogoutLocation(await SignedHint(_clientId, expires: DateTime.UtcNow.AddHours(-1)))).Should().Be(Bye);
    }

    [Fact]
    public async Task Unsigned_hint_is_not_trusted()
    {
        (await LogoutLocation(UnsignedJwt(new { iss = await IssuerAsync(), aud = _clientId, sub = "alice" }))).Should().Be("/Logout");
    }

    [Fact]
    public async Task Hint_with_a_tampered_signature_is_not_trusted()
    {
        var parts = (await SignedHint(_clientId)).Split('.');
        var sig = parts[2].ToCharArray();
        sig[10] = sig[10] == 'A' ? 'B' : 'A';
        var tampered = $"{parts[0]}.{parts[1]}.{new string(sig)}";

        (await LogoutLocation(tampered)).Should().Be("/Logout");
    }

    [Fact]
    public async Task Hint_from_another_issuer_is_not_trusted()
    {
        (await LogoutLocation(await SignedHint(_clientId, issuer: "https://elsewhere.example"))).Should().Be("/Logout");
    }

    [Fact]
    public async Task Access_token_is_not_accepted_as_a_hint()
    {
        (await LogoutLocation(await SignedHint(_clientId, typ: AccessTokenBuilder.TokenType))).Should().Be("/Logout");
    }

    [Fact]
    public async Task Client_id_that_disagrees_with_the_hint_is_refused()
    {
        var other = Builders.AClient().WithId("rp-other-" + Guid.NewGuid().ToString("n")[..6]).Build();
        other.PostLogoutRedirectUris = [Bye];
        using (var scope = _factory.Services.CreateScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<AuthHocDbContext>();
            db.Clients.Add(other);
            db.SaveChanges();
        }

        (await LogoutLocation(await SignedHint(_clientId), clientId: other.Id)).Should().Be("/Logout");
    }

    [Fact]
    public async Task Unregistered_uri_falls_back_to_the_logout_page()
    {
        var response = await _http.GetAsync(Url(new() { ["client_id"] = _clientId, ["post_logout_redirect_uri"] = "https://evil.example/" }));

        response.StatusCode.Should().Be(HttpStatusCode.Redirect);
        response.Headers.Location!.OriginalString.Should().Be("/Logout");
    }

    [Fact]
    public async Task Uri_without_any_client_identification_falls_back_to_the_logout_page()
    {
        var response = await _http.GetAsync(Url(new() { ["post_logout_redirect_uri"] = Bye }));

        response.Headers.Location!.OriginalString.Should().Be("/Logout");
    }

    [Fact]
    public async Task No_parameters_at_all_still_signs_out_and_shows_the_logout_page()
    {
        var response = await _http.GetAsync("/oidc/endsession");

        response.StatusCode.Should().Be(HttpStatusCode.Redirect);
        response.Headers.Location!.OriginalString.Should().Be("/Logout");
    }

    [Fact]
    public async Task Post_form_is_accepted()
    {
        var response = await _http.PostAsync("/oidc/endsession", new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["client_id"] = _clientId,
            ["post_logout_redirect_uri"] = Bye,
        }));

        response.StatusCode.Should().Be(HttpStatusCode.Redirect);
        response.Headers.Location!.OriginalString.Should().Be(Bye);
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("garbage")]
    [InlineData("a.b")]
    public async Task Malformed_id_token_hint_yields_no_audience(string? hint) =>
        (await _factory.Services.GetRequiredService<IdTokenHint>().AudienceAsync(hint, await IssuerAsync(), default)).Should().BeNull();
}
