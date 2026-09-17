using System.Net;
using System.Text;
using System.Text.Json;
using AuthHoc.Data;
using AuthHoc.Oidc.Extensions;
using AuthHoc.Oidc.Session;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.AspNetCore.WebUtilities;
using Microsoft.Extensions.DependencyInjection;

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

    /// <summary>Unsigned JWT (alg=none) carrying the given claims; enough for the hint's aud lookup.</summary>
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
    public async Task Client_identified_by_id_token_hint_audience()
    {
        var hint = UnsignedJwt(new { aud = _clientId, sub = "alice" });

        var response = await _http.GetAsync(Url(new() { ["id_token_hint"] = hint, ["post_logout_redirect_uri"] = Bye }));

        response.StatusCode.Should().Be(HttpStatusCode.Redirect);
        response.Headers.Location!.OriginalString.Should().Be(Bye);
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
    public void Malformed_id_token_hint_yields_no_audience(string? hint) =>
        IdTokenHint.Audience(hint).Should().BeNull();
}
