using System.Net;
using System.Net.Http.Headers;
using System.Text.Json;
using AuthHoc.Data;
using AuthHoc.Domain;
using AuthHoc.Oidc.Extensions;
using AuthHoc.Oidc.Tokens;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;

namespace AuthHoc.Tests.Oidc.UserInfo;

/// <summary>
/// End to end with real tokens: a code is redeemed at the token endpoint and the resulting JWT used at userinfo, so
/// the real bearer handler runs — body tokens, chain revocation and the claims parameter all live there or past it.
/// </summary>
public class RealTokenFlowTests : IDisposable
{
    private const string Secret = "real-flow-secret";
    private const string RedirectUri = "https://client.example/cb";

    private readonly AppFactory _factory = new();
    private readonly HttpClient _http;
    private readonly string _userId = "u-" + Guid.NewGuid().ToString("n")[..8];

    public RealTokenFlowTests()
    {
        _http = _factory.CreateClient();
        using var scope = _factory.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<AuthHocDbContext>();
        db.Users.Add(Builders.AUser().WithId(_userId).WithUsername(_userId).Build());
        foreach (var (type, value) in new[] { ("name", "Real Flow"), ("email", "real@example.test"), ("role", "admin") })
            db.UserClaims.Add(new UserClaim { UserId = _userId, ClientId = Constants.AuthHocClientId, Type = type, Value = value });
        db.SaveChanges();
    }

    public void Dispose()
    {
        _http.Dispose();
        _factory.Dispose();
    }

    private string AddClient(Action<Client>? configure = null)
    {
        var client = Builders.AClient().WithId("c-" + Guid.NewGuid().ToString("n")[..8]).WithSecretHash(Secret.Sha256Hex())
            .WithRedirect(RedirectUri).WithPkce(false).WithScopes("openid profile email").Build();
        configure?.Invoke(client);
        using var scope = _factory.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<AuthHocDbContext>();
        db.Clients.Add(client);
        db.SaveChanges();
        return client.Id;
    }

    private string AddCode(string clientId, string scope, Action<Grant>? configure = null)
    {
        var code = StringHashing.RandomHandle();
        var grant = new Grant
        {
            Kind = GrantKind.Code, ClientId = clientId, UserId = _userId, HandleHash = code.Sha256Hex(), Scope = scope,
            RedirectUri = RedirectUri, AuthTime = DateTimeOffset.UtcNow, CreatedAt = DateTimeOffset.UtcNow,
            ExpiresAt = DateTimeOffset.UtcNow.AddMinutes(5),
        };
        configure?.Invoke(grant);
        using var s = _factory.Services.CreateScope();
        var db = s.ServiceProvider.GetRequiredService<AuthHocDbContext>();
        db.Grants.Add(grant);
        db.SaveChanges();
        return code;
    }

    private Task<HttpResponseMessage> Redeem(string clientId, string code) =>
        _http.PostAsync("/oidc/token", new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["grant_type"] = "authorization_code", ["code"] = code, ["redirect_uri"] = RedirectUri,
            ["client_id"] = clientId, ["client_secret"] = Secret,
        }));

    private async Task<(string AccessToken, JsonElement IdToken)> Tokens(string clientId, string code)
    {
        var response = await Redeem(clientId, code);
        response.StatusCode.Should().Be(HttpStatusCode.OK, await response.Content.ReadAsStringAsync());
        using var json = JsonDocument.Parse(await response.Content.ReadAsStringAsync());
        var idToken = new JsonWebToken(json.RootElement.GetProperty("id_token").GetString());
        return (json.RootElement.GetProperty("access_token").GetString()!,
                JsonDocument.Parse(Base64UrlEncoder.Decode(idToken.EncodedPayload)).RootElement.Clone());
    }

    private Task<HttpResponseMessage> UserInfo(string accessToken) =>
        _http.SendAsync(new HttpRequestMessage(HttpMethod.Get, "/oidc/userinfo")
        {
            Headers = { Authorization = new AuthenticationHeaderValue("Bearer", accessToken) },
        });

    private static async Task<JsonElement> Json(HttpResponseMessage response)
    {
        response.StatusCode.Should().Be(HttpStatusCode.OK);
        return JsonDocument.Parse(await response.Content.ReadAsStringAsync()).RootElement.Clone();
    }

    // ---- userinfo body token (RFC 6750 §2.2) ----

    [Fact]
    public async Task Userinfo_accepts_the_access_token_in_a_form_body()
    {
        var client = AddClient();
        var (token, _) = await Tokens(client, AddCode(client, "openid profile"));

        var response = await _http.PostAsync("/oidc/userinfo", new FormUrlEncodedContent(new Dictionary<string, string> { ["access_token"] = token }));

        (await Json(response)).GetProperty("sub").GetString().Should().Be(_userId);
    }

    [Fact]
    public async Task Token_in_both_header_and_body_is_refused()
    {
        var client = AddClient();
        var (token, _) = await Tokens(client, AddCode(client, "openid profile"));

        var request = new HttpRequestMessage(HttpMethod.Post, "/oidc/userinfo")
        {
            Headers = { Authorization = new AuthenticationHeaderValue("Bearer", token) },
            Content = new FormUrlEncodedContent(new Dictionary<string, string> { ["access_token"] = token }),
        };

        (await _http.SendAsync(request)).StatusCode.Should().Be(HttpStatusCode.Unauthorized);
    }

    // ---- revocation on code replay (RFC 6749 §4.1.2) ----

    [Fact]
    public async Task Replaying_the_code_revokes_the_access_token_already_issued()
    {
        var client = AddClient();
        var code = AddCode(client, "openid profile");
        var (token, _) = await Tokens(client, code);
        (await UserInfo(token)).StatusCode.Should().Be(HttpStatusCode.OK);

        (await Redeem(client, code)).StatusCode.Should().Be(HttpStatusCode.BadRequest);

        (await UserInfo(token)).StatusCode.Should().Be(HttpStatusCode.Unauthorized);
    }

    // ---- what goes in the ID token ----

    [Fact]
    public async Task By_default_the_id_token_leaves_scope_claims_to_userinfo()
    {
        var client = AddClient();
        var (token, id) = await Tokens(client, AddCode(client, "openid profile email"));

        id.TryGetProperty("email", out _).Should().BeFalse();
        id.TryGetProperty("name", out _).Should().BeFalse();
        (await Json(await UserInfo(token))).GetProperty("email").GetString().Should().Be("real@example.test");
    }

    [Fact]
    public async Task IdTokenScopes_opts_granted_scope_claims_into_the_id_token()
    {
        var client = AddClient(c => c.IdTokenScopes = "email");
        var (_, id) = await Tokens(client, AddCode(client, "openid profile email"));

        id.GetProperty("email").GetString().Should().Be("real@example.test");
        id.TryGetProperty("name", out _).Should().BeFalse("profile was granted but not opted in");
    }

    [Fact]
    public async Task IdTokenScopes_does_nothing_for_a_scope_that_was_not_granted()
    {
        var client = AddClient(c => c.IdTokenScopes = "email");
        var (_, id) = await Tokens(client, AddCode(client, "openid profile"));

        id.TryGetProperty("email", out _).Should().BeFalse();
    }

    [Fact]
    public async Task Id_token_reports_amr_and_acr_from_the_grant()
    {
        var client = AddClient();
        var (_, id) = await Tokens(client, AddCode(client, "openid", g => g.Amr = "pwd otp"));

        id.GetProperty("amr").EnumerateArray().Select(e => e.GetString()).Should().Equal("pwd", "otp");
        id.GetProperty("acr").GetString().Should().Be(Acr.MultiFactor);
    }

    // ---- the claims parameter (OIDC Core §5.5) ----

    [Fact]
    public async Task Claims_parameter_puts_named_claims_in_the_id_token_and_userinfo()
    {
        var client = AddClient();
        var code = AddCode(client, "openid", g => g.ClaimsRequest = """{"id_token":["name"],"userinfo":["email"]}""");
        var (token, id) = await Tokens(client, code);

        id.GetProperty("name").GetString().Should().Be("Real Flow");
        var userinfo = await Json(await UserInfo(token));
        userinfo.GetProperty("email").GetString().Should().Be("real@example.test");
        userinfo.TryGetProperty("name", out _).Should().BeFalse("name was asked for in the id_token only");
    }

    [Fact]
    public async Task Claims_parameter_cannot_reach_beyond_the_clients_allowed_scopes()
    {
        // The user has a role claim, but no scope this client may use releases it.
        var client = AddClient();
        var code = AddCode(client, "openid", g => g.ClaimsRequest = """{"id_token":["role"],"userinfo":["role"]}""");
        var (token, id) = await Tokens(client, code);

        id.TryGetProperty("role", out _).Should().BeFalse();
        (await Json(await UserInfo(token))).TryGetProperty("role", out _).Should().BeFalse();
    }
}
