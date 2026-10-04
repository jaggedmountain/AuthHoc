using System.Security.Claims;
using System.Security.Cryptography;
using System.Text.Json;
using AuthHoc.Oidc.Tokens;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;
using NSubstitute;

namespace AuthHoc.Tests.Oidc.Tokens;

public class TokenIssuerTests
{
    private static readonly RSA Rsa = RSA.Create(2048);
    private static readonly SigningCredentials Credentials = new(new RsaSecurityKey(Rsa) { KeyId = "kid-test" }, SecurityAlgorithms.RsaSha256);

    private static TokenIssuer Issuer(DateTimeOffset? now = null)
    {
        var ring = Substitute.For<ISigningKeyRing>();
        ring.GetCurrentAsync(Arg.Any<CancellationToken>()).Returns(Credentials);
        return new TokenIssuer(ring, FakeTime.At(now));
    }

    private static TokenDescriptor Descriptor(
        IReadOnlyList<string>? audiences = null,
        IReadOnlyList<Claim>? claims = null,
        string? nonce = "n-1",
        DateTimeOffset? authTime = null,
        string? sessionId = "sid-1") =>
        new(
            Issuer: "https://auth.example",
            Subject: "alice",
            ClientId: "spa",
            Audiences: audiences ?? ["api"],
            Scope: "openid profile email api.read",
            Claims: claims ?? [new Claim("name", "Alice"), new Claim("email", "alice@example.test"), new Claim("role", "editor"), new Claim("role", "viewer")],
            Lifetime: TimeSpan.FromHours(1),
            Nonce: nonce,
            AuthTime: authTime ?? FakeTime.Epoch - TimeSpan.FromMinutes(5),
            SessionId: sessionId);

    private static JsonWebToken Read(string token) => new(token);

    [Fact]
    public async Task Access_token_carries_the_required_claims_and_at_jwt_type()
    {
        var token = await Issuer().IssueAccessTokenAsync(Descriptor(), CancellationToken.None);

        var jwt = Read(token);
        jwt.Typ.Should().Be("at+jwt");
        jwt.Alg.Should().Be("RS256");
        jwt.Kid.Should().Be("kid-test");
        jwt.Issuer.Should().Be("https://auth.example");
        jwt.Subject.Should().Be("alice");
        jwt.Audiences.Should().Equal("api");
        jwt.GetClaim("client_id").Value.Should().Be("spa");
        jwt.GetClaim("scope").Value.Should().Be("openid profile email api.read");
        jwt.GetClaim("sid").Value.Should().Be("sid-1");
        jwt.GetClaim("jti").Value.Should().NotBeNullOrEmpty();
        jwt.IssuedAt.Should().Be(FakeTime.Epoch.UtcDateTime);
        jwt.ValidTo.Should().Be(FakeTime.Epoch.UtcDateTime.AddHours(1));
        jwt.ValidFrom.Should().Be(DateTime.MinValue, "nbf is not emitted");
        jwt.TryGetClaim("nonce", out _).Should().BeFalse();
        jwt.TryGetClaim("auth_time", out _).Should().BeFalse();
    }

    [Fact]
    public async Task Access_token_includes_composed_claims_with_arrays_for_multiple_values()
    {
        var token = await Issuer().IssueAccessTokenAsync(Descriptor(), CancellationToken.None);

        var jwt = Read(token);
        jwt.GetClaim("name").Value.Should().Be("Alice");
        jwt.GetClaim("email").Value.Should().Be("alice@example.test");
        jwt.Claims.Where(c => c.Type == "role").Select(c => c.Value).Should().BeEquivalentTo(["editor", "viewer"]);

        using var payload = JsonDocument.Parse(Base64UrlEncoder.Decode(token.Split('.')[1]));
        payload.RootElement.GetProperty("role").ValueKind.Should().Be(JsonValueKind.Array);
        payload.RootElement.GetProperty("name").ValueKind.Should().Be(JsonValueKind.String);
        payload.RootElement.GetProperty("aud").ValueKind.Should().Be(JsonValueKind.String, "single audience is a plain string");
    }

    [Fact]
    public async Task Access_token_aud_is_an_array_for_multiple_audiences()
    {
        var token = await Issuer().IssueAccessTokenAsync(Descriptor(audiences: ["api", "billing"]), CancellationToken.None);

        Read(token).Audiences.Should().Equal("api", "billing");
        using var payload = JsonDocument.Parse(Base64UrlEncoder.Decode(token.Split('.')[1]));
        payload.RootElement.GetProperty("aud").ValueKind.Should().Be(JsonValueKind.Array);
    }

    [Fact]
    public async Task Access_token_omits_sid_when_absent_and_ignores_reserved_claim_overrides()
    {
        var descriptor = Descriptor(sessionId: null, claims: [new Claim("sub", "mallory"), new Claim("iss", "https://evil"), new Claim("scope", "admin"), new Claim("dept", "eng")]);

        var jwt = Read(await Issuer().IssueAccessTokenAsync(descriptor, CancellationToken.None));

        jwt.TryGetClaim("sid", out _).Should().BeFalse();
        jwt.Subject.Should().Be("alice");
        jwt.Issuer.Should().Be("https://auth.example");
        jwt.GetClaim("scope").Value.Should().Be("openid profile email api.read");
        jwt.GetClaim("dept").Value.Should().Be("eng");
    }

    [Fact]
    public async Task Id_token_carries_oidc_claims_and_exactly_the_user_claims_it_is_given()
    {
        var issuer = Issuer();
        var accessToken = await issuer.IssueAccessTokenAsync(Descriptor(), CancellationToken.None);

        var jwt = Read(await issuer.IssueIdTokenAsync(Descriptor(), accessToken, CancellationToken.None));

        jwt.Typ.Should().Be("JWT");
        jwt.Kid.Should().Be("kid-test");
        jwt.Issuer.Should().Be("https://auth.example");
        jwt.Subject.Should().Be("alice");
        jwt.Audiences.Should().Equal("spa");
        jwt.GetClaim("nonce").Value.Should().Be("n-1");
        jwt.GetClaim("sid").Value.Should().Be("sid-1");
        jwt.GetClaim("at_hash").Value.Should().Be(AtHash.Compute(accessToken));
        jwt.IssuedAt.Should().Be(FakeTime.Epoch.UtcDateTime);
        jwt.ValidTo.Should().Be(FakeTime.Epoch.UtcDateTime.AddHours(1));
        // Which user claims belong in the ID token is TokenResponseFactory's decision; the builder writes what it is given.
        jwt.GetClaim("name").Value.Should().Be("Alice");
        jwt.GetClaim("email").Value.Should().Be("alice@example.test");
        jwt.GetClaim("role").Should().NotBeNull();
        jwt.TryGetClaim("client_id", out _).Should().BeFalse();
        jwt.TryGetClaim("scope", out _).Should().BeFalse();
    }

    [Fact]
    public async Task Id_token_auth_time_is_unix_seconds()
    {
        var authTime = new DateTimeOffset(2025, 12, 31, 23, 59, 0, TimeSpan.Zero);

        var token = await Issuer().IssueIdTokenAsync(Descriptor(authTime: authTime), null, CancellationToken.None);

        using var payload = JsonDocument.Parse(Base64UrlEncoder.Decode(token.Split('.')[1]));
        var claim = payload.RootElement.GetProperty("auth_time");
        claim.ValueKind.Should().Be(JsonValueKind.Number);
        claim.GetInt64().Should().Be(authTime.ToUnixTimeSeconds());
    }

    [Fact]
    public async Task Id_token_omits_optional_claims_when_absent()
    {
        var descriptor = Descriptor(nonce: null, sessionId: null, claims: []) with { AuthTime = null };

        var jwt = Read(await Issuer().IssueIdTokenAsync(descriptor, null, CancellationToken.None));

        jwt.TryGetClaim("nonce", out _).Should().BeFalse();
        jwt.TryGetClaim("sid", out _).Should().BeFalse();
        jwt.TryGetClaim("at_hash", out _).Should().BeFalse();
        jwt.TryGetClaim("auth_time", out _).Should().BeFalse();
    }

    [Fact]
    public async Task Id_token_standard_claims_carry_their_json_types()
    {
        var descriptor = Descriptor(claims:
        [
            new Claim("email_verified", "true"),
            new Claim("updated_at", "1700000000"),
            new Claim("name", "Alice"),
            new Claim("name", "Alicia"),
        ]);

        var jwt = Read(await Issuer().IssueIdTokenAsync(descriptor, null, CancellationToken.None));
        using var payload = JsonDocument.Parse(Base64UrlEncoder.Decode(jwt.EncodedPayload));

        payload.RootElement.GetProperty("email_verified").ValueKind.Should().Be(JsonValueKind.True);
        payload.RootElement.GetProperty("updated_at").ValueKind.Should().Be(JsonValueKind.Number);
        payload.RootElement.GetProperty("name").ValueKind.Should().Be(JsonValueKind.String, "standard claims are single-valued");
    }

    [Theory]
    [InlineData(new[] { "pwd" }, Acr.SingleFactor)]
    [InlineData(new[] { "pwd", "otp" }, Acr.MultiFactor)]
    [InlineData(new[] { "swk", "user", "mfa" }, Acr.MultiFactor)]
    [InlineData(new[] { "swk", "user" }, Acr.SingleFactor)]
    [InlineData(new[] { "x509" }, Acr.SingleFactor)]
    public async Task Id_token_reports_amr_and_the_acr_derived_from_it(string[] amr, string acr)
    {
        var jwt = Read(await Issuer().IssueIdTokenAsync(Descriptor() with { Amr = amr }, null, CancellationToken.None));
        using var payload = JsonDocument.Parse(Base64UrlEncoder.Decode(jwt.EncodedPayload));

        payload.RootElement.GetProperty("amr").EnumerateArray().Select(e => e.GetString()).Should().Equal(amr);
        payload.RootElement.GetProperty("acr").GetString().Should().Be(acr);
    }

    [Fact]
    public async Task Id_token_omits_amr_and_acr_when_the_sign_in_methods_are_unknown()
    {
        var jwt = Read(await Issuer().IssueIdTokenAsync(Descriptor(), null, CancellationToken.None));

        jwt.TryGetClaim("amr", out _).Should().BeFalse();
        jwt.TryGetClaim("acr", out _).Should().BeFalse();
    }

    [Theory]
    [InlineData("exp")]
    [InlineData("aud")]
    [InlineData("acr")]
    [InlineData("authhoc_grant")]
    public async Task A_composed_claim_cannot_overwrite_a_protocol_claim(string name)
    {
        var descriptor = Descriptor(claims: [new Claim(name, "forged")]) with { Amr = ["pwd"] };

        var jwt = Read(await Issuer().IssueIdTokenAsync(descriptor, null, CancellationToken.None));
        using var payload = JsonDocument.Parse(Base64UrlEncoder.Decode(jwt.EncodedPayload));

        if (payload.RootElement.TryGetProperty(name, out var value))
            value.ToString().Should().NotBe("forged");
    }

    [Fact]
    public async Task Access_token_names_its_grant_chain()
    {
        var jwt = Read(await Issuer().IssueAccessTokenAsync(Descriptor() with { GrantChain = "chain-1" }, CancellationToken.None));

        jwt.GetClaim("authhoc_grant").Value.Should().Be("chain-1");
    }

    [Fact]
    public async Task Tokens_are_signed_by_the_ring_key()
    {
        var token = await Issuer(TimeProvider.System.GetUtcNow()).IssueAccessTokenAsync(Descriptor(), CancellationToken.None);

        var result = await new JsonWebTokenHandler().ValidateTokenAsync(token, new TokenValidationParameters
        {
            ValidIssuer = "https://auth.example",
            ValidAudience = "api",
            IssuerSigningKey = new RsaSecurityKey(Rsa.ExportParameters(false)) { KeyId = "kid-test" },
            ValidTypes = ["at+jwt"],
        });

        result.IsValid.Should().BeTrue(result.Exception?.ToString());
    }
}
