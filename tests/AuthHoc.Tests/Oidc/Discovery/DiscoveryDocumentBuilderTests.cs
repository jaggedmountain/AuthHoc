using System.Text.Json;
using AuthHoc.Oidc;
using AuthHoc.Oidc.Discovery;

namespace AuthHoc.Tests.Oidc.Discovery;

public class DiscoveryDocumentBuilderTests
{
    [Fact]
    public void Endpoints_hang_off_the_issuer_and_oidc_path()
    {
        var doc = DiscoveryDocumentBuilder.Build("https://auth.example/base/", new OidcOptions { Path = "/oidc" }, []);

        doc.Issuer.Should().Be("https://auth.example/base");
        doc.AuthorizationEndpoint.Should().Be("https://auth.example/base/oidc/authorize");
        doc.TokenEndpoint.Should().Be("https://auth.example/base/oidc/token");
        doc.UserInfoEndpoint.Should().Be("https://auth.example/base/oidc/userinfo");
        doc.EndSessionEndpoint.Should().Be("https://auth.example/base/oidc/endsession");
        doc.DeviceAuthorizationEndpoint.Should().Be("https://auth.example/base/oidc/device_authorization");
        doc.JwksUri.Should().Be("https://auth.example/base/.well-known/jwks");
    }

    [Theory]
    [InlineData("oidc/", "/oidc")]
    [InlineData("/", "")]
    [InlineData("", "")]
    [InlineData("/connect/", "/connect")]
    public void Oidc_path_is_normalized(string configured, string expected) =>
        DiscoveryDocumentBuilder.EndpointBasePath(new OidcOptions { Path = configured }).Should().Be(expected);

    [Fact]
    public void Advertises_only_v1_capabilities()
    {
        var doc = DiscoveryDocumentBuilder.Build("https://auth.example", new OidcOptions(), []);

        doc.ResponseTypesSupported.Should().Equal("code");
        doc.GrantTypesSupported.Should().Equal(
            "authorization_code", "client_credentials", "refresh_token", "urn:ietf:params:oauth:grant-type:device_code");
        doc.CodeChallengeMethodsSupported.Should().Equal("S256");
        doc.TokenEndpointAuthMethodsSupported.Should().Equal("client_secret_basic", "client_secret_post");
        doc.SubjectTypesSupported.Should().Equal("public");
        doc.IdTokenSigningAlgValuesSupported.Should().Equal("RS256");
        doc.ResponseModesSupported.Should().Equal("query", "form_post");
    }

    [Fact]
    public void Scopes_and_claims_union_standard_with_resources()
    {
        var api = Builders.AResource().WithScope("api.write", "role department").Build();
        var billing = Builders.AResource().WithId("billing").WithoutScopes().WithScope("billing.read", "email account_id").Build();

        var doc = DiscoveryDocumentBuilder.Build("https://auth.example", new OidcOptions(), [api, billing]);

        doc.ScopesSupported.Should().Equal("openid", "profile", "email", "offline_access", "api.read", "api.write", "billing.read");
        doc.ClaimsSupported.Should().StartWith(["sub", "name", "family_name", "given_name", "middle_name", "nickname",
            "preferred_username", "profile", "picture", "website", "gender", "birthdate", "zoneinfo", "locale", "updated_at",
            "email", "email_verified", "auth_time", "amr", "acr", "sid"]);
        doc.ClaimsSupported.Should().Contain(["role", "department", "account_id"]);
        doc.ClaimsSupported.Should().OnlyHaveUniqueItems();
    }

    [Fact]
    public void Serializes_with_snake_case_member_names()
    {
        var doc = DiscoveryDocumentBuilder.Build("https://auth.example", new OidcOptions(), []);

        using var json = JsonDocument.Parse(JsonSerializer.Serialize(doc));
        var names = json.RootElement.EnumerateObject().Select(p => p.Name).ToList();
        names.Should().Contain(["issuer", "authorization_endpoint", "token_endpoint", "userinfo_endpoint", "end_session_endpoint", "jwks_uri",
            "response_types_supported", "grant_types_supported", "code_challenge_methods_supported", "token_endpoint_auth_methods_supported",
            "subject_types_supported", "id_token_signing_alg_values_supported", "scopes_supported", "claims_supported"]);
        names.Should().OnlyContain(n => n == n.ToLowerInvariant());
    }
}
