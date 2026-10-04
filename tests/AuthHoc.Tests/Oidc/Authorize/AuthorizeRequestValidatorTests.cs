using AuthHoc.Data;
using AuthHoc.Oidc.Authorize;

namespace AuthHoc.Tests.Oidc.Authorize;

public class AuthorizeRequestValidatorTests : IDisposable
{
    private const string Challenge = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";

    private readonly AuthHocDbContext _db = DbContextFactory.Create();
    private readonly AuthorizeRequestValidator _validator;

    public AuthorizeRequestValidatorTests()
    {
        _validator = new AuthorizeRequestValidator(_db);
        _db.Clients.Add(Builders.AClient().WithId("public").Build());
        _db.Clients.Add(Builders.AClient().WithId("confidential").WithSecretHash("hash").WithPkce(false).Build());
        _db.Clients.Add(Builders.AClient().WithId("disabled").Disabled().Build());
        _db.Clients.Add(Builders.AClient().WithId("two-uris").WithRedirect("https://a.example/cb", "https://b.example/cb").Build());
        _db.Clients.Add(Builders.AClient().WithId("no-code").WithGrants("client_credentials").Build());
        _db.SaveChanges();
    }

    public void Dispose() => _db.Dispose();

    private static AuthorizeRequest Valid(string clientId = "public") => new()
    {
        ClientId = clientId,
        ResponseType = "code",
        RedirectUri = "https://client.example/cb",
        Scope = "openid profile",
        CodeChallenge = Challenge,
        CodeChallengeMethod = "S256",
    };

    [Fact]
    public async Task Valid_request_passes_and_returns_client_and_redirect_uri()
    {
        var result = await _validator.ValidateAsync(Valid(), default);

        result.IsValid.Should().BeTrue();
        result.Client!.Id.Should().Be("public");
        result.RedirectUri.Should().Be("https://client.example/cb");
    }

    [Theory]
    [InlineData(null, "invalid_request")]
    [InlineData("", "invalid_request")]
    [InlineData("nope", "unauthorized_client")]
    [InlineData("disabled", "unauthorized_client")]
    public async Task Bad_client_is_not_redirectable(string? clientId, string error)
    {
        var result = await _validator.ValidateAsync(Valid() with { ClientId = clientId }, default);

        result.Error.Should().Be(error);
        result.CanRedirect.Should().BeFalse();
    }

    [Fact]
    public async Task Unregistered_redirect_uri_is_not_redirectable()
    {
        var result = await _validator.ValidateAsync(Valid() with { RedirectUri = "https://evil.example/cb" }, default);

        result.Error.Should().Be("invalid_request");
        result.CanRedirect.Should().BeFalse();
    }

    [Fact]
    public async Task Redirect_uri_must_match_exactly()
    {
        var result = await _validator.ValidateAsync(Valid() with { RedirectUri = "https://client.example/cb/" }, default);

        result.Error.Should().Be("invalid_request");
    }

    [Fact]
    public async Task Plain_oauth_request_without_redirect_uri_uses_the_only_registered_one()
    {
        var result = await _validator.ValidateAsync(Valid() with { RedirectUri = null, Scope = "profile" }, default);

        result.IsValid.Should().BeTrue();
        result.RedirectUri.Should().Be("https://client.example/cb");
    }

    [Fact]
    public async Task OpenId_request_without_redirect_uri_is_rejected_without_redirecting()
    {
        // OIDC Core §3.1.2.1 — and the conformance suite's oidcc-ensure-redirect-uri-in-authorization-request.
        var result = await _validator.ValidateAsync(Valid() with { RedirectUri = null }, default);

        result.Error.Should().Be("invalid_request");
        result.CanRedirect.Should().BeFalse("the client never said where its response should go");
    }

    [Fact]
    public async Task Request_object_is_refused_as_unsupported()
    {
        var result = await _validator.ValidateAsync(Valid() with { RequestObject = "eyJhbGciOiJub25lIn0.e30." }, default);

        result.Error.Should().Be("request_not_supported");
        result.CanRedirect.Should().BeTrue();
    }

    [Fact]
    public async Task Request_object_is_refused_even_when_redirect_uri_is_only_inside_it()
    {
        // The single registered URI is still a safe place to deliver the refusal.
        var result = await _validator.ValidateAsync(Valid() with { RequestObject = "eyJhbGciOiJub25lIn0.e30.", RedirectUri = null }, default);

        result.Error.Should().Be("request_not_supported");
        result.RedirectUri.Should().Be("https://client.example/cb");
    }

    [Fact]
    public async Task Malformed_claims_parameter_is_rejected()
    {
        var result = await _validator.ValidateAsync(Valid() with { Claims = "{not json" }, default);

        result.Error.Should().Be("invalid_request");
        result.CanRedirect.Should().BeTrue();
    }

    [Fact]
    public async Task Request_uri_is_refused_as_unsupported()
    {
        var result = await _validator.ValidateAsync(Valid() with { RequestUri = "https://client.example/req.jwt" }, default);

        result.Error.Should().Be("request_uri_not_supported");
        result.CanRedirect.Should().BeTrue();
    }

    [Fact]
    public async Task Missing_redirect_uri_is_rejected_when_several_are_registered()
    {
        var result = await _validator.ValidateAsync(Valid("two-uris") with { RedirectUri = null }, default);

        result.Error.Should().Be("invalid_request");
        result.CanRedirect.Should().BeFalse();
    }

    [Theory]
    [InlineData("token")]
    [InlineData("id_token")]
    [InlineData(null)]
    public async Task Only_code_response_type_is_supported(string? responseType)
    {
        var result = await _validator.ValidateAsync(Valid() with { ResponseType = responseType }, default);

        result.Error.Should().Be("unsupported_response_type");
        result.CanRedirect.Should().BeTrue();
    }

    [Fact]
    public async Task Client_without_authorization_code_grant_is_unauthorized()
    {
        var result = await _validator.ValidateAsync(Valid("no-code"), default);

        result.Error.Should().Be("unauthorized_client");
        result.CanRedirect.Should().BeTrue();
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("openid admin.everything")]
    public async Task Scope_must_be_present_and_within_client_scopes(string? scope)
    {
        var result = await _validator.ValidateAsync(Valid() with { Scope = scope }, default);

        result.Error.Should().Be("invalid_scope");
        result.CanRedirect.Should().BeTrue();
    }

    [Fact]
    public async Task Pkce_is_required_for_public_clients_even_when_not_configured()
    {
        _db.Clients.Add(Builders.AClient().WithId("public-optional").WithPkce(false).Build());
        _db.SaveChanges();

        var result = await _validator.ValidateAsync(
            Valid("public-optional") with { CodeChallenge = null, CodeChallengeMethod = null }, default);

        result.Error.Should().Be("invalid_request");
        result.ErrorDescription.Should().Contain("code_challenge");
    }

    [Fact]
    public async Task Pkce_is_required_when_the_client_demands_it()
    {
        _db.Clients.Add(Builders.AClient().WithId("strict").WithSecretHash("hash").WithPkce(true).Build());
        _db.SaveChanges();

        var result = await _validator.ValidateAsync(Valid("strict") with { CodeChallenge = null, CodeChallengeMethod = null }, default);

        result.Error.Should().Be("invalid_request");
    }

    [Fact]
    public async Task Confidential_client_without_pkce_requirement_may_omit_the_challenge()
    {
        var result = await _validator.ValidateAsync(
            Valid("confidential") with { CodeChallenge = null, CodeChallengeMethod = null }, default);

        result.IsValid.Should().BeTrue();
    }

    [Theory]
    [InlineData(Challenge, "plain")]
    [InlineData(Challenge, null)]
    [InlineData("too-short", "S256")]
    [InlineData(null, "S256")]
    public async Task Malformed_pkce_is_rejected(string? challenge, string? method)
    {
        var result = await _validator.ValidateAsync(Valid() with { CodeChallenge = challenge, CodeChallengeMethod = method }, default);

        result.Error.Should().Be("invalid_request");
        result.CanRedirect.Should().BeTrue();
    }

    [Theory]
    [InlineData("query", true)]
    [InlineData("form_post", true)]
    [InlineData("fragment", false)]
    [InlineData("web_message", false)]
    public async Task Response_mode_must_be_query_or_form_post(string mode, bool valid)
    {
        var result = await _validator.ValidateAsync(Valid() with { ResponseMode = mode }, default);

        result.IsValid.Should().Be(valid);
        if (!valid)
            result.Error.Should().Be("invalid_request");
    }

    [Theory]
    [InlineData("none", true)]
    [InlineData("login consent", true)]
    [InlineData("select_account", true)]
    [InlineData("create", false)]
    [InlineData("none login", false)]
    public async Task Prompt_values_are_validated(string prompt, bool valid)
    {
        var result = await _validator.ValidateAsync(Valid() with { Prompt = prompt }, default);

        result.IsValid.Should().Be(valid);
    }

    [Theory]
    [InlineData("0", true)]
    [InlineData("3600", true)]
    [InlineData("-1", false)]
    [InlineData("soon", false)]
    public async Task Max_age_must_be_a_non_negative_integer(string maxAge, bool valid)
    {
        var result = await _validator.ValidateAsync(Valid() with { MaxAge = maxAge }, default);

        result.IsValid.Should().Be(valid);
    }
}
