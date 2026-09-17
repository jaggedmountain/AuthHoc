using System.Text;
using AuthHoc.Oidc.Token;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Primitives;

namespace AuthHoc.Tests.Oidc.Token;

public class TokenRequestTests
{
    private static string BasicHeader(string raw) => "Basic " + Convert.ToBase64String(Encoding.UTF8.GetBytes(raw));

    [Fact]
    public void Basic_header_is_parsed_and_url_decoded()
    {
        var creds = BasicCredentials.TryParse(BasicHeader("my%20client:p%3Ass:word"));

        creds.Should().Be(new BasicCredentials("my client", "p:ss:word"));
    }

    [Theory]
    [InlineData(null)]
    [InlineData("Bearer abc")]
    [InlineData("Basic not-base64!")]
    [InlineData("Basic bm9jb2xvbg==")] // "nocolon"
    [InlineData("Basic OnNlY3JldA==")] // ":secret"
    public void Malformed_basic_header_is_ignored(string? header) =>
        BasicCredentials.TryParse(header).Should().BeNull();

    [Fact]
    public void From_binds_form_fields_and_basic_header_separately()
    {
        var form = new Dictionary<string, StringValues>
        {
            ["grant_type"] = "authorization_code",
            ["client_id"] = "spa",
            ["code"] = "c",
            ["code_verifier"] = "v",
            ["redirect_uri"] = "https://client.example/cb",
            ["refresh_token"] = "r",
            ["scope"] = "openid",
        };

        var request = TokenRequest.From(form, BasicHeader("conf:secret"));

        request.GrantType.Should().Be("authorization_code");
        request.ClientId.Should().Be("spa");
        request.ClientSecret.Should().BeNull();
        request.Code.Should().Be("c");
        request.CodeVerifier.Should().Be("v");
        request.RedirectUri.Should().Be("https://client.example/cb");
        request.RefreshToken.Should().Be("r");
        request.Scope.Should().Be("openid");
        request.Basic.Should().Be(new BasicCredentials("conf", "secret"));
    }

    [Fact]
    public async Task BindAsync_reads_only_the_form_body()
    {
        var ctx = new DefaultHttpContext();
        ctx.Request.Method = "POST";
        ctx.Request.ContentType = "application/x-www-form-urlencoded";
        ctx.Request.Body = new MemoryStream(Encoding.UTF8.GetBytes("grant_type=client_credentials&client_secret=s"));
        ctx.Request.QueryString = new QueryString("?client_id=from-query");

        var request = await TokenRequest.BindAsync(ctx);

        request!.GrantType.Should().Be("client_credentials");
        request.ClientSecret.Should().Be("s");
        request.ClientId.Should().BeNull();
    }

    [Fact]
    public async Task BindAsync_without_a_form_body_yields_an_empty_request()
    {
        var ctx = new DefaultHttpContext();
        ctx.Request.Method = "POST";

        var request = await TokenRequest.BindAsync(ctx);

        request!.GrantType.Should().BeNull();
        request.Basic.Should().BeNull();
    }
}
